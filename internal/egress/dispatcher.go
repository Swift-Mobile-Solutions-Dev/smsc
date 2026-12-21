package egress

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/lcr"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
)

// Router yields the ordered peer list for a request.
type Router interface {
	Select(q lcr.Request, rnd func() float64) ([]string, *lcr.Rule, error)
}

// Dispatcher routes deliveries through LCR with failover and applies the MT
// fork policy. Peers is read-only after construction.
type Dispatcher struct {
	Router Router
	Peers  map[string]Sender // by roaming-core peer name
	// App is the application endpoint used for ModeApp and ModeBoth.
	App    Sender
	Logger *slog.Logger
	Rand   func() float64
	// Sponsor resolves the ingress sponsor for CLI policy. It is required:
	// with no resolver every delivery is rejected (fail-closed).
	Sponsor func(name string) (policy.Sponsor, bool)
	// OnFailover, when set, is called with the LCR rule name each time a
	// transient failure moves delivery on to the next candidate.
	OnFailover func(rule string)
}

// applyCLI enforces the sponsor CLI policy once for every egress protocol and
// returns a copy of d carrying the permitted (possibly rewritten) originator.
func (x *Dispatcher) applyCLI(d *Delivery) (*Delivery, error) {
	if x.Sponsor == nil {
		return nil, Permanentf(nil, "no sponsor resolver configured")
	}
	sp, ok := x.Sponsor(d.Sponsor)
	if !ok {
		return nil, Permanentf(nil, "unknown sponsor")
	}
	cli, rewritten, ok := sp.ApplyCLI(d.Originator)
	if !ok {
		return nil, Permanentf(nil, "originator CLI rejected by sponsor policy")
	}
	c := *d
	c.Originator = cli
	if rewritten {
		c.OrigTON, c.OrigNPI = 1, 1 // international / E.164 for a sponsor DID
	}
	if c.MORelay {
		return &c, nil
	}
	if err := alignTPDU(&c, rewritten); err != nil {
		return nil, err
	}
	return &c, nil
}

// Dispatch delivers d. In ModeBoth the SIM delivery result decides success; a
// failed app copy is logged and never fails the delivery.
func (x *Dispatcher) Dispatch(ctx context.Context, d *Delivery) (Result, error) {
	switch d.Mode {
	case ModeApp:
		return x.app(ctx, d)
	case ModeBoth:
		var appErr error
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); _, appErr = x.app(ctx, d) }()
		res, err := x.route(ctx, d)
		wg.Wait()
		if appErr != nil && x.Logger != nil {
			x.Logger.Warn("mt fork copy to app failed", "id", d.ID, "err", logging.Redact(appErr.Error()))
		}
		return res, err
	}
	return x.route(ctx, d)
}

func (x *Dispatcher) app(ctx context.Context, d *Delivery) (Result, error) {
	if x.App == nil {
		return Result{}, Permanentf(nil, "no application endpoint configured")
	}
	c, err := x.applyCLI(d)
	if err != nil {
		return Result{}, err
	}
	c.Forked = d.Mode == ModeBoth
	c.Mode = ModeApp
	return x.App.Send(ctx, c)
}

// route walks the LCR candidates. A permanent failure stops immediately; a
// transient one moves to the next peer. When every candidate failed
// transiently the returned error is transient.
func (x *Dispatcher) route(ctx context.Context, d *Delivery) (Result, error) {
	d, err := x.applyCLI(d)
	if err != nil {
		return Result{}, err
	}
	order, rule, err := x.Router.Select(lcr.Request{
		Destination: d.Destination, Originator: d.Originator, Ingress: d.Ingress, Sponsor: d.Sponsor,
	}, x.Rand)
	if err != nil {
		return Result{}, Permanentf(err, "routing")
	}
	var last error
	for _, peer := range order {
		s, ok := x.Peers[peer]
		if !ok {
			last = Transientf(nil, "peer %q has no egress", peer)
			continue
		}
		if err := ctx.Err(); err != nil {
			return Result{}, Transientf(err, "cancelled")
		}
		res, err := s.Send(ctx, d)
		if err == nil {
			res.Peer = peer
			return res, nil
		}
		if IsPermanent(err) {
			return Result{}, err
		}
		last = err
		if x.OnFailover != nil {
			x.OnFailover(rule.Name)
		}
		if x.Logger != nil {
			x.Logger.Warn("egress failover", "rule", rule.Name, "peer", peer, "err", logging.Redact(err.Error()))
		}
	}
	if last == nil {
		last = errors.New("no candidates")
	}
	return Result{}, Transientf(last, "all %d candidates failed", len(order))
}
