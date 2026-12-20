package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/httpprovider"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider"
	_ "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/sqlprovider/drivers" // pure-Go SQL drivers
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/yamlprovider"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/telemetry"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/webui"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/guard"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/sim"
)

// App is the assembled daemon.
type App struct {
	opt  *Options
	log  *slog.Logger
	cfg  *config.Store[*config.Config]
	pol  *config.Store[*policy.Policy]
	prov []interface {
		Start(context.Context) error
		Close() error
	}
	queue *queue.Queue
	sim   *sim.Simulator
	web   *webui.Server
	mux   *http.ServeMux

	gate                        *guard.Gate
	sponsorRate, originatorRate *guard.Limiter
	drops                       *ingress.Drops
	sink                        ingress.Sink
	metrics                     *metrics.Metrics
	drain                       drainHooks
}

// New builds the daemon from o. Nothing is started or opened until Start.
func New(o *Options, logOut io.Writer) (*App, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	lv, err := logging.ParseLevel(o.LogLevel)
	if err != nil {
		return nil, err
	}
	return &App{
		opt: o,
		log: logging.New(logOut, logging.Options{Level: lv}).Logger,
		cfg: config.NewStore[*config.Config](),
		pol: config.NewStore[*policy.Policy](),
	}, nil
}

// Start loads configuration (failing closed on any error), opens the queue and
// assembles the admin handler.
func (a *App) Start(ctx context.Context) error {
	cfgProv, writeApplier, err := a.configProvider()
	if err != nil {
		return err
	}
	polProv := yamlprovider.New(a.opt.PolicyFile, a.pol, policy.Parse, yamlprovider.WithLogger(a.log))
	for _, p := range []interface {
		Start(context.Context) error
		Close() error
	}{polProv, cfgProv} {
		a.prov = append(a.prov, p) // registered first so a failed Start still releases resources
		if err := p.Start(ctx); err != nil {
			a.Close()
			return fmt.Errorf("load configuration: %s", logging.Redact(err.Error()))
		}
	}

	st, err := a.openQueue(ctx)
	if err != nil {
		a.Close()
		return err
	}
	a.queue = queue.New(st, queue.Options{
		Retry:           queue.RetryPolicy{Initial: a.opt.RetryInitial, Max: a.opt.RetryMax, Multiplier: 2, MaxAttempts: a.opt.RetryMaxAttempts},
		DefaultValidity: a.opt.Validity, Logger: a.log,
	})

	reg := prometheus.NewRegistry()
	m, err := telemetry.New(reg, "smsc")
	if err != nil {
		a.Close()
		return err
	}
	if err := reg.Register(queueCollector{a.queue}); err != nil {
		a.Close()
		return err
	}
	if err := a.buildIngress(reg); err != nil {
		a.Close()
		return err
	}
	authn, err := buildAuth(a.opt)
	if err != nil {
		a.Close()
		return err
	}
	a.web, err = webui.New(webui.Options{Store: a.cfg, Auth: authn, Provider: cfgProv, Applier: writeApplier, Logger: a.log})
	if err != nil {
		a.Close()
		return err
	}
	a.sim = sim.New(a.cfg, a.pol, m)

	a.mux = telemetry.NewMux(reg,
		telemetry.Check{Name: "config", Fn: func(context.Context) error {
			if a.cfg.Load() == nil {
				return errors.New("no configuration snapshot")
			}
			return nil
		}},
		telemetry.Check{Name: "policy", Fn: func(context.Context) error {
			if a.pol.Load() == nil {
				return errors.New("no policy snapshot")
			}
			return nil
		}},
		telemetry.Check{Name: "queue", Fn: a.queue.Store().Ping},
	)
	a.mux.Handle("/ui/", http.StripPrefix("/ui", a.web.Handler()))
	a.mux.Handle("/api/sms/simulate", a.sim.Handler(authn))
	return nil
}

type provider interface {
	Start(context.Context) error
	Close() error
	Health() config.Health
}

func (a *App) configProvider() (provider, webui.Applier, error) {
	o := a.opt
	switch {
	case o.ConfigFile != "":
		return yamlprovider.NewConfig(o.ConfigFile, a.cfg, yamlprovider.WithLogger(a.log)),
			webui.YAMLFileApplier(o.ConfigFile), nil
	case o.ConfigURL != "":
		var opts []httpprovider.Option
		opts = append(opts, httpprovider.WithLogger(a.log))
		if t := o.getenv("SMSC_CONFIG_TOKEN"); t != "" {
			opts = append(opts, httpprovider.WithBearerToken(t))
		}
		p, err := httpprovider.NewConfig(o.ConfigURL, a.cfg, opts...)
		return p, nil, err
	}
	dsn := o.getenv("SMSC_CONFIG_DSN")
	if dsn == "" {
		return nil, nil, errors.New("-config-sql-driver requires SMSC_CONFIG_DSN")
	}
	p, err := sqlprovider.Open(o.ConfigSQLDriver, dsn, a.cfg, sqlprovider.WithAutoMigrate(true),
		sqlprovider.WithLogger(a.log), sqlprovider.WithSecrets(dsn))
	return p, nil, err
}

func (a *App) openQueue(ctx context.Context) (queue.Store, error) {
	if a.opt.QueueDriver == "memory" {
		return queue.NewMemory(), nil
	}
	dsn := a.opt.getenv("SMSC_QUEUE_DSN")
	if dsn == "" {
		return nil, errors.New("-queue-driver " + a.opt.QueueDriver + " requires SMSC_QUEUE_DSN")
	}
	return queue.OpenSQL(ctx, a.opt.QueueDriver, dsn)
}

// Handler returns the admin HTTP handler (valid after Start).
func (a *App) Handler() http.Handler { return a.mux }

// Queue exposes the store-and-forward queue to protocol front ends.
func (a *App) Queue() *queue.Queue { return a.queue }

// Serve runs the admin server on ln and the queue sweeper until ctx is
// cancelled, then shuts down gracefully.
func (a *App) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: a.mux, ReadHeaderTimeout: 10 * time.Second}
	sweepCtx, stop := context.WithCancel(ctx)
	defer stop()
	go a.queue.Run(sweepCtx, 30*time.Second)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	a.log.Info("smsc started", "admin_addr", ln.Addr().String())
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	a.log.Info("smsc shutting down")
	// Drain first: ingress answers with clean backpressure while the admin
	// server (health, metrics) stays up so the drain is observable.
	derr := a.Drain(context.Background())
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := srv.Shutdown(shutCtx)
	stop()
	return errors.Join(derr, err)
}

// Close stops providers and closes the queue. It is safe to call repeatedly.
func (a *App) Close() {
	for _, p := range a.prov {
		_ = p.Close()
	}
	a.prov = nil
	if a.queue != nil {
		_ = a.queue.Store().Close()
		a.queue = nil
	}
}
