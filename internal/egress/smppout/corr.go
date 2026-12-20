package smppout

import "time"

const (
	defaultMaxCorrelations = 100000
	defaultCorrelationTTL  = 24 * time.Hour
	defaultReceiptGrace    = 2 * time.Second
	maxPendingRemotes      = 1024
	maxPendingPerRemote    = 4
)

type corrEntry struct {
	id  string
	exp time.Time
	seq uint64
}

type corrKey struct {
	remote string
	seq    uint64
}

type pendingReceipt struct {
	dlrs  []DLR
	timer *time.Timer
}

// remember records remote -> delivery with a TTL. The table is bounded: expired
// entries are dropped first, then the oldest, so correlation never stops
// working. A receipt that raced ahead of this call (buffered by onDeliver) is
// emitted now with its delivery id.
func (p *Pool) remember(remote, delivery string) {
	if remote == "" || delivery == "" {
		return
	}
	p.cmu.Lock()
	now := p.now()
	p.evictLocked(now)
	pr := p.pending[remote]
	delete(p.pending, remote)
	final := false
	if pr != nil {
		pr.timer.Stop()
		for i := range pr.dlrs {
			pr.dlrs[i].DeliveryID = delivery
			final = final || pr.dlrs[i].Final()
		}
	}
	if !final {
		p.seq++
		p.corr[remote] = corrEntry{id: delivery, exp: now.Add(p.cfg.CorrelationTTL), seq: p.seq}
		p.order = append(p.order, corrKey{remote, p.seq})
	}
	p.cmu.Unlock()
	if pr != nil {
		p.emit(pr.dlrs...)
	}
}

// evictLocked drops expired entries and, when full, the oldest ones. Insertion
// order equals expiry order because the TTL is constant.
func (p *Pool) evictLocked(now time.Time) {
	for len(p.order) > 0 {
		k := p.order[0]
		e, ok := p.corr[k.remote]
		if !ok || e.seq != k.seq { // already removed or superseded
			p.order = p.order[1:]
			continue
		}
		if now.After(e.exp) || len(p.corr) >= p.cfg.MaxCorrelations {
			delete(p.corr, k.remote)
			p.order = p.order[1:]
			continue
		}
		break
	}
	if len(p.order) > 2*p.cfg.MaxCorrelations { // many stale keys from final DLRs
		live := make([]corrKey, 0, len(p.corr))
		for _, k := range p.order {
			if e, ok := p.corr[k.remote]; ok && e.seq == k.seq {
				live = append(live, k)
			}
		}
		p.order = live
	}
}

// lookupLocked returns the delivery id for a live correlation.
func (p *Pool) lookupLocked(remote string) string {
	e, ok := p.corr[remote]
	if !ok || p.now().After(e.exp) {
		return ""
	}
	return e.id
}

// bufferLocked holds an uncorrelated receipt briefly: Submit returns after the
// submit_sm_resp, so a fast deliver_sm can arrive before remember runs. If
// nobody claims it within ReceiptGrace it is emitted uncorrelated. It reports
// false when the buffer is full and the caller must emit immediately.
func (p *Pool) bufferLocked(d DLR) bool {
	if pr := p.pending[d.RemoteID]; pr != nil {
		if len(pr.dlrs) >= maxPendingPerRemote {
			return false
		}
		pr.dlrs = append(pr.dlrs, d)
		return true
	}
	if len(p.pending) >= maxPendingRemotes {
		return false
	}
	pr := &pendingReceipt{dlrs: []DLR{d}}
	remote := d.RemoteID
	pr.timer = time.AfterFunc(p.cfg.ReceiptGrace, func() {
		p.cmu.Lock()
		if p.pending[remote] != pr {
			p.cmu.Unlock()
			return
		}
		delete(p.pending, remote)
		p.cmu.Unlock()
		p.emit(pr.dlrs...)
	})
	p.pending[remote] = pr
	return true
}

func (p *Pool) emit(ds ...DLR) {
	if p.cfg.OnDLR == nil {
		return
	}
	for _, d := range ds {
		p.cfg.OnDLR(d)
	}
}

func (p *Pool) stopPending() {
	p.cmu.Lock()
	defer p.cmu.Unlock()
	for k, pr := range p.pending {
		pr.timer.Stop()
		delete(p.pending, k)
	}
}
