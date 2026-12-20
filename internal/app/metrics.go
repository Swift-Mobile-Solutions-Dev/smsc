package app

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
)

var queueDesc = prometheus.NewDesc("smsc_queue_messages",
	"Messages in the store-and-forward queue by delivery state.", []string{"state"}, nil)

// queueCollector exports queue depth per state, read at scrape time.
type queueCollector struct{ q *queue.Queue }

func (c queueCollector) Describe(ch chan<- *prometheus.Desc) { ch <- queueDesc }

func (c queueCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	counts, err := c.q.Store().CountByState(ctx)
	if err != nil {
		return
	}
	for _, st := range []queue.State{queue.StateQueued, queue.StateInFlight, queue.StateDelivered,
		queue.StateExpired, queue.StateFailed, queue.StateUndeliverable} {
		ch <- prometheus.MustNewConstMetric(queueDesc, prometheus.GaugeValue, float64(counts[st]), string(st))
	}
}
