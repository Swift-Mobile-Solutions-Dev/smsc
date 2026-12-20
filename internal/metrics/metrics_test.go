package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
)

func TestResultClassification(t *testing.T) {
	for err, want := range map[error]string{
		nil: "accepted", ingress.ErrOverloaded: "overloaded", ingress.ErrDraining: "draining",
		ingress.ErrRateLimited: "rate_limited", ingress.ErrBackpressure: "backpressure",
		ingress.ErrForbidden: "forbidden", errors.New("x"): "error",
	} {
		if got := Result(err); got != want {
			t.Errorf("%v: got %s want %s", err, got, want)
		}
	}
}

func TestWrapSinkAndNilSafety(t *testing.T) {
	reg := prometheus.NewRegistry()
	m, err := New(reg)
	if err != nil {
		t.Fatal(err)
	}
	s := m.WrapSink(ingress.SinkFunc(func(context.Context, *ingress.Message) error { return ingress.ErrOverloaded }))
	_ = s.Accept(context.Background(), &ingress.Message{Protocol: "http"})
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fams {
		if f.GetName() == "smsc_ingress_messages_total" && f.GetMetric()[0].GetCounter().GetValue() == 1 {
			found = true
		}
	}
	if !found {
		t.Fatal("not counted")
	}
	var nm *Metrics
	nm.Egress("smpp", "r", "ok")
	nm.Failover("r")
	nm.QueueWait(time.Second)
	nm.DLR("delivered", time.Second)
	nm.Requeued(1)
	if nm.WrapSink(nil) != nil {
		t.Fatal("nil metrics must pass the sink through")
	}
}

func TestMonitoringPackIsValidAndUsesRealMetrics(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/monitoring/grafana-dashboard.json")
	if err != nil {
		t.Fatal(err)
	}
	var dash struct {
		Panels []struct {
			Targets []struct{ Expr string }
		}
	}
	if err := json.Unmarshal(raw, &dash); err != nil || len(dash.Panels) == 0 {
		t.Fatalf("dashboard json: %v", err)
	}
	rules, err := os.ReadFile("../../deploy/monitoring/alertmanager-rules.yml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Groups []struct {
			Rules []struct{ Alert, Expr string }
		}
	}
	if err := yaml.Unmarshal(rules, &doc); err != nil || len(doc.Groups) == 0 {
		t.Fatalf("rules yaml: %v", err)
	}
	var exprs []string
	for _, p := range dash.Panels {
		for _, tg := range p.Targets {
			exprs = append(exprs, tg.Expr)
		}
	}
	for _, g := range doc.Groups {
		for _, r := range g.Rules {
			exprs = append(exprs, r.Expr)
		}
	}
	known := []string{"smsc_ingress_", "smsc_egress_", "smsc_lcr_", "smsc_cli_", "smsc_queue_", "smsc_dlr_", "smsc_draining", "smsc_drain_", "up{"}
	for _, e := range exprs {
		ok := false
		for _, k := range known {
			ok = ok || strings.Contains(e, k)
		}
		if !ok {
			t.Errorf("expression references an unknown series: %s", e)
		}
	}
}
