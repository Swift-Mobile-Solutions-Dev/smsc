package mapin

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
)

func TestDifferentSubscribersSameTPDUBothQueued(t *testing.T) {
	pol := &policy.Policy{Sponsors: []policy.Sponsor{{Name: "stp", Ingress: "map", CLIPolicy: policy.AnyCLI}}}
	q := queue.New(queue.NewMemory(), queue.Options{})
	sink := ingress.NewQueueSink(q, ingress.QueueSinkOptions{Policy: func() *policy.Policy { return pol }})
	peers, _ := ingress.ParsePeers("127.0.0.1")
	srv, err := NewServer(Config{Sink: sink, Sponsor: "stp", Peers: peers})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.Serve(ln)
	t.Cleanup(srv.Close)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))

	req, _ := goodRequest(t)
	b, _ := json.Marshal(req)
	if r := call(t, c, b); r.Result != "ok" {
		t.Fatalf("first: %+v", r)
	}
	// Same invoke_id and TPDU, different subscriber.
	req.IMSI = "001010000000002"
	req.SMRPOA = "91515555002" + "0f0"[:1] + "f0"
	b, _ = json.Marshal(req)
	if r := call(t, c, b); r.Result != "ok" {
		t.Fatalf("second: %+v", r)
	}
	cnt, _ := q.Store().CountByState(context.Background())
	if cnt[queue.StateQueued] != 2 {
		t.Fatalf("queued %v", cnt)
	}
}
