package smpp

import (
	"errors"
	"testing"
	"time"
)

func TestDrainUnbindsActivePeers(t *testing.T) {
	srv, sink, addr := start(t, nil)
	var clients []*Client
	for _, bt := range []BindType{BindTransceiver, BindTransmitter, BindReceiver} {
		c, err := Dial(ctx(t), addr, nil, bt, Bind{SystemID: "esme1", Password: "pw"})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		clients = append(clients, c)
	}
	if _, err := clients[0].Submit(ctx(t), &SM{SrcAddr: "1", DstAddr: "15550101", ShortMessage: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if srv.Sessions() != 3 {
		t.Fatalf("sessions %d", srv.Sessions())
	}

	if err := srv.Drain(ctx(t)); err != nil {
		t.Fatalf("drain: %v", err)
	}
	for i, c := range clients {
		select {
		case <-c.Done(): // peer received unbind, answered it and disconnected
		case <-time.After(2 * time.Second):
			t.Fatalf("client %d never saw unbind", i)
		}
	}
	if srv.Sessions() != 0 {
		t.Fatalf("sessions left: %d", srv.Sessions())
	}
	if srv.cfg.Drops.Count("smpp", "unbind_failed") != 0 {
		t.Fatal("peers should have answered unbind")
	}
	if len(sink.msg) != 1 {
		t.Fatalf("accepted %d", len(sink.msg))
	}
	if _, err := Dial(ctx(t), addr, nil, BindTransceiver, Bind{SystemID: "esme1", Password: "pw"}); err == nil {
		t.Fatal("new binds must be refused after drain")
	}
}

func TestSubmitDuringDrainIsThrottled(t *testing.T) {
	srv, _, addr := start(t, nil)
	c, err := Dial(ctx(t), addr, nil, BindTransceiver, Bind{SystemID: "esme1", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv.draining.Store(true)
	_, err = c.Submit(ctx(t), &SM{SrcAddr: "1", DstAddr: "15550101", ShortMessage: []byte("x")})
	var se StatusError
	if !errors.As(err, &se) || se.Status != StatusThrottled {
		t.Fatalf("got %v", err)
	}
}
