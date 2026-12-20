package smpp

import (
	"net"
	"testing"
	"time"
)

// A peer that repeats a response with the same sequence number must not wedge
// the client read loop; Done must close after Close.
func TestDuplicateRespDoesNotBlockReadLoop(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		p, err := ReadPDU(conn)
		if err != nil {
			return
		}
		resp := (&PDU{Command: p.Command | respBit, Sequence: p.Sequence, Body: []byte{0}}).Marshal()
		var burst []byte
		for i := 0; i < 50; i++ {
			burst = append(burst, resp...)
		}
		conn.Write(burst)
		// Keep the connection open until the client closes it.
		buf := make([]byte, 64)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()

	c, err := Dial(ctx(t), ln.Addr().String(), nil, BindTransceiver, Bind{SystemID: "esme1", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	c.Close()
	select {
	case <-c.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("read loop did not exit after Close (blocked on duplicate response)")
	}
}
