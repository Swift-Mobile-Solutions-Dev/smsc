package smpp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// BindType selects the bind command.
type BindType uint32

// Bind types.
const (
	BindReceiver    = BindType(CmdBindReceiver)
	BindTransmitter = BindType(CmdBindTransmit)
	BindTransceiver = BindType(CmdBindTransceive)
)

// StatusError is a non-zero command_status from the peer.
type StatusError struct{ Status uint32 }

func (e StatusError) Error() string { return fmt.Sprintf("smpp: command_status 0x%08x", e.Status) }

// Client is a minimal SMPP ESME session used for outbound binds and tests.
type Client struct {
	conn    net.Conn
	seq     atomic.Uint32
	wmu     sync.Mutex
	pmu     sync.Mutex
	pending map[uint32]chan *PDU
	done    chan struct{}

	// OnDeliver handles inbound deliver_sm; return a command_status for the
	// response. Nil acknowledges everything with ESME_ROK.
	OnDeliver func(*SM) uint32
}

// Dial connects (with TLS when tc != nil) and binds. Callers set OnDeliver
// before traffic by using DialWith.
func Dial(ctx context.Context, addr string, tc *tls.Config, bt BindType, b Bind) (*Client, error) {
	return DialWith(ctx, addr, tc, bt, b, nil)
}

// DialWith is Dial with a deliver_sm handler installed before the bind.
func DialWith(ctx context.Context, addr string, tc *tls.Config, bt BindType, b Bind, onDeliver func(*SM) uint32) (*Client, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	var err error
	if tc != nil {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: tc}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	if b.InterfaceVersion == 0 {
		b.InterfaceVersion = 0x34
	}
	c := &Client{conn: conn, pending: map[uint32]chan *PDU{}, done: make(chan struct{}), OnDeliver: onDeliver}
	go c.readLoop()
	if _, err := c.do(ctx, uint32(bt), b.marshal()); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) readLoop() {
	defer close(c.done)
	for {
		p, err := ReadPDU(c.conn)
		if err != nil {
			c.conn.Close()
			return
		}
		if p.Command == CmdUnbind { // server-initiated unbind (graceful drain)
			c.write(&PDU{Command: CmdUnbind | respBit, Status: StatusOK, Sequence: p.Sequence})
			c.conn.Close()
			return
		}
		if p.Command == CmdDeliverSM {
			st := StatusOK
			sm, err := parseSM(p.Body)
			switch {
			case err != nil:
				st = StatusInvMsgLen
			case c.OnDeliver != nil:
				st = c.OnDeliver(sm)
			}
			c.write(&PDU{Command: CmdDeliverSM | respBit, Status: st, Sequence: p.Sequence, Body: []byte{0}})
			continue
		}
		c.pmu.Lock()
		ch := c.pending[p.Sequence]
		c.pmu.Unlock()
		if ch != nil {
			// Non-blocking: drop duplicate or unsolicited responses so a
			// misbehaving peer cannot wedge the read loop.
			select {
			case ch <- p:
			default:
			}
		}
	}
}

func (c *Client) write(p *PDU) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.conn.Write(p.Marshal())
	return err
}

// Raw sends an arbitrary PDU and returns the response (for protocol tests).
func (c *Client) Raw(ctx context.Context, cmd uint32, body []byte) (*PDU, error) {
	return c.doRaw(ctx, cmd, body)
}

func (c *Client) do(ctx context.Context, cmd uint32, body []byte) (*PDU, error) {
	r, err := c.doRaw(ctx, cmd, body)
	if err != nil {
		return nil, err
	}
	if r.Status != StatusOK {
		return r, StatusError{r.Status}
	}
	return r, nil
}

func (c *Client) doRaw(ctx context.Context, cmd uint32, body []byte) (*PDU, error) {
	seq := c.seq.Add(1) & 0x7FFFFFFF
	ch := make(chan *PDU, 1)
	c.pmu.Lock()
	c.pending[seq] = ch
	c.pmu.Unlock()
	defer func() {
		c.pmu.Lock()
		delete(c.pending, seq)
		c.pmu.Unlock()
	}()
	if err := c.write(&PDU{Command: cmd, Sequence: seq, Body: body}); err != nil {
		return nil, err
	}
	select {
	case r := <-ch:
		return r, nil
	case <-c.done:
		return nil, errors.New("smpp: connection closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Submit sends submit_sm and returns the assigned message_id.
func (c *Client) Submit(ctx context.Context, sm *SM) (string, error) {
	r, err := c.do(ctx, CmdSubmitSM, sm.marshal())
	if err != nil {
		return "", err
	}
	rd := &reader{b: r.Body}
	id := rd.cstr(65)
	return id, rd.err
}

// EnquireLink pings the peer.
func (c *Client) EnquireLink(ctx context.Context) error {
	_, err := c.do(ctx, CmdEnquireLink, nil)
	return err
}

// Unbind ends the session cleanly.
func (c *Client) Unbind(ctx context.Context) error {
	_, err := c.do(ctx, CmdUnbind, nil)
	c.Close()
	return err
}

// Done is closed once the session's read loop has ended.
func (c *Client) Done() <-chan struct{} { return c.done }

// Close drops the connection.
func (c *Client) Close() { c.conn.Close() }
