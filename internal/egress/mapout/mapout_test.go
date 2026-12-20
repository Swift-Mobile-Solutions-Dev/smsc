package mapout

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
)

type fakeMAP struct {
	sri      Routing
	sriErr   error
	mtErr    error
	calls    []string
	reported []Outcome
	tpdu     []byte
}

func (f *fakeMAP) SRIForSM(_ context.Context, msisdn, sc string) (Routing, error) {
	f.calls = append(f.calls, "sri")
	return f.sri, f.sriErr
}

func (f *fakeMAP) MTForwardSM(_ context.Context, r Routing, sc, orig string, tpdu []byte) error {
	f.calls = append(f.calls, "mt:"+r.NodeGT)
	f.tpdu = tpdu
	return f.mtErr
}

func (f *fakeMAP) ReportSMDeliveryStatus(_ context.Context, _, _ string, o Outcome) error {
	f.reported = append(f.reported, o)
	return nil
}

func newDelivery() *egress.Delivery {
	return &egress.Delivery{ID: "m1", Destination: "447700900123", Originator: "15550100", TPDU: []byte{0x04, 0x01, 0x02}}
}

func TestSRIThenMTForward(t *testing.T) {
	f := &fakeMAP{sri: Routing{IMSI: "001010000000001", NodeGT: "198765432100"}}
	s := &Sender{Client: f, ServiceCentre: "15550199"}
	res, err := s.Send(context.Background(), newDelivery())
	if err != nil || !res.Delivered {
		t.Fatal(res, err)
	}
	if len(f.calls) != 2 || f.calls[0] != "sri" || f.calls[1] != "mt:198765432100" {
		t.Fatalf("calls %v", f.calls)
	}
	if string(f.tpdu) != string([]byte{0x04, 0x01, 0x02}) {
		t.Fatal("tpdu altered")
	}
}

func TestErrorClassification(t *testing.T) {
	tests := []struct {
		name      string
		sriErr    error
		mtErr     error
		permanent bool
		reported  []Outcome
	}{
		{"absent", nil, &Error{Code: ErrAbsentSubscriberSM}, false, []Outcome{AbsentSubscriber}},
		{"absent at sri", &Error{Code: ErrAbsentSubscriberSM}, nil, false, []Outcome{AbsentSubscriber}},
		{"memory", nil, &Error{Code: ErrSMDeliveryFailure, Cause: CauseMemoryCapacityExceeded}, false, []Outcome{MemoryCapacityExceeded}},
		{"congestion", nil, &Error{Code: ErrSMDeliveryFailure, Cause: CauseSCCongestion}, false, nil},
		{"invalid sme", nil, &Error{Code: ErrSMDeliveryFailure, Cause: CauseInvalidSMEAddress}, true, nil},
		{"unknown subscriber", &Error{Code: ErrUnknownSubscriber}, nil, true, nil},
		{"system failure", &Error{Code: ErrSystemFailure}, nil, false, nil},
		{"transport", errors.New("bridge down"), nil, false, nil},
	}
	for _, tc := range tests {
		f := &fakeMAP{sri: Routing{IMSI: "001010000000001", NodeGT: "198765432100"}, sriErr: tc.sriErr, mtErr: tc.mtErr}
		_, err := (&Sender{Client: f}).Send(context.Background(), newDelivery())
		if err == nil || egress.IsPermanent(err) != tc.permanent {
			t.Errorf("%s: err=%v", tc.name, err)
		}
		if len(f.reported) != len(tc.reported) || (len(tc.reported) > 0 && f.reported[0] != tc.reported[0]) {
			t.Errorf("%s: reported %v want %v", tc.name, f.reported, tc.reported)
		}
	}
}

func TestIncompleteRoutingAndMissingTPDU(t *testing.T) {
	s := &Sender{Client: &fakeMAP{}}
	if _, err := s.Send(context.Background(), newDelivery()); err == nil || egress.IsPermanent(err) {
		t.Fatalf("incomplete routing should be transient: %v", err)
	}
	d := newDelivery()
	d.TPDU = nil
	if _, err := s.Send(context.Background(), d); !egress.IsPermanent(err) {
		t.Fatal("missing tpdu should be permanent")
	}
}

// AbsentSubscriberSM schedules a retry via the queue, and AlertServiceCentre
// makes the message immediately due again.
func TestAbsentSubscriberRetryAndAlertWake(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	q := queue.New(queue.NewMemory(), queue.Options{Now: func() time.Time { return now }})
	m := &queue.Message{ID: "m1", MSISDN: "447700900123", TPDU: []byte{1}}
	if err := q.Submit(ctx, m); err != nil {
		t.Fatal(err)
	}
	got, err := q.Next(ctx, 10)
	if err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
	f := &fakeMAP{sri: Routing{IMSI: "001010000000001", NodeGT: "198765432100"}, mtErr: &Error{Code: ErrAbsentSubscriberSM}}
	_, sendErr := (&Sender{Client: f}).Send(ctx, newDelivery())
	if sendErr == nil || egress.IsPermanent(sendErr) {
		t.Fatal(sendErr)
	}
	if st, err := q.Failed(ctx, "m1", sendErr.Error()); err != nil || st != queue.StateQueued {
		t.Fatal(st, err)
	}
	if due, _ := q.Next(ctx, 10); len(due) != 0 {
		t.Fatal("must wait for backoff")
	}
	n, err := HandleAlertServiceCentre(ctx, q, "447700900123", "")
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if due, _ := q.Next(ctx, 10); len(due) != 1 {
		t.Fatal("alert did not wake message")
	}
}
