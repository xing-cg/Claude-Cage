package workbench

import (
	"context"
	"testing"
)

func TestOfferShareRecovery(t *testing.T) {
	missing := guestObservation{PrivateFile: "unreachable", SharedFileStatus: "missing"}
	for _, tt := range []struct {
		name              string
		layout, container bool
		probe             guestObservation
		want              bool
	}{
		{"lost Lima mount", true, false, missing, true},
		{"different layout", false, false, missing, false},
		{"container", true, true, missing, false},
		{"private visible", true, false, guestObservation{PrivateFile: "readable", SharedFileStatus: "missing"}, false},
		{"unconfirmed", true, false, guestObservation{PrivateFile: "unreachable"}, false},
		{"read only", true, false, guestObservation{PrivateFile: "unreachable", SharedFileStatus: "readonly"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := canRepairShare(tt.layout, tt.container, tt.probe); got != tt.want {
				t.Fatalf("can repair = %v", got)
			}
		})
	}
}

func TestRecoveredShareLifecycle(t *testing.T) {
	s := &Server{}
	done := make(chan struct{})
	stopped := false
	share := &projectShare{done: done, detach: func() { stopped = true }}
	if err := s.adoptBaseShare(t.Context(), share, func() bool { return true }); err != nil || s.baseShare != share || len(s.projectShares) != 0 {
		t.Fatalf("adopt: %v", err)
	}
	close(done)
	s.closeProjectShares()
	if s.baseShare != nil || !stopped {
		t.Fatal("base transport leaked on shutdown")
	}
}

func TestRecoveryCancelledDuringReadiness(t *testing.T) {
	s := &Server{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := false
	share := &projectShare{detach: func() { stopped = true }}
	err := s.adoptBaseShare(ctx, share, func() bool { cancel(); return true })
	if err == nil || !stopped || s.baseShare != nil {
		t.Fatalf("cancelled transport retained: %v", err)
	}
}

func TestRecoveryTransportExitsDuringReadiness(t *testing.T) {
	s := &Server{}
	done := make(chan struct{})
	share := &projectShare{done: done}
	err := s.adoptBaseShare(t.Context(), share, func() bool { close(done); return true })
	if err == nil || s.baseShare != nil {
		t.Fatalf("retained disconnected share: %v", err)
	}
}
