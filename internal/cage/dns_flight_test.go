package cage

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

// Warm both HTTP/2 sessions, then stall just the primary. A healthy backup
// should not need another CONNECT, even under a burst of guest retries.
func TestDNSWarmBackupSurvivesPrimaryTimeout(t *testing.T) {
	var primaryHits, backupHits atomic.Int32
	peers := make(chan string, 17)
	server := func(primary bool) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			q := new(dns.Msg)
			if r.ProtoMajor != 2 || q.Unpack(body) != nil || q.Id != 0 {
				t.Error("expected HTTP/2 with zero DNS ID")
				w.WriteHeader(400)
				return
			}
			if primary {
				if primaryHits.Add(1) == 1 {
					w.WriteHeader(503)
					return
				}
				<-r.Context().Done()
				return
			}
			backupHits.Add(1)
			peers <- r.RemoteAddr
			wire, _ := new(dns.Msg).SetReply(q).Pack()
			w.Write(wire)
		}))
		s.EnableHTTP2 = true
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	primary, backup := server(true), server(false)
	p, _ := testProxy(t)
	t.Cleanup(p.Close)
	c := DefaultConfig()
	c.ProxyURL, c.DNSURL = p.URL, primary.URL
	c.DNS = NewDNSOptions([]string{backup.URL}, nil, false)
	g, err := NewEgressGate(c)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close("test")
	fixtureGrant(t, g)
	pool := primary.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs.Clone()
	pool.AddCert(backup.Certificate())
	g.raw.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}
	query := new(dns.Msg).SetQuestion("burst.example.", dns.TypeA)
	if _, err := g.ExchangeDNS(t.Context(), query); err != nil {
		t.Fatal(err)
	}
	warm := <-peers
	g.raw.dnsAnswered(0)
	done := make(chan bool, 16)
	for i := range 16 {
		go func() {
			q := query.Copy()
			q.Id = uint16(i + 1)
			r, err := g.ExchangeDNS(t.Context(), q)
			done <- err == nil && r != nil && r.Id == q.Id
		}()
	}
	for range 16 {
		if !<-done {
			t.Error("missing or mismatched guest answer")
		}
	}
	if primaryHits.Load() != 2 || backupHits.Load() != 2 {
		t.Errorf("including warm-up: primary=%d backup=%d, want 2 each", primaryHits.Load(), backupHits.Load())
	}
	select {
	case next := <-peers:
		if next != warm {
			t.Error("healthy backup tunnel was discarded")
		}
	default:
		t.Error("backup not used")
	}
}
func TestDNSFlightIsolationAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var d dnsFlights
		permit, stop := context.WithCancel(t.Context())
		defer stop()
		key := dnsFlightKey{auth: nodeDNSAuthorization{epoch: 1, permit: permit}, wire: "query"}
		leader, cancel := context.WithCancel(t.Context())
		var calls atomic.Int32
		release := make(chan struct{})
		exchange := func(ctx context.Context) (*dns.Msg, error) {
			calls.Add(1)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return new(dns.Msg).SetQuestion("guest.example.", dns.TypeA), nil
			}
		}
		go func() {
			if _, err := d.lookup(leader, key, 1, exchange); err != context.Canceled {
				t.Errorf("first waiter: %v", err)
			}
		}()
		synctest.Wait()
		answers := make(chan *dns.Msg, 2)
		for i := range 2 {
			go func() {
				r, err := d.lookup(t.Context(), key, uint16(i+2), exchange)
				if err != nil {
					t.Error(err)
				}
				answers <- r
			}()
		}
		for i := range 3 {
			other := key
			switch i {
			case 0:
				other.auth.epoch++
			case 1:
				other.auth.permit = t.Context()
			case 2:
				other.wire += "different EDNS options"
			}
			go func() {
				if _, err := d.lookup(t.Context(), other, 0, exchange); err != nil {
					t.Error(err)
				}
			}()
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if calls.Load() != 4 {
			t.Fatalf("got %d upstream calls, want 4", calls.Load())
		}
		close(release)
		synctest.Wait()
		a, b := <-answers, <-answers
		if a == nil || b == nil || a.Id == b.Id || a.Id+b.Id != 5 {
			t.Fatal("wrong guest IDs")
		}
		a.Question[0].Name = "changed."
		if b.Question[0].Name != "guest.example." {
			t.Error("mutable reply shared")
		}
		if _, err := d.lookup(t.Context(), key, 1, exchange); err != nil || calls.Load() != 5 {
			t.Error("completed result cached")
		}
	})
}

func TestDNSFlightBudgetAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var d dnsFlights
		var canceled atomic.Int32
		block := func(ctx context.Context) (*dns.Msg, error) {
			<-ctx.Done()
			if ctx.Err() == context.Canceled {
				canceled.Add(1)
			}
			return nil, ctx.Err()
		}
		ctx, cancel := context.WithCancel(t.Context())
		for i := range 2 {
			go func() { d.lookup(ctx, dnsFlightKey{wire: strconv.Itoa(i)}, 0, block) }()
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if canceled.Load() != 2 {
			t.Fatalf("last waiter cancellation: %d", canceled.Load())
		}
		start := time.Now()
		_, err := d.lookup(t.Context(), dnsFlightKey{}, 0, block)
		if err != context.DeadlineExceeded || time.Since(start) != dnsGuestWindow {
			t.Fatalf("deadline: %v after %v", err, time.Since(start))
		}
	})
}
func TestDNSGuestBothEndpointsStall(t *testing.T) {
	var hits atomic.Int32
	release := make(chan struct{})
	server := func() *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			hits.Add(1)
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		s.EnableHTTP2 = true
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	primary, backup := server(), server()
	defer close(release)
	p, _ := testProxy(t)
	t.Cleanup(p.Close)
	c := DefaultConfig()
	c.ProxyURL, c.DNSURL = p.URL, primary.URL
	c.DNS = NewDNSOptions([]string{backup.URL}, nil, false)
	g, err := NewEgressGate(c)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close("test")
	fixtureGrant(t, g)
	pool := primary.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs.Clone()
	pool.AddCert(backup.Certificate())
	g.raw.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}
	start := time.Now()
	done := make(chan error, 32)
	for range 32 {
		go func() {
			_, err := g.ExchangeDNS(t.Context(), new(dns.Msg).SetQuestion("stall.example.", dns.TypeA))
			done <- err
		}()
	}
	for range 32 {
		if err := <-done; err == nil {
			t.Fatal("unexpected success")
		}
	}
	elapsed := time.Since(start)
	t.Logf("32 callers: %d upstream requests in %v", hits.Load(), elapsed)
	if elapsed > dnsGuestWindow+time.Second || hits.Load() != 2 {
		t.Fatal("unbounded guest retries")
	}
}

// Hold distinct guest lookups at the HTTP boundary, without real timeouts.
type stalledDoH struct {
	calls atomic.Int32
}

func (s *stalledDoH) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	s.calls.Add(1)
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func TestDNSFlightLimitPreservesGateHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := fixtureGate(t)
		fixtureGrant(t, g)
		transport := new(stalledDoH)
		g.raw.client.Transport = transport
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		query := func(i int) *dns.Msg { return new(dns.Msg).SetQuestion(strconv.Itoa(i)+".example.", dns.TypeA) }
		for i := range maxDNSFlights {
			go g.ExchangeDNS(ctx, query(i))
		}
		synctest.Wait()
		if n := transport.calls.Load(); n != maxDNSFlights {
			t.Fatalf("upstream requests: %d", n)
		}
		// A duplicate must still join the existing flight even at capacity.
		duplicate := make(chan error, 1)
		go func() { _, err := g.ExchangeDNS(ctx, query(0)); duplicate <- err }()
		synctest.Wait()
		select {
		case err := <-duplicate:
			t.Fatalf("duplicate did not join: %v", err)
		default:
		}
		if g.Status().DNSUnavailable {
			t.Fatal("expected healthy gate before rejection")
		}
		before := g.lastDNSStart
		if _, err := g.ExchangeDNS(ctx, query(maxDNSFlights)); err != errDNSFlightLimit {
			t.Fatalf("expected local rejection, got %v", err)
		}
		if g.Status().DNSUnavailable || g.lastDNSStart != before {
			t.Error("local rejection changed upstream health or observation time")
		}
		if n := transport.calls.Load(); n != maxDNSFlights {
			t.Fatalf("overflow reached upstream: %d", n)
		}
		cancel()
		synctest.Wait()
		if len(g.raw.flights.active) != 0 {
			t.Fatal("canceled lookups retained capacity")
		}
	})
}

func TestMaintenanceReplacementClosesBothDoHPools(t *testing.T) {
	// Leave an idle HTTP/2 tunnel on each endpoint. Replacing the lease must
	// close both even when the next lease allows the very same hostname.
	endpoint := func(primary bool) (*httptest.Server, <-chan struct{}) {
		closed := make(chan struct{}, 2)
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			q := new(dns.Msg)
			if err != nil || q.Unpack(body) != nil || r.ProtoMajor != 2 {
				t.Error("invalid DoH request")
				w.WriteHeader(400)
				return
			}
			if primary {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			wire, _ := new(dns.Msg).SetReply(q).Pack()
			w.Write(wire)
		}))
		s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				select {
				case closed <- struct{}{}:
				default:
				}
			}
		}
		s.EnableHTTP2 = true
		s.StartTLS()
		t.Cleanup(s.Close)
		return s, closed
	}
	primary, first := endpoint(true)
	backup, second := endpoint(false)
	proxy, hits := testProxy(t)
	cfg := DefaultConfig()
	cfg.ProxyURL, cfg.DNSURL = proxy.URL, primary.URL
	cfg.DNS = NewDNSOptions([]string{backup.URL}, nil, false)
	g, err := NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.EndMaintenance("")
	begin := func() {
		t.Helper()
		if _, err := g.BeginMaintenance([]string{"deb.debian.org"}, time.Minute); err != nil {
			t.Fatal(err)
		}
		roots := primary.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs.Clone()
		roots.AddCert(backup.Certificate())
		g.maintenance.resolver.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	query := func(want int32) {
		t.Helper()
		if _, err := g.ExchangeDNS(t.Context(), new(dns.Msg).SetQuestion("deb.debian.org.", dns.TypeA)); err != nil || hits.Load() != want {
			t.Fatalf("maintenance failover: err=%v CONNECTs=%d want %d", err, hits.Load(), want)
		}
	}
	begin()
	query(2)
	begin()
	for i, ch := range []<-chan struct{}{first, second} {
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("old DoH endpoint %d still connected", i)
		}
	}
	query(4)
}
