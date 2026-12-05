package ipreputation

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDefaultModeIsObserve(t *testing.T) {
	list, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if list == nil || list.mode != Observe {
		t.Fatalf("New(Config{}) = %+v, want observe mode", list)
	}
}

func TestRefreshPublishesOnlyCompleteSnapshots(t *testing.T) {
	var revision atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v4":
			if revision.Load() == 0 {
				fmt.Fprintln(w, "# feed\n\n192.0.2.5/30\n192.0.2.6/32\n192.0.2.8/30\n198.51.100.7")
			} else {
				fmt.Fprintln(w, "203.0.113.0/24")
			}
		case "/v6":
			switch revision.Load() {
			case 1:
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
			case 2:
				fmt.Fprintln(w, "2001:db8::/32\nmalformed")
			case 3:
				fmt.Fprintln(w, "# empty feed")
			default:
				fmt.Fprintln(w, "2001:db8::/32")
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	list, err := New(Config{Mode: Block, Sources: []string{server.URL + "/v4", server.URL + "/v6"}})
	if err != nil {
		t.Fatal(err)
	}
	check := func(ip string, want Mode) {
		t.Helper()
		if got := list.Match(netip.MustParseAddr(ip)); got != want {
			t.Errorf("Match(%s) = %q, want %q", ip, got, want)
		}
	}
	check("192.0.2.4", Off)
	if err := list.refresh(t.Context(), server.Client()); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.4", "192.0.2.11", "::ffff:192.0.2.8", "198.51.100.7", "2001:db8:ffff::1"} {
		check(ip, Block)
	}
	for _, ip := range []string{"192.0.2.3", "192.0.2.12", "198.51.100.8", "2001:db9::1", "203.0.113.1"} {
		check(ip, Off)
	}
	for _, rev := range []int32{1, 2, 3, 4} {
		revision.Store(rev)
		err := list.refresh(t.Context(), server.Client())
		if rev < 4 {
			if err == nil {
				t.Errorf("refresh %d accepted an invalid snapshot", rev)
			}
			check("192.0.2.4", Block)
			check("203.0.113.1", Off)
		} else {
			if err != nil {
				t.Fatal(err)
			}
			check("192.0.2.4", Off)
			check("203.0.113.1", Block)
		}
		check("2001:db8::1", Block)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := list.refresh(ctx, server.Client()); err == nil {
		t.Fatal("refresh ignored canceled context")
	}
}

func TestLookupAcrossBucketsAndAddressSpaceBoundaries(t *testing.T) {
	var index snapshot
	if err := index.read(strings.NewReader("10.0.0.0/8\n255.255.255.255\n::/0")); err != nil {
		t.Fatal(err)
	}
	index.build()
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"0.0.0.0", false}, {"9.255.255.255", false}, {"10.0.0.0", true},
		{"10.255.255.255", true}, {"11.0.0.0", false}, {"255.255.255.255", true},
		{"::", true}, {"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true},
	} {
		if got := index.contains(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("contains(%s) = %t, want %t", tc.ip, got, tc.want)
		}
	}
}
