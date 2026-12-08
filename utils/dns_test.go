package utils

import (
	"net"
	"reflect"
	"testing"
)

// stubResolver answers name lookups from a table for the length of one test,
// so nothing here depends on the machine's resolver or on a network. It
// returns the list of names it was asked for.
func stubResolver(t *testing.T, answers map[string][]string) *[]string {
	t.Helper()

	var asked []string
	original := lookupHost
	lookupHost = func(host string) ([]string, error) {
		asked = append(asked, host)
		if addrs, ok := answers[host]; ok {
			return addrs, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	dnsCache.Clear()
	t.Cleanup(func() {
		lookupHost = original
		dnsCache.Clear()
	})
	return &asked
}

func TestLookupAddrTakesAnAddressAsItIs(t *testing.T) {
	asked := stubResolver(t, nil)

	for _, addr := range []string{"1.2.3.4", "::1", "2001:db8::1"} {
		got, err := LookupAddr(addr)
		if err != nil {
			t.Fatalf("LookupAddr(%q): %v", addr, err)
		}
		if !got.Equal(net.ParseIP(addr)) {
			t.Errorf("LookupAddr(%q) = %v", addr, got)
		}
	}
	if len(*asked) != 0 {
		t.Errorf("the resolver was asked for %v; an address needs no lookup", *asked)
	}
}

func TestLookupAddrResolvesANameOnce(t *testing.T) {
	asked := stubResolver(t, map[string][]string{
		"db.corp.test": {"192.0.2.10", "192.0.2.11"},
	})

	// A wordlist run parses the same target again for every module and round.
	for range 3 {
		got, err := LookupAddr("db.corp.test")
		if err != nil {
			t.Fatalf("LookupAddr: %v", err)
		}
		if want := net.ParseIP("192.0.2.10"); !got.Equal(want) {
			t.Errorf("LookupAddr = %v, want the first address, %v", got, want)
		}
	}
	if want := []string{"db.corp.test"}; !reflect.DeepEqual(*asked, want) {
		t.Errorf("the resolver was asked for %v, want %v", *asked, want)
	}
}

func TestLookupAddrReportsANameThatDoesNotResolve(t *testing.T) {
	asked := stubResolver(t, map[string][]string{
		"empty.corp.test": {},
	})

	for _, name := range []string{"gone.corp.test", "empty.corp.test"} {
		if got, err := LookupAddr(name); err == nil {
			t.Errorf("LookupAddr(%q) = %v, want an error", name, got)
		}
	}

	// A failure is not remembered: the name may resolve on the next try.
	if _, err := LookupAddr("gone.corp.test"); err == nil {
		t.Error("the second lookup of an unknown name succeeded")
	}
	if want := []string{"gone.corp.test", "empty.corp.test", "gone.corp.test"}; !reflect.DeepEqual(*asked, want) {
		t.Errorf("the resolver was asked for %v, want %v", *asked, want)
	}
}
