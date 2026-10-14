package gigahost

import (
	"context"
	"crypto/rand"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// TestLive runs a wildcard-style ACME exchange against the real API: two
// values on one name, then deleting them one at a time. It only touches
// the _acme-challenge TXT records it creates, and logs how long each of
// the zone's nameservers takes to serve them.
func TestLive(t *testing.T) {
	token, zone := os.Getenv("GIGAHOST_TOKEN"), os.Getenv("GIGAHOST_TEST_ZONE")
	if token == "" || zone == "" {
		t.Skip("set GIGAHOST_TOKEN and GIGAHOST_TEST_ZONE (e.g. example.com.) to run against the live API")
	}

	zone = strings.TrimSuffix(zone, ".") + "."
	p := &Provider{APIKey: token}
	ctx := t.Context()

	name := "_acme-challenge.libdns-" + strings.ToLower(rand.Text()[:8])
	one := libdns.TXT{Name: name, TTL: time.Minute, Text: rand.Text()}
	two := libdns.TXT{Name: name, TTL: time.Minute, Text: rand.Text()}

	t.Cleanup(func() {
		_, err := p.DeleteRecords(context.Background(), zone, []libdns.Record{one, two})
		if err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})

	for _, rec := range []libdns.TXT{one, two} {
		got, err := p.AppendRecords(ctx, zone, []libdns.Record{rec})
		if err != nil {
			t.Fatal(err)
		}

		if len(got) != 1 || got[0] != libdns.Record(rec) {
			t.Fatalf("AppendRecords returned %#v, want %#v", got, rec)
		}
	}

	appended := time.Now()

	recs, err := p.GetRecords(ctx, zone)
	if err != nil {
		t.Fatal(err)
	}

	var nameservers []string

	for _, r := range recs {
		rr := r.RR()
		if rr.Type == "NS" && rr.Name == "@" {
			nameservers = append(nameservers, rr.Data)
		}
	}

	if !slices.Contains(recs, libdns.Record(one)) || !slices.Contains(recs, libdns.Record(two)) {
		t.Fatalf("GetRecords is missing an appended value: %#v", recs)
	}

	fqdn := libdns.AbsoluteName(name, zone)
	for _, ns := range nameservers {
		waitTXT(t, ns, fqdn, []string{one.Text, two.Text})
		t.Logf("%s serves both values %s after append", ns, time.Since(appended).Round(100*time.Millisecond))
	}

	deleted, err := p.DeleteRecords(ctx, zone, []libdns.Record{one})
	if err != nil {
		t.Fatal(err)
	}

	if len(deleted) != 1 || deleted[0] != libdns.Record(one) {
		t.Fatalf("DeleteRecords returned %#v, want %#v", deleted, one)
	}

	recs, err = p.GetRecords(ctx, zone)
	if err != nil {
		t.Fatal(err)
	}

	if slices.Contains(recs, libdns.Record(one)) || !slices.Contains(recs, libdns.Record(two)) {
		t.Fatalf("after deleting one value, records are %#v", recs)
	}
}

// waitTXT polls nameserver until it serves every value at fqdn.
func waitTXT(t *testing.T, nameserver, fqdn string, values []string) {
	t.Helper()

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer

			return d.DialContext(ctx, network, net.JoinHostPort(nameserver, "53"))
		},
	}

	deadline := time.Now().Add(5 * time.Minute)
	for {
		got, _ := resolver.LookupTXT(t.Context(), fqdn)
		if !slices.ContainsFunc(values, func(v string) bool { return !slices.Contains(got, v) }) {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("%s still serves %v for %s, want %v", nameserver, got, fqdn, values)
		}

		time.Sleep(500 * time.Millisecond)
	}
}
