package gigahost

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

const zone = "example.com."

// fakeAPI is an in-memory Gigahost DNS API for one zone. It reproduces
// the behaviour this package depends on: duplicates and missing records
// are errors, TTL is per RRset, and concurrent writes lose records.
type fakeAPI struct {
	t      *testing.T
	nextID atomic.Int64

	mu      sync.Mutex
	records []fakeRecord
}

type fakeRecord struct {
	ID    string `json:"record_id"`
	Name  string `json:"record_name"`
	Type  string `json:"record_type"`
	Value string `json:"record_value"`
	TTL   int    `json:"record_ttl"`
}

func newProvider(t *testing.T) (*Provider, *fakeAPI) {
	t.Helper()

	f := &fakeAPI{t: t}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)

	return &Provider{APIKey: "test", baseURL: srv.URL}, f
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/dns/zones":
		reply(w, http.StatusOK, "", []map[string]string{{"zone_id": "1", "zone_name": "example.com"}})
	case r.Method == http.MethodGet && r.URL.Path == "/dns/zones/1/records":
		reply(w, http.StatusOK, "", f.snapshot())
	case r.Method == http.MethodPost && r.URL.Path == "/dns/zones/1/records":
		f.create(w, r)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/dns/zones/1/records/"):
		f.delete(w, r)
	default:
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL)
		reply(w, http.StatusNotFound, "Not found.", nil)
	}
}

func (f *fakeAPI) snapshot() []fakeRecord {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.records)
}

func (f *fakeAPI) create(w http.ResponseWriter, r *http.Request) {
	var rec fakeRecord
	if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
		f.t.Errorf("decoding create body: %v", err)
	}

	// Gigahost rewrites the RRset from a stale read, so a write racing
	// another one can drop it.
	recs := f.snapshot()
	time.Sleep(time.Millisecond)

	if rec.TTL == 0 {
		rec.TTL = 3600
	}

	for i, have := range recs {
		if have.Name != rec.Name || have.Type != rec.Type {
			continue
		}

		if have.Value == rec.Value {
			reply(w, http.StatusBadRequest, "This record already exists.", nil)

			return
		}

		recs[i].TTL = rec.TTL
	}

	rec.ID = strconv.FormatInt(f.nextID.Add(1), 10)

	f.mu.Lock()
	f.records = append(recs, rec)
	f.mu.Unlock()

	reply(w, http.StatusCreated, "Record created successfully.", nil)
}

func (f *fakeAPI) delete(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("value") == "" {
		f.t.Errorf("DELETE without value removes the whole RRset: %s", r.URL)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	i := slices.IndexFunc(f.records, func(rec fakeRecord) bool {
		return rec.Name == q.Get("name") && rec.Type == q.Get("type") && rec.Value == q.Get("value")
	})
	if i < 0 {
		reply(w, http.StatusNotFound, "Record not found.", nil)

		return
	}

	f.records = slices.Delete(f.records, i, i+1)
	reply(w, http.StatusOK, "Record deleted successfully.", nil)
}

func reply(w http.ResponseWriter, status int, message string, data any) {
	if data == nil {
		data = []any{}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"meta": map[string]any{"status": status, "message": message},
		"data": data,
	})
}

func txt(value string) libdns.TXT {
	return libdns.TXT{Name: "_acme-challenge.node", TTL: time.Minute, Text: value}
}

// values returns the TXT values stored at the challenge name.
func (f *fakeAPI) values() []string {
	var out []string

	for _, r := range f.snapshot() {
		if r.Type == "TXT" && r.Name == "_acme-challenge.node" {
			out = append(out, r.Value)
		}
	}

	slices.Sort(out)

	return out
}

func appendOne(t *testing.T, p *Provider, rec libdns.TXT) {
	t.Helper()

	got, err := p.AppendRecords(t.Context(), zone, []libdns.Record{rec})
	if err != nil {
		t.Fatalf("AppendRecords(%q): %v", rec.Text, err)
	}

	// certmagic deletes exactly what was returned, so it must be the input.
	if want := []libdns.Record{rec}; !reflect.DeepEqual(got, want) {
		t.Fatalf("AppendRecords returned %#v, want %#v", got, want)
	}
}

func TestAppendKeepsExistingValues(t *testing.T) {
	p, f := newProvider(t)

	appendOne(t, p, txt("one"))
	appendOne(t, p, txt("two"))

	if got, want := f.values(), []string{"one", "two"}; !slices.Equal(got, want) {
		t.Fatalf("values = %v, want %v", got, want)
	}

	recs, err := p.GetRecords(t.Context(), zone)
	if err != nil {
		t.Fatal(err)
	}

	if want := []libdns.Record{txt("one"), txt("two")}; !reflect.DeepEqual(recs, want) {
		t.Fatalf("GetRecords = %#v, want %#v", recs, want)
	}
}

func TestAppendDuplicateIsNoop(t *testing.T) {
	p, f := newProvider(t)

	appendOne(t, p, txt("one"))
	appendOne(t, p, txt("one"))

	if got, want := f.values(), []string{"one"}; !slices.Equal(got, want) {
		t.Fatalf("values = %v, want %v", got, want)
	}
}

func TestDeleteRemovesOnlyMatchingValue(t *testing.T) {
	p, f := newProvider(t)

	appendOne(t, p, txt("one"))
	appendOne(t, p, txt("two"))

	got, err := p.DeleteRecords(t.Context(), zone, []libdns.Record{txt("one")})
	if err != nil {
		t.Fatal(err)
	}

	if want := []libdns.Record{txt("one")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("DeleteRecords returned %#v, want %#v", got, want)
	}

	if got, want := f.values(), []string{"two"}; !slices.Equal(got, want) {
		t.Fatalf("values = %v, want %v", got, want)
	}
}

func TestDeleteMissingSucceeds(t *testing.T) {
	p, f := newProvider(t)

	appendOne(t, p, txt("one"))

	got, err := p.DeleteRecords(t.Context(), zone, []libdns.Record{txt("gone"), txt("one"), txt("one")})
	if err != nil {
		t.Fatal(err)
	}

	if want := []libdns.Record{txt("one")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("DeleteRecords returned %#v, want %#v", got, want)
	}

	if got := f.values(); len(got) != 0 {
		t.Fatalf("values = %v, want none", got)
	}
}

func TestDeleteRefusesEmptyValue(t *testing.T) {
	p, f := newProvider(t)

	appendOne(t, p, txt("one"))

	_, err := p.DeleteRecords(t.Context(), zone, []libdns.Record{libdns.RR{Name: "_acme-challenge.node", Type: "TXT"}})
	if err == nil {
		t.Fatal("DeleteRecords with an empty value succeeded")
	}

	if got, want := f.values(), []string{"one"}; !slices.Equal(got, want) {
		t.Fatalf("values = %v, want %v", got, want)
	}
}

func TestConcurrentAppends(t *testing.T) {
	p, f := newProvider(t)

	var (
		wg   sync.WaitGroup
		want []string
	)

	for i := range 10 {
		value := fmt.Sprintf("v%d", i)
		want = append(want, value)

		wg.Go(func() { appendOne(t, p, txt(value)) })
	}

	wg.Wait()

	if got := f.values(); !slices.Equal(got, want) {
		t.Fatalf("values = %v, want %v", got, want)
	}
}

func TestUnknownZone(t *testing.T) {
	p, _ := newProvider(t)

	_, err := p.AppendRecords(t.Context(), "other.com.", []libdns.Record{txt("one")})
	if err == nil {
		t.Fatal("AppendRecords into an unknown zone succeeded")
	}
}
