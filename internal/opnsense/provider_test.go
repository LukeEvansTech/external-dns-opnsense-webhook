package opnsense

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/LukeEvansTech/external-dns-opnsense-webhook/test/fake"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

func TestProvider_AdjustEndpoints(t *testing.T) {
	f := fake.New(t)
	p := testProvider(t, f)
	weighted := ep("weighted.example.com", "A", 0, "192.0.2.1")
	weighted.SetIdentifier = "eu-west"
	in := []*endpoint.Endpoint{
		ep("App.Example.com.", "A", 1<<40, "192.0.2.1"),
		ep("alias.example.com", "CNAME", 0, "app.example.com"),
		ep("mail.example.com", "MX", 0, "10 mx.example.com"),
		ep("*.example.com", "A", 0, "192.0.2.1"),
		ep("other.org", "A", 0, "192.0.2.1"),
		ep("example.com", "A", 0, "192.0.2.1"),
		weighted,
		ep("bad.example.com", "TXT", 0, `"has\"quote"`),
		ep("t.example.com", "TXT", 0, `"ok"`),
	}
	out, err := p.AdjustEndpoints(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("kept %d endpoints: %v", len(out), out)
	}
	if out[0].DNSName != "app.example.com" || int64(out[0].RecordTTL) != maxTTL {
		t.Errorf("first = %+v", out[0])
	}
	if out[1].DNSName != "t.example.com" || out[1].RecordType != recordTypeTXT {
		t.Errorf("second = %+v", out[1])
	}
	// The endpoint constructor already trimmed the trailing dot; the
	// lower-casing is AdjustEndpoints' own and must land on a copy.
	if in[0].DNSName != "App.Example.com" {
		t.Errorf("AdjustEndpoints mutated its input: %q", in[0].DNSName)
	}
}

// TestProvider_AdjustEndpointsReasons pins the closed set of drop reasons: a
// reason is a metric label, and an endpoint AdjustEndpoints keeps but the
// write path rejects is a plan external-dns retries forever.
func TestProvider_AdjustEndpointsReasons(t *testing.T) {
	f := fake.New(t)
	p := testProvider(t, f)
	weighted := ep("weighted.example.com", "A", 0, "192.0.2.1")
	weighted.SetIdentifier = "eu-west"
	cases := []struct {
		reason string
		e      *endpoint.Endpoint
	}{
		{"type", ep("alias.example.com", "CNAME", 0, "app.example.com")},
		{"set-identifier", weighted},
		{"wildcard", ep("*.example.com", "A", 0, "192.0.2.1")},
		{"apex", ep("example.com", "A", 0, "192.0.2.1")},
		{"domain", ep("host.other.org", "A", 0, "192.0.2.1")},
		{"name", ep("a..example.com", "A", 0, "192.0.2.1")},
		{"txt", ep("bad.example.com", "TXT", 0, `"has\"quote"`)},
		{"", ep("good.example.com", "A", 0, "192.0.2.1")},
		{"", ep("good.example.com", "TXT", 0, `"ok"`)},
	}
	for _, tc := range cases {
		name := tc.reason
		if name == "" {
			name = "kept/" + tc.e.RecordType
		}
		t.Run(name, func(t *testing.T) {
			got := p.dropReason(tc.e, normaliseName(tc.e.DNSName))
			if got != tc.reason {
				t.Errorf("dropReason = %q, want %q", got, tc.reason)
			}
			out, err := p.AdjustEndpoints([]*endpoint.Endpoint{tc.e})
			if err != nil {
				t.Fatal(err)
			}
			if want := map[bool]int{true: 0, false: 1}[tc.reason != ""]; len(out) != want {
				t.Errorf("kept %d endpoints, want %d", len(out), want)
			}
		})
	}
}

// TestProvider_SourceNameShapes pins which host names a source may ask for. A
// kept name is also written and read back, because external-dns only converges
// on a name the table returns as it was asked for.
func TestProvider_SourceNameShapes(t *testing.T) {
	longestLabel := strings.Repeat("a", maxLabelBytes) + ".example.com"
	longestName := longHost(maxNameBytes-len(".example.com")) + ".example.com"
	cases := []struct {
		name    string
		dnsName string
		want    string
		reason  string
	}{
		{"one label", "app.example.com", "app.example.com", ""},
		{"several labels", "a.b.example.com", "a.b.example.com", ""},
		{"longest domain", "app.internal.example.com", "app.internal.example.com", ""},
		{"upper case", "App.Example.COM", "app.example.com", ""},
		{"trailing dot", "app.example.com.", "app.example.com", ""},
		{"surrounding space", " app.example.com ", "app.example.com", ""},
		{"digits and hyphens", "192-0-2-1.example.com", "192-0-2-1.example.com", ""},
		{"outer hyphens", "-app-.example.com", "-app-.example.com", ""},
		{"underscore label", "_acme-challenge.app.example.com", "_acme-challenge.app.example.com", ""},
		{"punycode", "xn--fiq228c.example.com", "xn--fiq228c.example.com", ""},
		{"registry prefix", "k8s.main.a-app.example.com", "k8s.main.a-app.example.com", ""},
		{"registry suffix", "app-a-txt.example.com", "app-a-txt.example.com", ""},
		{"longest label", longestLabel, longestLabel, ""},
		{"longest name", longestName, longestName, ""},

		{"empty last label", "a..example.com", "", "name"},
		{"only empty labels", "..example.com", "", "name"},
		{"leading dot", ".example.com", "", "name"},
		{"two empty labels", "a...example.com", "", "name"},
		{"empty inner label", "a..b.example.com", "", "name"},
		{"space in label", "router .example.com", "", "name"},
		{"slash", "a/b.example.com", "", "name"},
		{"quote", `a"b.example.com`, "", "name"},
		{"non-ascii", "café.example.com", "", "name"},
		{"non-ascii with ASCII lowercase", "\u212A.example.com", "", "name"},
		{"label too long", "a" + longestLabel, "", "name"},
		{"name too long", "a" + longestName, "", "name"},

		{"wildcard", "*.example.com", "", "wildcard"},
		{"inner wildcard", "a.*.example.com", "", "wildcard"},
		{"no domain", "app", "", "domain"},
		{"apex", "example.com", "", "apex"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := fake.New(t)
			p := testProvider(t, f)
			// Not built with the endpoint constructor, which trims the dot.
			in := &endpoint.Endpoint{DNSName: tc.dnsName, RecordType: "A", Targets: endpoint.Targets{"192.0.2.1"}}
			if got := p.dropReason(in, normaliseName(in.DNSName)); got != tc.reason {
				t.Fatalf("dropReason = %q, want %q", got, tc.reason)
			}
			out, err := p.AdjustEndpoints([]*endpoint.Endpoint{in})
			if err != nil {
				t.Fatal(err)
			}
			if tc.reason != "" {
				if len(out) != 0 {
					t.Errorf("kept %v", out)
				}
				return
			}
			if len(out) != 1 || out[0].DNSName != tc.want {
				t.Fatalf("adjusted = %v, want %s", out, tc.want)
			}
			if err := p.ApplyChanges(context.Background(), &plan.Changes{Create: out}); err != nil {
				t.Fatalf("apply: %v", err)
			}
			got, err := p.Records(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].DNSName != tc.want {
				t.Errorf("records = %v, want %s", got, tc.want)
			}
		})
	}
}

// TestProvider_SourceTXTMarker covers TXT values from a source: one that
// carries the registry's marker is dropped however it is quoted, and one that
// only resembles it is kept.
func TestProvider_SourceTXTMarker(t *testing.T) {
	cases := []struct {
		name    string
		targets []string
		reason  string
	}{
		{"registry value", []string{label}, "registry"},
		{"marker alone", []string{`"heritage=external-dns"`}, "registry"},
		{"marker after other text", []string{`"note=1,heritage=external-dns,external-dns/owner=main"`}, "registry"},
		{"second target", []string{`"ok"`, label}, "registry"},
		{"no quotes", []string{stripTXTQuotes(label)}, "txt"},
		{"two pairs of quotes", []string{`"` + label + `"`}, "txt"},
		{"escaped quotes", []string{`"\"heritage=external-dns\""`}, "txt"},
		{"split string", []string{`"heritage=" "external-dns"`}, "txt"},

		{"spf", []string{`"v=spf1 -all"`}, ""},
		{"names external-dns", []string{`"managed by external-dns"`}, ""},
		{"other heritage", []string{`"heritage=other"`}, ""},
		{"owner without marker", []string{`"external-dns/owner=main"`}, ""},
	}
	p := testProvider(t, fake.New(t))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := ep("t.example.com", "TXT", 0, tc.targets...)
			if got := p.dropReason(e, e.DNSName); got != tc.reason {
				t.Errorf("dropReason = %q, want %q", got, tc.reason)
			}
		})
	}
}

// TestProvider_RegistryRowsSkipSourceChecks holds the other side of the source
// checks: rows the registry adds to a plan go straight to ApplyChanges, and
// neither their value nor their affix may be refused there, on create or on
// delete.
func TestProvider_RegistryRowsSkipSourceChecks(t *testing.T) {
	f := fake.New(t)
	p := testProvider(t, f)
	rows := func() []*endpoint.Endpoint {
		return []*endpoint.Endpoint{
			ep("app.example.com", "A", 0, "192.0.2.1"),
			ep("k8s:a-app.example.com", "TXT", 0, label),
		}
	}
	if err := p.ApplyChanges(context.Background(), &plan.Changes{Create: rows()}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if a, txt := rowsByKind(f); len(a) != 1 || len(txt) != 1 || txt[0].TXTData != stripTXTQuotes(label) {
		t.Fatalf("after create: A=%+v TXT=%+v; want both rows", a, txt)
	}
	if err := p.ApplyChanges(context.Background(), &plan.Changes{Delete: rows()}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if n := len(f.Rows()); n != 0 {
		t.Errorf("rows after delete = %d, want 0", n)
	}
}

func TestProvider_DomainFilter(t *testing.T) {
	f := fake.New(t)
	p := testProvider(t, f)
	df := p.GetDomainFilter()
	if !df.Match("x.example.com") || df.Match("x.other.org") {
		t.Error("domain filter wrong")
	}
}

// TestProvider_ApplySerialised proves the single-writer lock: an apply started
// while the lock is held makes no progress until it is released, and two
// concurrent applies both land their row.
func TestProvider_ApplySerialised(t *testing.T) {
	f := fake.New(t)
	p := testProvider(t, f)

	p.applyMu.Lock()
	blocked := make(chan error, 1)
	go func() {
		blocked <- p.ApplyChanges(context.Background(), &plan.Changes{
			Create: []*endpoint.Endpoint{ep("a.example.com", "A", 0, "192.0.2.1")},
		})
	}()
	select {
	case err := <-blocked:
		t.Fatalf("apply ran while the writer lock was held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if f.Hits(fake.OpSearch) != 0 {
		t.Errorf("apply read the table while the writer lock was held")
	}
	p.applyMu.Unlock()
	if err := <-blocked; err != nil {
		t.Fatalf("first apply: %v", err)
	}

	var wg sync.WaitGroup
	for _, name := range []string{"b", "c"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := p.ApplyChanges(context.Background(), &plan.Changes{
				Create: []*endpoint.Endpoint{ep(name+".example.com", "A", 0, "192.0.2.1")},
			}); err != nil {
				t.Errorf("apply %s: %v", name, err)
			}
		}()
	}
	wg.Wait()
	if len(f.Rows()) != 3 {
		t.Errorf("rows = %d, want 3", len(f.Rows()))
	}
}

func TestProvider_RecordsMapsSnapshot(t *testing.T) {
	f := fake.New(t)
	id := f.AddRow(fake.Row{Hostname: "app", Domain: "example.com", RR: "A", Server: "192.0.2.1", TTL: "300"})
	f.AddAlias(id, "www", "")
	f.AddRow(fake.Row{Hostname: "k8s.main.a-app", Domain: "example.com", RR: "TXT", TXTData: stripTXTQuotes(label)})
	p := testProvider(t, f)
	eps, err := p.Records(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 3 {
		t.Fatalf("endpoints = %d: %v", len(eps), eps)
	}
	if eps[0].DNSName != "app.example.com" || eps[0].RecordType != recordTypeA || int64(eps[0].RecordTTL) != 300 {
		t.Errorf("first = %+v", eps[0])
	}
	if eps[2].DNSName != "www.example.com" || eps[2].RecordType != recordTypeA {
		t.Errorf("alias endpoint = %+v", eps[2])
	}
}

// TestProvider_ReconfigureSerialised covers invariant I5: several reads can
// notice the same pending flag, but only one of them reloads the firewall.
func TestProvider_ReconfigureSerialised(t *testing.T) {
	f := fake.New(t)
	p := testProvider(t, f)
	p.setPending(true)

	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.Records(context.Background()); err != nil {
				t.Errorf("Records: %v", err)
			}
		}()
	}
	wg.Wait()
	if f.Reconfigures() != 1 {
		t.Errorf("reconfigures = %d, want exactly 1", f.Reconfigures())
	}
	if p.pending.Load() {
		t.Error("pending still set after a successful repair")
	}
}

// TestProvider_RecordsWaitsForApply pauses an apply between its registry row
// and its data row. A read in that gap must neither return nor publish the
// half-written table.
func TestProvider_RecordsWaitsForApply(t *testing.T) {
	f := fake.New(t)
	paused, release := make(chan struct{}), make(chan struct{})
	var adds atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/addHostOverride") && adds.Add(1) == 2 {
			close(paused)
			<-release
		}
		f.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	resume := sync.OnceFunc(func() { close(release) })
	t.Cleanup(resume)
	p := testProviderAt(t, srv.URL)

	applied := make(chan error, 1)
	go func() {
		applied <- p.ApplyChanges(context.Background(), &plan.Changes{Create: []*endpoint.Endpoint{
			regTXT("k8s.main.a-app.example.com", label, "app.example.com"),
			ep("app.example.com", "A", 0, "192.0.2.1"),
		}})
	}()
	select {
	case <-paused:
	case err := <-applied:
		t.Fatalf("apply ended before its data write: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if eps, err := p.Records(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("read during the apply = %v, %v; want a deadline error", eps, err)
	}
	if f.Reconfigures() != 0 {
		t.Errorf("reconfigures = %d during the apply, want 0", f.Reconfigures())
	}

	type result struct {
		eps []*endpoint.Endpoint
		err error
	}
	read := make(chan result, 1)
	go func() {
		eps, err := p.Records(context.Background())
		read <- result{eps, err}
	}()
	resume()
	if err := <-applied; err != nil {
		t.Fatalf("apply: %v", err)
	}
	got := <-read
	if got.err != nil {
		t.Fatalf("read after the apply: %v", got.err)
	}
	if len(got.eps) != 2 {
		t.Errorf("endpoints = %v, want the registry row and its data", got.eps)
	}
	if f.Reconfigures() != 1 {
		t.Errorf("reconfigures = %d, want exactly 1", f.Reconfigures())
	}
}

// TestProvider_ReadLockWaitIsBounded checks that a read gives up by itself when
// the caller set no deadline.
func TestProvider_ReadLockWaitIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &Provider{applyMu: newTableLock()}
		p.applyMu.Lock()
		start := time.Now()
		if err := p.lockForRead(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want a deadline error", err)
		}
		if waited := time.Since(start); waited != readLockWait {
			t.Errorf("waited %s, want %s", waited, readLockWait)
		}
		p.applyMu.Unlock()
		if err := p.lockForRead(context.Background()); err != nil {
			t.Errorf("free lock: %v", err)
		}
	})
}
