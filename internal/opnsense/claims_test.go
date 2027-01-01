package opnsense

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/LukeEvansTech/external-dns-opnsense-webhook/internal/metrics"
	"github.com/LukeEvansTech/external-dns-opnsense-webhook/test/fake"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

const (
	claimHost = "k8s.main.a-app"
	claimName = claimHost + ".example.com"
)

// claimProvider is a provider that knows the registry's owner and prefix. A
// claimWait of zero removes a row on the first read that finds it due.
func claimProvider(t *testing.T, f *fake.Server, claimWait time.Duration) *Provider {
	t.Helper()
	p := testProvider(t, f)
	p.cfg.TXTOwnerID, p.cfg.TXTPrefix = "main", "k8s.main.%{record_type}-"
	p.cfg.RetryAttempts = 1
	p.claimWait = claimWait
	return p
}

// seedRow adds an enabled row under example.com and returns its uuid.
func seedRow(f *fake.Server, host, rr, value string) string {
	r := fake.Row{Hostname: host, Domain: "example.com", RR: rr, Description: "external-dns"}
	switch rr {
	case recordTypeTXT:
		r.TXTData = stripTXTQuotes(value)
	case recordTypeMX:
		r.MX, r.MXPrio = value, "10"
	default:
		r.Server = value
	}
	return f.AddRow(r)
}

// age moves the start of every running wait back by d.
func age(p *Provider, d time.Duration) {
	for id, c := range p.claims {
		c.since = c.since.Add(-d)
		p.claims[id] = c
	}
}

// reads runs one Records call and says whether it returned the record.
func reads(t *testing.T, p *Provider, name, rr string) bool {
	t.Helper()
	eps, err := p.Records(context.Background())
	if err != nil {
		t.Fatalf("Records: %v", err)
	}
	for _, e := range eps {
		if e.DNSName == name && e.RecordType == rr {
			return true
		}
	}
	return false
}

func hasRow(f *fake.Server, uuid string) bool {
	for _, r := range f.Rows() {
		if r.UUID == uuid {
			return true
		}
	}
	return false
}

// TestClaims_Review runs one read with no wait over a table holding one
// registry row under test. removed and hidden say what became of it; every
// other row must stay in every case.
func TestClaims_Review(t *testing.T) {
	const foreign = `"heritage=external-dns,external-dns/owner=other"`
	orphan := func(f *fake.Server) string { return seedRow(f, claimHost, "TXT", label) }
	cases := []struct {
		name    string
		seed    func(f *fake.Server) string
		config  func(c *Config)
		row     string
		removed bool
		hidden  bool
		counts  claimCounts
	}{
		{name: "no data", seed: orphan, removed: true, hidden: true},
		{
			name: "no data under a default prefix",
			seed: func(f *fake.Server) string {
				seedRow(f, "nas", "A", "192.0.2.50")
				return seedRow(f, "aaaa-app", "TXT", label)
			},
			config:  func(c *Config) { c.TXTPrefix = "" },
			row:     "aaaa-app.example.com",
			removed: true, hidden: true,
		},
		{
			name: "no data for a source TXT record",
			seed: func(f *fake.Server) string { return seedRow(f, "k8s.main.txt-app", "TXT", label) },
			row:  "k8s.main.txt-app.example.com", removed: true, hidden: true,
		},
		{
			name: "no owner configured",
			seed: orphan, config: func(c *Config) { c.TXTOwnerID, c.TXTPrefix = "", "" },
		},
		{name: "data present", seed: func(f *fake.Server) string {
			seedRow(f, "app", "A", "192.0.2.1")
			return orphan(f)
		}},
		{name: "data present as an alias", seed: func(f *fake.Server) string {
			f.AddAlias(seedRow(f, "nas", "A", "192.0.2.50"), "app", "")
			return orphan(f)
		}},
		{name: "data present but disabled", seed: func(f *fake.Server) string {
			f.AddRow(fake.Row{Enabled: "0", Hostname: "app", Domain: "example.com", RR: "A", Server: "192.0.2.1"})
			return orphan(f)
		}},
		{name: "other owner", seed: func(f *fake.Server) string { return seedRow(f, claimHost, "TXT", foreign) }},
		{name: "plain text", seed: func(f *fake.Server) string { return seedRow(f, claimHost, "TXT", `"note"`) }},
		{
			name: "other address family at the name",
			seed: func(f *fake.Server) string {
				seedRow(f, "app", "AAAA", "2001:db8::1")
				return orphan(f)
			},
			hidden: true, counts: claimCounts{held: 1},
		},
		{
			name: "MX at the name",
			seed: func(f *fake.Server) string {
				seedRow(f, "app", "MX", "mx.example.com")
				return orphan(f)
			},
			hidden: true, counts: claimCounts{held: 1},
		},
		{
			name: "alias on the registry row",
			seed: func(f *fake.Server) string {
				id := orphan(f)
				f.AddAlias(id, "copy", "")
				return id
			},
			hidden: true, counts: claimCounts{held: 1},
		},
		{
			name: "two registry rows at one name",
			seed: func(f *fake.Server) string {
				seedRow(f, claimHost, "TXT", label)
				return orphan(f)
			},
			counts: claimCounts{unmatched: 1},
		},
		{
			name: "record type the provider does not write",
			seed: func(f *fake.Server) string { return seedRow(f, "k8s.main.cname-app", "TXT", label) },
			row:  "k8s.main.cname-app.example.com", counts: claimCounts{unmatched: 1},
		},
		{
			name: "name without the prefix",
			seed: func(f *fake.Server) string { return seedRow(f, "old.a-app", "TXT", label) },
			row:  "old.a-app.example.com", counts: claimCounts{unmatched: 1},
		},
		{
			// Written with the prefix k8s.main.a-dev-, so it covers app.
			name: "rows written with a longer prefix",
			seed: func(f *fake.Server) string {
				seedRow(f, "app", "A", "192.0.2.1")
				return seedRow(f, "k8s.main.a-dev-app", "TXT", label)
			},
			row: "k8s.main.a-dev-app.example.com", counts: claimCounts{unmatched: 1},
		},
		{
			name: "rows written with a suffix",
			seed: func(f *fake.Server) string {
				seedRow(f, "app", "A", "192.0.2.1")
				return seedRow(f, "a-app-k8s", "TXT", label)
			},
			config: func(c *Config) { c.TXTPrefix = "" },
			row:    "a-app-k8s.example.com", counts: claimCounts{unmatched: 1},
		},
		{
			name: "wildcard at the same level",
			seed: func(f *fake.Server) string {
				seedRow(f, "*", "A", "192.0.2.50")
				return orphan(f)
			},
			counts: claimCounts{unmatched: 1},
		},
		{
			name: "parent name without a registry row",
			seed: func(f *fake.Server) string {
				seedRow(f, "nas", "A", "192.0.2.50")
				return seedRow(f, "k8s.main.a-www.nas", "TXT", label)
			},
			row: "k8s.main.a-www.nas.example.com", counts: claimCounts{unmatched: 1},
		},
		{
			name: "parent name with its registry row",
			seed: func(f *fake.Server) string {
				seedRow(f, "nas", "A", "192.0.2.50")
				seedRow(f, "k8s.main.a-nas", "TXT", label)
				return seedRow(f, "k8s.main.a-www.nas", "TXT", label)
			},
			row: "k8s.main.a-www.nas.example.com", removed: true, hidden: true,
		},
		{
			name: "domain itself has a row",
			seed: func(f *fake.Server) string {
				seedRow(f, "", "A", "192.0.2.50")
				return orphan(f)
			},
			removed: true, hidden: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := fake.New(t)
			id := tc.seed(f)
			p := claimProvider(t, f, 0)
			if tc.config != nil {
				tc.config(p.cfg)
			}
			name := tc.row
			if name == "" {
				name = claimName
			}
			rows, aliases := len(f.Rows()), len(f.Aliases())
			if got := reads(t, p, name, recordTypeTXT); got == tc.hidden {
				t.Errorf("registry row reported = %v, want %v", got, !tc.hidden)
			}
			if got := !hasRow(f, id); got != tc.removed {
				t.Errorf("registry row removed = %v, want %v", got, tc.removed)
			}
			deletes := 0
			if tc.removed {
				deletes = 1
			}
			if len(f.Rows()) != rows-deletes || len(f.Aliases()) != aliases || f.Hits(fake.OpDel) != deletes {
				t.Errorf("rows=%d aliases=%d deletes=%d; want %d, %d and %d",
					len(f.Rows()), len(f.Aliases()), f.Hits(fake.OpDel), rows-deletes, aliases, deletes)
			}
			if p.claimCounts != tc.counts {
				t.Errorf("counts = %+v, want %+v", p.claimCounts, tc.counts)
			}
		})
	}
}

// TestClaims_WaitsThenRemoves follows one row through its wait: kept and left
// out of the reads until the wait is over, then removed, counted and
// published. Applies of an empty plan in between change nothing, and a second
// process starts the wait again.
func TestClaims_WaitsThenRemoves(t *testing.T) {
	f := fake.New(t)
	id := seedRow(f, claimHost, "TXT", label)
	f.Reconfigure()
	gauge := metrics.Get().RetainedClaims.WithLabelValues(metrics.ProviderName, metrics.ClaimStateWaiting)
	counter := metrics.Get().RetainedClaimsRemovedTotal.WithLabelValues(metrics.ProviderName)
	before := counterValue(t, counter)
	step := func(p *Provider, what string) {
		t.Helper()
		if reads(t, p, claimName, recordTypeTXT) {
			t.Errorf("%s: registry row without data was reported", what)
		}
		if !hasRow(f, id) || gaugeValue(t, gauge) != 1 {
			t.Fatalf("%s: rows=%d waiting=%v; want the row kept and counted", what, len(f.Rows()), gaugeValue(t, gauge))
		}
	}

	first := claimProvider(t, f, time.Hour)
	step(first, "first read")
	age(first, 59*time.Minute)
	step(first, "read before the end of the wait")
	age(first, 2*time.Minute)

	second := claimProvider(t, f, time.Hour)
	step(second, "first read after a restart")
	age(second, 2*time.Hour)
	if err := second.ApplyChanges(context.Background(), &plan.Changes{}); err != nil {
		t.Fatalf("empty apply: %v", err)
	}
	if !hasRow(f, id) {
		t.Fatal("an apply removed the registry row; only a read may")
	}
	if reads(t, second, claimName, recordTypeTXT) || hasRow(f, id) {
		t.Fatal("registry row was not removed by the read after the wait")
	}
	if got := counterValue(t, counter) - before; got != 1 {
		t.Errorf("removed counter rose by %v, want 1", got)
	}
	if got := gaugeValue(t, gauge); got != 0 {
		t.Errorf("waiting = %v after the removal, want 0", got)
	}
	if len(f.Served()) != 0 || second.pending.Load() {
		t.Errorf("served=%d pending=%v; want the removal published", len(f.Served()), second.pending.Load())
	}
	if reads(t, second, claimName, recordTypeTXT) || f.Hits(fake.OpDel) != 1 {
		t.Errorf("deletes = %d, want 1", f.Hits(fake.OpDel))
	}
}

// TestClaims_LaterDataIsNotClaimed adds data by hand at the name of a noted
// registry row. The row stays out of the reads, so the data has no owner, and
// it is only removed once the data has been gone for a whole wait.
func TestClaims_LaterDataIsNotClaimed(t *testing.T) {
	f := fake.New(t)
	id := seedRow(f, claimHost, "TXT", label)
	p := claimProvider(t, f, time.Hour)
	if reads(t, p, claimName, recordTypeTXT) {
		t.Fatal("registry row without data was reported")
	}
	data := seedRow(f, "app", "A", "192.0.2.1")
	for range 2 {
		age(p, 2*time.Hour)
		if reads(t, p, claimName, recordTypeTXT) {
			t.Error("registry row was reported for data it does not cover")
		}
		if !hasRow(f, id) || !hasRow(f, data) || p.claimCounts != (claimCounts{held: 1}) {
			t.Fatalf("rows=%d counts=%+v; want both rows held", len(f.Rows()), p.claimCounts)
		}
	}
	if !reads(t, p, "app.example.com", recordTypeA) {
		t.Error("the data itself was not reported")
	}
	if _, err := p.client.DelHostOverride(context.Background(), data); err != nil {
		t.Fatal(err)
	}
	if reads(t, p, claimName, recordTypeTXT) || !hasRow(f, id) {
		t.Fatal("the wait did not start again with the last read that showed data")
	}
	age(p, 2*time.Hour)
	if reads(t, p, claimName, recordTypeTXT) || hasRow(f, id) {
		t.Error("registry row was not removed after the data was gone for the whole wait")
	}
}

// TestClaims_LaterAmbiguityKeepsTheRowHidden adds data by hand that makes it
// unclear what a noted registry row covers. Reporting the row again would claim
// the hand-made record at its data name.
func TestClaims_LaterAmbiguityKeepsTheRowHidden(t *testing.T) {
	const name = "k8s.main.a-app.nas.example.com"
	f := fake.New(t)
	row := func(host, rr, server, txt string) string {
		return f.AddRow(fake.Row{Hostname: host, Domain: "nas.example.com", RR: rr, Server: server, TXTData: txt, Description: "external-dns"})
	}
	id := row("k8s.main.a-app", recordTypeTXT, "", stripTXTQuotes(label))
	p := claimProvider(t, f, time.Hour)
	if reads(t, p, name, recordTypeTXT) {
		t.Fatal("registry row without data was reported")
	}
	data := row("app", recordTypeA, "192.0.2.1", "")
	parent := seedRow(f, "nas", recordTypeA, "192.0.2.50")
	for range 2 {
		age(p, 2*time.Hour)
		if reads(t, p, name, recordTypeTXT) {
			t.Error("registry row was reported once its data became unclear")
		}
		if !hasRow(f, id) || p.claimCounts != (claimCounts{unmatched: 1}) {
			t.Fatalf("rows=%d counts=%+v; want the row kept and unmatched", len(f.Rows()), p.claimCounts)
		}
	}
	for _, gone := range []string{data, parent} {
		if _, err := p.client.DelHostOverride(context.Background(), gone); err != nil {
			t.Fatal(err)
		}
	}
	if reads(t, p, name, recordTypeTXT) || !hasRow(f, id) {
		t.Fatal("the wait did not start again with the last unclear read")
	}
	age(p, 2*time.Hour)
	if reads(t, p, name, recordTypeTXT) || hasRow(f, id) {
		t.Error("registry row was not removed after a whole settled wait")
	}
}

// TestClaims_PlannedDataKeepsTheRow creates data at the name of a registry row
// that is due. The plan carries the registry row again, because the read left
// it out, so the row is refreshed in place and covers the new data.
func TestClaims_PlannedDataKeepsTheRow(t *testing.T) {
	fresh := `"heritage=external-dns,external-dns/owner=main,external-dns/resource=service/network/app"`
	changes := func() *plan.Changes {
		return &plan.Changes{Create: []*endpoint.Endpoint{
			ep("app.example.com", "A", 0, "192.0.2.1"),
			regTXT(claimName, fresh, "app.example.com"),
		}}
	}
	for _, tc := range []struct {
		name  string
		fault *fake.Fault
	}{
		{"data created", nil},
		{"data create fails", &fake.Fault{Op: fake.OpAddHostOverride, Status: 500, Times: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fake.New(t)
			id := seedRow(f, claimHost, "TXT", label)
			p := claimProvider(t, f, time.Hour)
			reads(t, p, claimName, recordTypeTXT)
			age(p, 2*time.Hour)
			if tc.fault != nil {
				f.Inject(*tc.fault)
			}
			if err := p.ApplyChanges(context.Background(), changes()); (err != nil) != (tc.fault != nil) {
				t.Fatalf("apply: %v", err)
			}
			// After a failed create the wait starts again rather than ending here.
			if got := reads(t, p, claimName, recordTypeTXT); got != (tc.fault == nil) {
				t.Errorf("registry row reported = %v", got)
			}
			if err := p.ApplyChanges(context.Background(), changes()); err != nil {
				t.Fatalf("second apply: %v", err)
			}
			if !reads(t, p, claimName, recordTypeTXT) {
				t.Error("registry row of live data was not reported")
			}
			a, txt := rowsByKind(f)
			if len(a) != 1 || len(txt) != 1 || txt[0].UUID != id || txt[0].TXTData != stripTXTQuotes(fresh) {
				t.Errorf("data=%+v TXT=%+v; want the registry row refreshed in place", a, txt)
			}
			if f.Hits(fake.OpDel) != 0 {
				t.Errorf("deletes = %d, want 0", f.Hits(fake.OpDel))
			}
		})
	}
}

// TestClaims_ChangedValueStartsAgain rewrites a noted registry row. The wait
// belongs to one uuid and one value, so it does not carry over.
func TestClaims_ChangedValueStartsAgain(t *testing.T) {
	f := fake.New(t)
	id := seedRow(f, claimHost, "TXT", label)
	p := claimProvider(t, f, time.Hour)
	reads(t, p, claimName, recordTypeTXT)
	age(p, 2*time.Hour)
	if err := p.client.SetHostOverride(context.Background(), id, hostFields{
		Enabled: "1", Hostname: claimHost, Domain: "example.com", RR: recordTypeTXT,
		TXTData: "heritage=external-dns,external-dns/owner=main", AddPTR: "0",
	}); err != nil {
		t.Fatal(err)
	}
	if reads(t, p, claimName, recordTypeTXT) || !hasRow(f, id) {
		t.Error("want the rewritten row kept for a new wait and left out of the read")
	}
}

// TestClaims_FailedRemovalIsRetried covers a removal the firewall refuses,
// loses or does not publish. The read itself succeeds and a later one finishes
// the work.
func TestClaims_FailedRemovalIsRetried(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault fake.Fault
		kept  bool
	}{
		{"delete fails", fake.Fault{Op: fake.OpDel, Status: 500, Times: 1}, true},
		{"delete is not saved", fake.Fault{Op: fake.OpDel, Lost: true, Times: 1}, true},
		{"reconfigure fails", fake.Fault{Op: fake.OpReconfigure, Status: 500, Times: 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fake.New(t)
			id := seedRow(f, claimHost, "TXT", label)
			f.Reconfigure()
			p := claimProvider(t, f, 0)
			f.Inject(tc.fault)
			if reads(t, p, claimName, recordTypeTXT) {
				t.Error("registry row without data was reported")
			}
			if hasRow(f, id) != tc.kept || (p.claimCounts.waiting == 1) != tc.kept {
				t.Errorf("row kept = %v, counts = %+v; want kept and waiting = %v", hasRow(f, id), p.claimCounts, tc.kept)
			}
			if reads(t, p, claimName, recordTypeTXT) || hasRow(f, id) {
				t.Error("the next read did not finish the removal")
			}
			if p.pending.Load() || len(f.Served()) != 0 {
				t.Errorf("pending=%v served=%d; want the removal published", p.pending.Load(), len(f.Served()))
			}
		})
	}
}

// TestClaims_RemovalsPerRead holds the bound on the work one read can add.
func TestClaims_RemovalsPerRead(t *testing.T) {
	const extra = 3
	f := fake.New(t)
	for i := range maxClaimRemovals + extra {
		seedRow(f, fmt.Sprintf("k8s.main.a-app%d", i), "TXT", label)
	}
	p := claimProvider(t, f, 0)
	reads(t, p, claimName, recordTypeTXT)
	if len(f.Rows()) != extra || p.claimCounts != (claimCounts{waiting: extra}) {
		t.Fatalf("rows=%d counts=%+v after one read, want %d waiting", len(f.Rows()), p.claimCounts, extra)
	}
	reads(t, p, claimName, recordTypeTXT)
	if len(f.Rows()) != 0 || p.claimCounts != (claimCounts{}) {
		t.Errorf("rows=%d counts=%+v after two reads, want none", len(f.Rows()), p.claimCounts)
	}
}

// TestClaims_ReadWaitsForApply: a read that reviews registry rows must not see
// the table between an apply's registry row and its data.
func TestClaims_ReadWaitsForApply(t *testing.T) {
	f := fake.New(t)
	p := claimProvider(t, f, 0)
	p.applyMu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := p.Records(context.Background())
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("read ran while the writer lock was held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if f.Hits(fake.OpSearch) != 0 {
		t.Error("read the table while the writer lock was held")
	}
	p.applyMu.Unlock()
	if err := <-done; err != nil {
		t.Fatalf("Records: %v", err)
	}
}
