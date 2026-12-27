package opnsense

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LukeEvansTech/external-dns-opnsense-webhook/internal/metrics"
	"github.com/LukeEvansTech/external-dns-opnsense-webhook/test/fake"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

func TestApplyTargetLimit(t *testing.T) {
	f := fake.New(t)
	p := testProvider(t, f)
	name := joinName(strings.ToLower(t.Name()), p.cfg.Domains[0])
	e := ep(name, recordTypeA, 0, dataTypes[0].first)
	// Count input targets before folding duplicates into the same row.
	e.Targets = slices.Repeat(e.Targets, 256)
	large := e.DeepCopy()
	large.Targets = append(large.Targets, dataTypes[0].second)
	out, err := p.AdjustEndpoints([]*endpoint.Endpoint{large, e})
	if err != nil || len(out) != 1 || len(out[0].Targets) != 256 || p.dropReason(large, name) != metrics.DropReasonSize {
		t.Fatalf("unexpected target limit at adjustment: %v", err)
	}
	ctx := context.Background()
	if err := p.ApplyChanges(ctx, &plan.Changes{Create: out}); err != nil {
		t.Fatal(err)
	}
	for _, changes := range []*plan.Changes{
		{Create: []*endpoint.Endpoint{large}},
		{UpdateNew: []*endpoint.Endpoint{large}, Delete: out},
	} {
		if err := p.ApplyChanges(ctx, changes); err == nil {
			t.Fatal("expected a target count error")
		}
		if rows := f.Rows(); len(rows) != 1 || rows[0].Server != dataTypes[0].first {
			t.Fatal("oversized definition changed previous data")
		}
	}
	if err := p.ApplyChanges(ctx, &plan.Changes{Delete: []*endpoint.Endpoint{large}}); err != nil || len(f.Rows()) != 0 {
		t.Fatalf("large delete did not converge: %v", err)
	}
	txt := ep(name, recordTypeTXT, 0, label)
	txt.Targets = slices.Repeat(txt.Targets, 257)
	txt.Labels[endpoint.OwnedRecordLabelKey] = name
	if err := p.ApplyChanges(ctx, &plan.Changes{Create: []*endpoint.Endpoint{txt, e}}); err == nil || len(f.Rows()) != 0 {
		t.Fatalf("expected TXT rejection to hold the data write: %v", err)
	}
}

func TestOversizedTXTGate(t *testing.T) {
	for _, order := range []string{"first", "last"} {
		t.Run(order, func(t *testing.T) {
			f := fake.New(t)
			p := testProvider(t, f)
			domain := p.cfg.Domains[0]
			key := joinName("registry", domain)
			data := make([]*endpoint.Endpoint, 0, 4)
			for _, host := range []string{"one", "two", "three", "other"} {
				data = append(data, ep(joinName(host, domain), recordTypeA, 0, dataTypes[0].first))
			}
			// Identical writes can represent multiple data names. An oversized
			// definition invalidates them all, in either order.
			txt := []*endpoint.Endpoint{
				regTXT(key, label, data[0].DNSName),
				regTXT(key, label, data[1].DNSName),
				regTXT(key, label, data[2].DNSName),
			}
			txt[2].Targets = slices.Repeat(txt[2].Targets, maxEndpointTargets+1)
			if order == "first" {
				slices.Reverse(txt)
			}
			changes := &plan.Changes{Create: data, UpdateNew: txt}
			if err := p.ApplyChanges(context.Background(), changes); err == nil || !strings.Contains(err.Error(), "targets") {
				t.Fatalf("expected target limit, got %v", err)
			}
			if rows := f.Rows(); len(rows) != 1 || rows[0].Hostname != "other" || rows[0].RR != recordTypeA {
				t.Fatalf("expected only the independent write, got %+v", rows)
			}
		})
	}
}

func TestResourceLimit(t *testing.T) {
	p := testProvider(t, fake.New(t))
	in := make([]*endpoint.Endpoint, 0, 131)
	for i := range 65 {
		e := ep(joinName(fmt.Sprintf("%02d", i), p.cfg.Domains[0]), recordTypeA, 0, dataTypes[0].first)
		in = append(in, e.DeepCopy()) // unlabelled
		e.Labels[endpoint.ResourceLabelKey] = "first"
		in = append(in, e)
	}
	other := in[0].DeepCopy()
	other.Labels[endpoint.ResourceLabelKey] = "second"
	in = append(in, other)
	if out, err := p.AdjustEndpoints(in); err != nil || len(out) != len(in) {
		t.Fatalf("report mode kept %d of %d: %v", len(out), len(in), err)
	}
	p.cfg.EnforceResourceLimit = true
	for range 2 {
		slices.Reverse(in)
		out, err := p.AdjustEndpoints(in)
		if err != nil || len(out) != len(in)-1 {
			t.Fatalf("enforced mode kept %d of %d: %v", len(out), len(in), err)
		}
		for _, e := range out {
			if e.Labels[endpoint.ResourceLabelKey] == "first" && strings.HasPrefix(e.DNSName, "64.") {
				t.Error("kept the last key of the larger resource")
			}
		}
	}
}

func TestResourceOrder(t *testing.T) {
	p := testProvider(t, fake.New(t))
	p.cfg.MaxResourceEndpoints, p.cfg.EnforceResourceLimit = 1, true
	name := joinName(strings.ToLower(t.Name()), p.cfg.Domains[0])
	a, b := dataTypes[0].first, dataTypes[0].second
	in := []*endpoint.Endpoint{
		ep(name, recordTypeAAAA, 0, dataTypes[1].first),
		ep(name, recordTypeA, 0, b),
		ep(name, recordTypeA, 30, a, b),
		ep(name, recordTypeA, 10, b, a),
	}
	for _, e := range in {
		e.Labels[endpoint.ResourceLabelKey] = "one"
	}
	in[3].Targets = endpoint.Targets{b, a}
	out, err := p.AdjustEndpoints(in)
	if err != nil || len(out) != 1 || out[0].RecordTTL != 10 || in[3].Targets[0] != b {
		t.Fatalf("unexpected target or TTL ordering: %v", err)
	}
}

func TestInterleaveRegistryKeys(t *testing.T) {
	var changes plan.Changes
	sets := make([]*desiredSet, 0, 3)
	for i, id := range []string{"first", "first", "second"} {
		data := ep(fmt.Sprint(i), recordTypeA, 0, dataTypes[0].first)
		data.Labels[endpoint.ResourceLabelKey] = id
		txt := ep(fmt.Sprintf("r%d", i), recordTypeTXT, 0, label)
		txt.Labels[endpoint.OwnedRecordLabelKey] = data.DNSName
		changes.Create = append(changes.Create, data, txt)
		sets = append(sets, &desiredSet{key: rowKey{name: txt.DNSName, rr: recordTypeTXT}})
	}
	interleave(sets, applyResources(&changes))
	if sets[0].key.name != "r0" || sets[1].key.name != "r2" || sets[2].key.name != "r1" {
		t.Fatal("expected both resources before the second key of the first")
	}
}

func TestApplyRounds(t *testing.T) {
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprint(workers), func(t *testing.T) {
			f := fake.New(t)
			p := testProvider(t, f)
			p.cfg.ApplyWorkers = workers
			domain := p.cfg.Domains[0]
			a, b := dataTypes[0].first, dataTypes[0].second
			in := []*endpoint.Endpoint{
				ep(joinName("1", domain), recordTypeA, 0, a, b),
				ep(joinName("2", domain), recordTypeA, 0, a),
			}
			ctx := context.Background()
			for range 2 {
				if err := p.ApplyChanges(ctx, &plan.Changes{Create: in}); err != nil {
					t.Fatal(err)
				}
			}
			rows := f.Rows()
			if len(rows) != 3 || rows[2].Hostname != "1" || f.Hits(fake.OpAddHostOverride) != 3 {
				t.Fatal("expected the small key before the last add and no repeated writes")
			}
			// Only the larger key can still be working in round two.
			f.Inject(fake.Fault{Op: fake.OpDel, Status: 500, Times: 1, SkipCalls: 2})
			p.cfg.RetryAttempts = 1
			del := &plan.Changes{Delete: in}
			if err := p.ApplyChanges(ctx, del); err == nil {
				t.Fatal("expected the last removal to wait for a retry")
			}
			if rows := f.Rows(); len(rows) != 1 || rows[0].Hostname != "1" {
				t.Fatal("expected the smaller key to finish in round one")
			}
			if err := p.ApplyChanges(ctx, del); err != nil || len(f.Rows()) != 0 || f.MaxInFlightWrites() != 1 {
				t.Fatalf("serial retry did not converge: %v", err)
			}
		})
	}
}

// deadlineTransport holds a selected call until its own context expires.
type deadlineTransport struct {
	http.RoundTripper
	path string
	skip int
}

func (tr *deadlineTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == tr.path && tr.skip >= 0 {
		if tr.skip == 0 {
			if r.Body != nil {
				_ = r.Body.Close()
			}
			tr.skip = -1
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		tr.skip--
	}
	return tr.RoundTripper.RoundTrip(r)
}

func TestRemovalReserve(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		skip       int
	}{
		{"add", pathAdd, 0},
		{"replace", pathSet, 0},
		{"verify", pathSearch, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fake.New(t)
			p := testProvider(t, f)
			if p.ApplyBudget() != 165*time.Second {
				t.Fatal("unexpected default budget")
			}
			p.cfg.ApplyWorkers = 1
			p.cfg.ApplyTimeout = time.Second
			tr := &deadlineTransport{RoundTripper: p.client.httpc.Transport, path: tc.path, skip: tc.skip}
			p.client.httpc.Transport = tr
			domain := p.cfg.Domains[0]
			a, b := dataTypes[0].first, dataTypes[0].second
			name := joinName("1", domain)
			for _, target := range []string{a, b} {
				id := f.AddRow(fake.Row{Hostname: "1", Domain: domain, RR: recordTypeA, Server: target})
				if tc.path == pathSet && target == a {
					tr.path = pathSet + id
				}
			}
			f.AddRow(fake.Row{Hostname: "2", Domain: domain, RR: recordTypeA, Server: a})
			changes := &plan.Changes{
				UpdateNew: []*endpoint.Endpoint{ep(name, recordTypeA, 300, a)},
				Delete:    []*endpoint.Endpoint{ep(joinName("2", domain), recordTypeA, 0, a)},
			}
			if tc.path == pathAdd {
				txt := ep(name, recordTypeTXT, 0, label)
				txt.Labels[endpoint.OwnedRecordLabelKey] = name
				changes.Create = []*endpoint.Endpoint{txt}
			}
			err := p.ApplyChanges(context.Background(), changes)
			if tr.skip != -1 {
				t.Fatal("expected the selected request to reach its deadline")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected incomplete additions, got %v", err)
			}
			rows := f.Rows()
			if len(rows) != 2 || rows[0].Hostname != "1" || rows[1].Hostname != "1" || f.Hits(fake.OpDel) != 1 {
				t.Fatal("expected only the independent removal to finish")
			}
			if tc.path == pathAdd && f.Hits(fake.OpSet) != 0 {
				t.Fatal("data write proceeded without its registry row")
			}
			if err := p.ApplyChanges(context.Background(), changes); err != nil || f.Hits(fake.OpDel) != 2 {
				t.Fatalf("retry failed to remove the remaining surplus: %v", err)
			}
		})
	}
}
