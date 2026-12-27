package opnsense

import (
	"context"
	"errors"
	"testing"

	"github.com/LukeEvansTech/external-dns-opnsense-webhook/test/fake"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

// rawEP builds an endpoint without the constructor, which returns nil for a
// label over 63 bytes and trims a trailing dot.
func rawEP(name, rr, target string) *endpoint.Endpoint {
	return &endpoint.Endpoint{DNSName: name, RecordType: rr, Targets: endpoint.Targets{target}}
}

func TestPlainAddressLabels_Spelling(t *testing.T) {
	if !hasPlainAddressLabels(" App_1. ", "app_1") {
		t.Error("expected mixed ASCII case to be accepted")
	}
	if hasPlainAddressLabels("\u212a", "k") {
		t.Error("expected the original label to be ASCII")
	}
}

func TestFoldChanges_PlainAddressLabels(t *testing.T) {
	cfg := validConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	p := &Provider{cfg: &cfg}
	name := joinName("k8s:a-app", cfg.Domains[0])
	txt := rawEP(name, recordTypeTXT, label)
	for _, dt := range dataTypes {
		t.Run(dt.rr, func(t *testing.T) {
			addr := rawEP(name, dt.rr, dt.first)
			for op, changes := range map[string]*plan.Changes{
				"create": {Create: []*endpoint.Endpoint{addr, txt}},
				"update": {UpdateNew: []*endpoint.Endpoint{addr, txt}},
			} {
				sets, errs, _ := p.foldChanges(changes)
				if len(errs) != 1 || !errors.Is(errs[0], ErrNameInvalid) {
					t.Errorf("%s: errors = %v, want one invalid address name", op, errs)
				}
				if len(sets) != 1 || sets[rowKey{name: name, rr: recordTypeTXT}] == nil {
					t.Errorf("%s: sets = %v, want only the registry row", op, sets)
				}
			}
			sets, errs, _ := p.foldChanges(&plan.Changes{Delete: []*endpoint.Endpoint{addr}})
			if len(errs) != 0 || sets[rowKey{name: name, rr: dt.rr}] == nil {
				t.Errorf("delete: sets = %v, errors = %v, want the address removal", sets, errs)
			}
		})
	}
}

// TestApply_InvalidTXTNameBlocksDataCreates holds invariant I1 for a registry
// TXT whose name cannot be written: it counts like an invalid value, so the
// data create waits, and the next plan with a valid name converges both rows.
func TestApply_InvalidTXTNameBlocksDataCreates(t *testing.T) {
	cases := []struct {
		name    string
		txtName string
		want    error
	}{
		{"empty label", "app-txt..example.com", ErrNameInvalid},
		{"name too long", "a-" + longHost(maxNameBytes) + ".example.com", ErrNameInvalid},
		{"outside the domains", "a-app.other.org", ErrNameOutsideDomains},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := fake.New(t)
			p := testProvider(t, f)
			err := p.ApplyChanges(context.Background(), &plan.Changes{Create: []*endpoint.Endpoint{
				ep("app.example.com", "A", 0, "192.0.2.1"),
				rawEP(tc.txtName, "TXT", label),
			}})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if n := f.Hits(fake.OpAddHostOverride); n != 0 {
				t.Errorf("add calls = %d, want 0: the data phase must not have run", n)
			}
			if err := p.ApplyChanges(context.Background(), &plan.Changes{Create: []*endpoint.Endpoint{
				ep("app.example.com", "A", 0, "192.0.2.1"),
				ep("a-app.example.com", "TXT", 0, label),
			}}); err != nil {
				t.Fatalf("second apply: %v", err)
			}
			if a, txt := rowsByKind(f); len(a) != 1 || len(txt) != 1 {
				t.Errorf("after second apply: A=%d TXT=%d; want both converged", len(a), len(txt))
			}
		})
	}
}

// TestApply_InvalidTXTNameHoldsItsOwnNameOnly is the same rejection with the
// label external-dns's registry sets: the row says which data name it covers, so
// that name waits and the other one is written.
func TestApply_InvalidTXTNameHoldsItsOwnNameOnly(t *testing.T) {
	cases := []struct {
		name    string
		txtName string
		want    error
	}{
		{"empty label", "app-txt..example.com", ErrNameInvalid},
		{"name too long", "a-" + longHost(maxNameBytes) + ".example.com", ErrNameInvalid},
		{"outside the domains", "a-app.other.org", ErrNameOutsideDomains},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := fake.New(t)
			p := testProvider(t, f)
			refused := rawEP(tc.txtName, "TXT", label)
			refused.Labels = endpoint.Labels{endpoint.OwnedRecordLabelKey: "app.example.com"}
			err := p.ApplyChanges(context.Background(), &plan.Changes{Create: []*endpoint.Endpoint{
				ep("app.example.com", "A", 0, "192.0.2.1"),
				refused,
				ep("other.example.com", "A", 0, "192.0.2.2"),
				regTXT("a-other.example.com", label, "other.example.com"),
			}})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			a, txt := rowsByKind(f)
			if len(a) != 1 || a[0].Hostname != "other" {
				t.Errorf("A = %+v; want only the name whose registry row was accepted", a)
			}
			if len(txt) != 1 || txt[0].Hostname != "a-other" {
				t.Errorf("TXT = %+v; want only the accepted registry row", txt)
			}
		})
	}
}

// TestApply_InvalidDataNameFailsItsKeyOnly is the other side of the gate: a
// data name that cannot be written is reported, and other names are written.
func TestApply_InvalidDataNameFailsItsKeyOnly(t *testing.T) {
	f := fake.New(t)
	p := testProvider(t, f)
	err := p.ApplyChanges(context.Background(), &plan.Changes{Create: []*endpoint.Endpoint{
		rawEP("bad..example.com", "A", "192.0.2.9"),
		ep("app.example.com", "A", 0, "192.0.2.1"),
		ep("a-app.example.com", "TXT", 0, label),
	}})
	if !errors.Is(err, ErrNameInvalid) {
		t.Fatalf("err = %v, want %v", err, ErrNameInvalid)
	}
	a, txt := rowsByKind(f)
	if len(a) != 1 || len(txt) != 1 || a[0].Hostname != "app" {
		t.Errorf("A=%+v TXT=%+v; want only the valid name", a, txt)
	}
}

// TestApply_DeleteSkipsNameCheck: a delete writes no name, so a row whose name
// could not be written today can still be removed.
func TestApply_DeleteSkipsNameCheck(t *testing.T) {
	f := fake.New(t)
	f.AddRow(fake.Row{Hostname: "a..b", Domain: "example.com", RR: "A", Server: "192.0.2.1", Description: "external-dns"})
	p := testProvider(t, f)
	if err := p.ApplyChanges(context.Background(), &plan.Changes{Delete: []*endpoint.Endpoint{
		rawEP("a..b.example.com", "A", "192.0.2.1"),
	}}); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Rows()); n != 0 {
		t.Errorf("rows after delete = %d, want 0", n)
	}
}

// TestApply_MovedRowIsAnError covers the invariant retarget states. No plan
// reaches it, because foldChanges checks the names, so the set is built by hand
// with a host that does not match its key.
func TestApply_MovedRowIsAnError(t *testing.T) {
	f := fake.New(t)
	f.AddRow(fake.Row{Hostname: "app", Domain: "example.com", RR: "A", Server: "192.0.2.1", Description: "external-dns"})
	p := testProvider(t, f)
	snap, err := p.client.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	k := rowKey{name: "app.example.com", rr: "A"}
	set := &desiredSet{key: k, host: "other", domain: "example.com", targets: map[string]struct{}{"192.0.2.2": {}}}
	run := &applyRun{p: p, snap: snap, sets: map[rowKey]*desiredSet{k: set}}
	if err := p.converge(context.Background(), run, set, modeAddSet); !errors.Is(err, ErrNameInvalid) {
		t.Fatalf("err = %v, want %v", err, ErrNameInvalid)
	}
	rows := run.rows(k)
	if len(rows) != 1 || rows[0].Hostname != "app" || rows[0].Server != "192.0.2.1" {
		t.Errorf("snapshot rows = %+v; want the row as it was read", rows)
	}
}

func TestApply_RejectedDeleteKeepsOwnership(t *testing.T) {
	for _, reason := range []string{"new apex", "conflicting create"} {
		t.Run(reason, func(t *testing.T) {
			f := fake.New(t)
			p := testProvider(t, f)
			changes := &plan.Changes{}
			for _, host := range []string{"app", "other"} {
				name := host + ".example.com"
				changes.Delete = append(changes.Delete,
					ep(name, "A", 0, "192.0.2.1"),
					regTXT("a-"+name, label, name),
				)
			}
			ctx := context.Background()
			if err := p.ApplyChanges(ctx, &plan.Changes{Create: changes.Delete}); err != nil {
				t.Fatal(err)
			}
			if reason == "new apex" {
				p.cfg.Domains = append(p.cfg.Domains, "app.example.com")
			} else {
				changes.Create = []*endpoint.Endpoint{ep("app.example.com", "A", 0, "192.0.2.2")}
			}
			err := p.ApplyChanges(ctx, changes)
			if err == nil || (reason == "new apex" && !errors.Is(err, ErrApexName)) {
				t.Fatalf("expected a rejected data delete, got %v", err)
			}
			a, txt := rowsByKind(f)
			if len(a) != 1 || a[0].Hostname != "app" || len(txt) != 1 || txt[0].Hostname != "a-app" {
				t.Errorf("want only the retained pair, got %+v", f.Rows())
			}
		})
	}
}
