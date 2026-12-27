package opnsense

import (
	"context"
	"strings"
	"testing"

	"github.com/LukeEvansTech/external-dns-opnsense-webhook/test/fake"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

func TestRegistryCreateConflict(t *testing.T) {
	f := fake.New(t)
	p := testProvider(t, f)
	host, domain := strings.ToLower(t.Name()), p.cfg.Domains[0]
	name := joinName(host, domain)
	for _, value := range []string{"note", stripTXTQuotes(label)} {
		f.AddRow(fake.Row{Hostname: host, Domain: domain, RR: recordTypeTXT, TXTData: value})
	}
	// A matching row would need a TTL change and another would be reused.
	// Neither should change, even with a repeated create.
	create := ep(name, recordTypeTXT, 300, restoreTXTQuotes("note"), restoreTXTQuotes("other"))
	create.Labels[endpoint.OwnedRecordLabelKey] = name
	data := ep(name, recordTypeA, 0, dataTypes[0].first)
	changes := &plan.Changes{Create: []*endpoint.Endpoint{create, create.DeepCopy(), data}}
	if err := p.ApplyChanges(context.Background(), changes); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("expected a TXT conflict, got %v", err)
	}
	if f.Hits(fake.OpSet)+f.Hits(fake.OpDel)+f.Hits(fake.OpAddHostOverride) != 0 || len(f.Rows()) != 2 {
		t.Fatal("expected the registry and matching row to stay unchanged and the data write to wait")
	}
	// A single matching value would otherwise leave the registry row for removal.
	create.Targets = create.Targets[:1]
	changes.Create = []*endpoint.Endpoint{create}
	if err := p.ApplyChanges(context.Background(), changes); err == nil || f.Hits(fake.OpDel) != 0 {
		t.Fatalf("expected both rows to be retained, got %v", err)
	}
}

func TestRegistryCreateAndUpdate(t *testing.T) {
	plain := restoreTXTQuotes("note")
	for _, tc := range []struct {
		name, current, desired string
		create, update         bool
	}{
		{"ordinary", "", plain, true, false},
		{"refresh", registryMarker, label, true, false},
		{"update", stripTXTQuotes(label), plain, false, true},
		{"identical create and update", stripTXTQuotes(label), plain, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fake.New(t)
			p := testProvider(t, f)
			host, domain := recordTypeTXT, p.cfg.Domains[0]
			if tc.current != "" {
				f.AddRow(fake.Row{Hostname: strings.ToLower(host), Domain: domain, RR: recordTypeTXT, TXTData: tc.current})
			}
			e := ep(joinName(host, domain), recordTypeTXT, 0, tc.desired)
			changes := &plan.Changes{}
			if tc.create {
				changes.Create = []*endpoint.Endpoint{e}
			}
			if tc.update {
				changes.UpdateNew = []*endpoint.Endpoint{e.DeepCopy()}
			}
			if err := p.ApplyChanges(context.Background(), changes); err != nil {
				t.Fatal(err)
			}
			if rows := f.Rows(); len(rows) != 1 || rows[0].TXTData != stripTXTQuotes(tc.desired) {
				t.Fatal("unexpected TXT result")
			}
		})
	}
}
