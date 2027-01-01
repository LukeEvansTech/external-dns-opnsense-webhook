package opnsense

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/LukeEvansTech/external-dns-opnsense-webhook/internal/metrics"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

// maxClaimRemovals bounds the work one read can add. external-dns is waiting
// for that read, and whatever is left goes with the next one.
const maxClaimRemovals = 20

// recordTypeTemplate is external-dns's placeholder in --txt-prefix.
const recordTypeTemplate = "%{record_type}"

// claimTypes are the data types the provider writes, and so the only ones
// whose registry rows it can have left behind.
var claimTypes = [...]string{recordTypeA, recordTypeAAAA, recordTypeTXT}

// retainedClaim is a registry row that a read showed without the record it
// covers. It lives in memory only: a new process notes the row again and
// starts the wait again.
type retainedClaim struct {
	value string
	data  rowKey
	// since is the last read that gave a reason to keep the row.
	since time.Time
}

// claimCounts are the registry rows a review did not remove, by reason.
type claimCounts struct {
	waiting   int
	held      int
	unmatched int
}

// claimTable splits a snapshot into the configured owner's registry rows, by
// name, and the record types present at every other name. Aliases, disabled
// rows and other owners' registry rows all count as data: each is a reason to
// leave a name alone.
type claimTable struct {
	claims map[string]*hostRow
	data   map[string]map[string]bool
}

func newClaimTable(snap *Snapshot, owner string) claimTable {
	t := claimTable{claims: map[string]*hostRow{}, data: map[string]map[string]bool{}}
	addData := func(name, rr string) {
		if t.data[name] == nil {
			t.data[name] = map[string]bool{}
		}
		t.data[name][rr] = true
	}
	for _, r := range snap.rows {
		name := joinName(r.Hostname, r.Domain)
		if r.isClaimOf(owner) {
			t.claims[name] = r
		} else {
			addData(name, r.RR)
		}
		for _, child := range r.Children {
			addData(r.childName(child), r.RR)
		}
	}
	return t
}

// isClaimOf reports whether the row is a served registry row of owner. An
// encrypted value names no owner and is never one.
func (r *hostRow) isClaimOf(owner string) bool {
	if !isTXT(r.RR) || !r.enabled() || bool(r.IsAlias) {
		return false
	}
	labels, err := endpoint.NewLabelsFromString(r.TXTData, nil)
	return err == nil && labels[endpoint.OwnerLabelKey] == owner
}

// claimPrefix is what external-dns puts in front of a data name of type rr to
// name its registry row (registry/mapper, v0.24.0).
func (p *Provider) claimPrefix(rr string) string {
	rr = strings.ToLower(rr)
	if strings.Contains(p.cfg.TXTPrefix, recordTypeTemplate) {
		return strings.ReplaceAll(p.cfg.TXTPrefix, recordTypeTemplate, rr)
	}
	return p.cfg.TXTPrefix + rr + "-"
}

// claimedRecord reads the record a registry row covers out of the row's name.
// It fails for a name the configured prefix does not produce, or produces for
// more than one record, and for a record the provider could not have written.
func (p *Provider) claimedRecord(name string) (rowKey, bool) {
	var found rowKey
	for _, rr := range claimTypes {
		data, ok := strings.CutPrefix(name, p.claimPrefix(rr))
		if !ok {
			continue
		}
		if _, _, err := splitName(data, p.cfg.Domains); err != nil {
			continue
		}
		if found.name != "" {
			return rowKey{}, false
		}
		found = rowKey{name: data, rr: rr}
	}
	return found, found.name != ""
}

// settled reports whether data is the only record the registry row at name can
// cover. The configured prefix may not be the one the rows were written with,
// and then every live row would look as if its data were gone. So a data name
// the row could cover under another affix has to have its own registry row
// where the configured prefix puts it.
func (p *Provider) settled(t claimTable, name string, data rowKey) bool {
	for other, types := range t.data {
		if other == data.name || slices.Contains(p.cfg.Domains, other) || !p.mayCover(name, data.name, other) {
			continue
		}
		claimed := false
		for rr := range types {
			claimed = claimed || t.claims[p.claimPrefix(rr)+other] != nil
		}
		if !claimed {
			return false
		}
	}
	return true
}

// mayCover reports whether the registry row at name, read as covering data,
// could cover other instead: through another prefix, through a suffix when no
// prefix is configured, or as a wildcard whose asterisk was replaced.
func (p *Provider) mayCover(name, data, other string) bool {
	if strings.HasSuffix(name, other) {
		return true
	}
	first, rest, _ := strings.Cut(other, ".")
	if first == "*" {
		_, parent, _ := strings.Cut(data, ".")
		return parent == rest
	}
	return p.cfg.TXTPrefix == "" && strings.HasPrefix(data, first) && strings.HasSuffix(data, "."+rest)
}

// reviewClaims looks for the owner's registry rows whose data is gone and
// returns their names, which the read must leave out. external-dns then plans
// the registry row together with any data it creates there, so removing the
// row cannot leave that data without one, and data that appears by other means
// is not taken for its own.
//
// A row is removed once every read for claimWait showed no data of any type at
// the name and no plan wrote the record it covers. The wait is longer than one apply can
// take, so a writer that is between its registry row and its data has finished.
//
// The caller holds applyMu.
func (p *Provider) reviewClaims(ctx context.Context, snap *Snapshot) map[string]bool {
	t := newClaimTable(snap, p.cfg.TXTOwnerID)
	now := time.Now()
	hidden := map[string]bool{}
	noted := map[string]retainedClaim{}
	due := make([]*endpoint.Endpoint, 0, maxClaimRemovals)
	var counts claimCounts
	for _, name := range slices.Sorted(maps.Keys(t.claims)) {
		row := t.claims[name]
		data, ok := p.claimedRecord(name)
		claim, known := p.claims[row.UUID]
		known = known && claim.value == row.TXTData && claim.data == data
		if ok && !known && t.data[data.name][data.rr] {
			continue
		}
		single := len(snap.rowsFor(rowKey{name: name, rr: recordTypeTXT})) == 1 && !t.data[name][recordTypeTXT]
		if !ok || !single || !p.settled(t, name, data) {
			slog.Debug("registry row does not settle which data it covers", "name", name, "uuid", row.UUID)
			counts.unmatched++
			if ok && known {
				// Noted while it was settled: reporting it now would claim data
				// that came later. Only the removal has to wait.
				claim.since = now
				hidden[name], noted[row.UUID] = true, claim
			}
			continue
		}
		if !known {
			claim = retainedClaim{value: row.TXTData, data: data, since: now}
			slog.Warn("registry row has no data", "name", name, "data", data.name, "type", data.rr, "uuid", row.UUID)
		}
		hidden[name] = true
		switch {
		case len(t.data[data.name]) > 0 || len(row.Children) > 0:
			claim.since = now
			counts.held++
		case now.Sub(claim.since) < p.claimWait || len(due) == maxClaimRemovals:
			counts.waiting++
		default:
			due = append(due, &endpoint.Endpoint{
				DNSName: name, RecordType: recordTypeTXT,
				Labels: endpoint.Labels{endpoint.OwnedRecordLabelKey: data.name},
			})
		}
		noted[row.UUID] = claim
	}
	p.claims = noted
	counts.waiting += len(due) - p.removeClaims(ctx, snap, due)
	p.reportClaims(counts)
	return hidden
}

// removeClaims deletes the due registry rows through the apply phases, so they
// are verified and published like any other delete, and returns how many the
// firewall removed. The rows come from the snapshot just reviewed: uuid, name
// and value are the ones the review saw. A failure is not the read's: the rows
// stay noted and the next read tries again.
func (p *Provider) removeClaims(ctx context.Context, snap *Snapshot, due []*endpoint.Endpoint) int {
	if len(due) == 0 {
		return 0
	}
	// Detached like an apply: a client that hangs up must not cut it short.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.cfg.RequestTimeout)
	defer cancel()
	if err := p.applyTo(rctx, snap, &plan.Changes{Delete: due}); err != nil {
		slog.Warn("removing retained registry rows failed; the next read tries again", "rows", len(due), "error", err)
		if errors.Is(err, ErrLostWrite) {
			// The snapshot shows acknowledged deletes, so it cannot say which
			// rows are still there. Report all of them until the next read.
			return 0
		}
	}
	removed := 0
	for _, e := range due {
		if len(snap.rowsFor(rowKey{name: e.DNSName, rr: e.RecordType})) == 0 {
			removed++
		}
	}
	metrics.Get().RetainedClaimsRemovedTotal.WithLabelValues(metrics.ProviderName).Add(float64(removed))
	return removed
}

// reportClaims publishes the counts, and logs them when they change rather
// than on every read.
func (p *Provider) reportClaims(counts claimCounts) {
	for state, n := range map[string]int{
		metrics.ClaimStateWaiting:   counts.waiting,
		metrics.ClaimStateHeld:      counts.held,
		metrics.ClaimStateUnmatched: counts.unmatched,
	} {
		metrics.Get().RetainedClaims.WithLabelValues(metrics.ProviderName, state).Set(float64(n))
	}
	if counts != p.claimCounts && counts != (claimCounts{}) {
		slog.Warn("holding back removal of registry rows without data", "waiting", counts.waiting, "held", counts.held, "unmatched", counts.unmatched)
	}
	p.claimCounts = counts
}

// forgetClaims drops the notes on records the plan writes. Their data is on
// its way, and if it does not arrive the wait starts again. The caller holds
// applyMu.
func (p *Provider) forgetClaims(changes *plan.Changes) {
	if len(p.claims) == 0 {
		return
	}
	planned := map[rowKey]bool{}
	for _, e := range slices.Concat(changes.Create, changes.UpdateNew) {
		planned[rowKey{name: normaliseName(e.DNSName), rr: e.RecordType}] = true
	}
	maps.DeleteFunc(p.claims, func(_ string, c retainedClaim) bool { return planned[c.data] })
}
