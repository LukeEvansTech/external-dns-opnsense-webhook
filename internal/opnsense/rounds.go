package opnsense

import (
	"context"
	"fmt"
	"slices"

	"golang.org/x/sync/errgroup"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

// The last quarter of the original apply window is for removals.
const removalShare = 4

// plansRemoval runs before workers start. Missing targets reuse surplus
// rows first. Repeated rows for a retained target are all kept.
func plansRemoval(snap *Snapshot, sets map[rowKey]*desiredSet) bool {
	for k, set := range sets {
		rows := snap.rowsFor(k)
		if len(rows) <= len(set.targets) {
			continue
		}
		present := make(map[string]bool, len(set.targets))
		surplus := 0
		for _, row := range rows {
			target := row.bareTarget()
			if _, keep := set.targets[target]; keep {
				present[target] = true
			} else {
				surplus++
			}
		}
		if surplus > len(set.targets)-len(present) {
			return true
		}
	}
	return false
}

// applyResources uses the data name on generated registry endpoints to
// recover a missing resource label. A name without a resource gets its own
// group. These hints affect order only, never the phase gates.
func applyResources(changes *plan.Changes) map[rowKey]string {
	owners := make(map[string]string)
	direct := make(map[rowKey]string)
	names := make(map[rowKey]string)
	for _, group := range [][]*endpoint.Endpoint{changes.Create, changes.UpdateNew, changes.Delete} {
		for _, e := range group {
			key := rowKey{name: normaliseName(e.DNSName), rr: e.RecordType}
			name := key.name
			if owned := e.Labels[endpoint.OwnedRecordLabelKey]; isTXT(key.rr) && owned != "" {
				name = normaliseName(owned)
			}
			if prior := names[key]; prior == "" || name < prior {
				names[key] = name
			}
			id := e.Labels[endpoint.ResourceLabelKey]
			if id != "" && (direct[key] == "" || id < direct[key]) {
				direct[key] = id
			}
			if isData(key.rr) && id != "" && (owners[name] == "" || id < owners[name]) {
				owners[name] = id
			}
		}
	}
	for key, name := range names {
		id := direct[key]
		if id == "" {
			id = owners[name]
		}
		if id != "" {
			names[key] = "resource:" + id
		} else {
			names[key] = "name:" + name
		}
	}
	return names
}

// interleave takes the first key of every resource, then its second, and
// so on. The incoming order breaks ties by canonical name and record type.
func interleave(sets []*desiredSet, resources map[rowKey]string) {
	counts := make(map[string]int)
	turns := make([][]*desiredSet, 0, len(sets))
	for _, set := range sets {
		id := resources[set.key]
		turn := counts[id]
		counts[id]++
		if turn == len(turns) {
			turns = append(turns, nil)
		}
		turns[turn] = append(turns[turn], set)
	}
	offset := 0
	for _, turn := range turns {
		offset += copy(sets[offset:], turn)
	}
}

// runRounds drains one mutation per active key before scheduling another.
// Only the worker for a key touches its queue. Wait publishes that progress
// before the next round and the client still serialises every write.
func (p *Provider) runRounds(ctx context.Context, run *applyRun, selected []*desiredSet, resources map[rowKey]string, mode convergeMode) {
	if mode == modeAddSet {
		selected = slices.DeleteFunc(selected, func(set *desiredSet) bool { return len(set.targets) == 0 })
	}
	for len(selected) != 0 {
		interleave(selected, resources)
		var g errgroup.Group
		g.SetLimit(p.cfg.ApplyWorkers)
		for _, set := range selected {
			if err := ctx.Err(); err != nil {
				set.pending = nil
				run.fail(set, fmt.Errorf("%s %s: %w", set.key.rr, set.key.name, err))
				continue
			}
			g.Go(func() error {
				if err := p.converge(ctx, run, set, mode); err != nil {
					set.pending = nil
					run.fail(set, err)
				}
				return nil
			})
		}
		// Workers report errors through run so other keys can finish.
		_ = g.Wait()
		selected = slices.DeleteFunc(selected, func(set *desiredSet) bool { return len(set.pending) == 0 })
	}
}
