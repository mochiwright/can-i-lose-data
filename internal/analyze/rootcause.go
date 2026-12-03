package analyze

import (
	"slices"
	"sort"
	"strings"

	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

// rootCauses groups the paths of findings by the subject's own
// bindings that they start from, and numbers each path's group.
//
// The first step of every path is an action of the subject itself, and
// every step names the grants that allow it, so the subject's bindings
// named in the first step are the ones the path depends on. A binding the
// subject would create first is written with the real grant that allows
// creating it inside its name, and a role it would widen keeps the name
// of the binding to it, so both lead back to an existing binding.
func rootCauses(findings []Finding, own []rbac.Grant) []RootCause {
	type group struct {
		RootCause
		key string
		// example is ranked by: destroys first, then fewest steps; ties keep
		// the first found, and findings are already sorted worst first.
		exampleRank [2]int
	}
	groups := map[string]*group{}
	keys := make([][]string, len(findings))
	// Safe findings have no paths, so only unsafe ones are counted below.
	for i, f := range findings {
		keys[i] = make([]string, len(f.Vectors))
		counted := map[string]bool{}
		for j, v := range f.Vectors {
			var grants []rbac.Grant
			var names []string
			for _, g := range own {
				if len(v.Steps) > 0 && mentionsGrant(v.Steps[0], g.String()) {
					grants = append(grants, g)
					names = append(names, g.String())
				}
			}
			if len(grants) == 0 {
				continue
			}
			key := strings.Join(names, "\n")
			keys[i][j] = key
			g := groups[key]
			if g == nil {
				g = &group{RootCause: RootCause{Grants: grants}, key: key}
				groups[key] = g
			}
			if !counted[key] {
				counted[key] = true
				if f.Verdict == Unrecoverable {
					g.Unrecoverable++
				} else {
					g.Recoverable++
				}
			}
			rank := [2]int{0, len(v.Steps)}
			if !v.Destroys {
				rank[0] = 1
			}
			if g.ExampleOf == "" || rank[0] < g.exampleRank[0] || (rank[0] == g.exampleRank[0] && rank[1] < g.exampleRank[1]) {
				g.Example, g.ExampleOf, g.exampleRank = v, f.ObjectName(), rank
			}
		}
	}

	sorted := make([]*group, 0, len(groups))
	for _, g := range groups {
		sorted = append(sorted, g)
	}
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.Unrecoverable != b.Unrecoverable {
			return a.Unrecoverable > b.Unrecoverable
		}
		if a.Recoverable != b.Recoverable {
			return a.Recoverable > b.Recoverable
		}
		return a.key < b.key
	})
	number := map[string]int{}
	out := make([]RootCause, len(sorted))
	for i, g := range sorted {
		number[g.key] = i + 1
		out[i] = g.RootCause
		out[i].Example.Steps = slices.Clone(g.Example.Steps)
	}
	for i := range findings {
		for j, key := range keys[i] {
			findings[i].Vectors[j].RootCause = number[key]
		}
	}
	for i := range out {
		out[i].Example.RootCause = i + 1
	}
	return out
}

// mentionsGrant reports whether step names grant g as one of the grants in
// a parenthesised list: "(g)", "(g; other)", "(other; g)", or a widened role
// "(g <widened by ...>)". Neighbouring characters are checked so that a
// binding whose name merely starts or ends like g's does not match.
func mentionsGrant(step, g string) bool {
	for from := 0; ; {
		i := strings.Index(step[from:], g)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(g)
		from = start + 1
		before := strings.HasSuffix(step[:start], "(") || strings.HasSuffix(step[:start], "; ")
		rest := step[end:]
		after := strings.HasPrefix(rest, ")") || strings.HasPrefix(rest, ";") || strings.HasPrefix(rest, " <")
		if before && after {
			return true
		}
	}
}
