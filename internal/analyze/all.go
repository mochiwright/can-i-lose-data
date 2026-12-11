package analyze

import (
	"runtime"
	"slices"
	"sort"
	"sync"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/mochiwright/can-i-lose-data/internal/inventory"
	"github.com/mochiwright/can-i-lose-data/internal/rbac"
)

// ServiceAccounts returns every ServiceAccount in inv: the ones defined, and
// the ones named as subjects of a binding (manifests often bind an account
// that another file or a chart creates). Each appears once, sorted by
// namespace and name.
func ServiceAccounts(inv *inventory.Inventory) []rbac.ServiceAccountRef {
	seen := map[rbac.ServiceAccountRef]bool{}
	add := func(ns, name string) {
		if ns != "" && name != "" {
			seen[rbac.ServiceAccountRef{Namespace: ns, Name: name}] = true
		}
	}
	for _, sa := range inv.ServiceAccounts {
		add(sa.Namespace, sa.Name)
	}
	subjects := func(defaultNS string, ss []rbacv1.Subject) {
		for _, s := range ss {
			if s.Kind != rbacv1.ServiceAccountKind {
				continue
			}
			ns := s.Namespace
			if ns == "" {
				// The API server defaults it for RoleBindings only; a
				// ClusterRoleBinding subject without one matches nothing.
				ns = defaultNS
			}
			add(ns, s.Name)
		}
	}
	for _, b := range inv.RoleBindings {
		subjects(b.Namespace, b.Subjects)
	}
	for _, b := range inv.ClusterRoleBindings {
		subjects("", b.Subjects)
	}
	out := make([]rbac.ServiceAccountRef, 0, len(seen))
	for ref := range seen {
		out = append(out, ref)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Count returns how many findings have the verdict.
func (r Result) Count(v Verdict) int {
	n := 0
	for _, f := range r.Findings {
		if f.Verdict == v {
			n++
		}
	}
	return n
}

// RunAll analyses every ServiceAccount in inv. Results are sorted worst
// first: by unrecoverable findings, then recoverable ones, then by name.
func RunAll(inv *inventory.Inventory, opts Options) ([]Result, error) {
	refs := ServiceAccounts(inv)
	results := make([]Result, len(refs))
	errs := make([]error, len(refs))
	// Run only reads the inventory and builds its own evaluator, so the
	// accounts are analysed in parallel.
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), len(refs)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				results[i], errs[i] = Run(inv, rbac.ForServiceAccount(refs[i].Namespace, refs[i].Name), opts)
			}
		}()
	}
	for i := range refs {
		next <- i
	}
	close(next)
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	// The input is sorted by name, so a stable sort keeps ties in that order.
	slices.SortStableFunc(results, func(a, b Result) int {
		if d := b.Count(Unrecoverable) - a.Count(Unrecoverable); d != 0 {
			return d
		}
		return b.Count(Recoverable) - a.Count(Recoverable)
	})
	return results, nil
}
