package inventory

import (
	_ "embed"
	"fmt"
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
)

// BuiltinRolesVersion is the Kubernetes release the built-in roles come from.
const BuiltinRolesVersion = "v1.37.3"

//go:embed builtin/cluster-roles.yaml
var builtinRoles []byte

// BuiltinClusterRoles returns Kubernetes' built-in ClusterRoles: the
// user-facing ones (cluster-admin, admin, edit, view and the roles they
// aggregate), the system:* roles and the system:controller:* roles.
func BuiltinClusterRoles() ([]rbacv1.ClusterRole, error) {
	tmp := New()
	if err := tmp.AddManifests(builtinRoles); err != nil {
		return nil, fmt.Errorf("built-in roles: %w", err)
	}
	return tmp.ClusterRoles, nil
}

// AddBuiltinRoles adds every built-in ClusterRole whose name is not already
// in the inventory, and returns the names of those that some binding uses.
// Manifests usually bind these roles without defining them, as they come
// with every cluster.
func (inv *Inventory) AddBuiltinRoles() ([]string, error) {
	builtins, err := BuiltinClusterRoles()
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, cr := range inv.ClusterRoles {
		have[cr.Name] = true
	}
	referenced := map[string]bool{}
	for _, b := range inv.ClusterRoleBindings {
		if b.RoleRef.Kind == "ClusterRole" {
			referenced[b.RoleRef.Name] = true
		}
	}
	for _, b := range inv.RoleBindings {
		if b.RoleRef.Kind == "ClusterRole" {
			referenced[b.RoleRef.Name] = true
		}
	}
	var used []string
	for _, cr := range builtins {
		if have[cr.Name] {
			continue
		}
		inv.ClusterRoles = append(inv.ClusterRoles, cr)
		if referenced[cr.Name] {
			used = append(used, cr.Name)
		}
	}
	slices.Sort(used)
	return used, nil
}

// MissingRoles lists the roles that bindings refer to but that the inventory
// does not contain, as "ClusterRole name" or "Role namespace/name". Such
// bindings grant nothing.
func (inv *Inventory) MissingRoles() []string {
	crs := map[string]bool{}
	for _, cr := range inv.ClusterRoles {
		crs[cr.Name] = true
	}
	roles := map[string]bool{}
	for _, r := range inv.Roles {
		roles[r.Namespace+"/"+r.Name] = true
	}
	missing := map[string]bool{}
	for _, b := range inv.ClusterRoleBindings {
		if !crs[b.RoleRef.Name] {
			missing["ClusterRole "+b.RoleRef.Name] = true
		}
	}
	for _, b := range inv.RoleBindings {
		switch b.RoleRef.Kind {
		case "ClusterRole":
			if !crs[b.RoleRef.Name] {
				missing["ClusterRole "+b.RoleRef.Name] = true
			}
		case "Role":
			if !roles[b.Namespace+"/"+b.RoleRef.Name] {
				missing["Role "+b.Namespace+"/"+b.RoleRef.Name] = true
			}
		}
	}
	out := make([]string, 0, len(missing))
	for k := range missing {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
