// Package fakeapi is a minimal Kubernetes API server for tests. It answers
// the version call and cluster-wide list calls with the objects it is given,
// and 404 for every API it does not know, as a cluster without that API
// would.
package fakeapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
)

// kinds maps the resources the tool lists to their list kinds.
var kinds = map[string]string{
	"namespaces": "NamespaceList", "persistentvolumeclaims": "PersistentVolumeClaimList",
	"persistentvolumes": "PersistentVolumeList", "pods": "PodList", "serviceaccounts": "ServiceAccountList",
	"replicationcontrollers": "ReplicationControllerList", "statefulsets": "StatefulSetList",
	"deployments": "DeploymentList", "replicasets": "ReplicaSetList", "daemonsets": "DaemonSetList",
	"jobs": "JobList", "cronjobs": "CronJobList", "mutatingwebhookconfigurations": "MutatingWebhookConfigurationList",
	"roles": "RoleList", "clusterroles": "ClusterRoleList", "rolebindings": "RoleBindingList",
	"clusterrolebindings": "ClusterRoleBindingList",
}

// New starts a server. objects maps a resource ("pods") to the objects its
// list returns. Resources the tool does not list as typed objects (snapshots,
// Velero) answer 404, as a cluster without those APIs would. The caller must
// Close the server.
func New(version string, objects map[string][]map[string]any) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/version" {
			major, minor, _ := strings.Cut(version, ".")
			write(w, map[string]any{"major": major, "minor": minor, "gitVersion": "v" + version})
			return
		}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		resource := parts[len(parts)-1]
		apiVersion := "v1"
		if parts[0] == "apis" && len(parts) >= 4 {
			apiVersion = parts[1] + "/" + parts[2]
		}
		items := objects[resource]
		if items == nil {
			items = []map[string]any{}
		}
		if strings.Contains(r.Header.Get("Accept"), "as=PartialObjectMetadataList") {
			write(w, map[string]any{"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadataList", "metadata": map[string]any{}, "items": items})
			return
		}
		kind, known := kinds[resource]
		if !known {
			w.WriteHeader(http.StatusNotFound)
			write(w, map[string]any{"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404})
			return
		}
		write(w, map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{}, "items": items})
	}))
}

func write(w http.ResponseWriter, v any) {
	_ = json.NewEncoder(w).Encode(v)
}

// Kubeconfig returns a kubeconfig that points at the server.
func Kubeconfig(server *httptest.Server) string {
	return `apiVersion: v1
kind: Config
clusters: [{name: fake, cluster: {server: "` + server.URL + `"}}]
users: [{name: fake, user: {token: fake}}]
contexts: [{name: fake, context: {cluster: fake, user: fake}}]
current-context: fake
`
}
