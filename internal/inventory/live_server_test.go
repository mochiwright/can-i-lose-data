package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/client-go/rest"

	"github.com/mochiwright/can-i-lose-data/internal/fakeapi"
)

func TestLoadLiveAgainstFakeServer(t *testing.T) {
	srv := fakeapi.New("1.35", map[string][]map[string]any{
		"persistentvolumeclaims": {{"metadata": map[string]any{"name": "data", "namespace": "shop"}, "spec": map[string]any{"volumeName": "pv1"}}},
		"secrets":                {{"metadata": map[string]any{"name": "t", "namespace": "ci", "annotations": map[string]any{"kubernetes.io/service-account.name": "deployer"}}}},
	})
	defer srv.Close()
	kubeconfig := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(kubeconfig, []byte(fakeapi.Kubeconfig(srv)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := RESTConfig(kubeconfig, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UserAgent != "can-i-lose-data" {
		t.Fatalf("user agent %q", cfg.UserAgent)
	}
	inv, notes, err := LoadLive(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !inv.Live || inv.ServerVersion != "1.35" || len(inv.PVCs) != 1 || len(inv.TokenSecrets) != 1 {
		t.Fatalf("got live=%v version=%q pvcs=%d tokens=%d", inv.Live, inv.ServerVersion, len(inv.PVCs), len(inv.TokenSecrets))
	}
	// The fake server has no snapshot or Velero APIs.
	if len(notes) != 1 || !strings.Contains(notes[0], "snapshot.storage.k8s.io/v1 API is not installed") {
		t.Fatalf("notes: %v", notes)
	}
}

func TestLoadLiveClientError(t *testing.T) {
	cfg := &rest.Config{Host: "https://example.invalid", TLSClientConfig: rest.TLSClientConfig{CAFile: filepath.Join(t.TempDir(), "missing-ca.pem")}}
	if _, _, err := LoadLive(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "client:") {
		t.Fatalf("got %v", err)
	}
}
