package relay_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"heya-relay/cloud"
)

// pal's own /v3/peer client (pal src/computers/peer.ts) against this relay: set PAL_REPO to a
// pal checkout to run it; skipped otherwise. The host side is the Go test host, as above.
func TestV3PeerFromPal(t *testing.T) {
	repo := os.Getenv("PAL_REPO")
	if repo == "" {
		t.Skip("PAL_REPO not set")
	}
	f := setupV2(t)
	hkA, _ := ecdh.X25519().GenerateKey(rand.Reader)
	hkB, _ := ecdh.X25519().GenerateKey(rand.Reader)
	macA := f.add(t, f.acc, cloud.KindHost, "mac-a", hkA.PublicKey().Bytes())
	macB := f.add(t, f.acc, cloud.KindHost, "mac-b", hkB.PublicKey().Bytes())
	v2Host(t, f, macB, hkB, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-Pal-Computer") != string(macA.id) || r.Header.Get("X-Pal-Signature") == "" {
			http.Error(w, "unsigned", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"path": r.URL.Path, "method": r.Method, "bytes": len(body)})
	}))
	der, _ := x509.MarshalPKCS8PrivateKey(macA.key)
	cfg, _ := json.Marshal(map[string]string{"url": f.url, "device": string(macA.id), "keyDer": base64.StdEncoding.EncodeToString(der),
		"host": string(macB.id), "hostKey": base64.StdEncoding.EncodeToString(hkB.PublicKey().Bytes())})
	path := filepath.Join(t.TempDir(), "cfg.json")
	os.WriteFile(path, cfg, 0o600)
	cmd := exec.Command("node", filepath.Join(repo, "test", "interop", "peer-dial.ts"), path)
	cmd.Dir = repo
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pal client: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	var got struct {
		Status     int
		StatusBody string
		Inbox      int
		InboxBody  string
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &got); err != nil {
		t.Fatalf("output %s", out)
	}
	if got.Status != 200 || !strings.Contains(got.StatusBody, `"/api/computer/status"`) || !strings.Contains(got.StatusBody, `"GET"`) {
		t.Fatalf("status %+v", got)
	}
	// A 3 MiB envelope (an image riding a report) crosses intact.
	if got.Inbox != 200 || !strings.Contains(got.InboxBody, `"POST"`) || !strings.Contains(got.InboxBody, `"bytes":4194`) {
		t.Fatalf("inbox %+v", got)
	}
}
