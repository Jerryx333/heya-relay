package e2e

import (
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "rewrite docs/testvectors.json")

type vectors struct {
	Note          string `json:"note"`
	HostPrivate   string `json:"hostPrivate"`
	HostPublic    string `json:"hostPublic"`
	HostID        string `json:"hostId"`
	ClientPrivate string `json:"clientEphemeralPrivate"`
	HostEphPriv   string `json:"hostEphemeralPrivate"`
	ClientHello   string `json:"clientHello"`
	HostHello     string `json:"hostHello"`
	C2HPlain      string `json:"c2hPlain"`
	C2HCipher     string `json:"c2hCipher"`
	H2CPlain      string `json:"h2cPlain"`
	H2CCipher     string `json:"h2cCipher"`
}

func key(seed byte) *ecdh.PrivateKey {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	k, _ := ecdh.X25519().NewPrivateKey(b)
	return k
}

func TestVectors(t *testing.T) {
	host, e, f := key(0x10), key(0x40), key(0x70)
	hs := startClientWith(host.PublicKey().Bytes(), e)
	reply, hostS, err := acceptHost(host, hs.Hello, f)
	if err != nil {
		t.Fatal(err)
	}
	clientS, err := hs.Finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	c2hPlain := Frame(FrameReqHead, 1, []byte(`{"method":"GET","path":"/api/me","headers":[]}`))
	h2cPlain := Frame(FrameResHead, 1, []byte(`{"status":200,"headers":[["Content-Type","application/json"]]}`))
	c2h := clientS.Seal(c2hPlain)
	h2c := hostS.Seal(h2cPlain)
	if got, err := hostS.Open(c2h); err != nil || string(got) != string(c2hPlain) {
		t.Fatal("c2h roundtrip")
	}
	if got, err := clientS.Open(h2c); err != nil || string(got) != string(h2cPlain) {
		t.Fatal("h2c roundtrip")
	}
	v := vectors{
		Note:        "All hex. Private keys are raw 32-byte X25519 scalars. c2hCipher is the first client frame (counter 0); h2cCipher is the first host frame after the confirmation (counter 1).",
		HostPrivate: hex.EncodeToString(host.Bytes()), HostPublic: hex.EncodeToString(host.PublicKey().Bytes()),
		HostID: HostID(host.PublicKey().Bytes()), ClientPrivate: hex.EncodeToString(e.Bytes()), HostEphPriv: hex.EncodeToString(f.Bytes()),
		ClientHello: hex.EncodeToString(hs.Hello), HostHello: hex.EncodeToString(reply),
		C2HPlain: hex.EncodeToString(c2hPlain), C2HCipher: hex.EncodeToString(c2h),
		H2CPlain: hex.EncodeToString(h2cPlain), H2CCipher: hex.EncodeToString(h2c),
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	b = append(b, '\n')
	if *update {
		os.WriteFile("../docs/testvectors.json", b, 0o644)
	}
	want, _ := os.ReadFile("../docs/testvectors.json")
	if string(want) != string(b) {
		t.Fatal("docs/testvectors.json is stale; run go test ./e2e -update")
	}
}
