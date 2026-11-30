// Package cloud is the Heya cloud account layer:
// accounts, devices and sign-in, kept on two nodes that each accept every
// write and merge each other's operations. The relay only reads the device
// list through Directory; pal decides who may use a Mac.
package cloud

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
)

type AccountID string // "u_" + 22 base64url = HMAC(clusterKey, first identity hash)[:16]
type DeviceID string  // "d_" + 22 base64url = SHA-256("heya-device-v1" ‖ account ‖ key)[:16]
type NodeID string    // "cn" | "intl"

type DeviceKind string

const (
	KindHost   DeviceKind = "host"   // pal
	KindClient DeviceKind = "client" // Heya Mac, Heya iOS
)

// HLC is a hybrid logical clock stamp; it only orders the rare conflicts
// (two names for one device, one identity linked to two accounts).
type HLC struct {
	Wall int64  `json:"w"`
	N    uint32 `json:"n"`
	Node NodeID `json:"o"`
}

func (a HLC) Less(b HLC) bool {
	if a.Wall != b.Wall {
		return a.Wall < b.Wall
	}
	if a.N != b.N {
		return a.N < b.N
	}
	return a.Node < b.Node
}

func (a HLC) IsZero() bool { return a == HLC{} }

type Account struct {
	ID      AccountID
	Region  string
	Created HLC
}

type Identity struct {
	Hash    string
	Account AccountID
	Display string // masked: a***@qq.com, 138****1234, github: ann
	Linked  HLC
}

type Device struct {
	ID       DeviceID
	Account  AccountID
	Kind     DeviceKind
	Platform string // clients: "ios" | "mac" | "android" | "windows" | "" (not said)
	Name     string
	NameAt   HLC
	Key      []byte // P-256 x963, 65 bytes
	HostKey  []byte // hosts only: X25519 public key, 32 bytes
	Added    HLC
	Revoked  *HLC // once set never cleared
}

// Op is the only way state changes: state = fold(apply, all ops), whatever
// order they arrive in. (Node, Epoch, Seq) is never reused.
type Op struct {
	Node  NodeID          `json:"node"`
	Epoch uint32          `json:"epoch"`
	Seq   uint64          `json:"seq"`
	At    HLC             `json:"at"`
	Kind  string          `json:"kind"`
	Body  json.RawMessage `json:"body"`
}

const (
	opAccountCreate = "account.create"
	opIdentityLink  = "identity.link"
	opDeviceAdd     = "device.add"
	opDeviceRevoke  = "device.revoke"
	opDeviceRename  = "device.rename"
)

type accountCreateBody struct {
	Account AccountID `json:"account"`
	Region  string    `json:"region"`
}

type identityLinkBody struct {
	Hash    string    `json:"hash"`
	Account AccountID `json:"account"`
	Display string    `json:"display"`
}

type deviceAddBody struct {
	ID      DeviceID   `json:"id"`
	Account AccountID  `json:"account"`
	Kind    DeviceKind `json:"kind"`
	// An older node ignores the platform field and shows the device without it.
	Platform string `json:"platform,omitempty"`
	Name     string `json:"name"`
	Key      []byte `json:"key"`
	HostKey  []byte `json:"hostKey,omitempty"`
}

type deviceIDBody struct {
	ID   DeviceID `json:"id"`
	Name string   `json:"name,omitempty"`
}

var b64 = base64.RawURLEncoding

// IdentityHash names a sign-in identity without keeping it: kind is email,
// phone, github or google, subject already normalised.
func IdentityHash(clusterKey []byte, kind, subject string) string {
	m := hmac.New(sha256.New, clusterKey)
	m.Write([]byte("heya-identity-v1\n" + kind + ":" + subject))
	return hex.EncodeToString(m.Sum(nil))
}

// AccountIDFor: both nodes derive the same account for the same first
// identity, so signing up on each side of a partition merges into one.
func AccountIDFor(clusterKey []byte, identityHash string) AccountID {
	m := hmac.New(sha256.New, clusterKey)
	m.Write([]byte("heya-account-v1\n" + identityHash))
	return AccountID("u_" + b64.EncodeToString(m.Sum(nil)[:16]))
}

// DeviceIDFor: one key is one device per account, on both nodes; a revoked
// key maps to the revoked device forever.
func DeviceIDFor(account AccountID, key []byte) DeviceID {
	h := sha256.New()
	h.Write([]byte("heya-device-v1"))
	h.Write([]byte{0})
	h.Write([]byte(account))
	h.Write([]byte{0})
	h.Write(key)
	return DeviceID("d_" + b64.EncodeToString(h.Sum(nil)[:16]))
}
