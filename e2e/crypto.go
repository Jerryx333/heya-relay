// Package e2e is the encrypted session between Heya and pal over the relay
// (docs/protocol.md「第二层」「第三层」): the handshake, the AES-GCM frames and
// an http.RoundTripper that tunnels the Heya API through them.
package e2e

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
)

const (
	MsgClientHello byte = 0x01
	MsgHostHello   byte = 0x02
	MsgCipher      byte = 0x03

	label   = "heya-relay-v1"
	keyInfo = "heya-relay-v1 keys"
	confirm = "heya-relay-v1 ok"
)

var (
	ErrHandshake = errors.New("e2e: handshake failed")
	ErrDecrypt   = errors.New("e2e: frame did not decrypt")
)

// HostID is the routing name of a host key: the first 16 bytes of the
// SHA-256 of its 32-byte public key, base64url without padding.
func HostID(hostPub []byte) string {
	sum := sha256.Sum256(hostPub)
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// Session holds one direction's key and counter each way.
type Session struct {
	send, recv   cipher.AEAD
	sendN, recvN uint64
}

func nonce(n uint64) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[4:], n)
	return b
}

func aead(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return g
}

func derive(dh1, dh2, hostPub, ePub, fPub []byte) (c2h, h2c []byte, err error) {
	th := sha256.New()
	th.Write([]byte(label))
	th.Write(hostPub)
	th.Write(ePub)
	th.Write(fPub)
	okm, err := hkdf.Key(sha256.New, append(append([]byte{}, dh1...), dh2...), th.Sum(nil), keyInfo, 64)
	if err != nil {
		return nil, nil, err
	}
	return okm[:32], okm[32:], nil
}

// Seal encrypts one plaintext frame and returns the 0x03 payload.
func (s *Session) Seal(plain []byte) []byte {
	if s.sendN == ^uint64(0) {
		panic("e2e: send counter exhausted")
	}
	out := s.send.Seal([]byte{MsgCipher}, nonce(s.sendN), plain, nil)
	s.sendN++
	return out
}

// Open decrypts one 0x03 payload.
func (s *Session) Open(payload []byte) ([]byte, error) {
	if len(payload) < 1 || payload[0] != MsgCipher || s.recvN == ^uint64(0) {
		return nil, ErrDecrypt
	}
	plain, err := s.recv.Open(nil, nonce(s.recvN), payload[1:], nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	s.recvN++
	return plain, nil
}

// ClientHandshake is the client's half-open handshake.
type ClientHandshake struct {
	hostPub []byte
	e       *ecdh.PrivateKey
	Hello   []byte // send this first: 0x01 ‖ e_pub
}

// StartClient begins a handshake with the host whose public key is hostPub.
func StartClient(hostPub []byte) (*ClientHandshake, error) {
	if len(hostPub) != 32 {
		return nil, ErrHandshake
	}
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return startClientWith(hostPub, e), nil
}

func startClientWith(hostPub []byte, e *ecdh.PrivateKey) *ClientHandshake {
	return &ClientHandshake{hostPub: hostPub, e: e, Hello: append([]byte{MsgClientHello}, e.PublicKey().Bytes()...)}
}

// Finish checks the host's reply and returns the session.
func (h *ClientHandshake) Finish(reply []byte) (*Session, error) {
	if len(reply) < 1+32+16 || reply[0] != MsgHostHello {
		return nil, ErrHandshake
	}
	fPub := reply[1:33]
	S, err := ecdh.X25519().NewPublicKey(h.hostPub)
	if err != nil {
		return nil, ErrHandshake
	}
	f, err := ecdh.X25519().NewPublicKey(fPub)
	if err != nil {
		return nil, ErrHandshake
	}
	dh1, err := h.e.ECDH(S)
	if err != nil {
		return nil, ErrHandshake
	}
	dh2, err := h.e.ECDH(f)
	if err != nil {
		return nil, ErrHandshake
	}
	c2h, h2c, err := derive(dh1, dh2, h.hostPub, h.e.PublicKey().Bytes(), fPub)
	if err != nil {
		return nil, ErrHandshake
	}
	s := &Session{send: aead(c2h), recv: aead(h2c)}
	got, err := s.recv.Open(nil, nonce(0), reply[33:], nil)
	if err != nil || subtle.ConstantTimeCompare(got, []byte(confirm)) != 1 {
		return nil, ErrHandshake
	}
	s.recvN = 1
	return s, nil
}

// AcceptHost answers a client hello with the host key and returns the reply
// to send and the session. Tests and the probe's fake host use it; pal has its
// own implementation in TypeScript.
func AcceptHost(host *ecdh.PrivateKey, hello []byte) ([]byte, *Session, error) {
	return acceptHost(host, hello, nil)
}

func acceptHost(host *ecdh.PrivateKey, hello []byte, f *ecdh.PrivateKey) ([]byte, *Session, error) {
	if len(hello) != 33 || hello[0] != MsgClientHello {
		return nil, nil, ErrHandshake
	}
	e, err := ecdh.X25519().NewPublicKey(hello[1:])
	if err != nil {
		return nil, nil, ErrHandshake
	}
	if f == nil {
		if f, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
			return nil, nil, err
		}
	}
	dh1, err := host.ECDH(e)
	if err != nil {
		return nil, nil, ErrHandshake
	}
	dh2, err := f.ECDH(e)
	if err != nil {
		return nil, nil, ErrHandshake
	}
	c2h, h2c, err := derive(dh1, dh2, host.PublicKey().Bytes(), hello[1:], f.PublicKey().Bytes())
	if err != nil {
		return nil, nil, ErrHandshake
	}
	s := &Session{send: aead(h2c), recv: aead(c2h), sendN: 1}
	reply := append([]byte{MsgHostHello}, f.PublicKey().Bytes()...)
	reply = s.send.Seal(reply, nonce(0), []byte(confirm), nil)
	return reply, s, nil
}
