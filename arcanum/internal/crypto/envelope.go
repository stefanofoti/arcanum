// Package crypto implements the envelope encryption of design section 4.7 (R6).
//
//   - Master key, version n: 32 bytes from a Docker secret, one per instance
//     (decision 42).
//   - Data key: 32 random bytes per row, wrapped by the active master key.
//   - Fields: AES-256-GCM with the data key, associated data naming the
//     column and the row, so a ciphertext moved anywhere else does not decrypt.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// FormatVersion is the first byte of every stored ciphertext and part of
// every associated data.
const FormatVersion byte = 1

// ErrDecrypt is returned for any authentication failure. It carries no detail
// on purpose.
var ErrDecrypt = errors.New("crypto: decryption failed")

// Keyring holds every loaded master-key version.
type Keyring struct {
	active int
	master map[int][]byte // version -> key
}

// LoadKeyring reads each master-key file (64 hex characters).
func LoadKeyring(active int, files map[int]string) (*Keyring, error) {
	master := map[int][]byte{}
	for v, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("master key version %d: %w", v, err)
		}
		k, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		clear(raw)
		if err != nil || len(k) != 32 {
			return nil, fmt.Errorf("master key version %d: want 64 hex characters", v)
		}
		master[v] = k
	}
	return NewKeyring(active, master)
}

// NewKeyring keeps a copy of master keys held in memory. The slices passed
// in are overwritten before it returns.
func NewKeyring(active int, master map[int][]byte) (*Keyring, error) {
	if _, ok := master[active]; !ok {
		return nil, fmt.Errorf("active master key version %d is not loaded", active)
	}
	kr := &Keyring{active: active, master: map[int][]byte{}}
	for v, mk := range master {
		if len(mk) != 32 {
			return nil, fmt.Errorf("master key version %d: want 32 bytes", v)
		}
		kr.master[v] = append([]byte(nil), mk...)
		clear(mk)
	}
	return kr, nil
}

// ActiveVersion is the master-key version used for new data keys.
func (k *Keyring) ActiveVersion() int { return k.active }

// HasVersion reports whether a master-key version is loaded (readyz, section 4.5).
func (k *Keyring) HasVersion(v int) bool { _, ok := k.master[v]; return ok }

// RowRef names the row an encrypted value belongs to. For connections the ID
// is the connection id; for oauth_states it is the state id.
type RowRef struct {
	ID          string
	OwnerType   string
	OwnerID     string
	OAuthClient string
}

// Field names used in associated data.
const (
	FieldRefreshToken = "refresh_token"
	FieldAccessToken  = "access_token"
	FieldProviderCode = "provider_code"
)

// DataKey is an unwrapped per-row data key.
type DataKey struct{ k []byte }

// Wipe overwrites the key bytes.
func (d *DataKey) Wipe() { clear(d.k) }

// NewDataKey generates a data key and wraps it with the active master key.
// It returns the key, its wrapped form and the master-key version used.
func (k *Keyring) NewDataKey(ref RowRef) (*DataKey, []byte, int, error) {
	dk := make([]byte, 32)
	if _, err := rand.Read(dk); err != nil {
		return nil, nil, 0, err
	}
	wrapped, err := seal(k.master[k.active], dk, wrapAD(ref))
	if err != nil {
		return nil, nil, 0, err
	}
	return &DataKey{dk}, wrapped, k.active, nil
}

// UnwrapDataKey unwraps a data key stored in the row.
func (k *Keyring) UnwrapDataKey(ref RowRef, version int, wrapped []byte) (*DataKey, error) {
	mk, ok := k.master[version]
	if !ok {
		return nil, ErrDecrypt
	}
	dk, err := open(mk, wrapped, wrapAD(ref))
	if err != nil {
		return nil, err
	}
	return &DataKey{dk}, nil
}

// RewrapDataKey moves a wrapped data key to the active master key (section
// 4.7, rotation). The data key itself does not change, so nothing that it
// encrypted has to be written again. A key already on the active version is
// returned as it is.
func (k *Keyring) RewrapDataKey(ref RowRef, version int, wrapped []byte) ([]byte, int, error) {
	if version == k.active {
		return wrapped, version, nil
	}
	dk, err := k.UnwrapDataKey(ref, version, wrapped)
	if err != nil {
		return nil, 0, err
	}
	defer dk.Wipe()
	out, err := seal(k.master[k.active], dk.k, wrapAD(ref))
	if err != nil {
		return nil, 0, err
	}
	return out, k.active, nil
}

// Encrypt encrypts a field of the row with the data key.
func (d *DataKey) Encrypt(ref RowRef, field string, plaintext []byte) ([]byte, error) {
	return seal(d.k, plaintext, fieldAD(ref, field))
}

// Decrypt decrypts a field of the row with the data key.
func (d *DataKey) Decrypt(ref RowRef, field string, ciphertext []byte) ([]byte, error) {
	return open(d.k, ciphertext, fieldAD(ref, field))
}

// wrapAD: format version | id | "data_key".
func wrapAD(ref RowRef) []byte {
	return encodeAD(ref.ID, "data_key")
}

// fieldAD: format version | id | owner type | owner id | OAuth client | field.
func fieldAD(ref RowRef, field string) []byte {
	return encodeAD(ref.ID, ref.OwnerType, ref.OwnerID, ref.OAuthClient, field)
}

// encodeAD is the canonical, length-prefixed encoding.
func encodeAD(parts ...string) []byte {
	out := []byte{FormatVersion}
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// Stored format: format version (1 byte) | nonce (12 bytes) | ciphertext with tag.
func seal(key, plaintext, ad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+gcm.NonceSize(), 1+gcm.NonceSize()+len(plaintext)+gcm.Overhead())
	out[0] = FormatVersion
	if _, err := rand.Read(out[1:]); err != nil {
		return nil, err
	}
	return gcm.Seal(out, out[1:1+gcm.NonceSize()], plaintext, ad), nil
}

func open(key, stored, ad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	n := gcm.NonceSize()
	if len(stored) < 1+n+gcm.Overhead() || stored[0] != FormatVersion {
		return nil, ErrDecrypt
	}
	pt, err := gcm.Open(nil, stored[1:1+n], stored[1+n:], ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}
