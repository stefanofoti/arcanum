package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func testKeyring(t *testing.T, versions ...int) *Keyring {
	t.Helper()
	m := map[int][]byte{}
	for _, v := range versions {
		m[v] = bytes.Repeat([]byte{byte(v)}, 32)
	}
	kr, err := NewKeyring(versions[len(versions)-1], m)
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func TestRoundTrip(t *testing.T) {
	kr := testKeyring(t, 1)
	ref := RowRef{"conn_1", "user", "u1", "google-app1"}
	dk, wrapped, v, err := kr.NewDataKey(ref)
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := dk.Encrypt(ref, FieldRefreshToken, []byte("1//refresh"))
	dk2, err := kr.UnwrapDataKey(ref, v, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := dk2.Decrypt(ref, FieldRefreshToken, ct)
	if err != nil || string(pt) != "1//refresh" {
		t.Fatalf("round trip: %q %v", pt, err)
	}
	if bytes.Contains(ct, []byte("1//refresh")) {
		t.Fatal("plaintext visible in ciphertext")
	}
}

// T16 (first two cases), unit level: a ciphertext moved to another column,
// row, owner or OAuth client does not decrypt; nor does a data key
// moved to another row.
func TestBindingToColumnAndRow(t *testing.T) {
	kr := testKeyring(t, 1)
	ref := RowRef{"conn_1", "user", "u1", "google-app1"}
	dk, wrapped, v, _ := kr.NewDataKey(ref)
	ct, _ := dk.Encrypt(ref, FieldRefreshToken, []byte("rt"))

	if _, err := dk.Decrypt(ref, FieldAccessToken, ct); !errors.Is(err, ErrDecrypt) {
		t.Fatal("refresh token decrypted as access token")
	}
	for name, other := range map[string]RowRef{
		"row":          {"conn_2", "user", "u1", "google-app1"},
		"owner":        {"conn_1", "user", "u2", "google-app1"},
		"owner type":   {"conn_1", "tenant", "u1", "google-app1"},
		"oauth client": {"conn_1", "user", "u1", "google-app2"},
	} {
		if _, err := dk.Decrypt(other, FieldRefreshToken, ct); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("decrypted with another %s", name)
		}
	}
	if _, err := kr.UnwrapDataKey(RowRef{ID: "conn_2"}, v, wrapped); !errors.Is(err, ErrDecrypt) {
		t.Fatal("data key unwrapped for another row")
	}
}

// Another instance has another master key (decision 42): nothing unwraps there.
func TestWrongMasterKey(t *testing.T) {
	ref := RowRef{"conn_1", "user", "u1", "google-app1"}
	_, wrapped, _, _ := testKeyring(t, 1).NewDataKey(ref)
	other, _ := NewKeyring(1, map[int][]byte{1: bytes.Repeat([]byte{9}, 32)})
	if _, err := other.UnwrapDataKey(ref, 1, wrapped); !errors.Is(err, ErrDecrypt) {
		t.Fatal("unwrapped with another master key")
	}
}

func TestOldVersionStillReadable(t *testing.T) {
	m1 := map[int][]byte{1: bytes.Repeat([]byte{1}, 32)}
	kr1, _ := NewKeyring(1, m1)
	ref := RowRef{ID: "conn_1"}
	_, wrapped, v, _ := kr1.NewDataKey(ref)

	m12 := map[int][]byte{1: bytes.Repeat([]byte{1}, 32), 2: bytes.Repeat([]byte{2}, 32)}
	kr2, _ := NewKeyring(2, m12)
	if _, err := kr2.UnwrapDataKey(ref, v, wrapped); err != nil {
		t.Fatal("retired version must still unwrap")
	}
	_, _, nv, _ := kr2.NewDataKey(ref)
	if nv != 2 {
		t.Fatal("new data keys must use the active version")
	}
}

// Rotation: a re-wrapped data key opens the same ciphertext, is bound to its
// row as before, and no longer needs the old master key.
func TestRewrapDataKey(t *testing.T) {
	ref := RowRef{"conn_1", "user", "u1", "google-app1"}
	kr1 := testKeyring(t, 1)
	dk, wrapped, v, _ := kr1.NewDataKey(ref)
	ct, _ := dk.Encrypt(ref, FieldRefreshToken, []byte("rt"))

	kr12, _ := NewKeyring(2, map[int][]byte{1: bytes.Repeat([]byte{1}, 32), 2: bytes.Repeat([]byte{2}, 32)})
	nw, nv, err := kr12.RewrapDataKey(ref, v, wrapped)
	if err != nil || nv != 2 || bytes.Equal(nw, wrapped) {
		t.Fatalf("rewrap: version %d, %v", nv, err)
	}
	kr2, _ := NewKeyring(2, map[int][]byte{2: bytes.Repeat([]byte{2}, 32)})
	dk2, err := kr2.UnwrapDataKey(ref, 2, nw)
	if err != nil {
		t.Fatal("version 2 alone cannot unwrap:", err)
	}
	if pt, err := dk2.Decrypt(ref, FieldRefreshToken, ct); err != nil || string(pt) != "rt" {
		t.Fatalf("the ciphertext no longer opens: %v", err)
	}
	if _, _, err := kr12.RewrapDataKey(RowRef{ID: "conn_2"}, v, wrapped); err == nil {
		t.Fatal("re-wrapped for the wrong row")
	}
	if same, sv, err := kr12.RewrapDataKey(ref, 2, nw); err != nil || sv != 2 || !bytes.Equal(same, nw) {
		t.Fatal("a key on the active version must stay as it is")
	}
	if _, _, err := kr2.RewrapDataKey(ref, 1, wrapped); err == nil {
		t.Fatal("re-wrapped from a version that is not loaded")
	}
}
