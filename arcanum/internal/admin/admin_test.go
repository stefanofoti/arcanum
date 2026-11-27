package admin

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func serve(t *testing.T, path string) {
	t.Helper()
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: Handler(func() Status {
		return Status{Version: "t", Issuer: "https://i", ActiveMasterKey: 2, MasterKeys: []int{1, 2}}
	}, nil)}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
}

func TestSocketModeAndStatus(t *testing.T) {
	p := filepath.Join(t.TempDir(), "run", "admin.sock")
	serve(t, p)
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("mode %v, want a socket with 0600", fi.Mode())
	}
	s, err := Client{Socket: p}.Status(context.Background())
	if err != nil || s.ActiveMasterKey != 2 || len(s.MasterKeys) != 2 {
		t.Fatalf("status %+v, %v", s, err)
	}
}

func TestListenReplacesStaleSocketOnly(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close() // leaves a stale socket file
	l2, err := Listen(p)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	l2.Close()

	f := filepath.Join(dir, "regular")
	os.WriteFile(f, []byte("x"), 0o600)
	if _, err := Listen(f); err == nil {
		t.Fatal("a regular file was replaced")
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("regular file removed")
	}
}

func TestClientNoService(t *testing.T) {
	_, err := Client{Socket: filepath.Join(t.TempDir(), "none.sock")}.Status(context.Background())
	if err == nil {
		t.Fatal("want an error")
	}
}
