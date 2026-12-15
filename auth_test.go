package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/adrg/xdg"
	"github.com/urfave/cli/v3"
)

func TestAuthMetadataRejectsPlaintext(t *testing.T) {
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	xdg.Reload()
	path := filepath.Join(xdg.StateHome, "goat", "auth-session.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	plaintext := []byte(`{"did":"did:plc:test","password":"secret","access_token":"access","session_token":"refresh","pds":"https://example.com"}`)
	if err := os.WriteFile(path, plaintext, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAuthMetadataFile(); err == nil || err == ErrNoAuthSession {
		t.Fatal("plaintext session metadata was accepted")
	}
	if client, err := maybePDSClient(t.Context(), &cli.Command{}); client != nil || err == nil {
		t.Fatal("optional PDS client accepted plaintext session metadata")
	}
	var session AuthSession
	if err := decodeStrictJSON([]byte(`{} {}`), &session); err == nil {
		t.Fatal("trailing JSON was accepted")
	}
}
