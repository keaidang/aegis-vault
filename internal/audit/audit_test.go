package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditChainDetectsContentTamperAndTruncation(t *testing.T) {
	dir := t.TempDir()
	al := NewLogger(dir)

	al.Log(EventAuthLoginSuccess, "admin", "127.0.0.1", map[string]any{"mode": "vault"}, true)
	al.Log(EventFileUploaded, "admin", "127.0.0.1", map[string]any{"size": 123}, true)

	if !al.VerifyChain() {
		t.Fatalf("expected valid audit chain")
	}

	// Tamper event body while keeping _hash and _chain_hash untouched
	logPath := filepath.Join(dir, "audit.log")
	raw, _ := os.ReadFile(logPath)
	tampered := strings.Replace(string(raw), `"admin"`, `"evil"`, 1)
	_ = os.WriteFile(logPath, []byte(tampered), 0o600)
	if al.VerifyChain() {
		t.Fatalf("expected VerifyChain to fail on tampered body")
	}

	// Restore and test tail truncation detection
	_ = os.WriteFile(logPath, raw, 0o600)
	if !al.VerifyChain() {
		t.Fatalf("expected restored chain valid")
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	_ = os.WriteFile(logPath, []byte(lines[0]+"\n"), 0o600)
	if al.VerifyChain() {
		t.Fatalf("expected VerifyChain to fail on tail truncation")
	}
}