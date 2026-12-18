package crypto

import (
	"bytes"
	"os"
	"testing"
	"time"
)

func TestPQHybridFlowAndSecurityFixes(t *testing.T) {
	dir := t.TempDir()
	cm := NewManager(dir, dir, 72*time.Hour, 10000)

	if err := cm.InitAdmin("StrongPass-123!", "Checkin-123!", 48*time.Hour); err != nil {
		t.Fatalf("InitAdmin failed: %v", err)
	}
	if !cm.AdminInitialized() || cm.RequiresReinit() {
		t.Fatalf("expected initialized admin with current PQ key format")
	}

	user, err := cm.AuthenticateUser(AdminUser, "StrongPass-123!")
	if err != nil || user != AdminUser {
		t.Fatalf("AuthenticateUser failed: %v %v", user, err)
	}
	if _, err := cm.AuthenticateUser(AdminUser, "WrongPass-123!"); err == nil {
		t.Fatalf("expected auth failure on wrong password")
	}
	if !cm.VerifyCheckin("Checkin-123!") || cm.VerifyCheckin("wrong") {
		t.Fatalf("VerifyCheckin mismatch")
	}

	// Custom self-destruct timeout
	st, err := cm.SetCheckinTimeout(2 * time.Hour)
	if err != nil || st.TimeoutSeconds != 7200 {
		t.Fatalf("SetCheckinTimeout failed: %+v %v", st, err)
	}

	// Hybrid X25519 + ML-KEM-1024 + AES-256-GCM file encryption
	secret := []byte("top secret post-quantum payload")
	entry, err := cm.EncryptFile(secret, "secret.txt", AdminUser)
	if err != nil {
		t.Fatalf("EncryptFile failed: %v", err)
	}
	priv, err := cm.LoadPrivateKey(AdminUser, "StrongPass-123!")
	if err != nil {
		t.Fatalf("LoadPrivateKey failed: %v", err)
	}
	defer priv.Zeroize()

	name, plain, err := cm.DecryptFile(entry.FileID[:8], AdminUser, priv)
	if err != nil || name != "secret.txt" || !bytes.Equal(plain, secret) {
		t.Fatalf("DecryptFile failed: name=%s err=%v", name, err)
	}

	// Security fix: deleting status.hmac must fail closed as tampered
	if err := os.Remove(cm.StatusHMACFile()); err != nil {
		t.Fatalf("remove status.hmac: %v", err)
	}
	tampered := cm.GetStatus()
	if !tampered.Tampered || !tampered.Destroyed {
		t.Fatalf("expected tampered+destroyed when status.hmac missing, got %+v", tampered)
	}

	// Duress code triggers DestroyAll
	if err := cm.InitAdmin("StrongPass-123!", "Checkin-123!", 0); err != nil {
		t.Fatalf("re-init: %v", err)
	}
	if err := cm.SetDuressCode("Duress-999!"); err != nil {
		t.Fatalf("SetDuressCode: %v", err)
	}
	_, err = cm.AuthenticateUser(AdminUser, "Duress-999!")
	if err != ErrDuressTriggered {
		t.Fatalf("expected ErrDuressTriggered, got %v", err)
	}
	if !cm.GetStatus().Destroyed || cm.AdminInitialized() {
		t.Fatalf("expected destroyed state after duress")
	}
}