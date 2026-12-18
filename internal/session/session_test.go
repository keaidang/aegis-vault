package session

import (
	"testing"
	"time"
)

func TestSessionRAMOnlyAndRateLimiter(t *testing.T) {
	st := NewStore(time.Minute)
	s := st.Create("admin", "notes", "127.0.0.1", "ua-1")
	got, mismatch := st.Get(s.ID, "127.0.0.1", "ua-1")
	if got == nil || mismatch || got.User != "admin" {
		t.Fatalf("unexpected session get: %+v mismatch=%v", got, mismatch)
	}
	_, mismatch = st.Get(s.ID, "10.0.0.2", "ua-2")
	if !mismatch {
		t.Fatalf("expected fingerprint mismatch")
	}
	st.SetActiveNote(s.ID, "n1", map[string]any{"title": "secret"})
	if st.GetActiveNote(s.ID, "n1") == nil {
		t.Fatalf("expected active note in RAM")
	}
	st.Clear()
	if st.GetActiveNote(s.ID, "n1") != nil {
		t.Fatalf("expected active note wiped on Clear")
	}

	rl := NewRateLimiter(2, time.Minute, 30*time.Second)
	if rl.Failure("login", "127.0.0.1") != 0 {
		t.Fatalf("first failure should not lock")
	}
	if rl.Failure("login", "127.0.0.1") <= 0 || rl.Check("login", "127.0.0.1") <= 0 {
		t.Fatalf("second failure should lock")
	}
}