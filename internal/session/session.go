package session

import (
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"sync"
	"time"
)

type ActiveNote struct {
	NoteID string
	Data   map[string]any
}

type Session struct {
	ID                string
	User              string
	Mode              string // "vault" or "notes"
	CSRFToken         string
	CreatedAt         time.Time
	ExpiresAt         time.Time
	ClientIP          string
	ClientFingerprint string
	ActiveNote        *ActiveNote
	Decoy             bool
	DecoyTimeout      int64
	DecoyBundle       string
}

// Store keeps all sessions and unlocked note plaintext strictly in RAM.
// Plaintext notes NEVER touch disk and are wiped immediately on logout or destruction.
type Store struct {
	mu       sync.RWMutex
	ttl      time.Duration
	sessions map[string]*Session
}

func NewStore(ttl time.Duration) *Store {
	if ttl < time.Minute {
		ttl = 12 * time.Hour
	}
	return &Store{
		ttl:      ttl,
		sessions: make(map[string]*Session),
	}
}

func randomToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func fingerprint(clientIP, userAgent string) string {
	if clientIP == "" && userAgent == "" {
		return ""
	}
	sum := sha3.Sum256([]byte(clientIP + ":" + userAgent))
	return hex.EncodeToString(sum[:])
}

func (s *Store) Create(user, mode, clientIP, userAgent string) *Session {
	now := time.Now()
	sess := &Session{
		ID:                randomToken(32),
		User:              user,
		Mode:              mode,
		CSRFToken:         randomToken(24),
		CreatedAt:         now,
		ExpiresAt:         now.Add(s.ttl),
		ClientIP:          clientIP,
		ClientFingerprint: fingerprint(clientIP, userAgent),
	}
	s.mu.Lock()
	s.sessions[sess.ID] = sess
	s.mu.Unlock()
	return sess
}

func (s *Store) CreateDecoy(user, mode, clientIP, userAgent string, timeoutSecs int64, decoyBundle string) *Session {
	if timeoutSecs < 0 {
		timeoutSecs = 0
	}
	now := time.Now()
	sess := &Session{
		ID:                randomToken(32),
		User:              user,
		Mode:              mode,
		CSRFToken:         randomToken(24),
		CreatedAt:         now,
		ExpiresAt:         now.Add(s.ttl),
		ClientIP:          clientIP,
		ClientFingerprint: fingerprint(clientIP, userAgent),
		Decoy:             true,
		DecoyTimeout:      timeoutSecs,
		DecoyBundle:       decoyBundle,
	}
	s.mu.Lock()
	s.sessions[sess.ID] = sess
	s.mu.Unlock()
	return sess
}

func (s *Store) Get(sessionID, clientIP, userAgent string) (sess *Session, fpMismatch bool) {
	if sessionID == "" {
		return nil, false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	found, ok := s.sessions[sessionID]
	if !ok {
		return nil, false
	}
	if !found.ExpiresAt.After(now) {
		delete(s.sessions, sessionID)
		return nil, false
	}
	curFP := fingerprint(clientIP, userAgent)
	if found.ClientFingerprint != "" && curFP != "" && found.ClientFingerprint != curFP {
		return found, true
	}
	found.ExpiresAt = now.Add(s.ttl)
	cp := *found
	return &cp, false
}

func (s *Store) SetMode(sessionID, mode string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return false
	}
	sess.Mode = mode
	if mode != "notes" {
		sess.ActiveNote = nil
	}
	return true
}

func (s *Store) SetActiveNote(sessionID, noteID string, note map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[sessionID]; ok {
		sess.ActiveNote = &ActiveNote{NoteID: noteID, Data: note}
	}
}

func (s *Store) GetActiveNote(sessionID, noteID string) *ActiveNote {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[sessionID]
	if !ok || sess.ActiveNote == nil {
		return nil
	}
	if noteID != "" && sess.ActiveNote.NoteID != noteID {
		return nil
	}
	return sess.ActiveNote
}

func (s *Store) ClearActiveNote(sessionID, noteID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[sessionID]; ok && sess.ActiveNote != nil {
		if noteID == "" || sess.ActiveNote.NoteID == noteID {
			sess.ActiveNote = nil
		}
	}
}

func (s *Store) Destroy(sessionID string) {
	if sessionID == "" {
		return
	}
	s.mu.Lock()
	if sess, ok := s.sessions[sessionID]; ok {
		sess.ActiveNote = nil
		delete(s.sessions, sessionID)
	}
	s.mu.Unlock()
}

func (s *Store) InvalidateUser(username string) {
	s.mu.Lock()
	for id, sess := range s.sessions {
		if sess.User == username {
			sess.ActiveNote = nil
			delete(s.sessions, id)
		}
	}
	s.mu.Unlock()
}

func (s *Store) Cleanup() {
	now := time.Now()
	s.mu.Lock()
	for id, sess := range s.sessions {
		if !sess.ExpiresAt.After(now) {
			sess.ActiveNote = nil
			delete(s.sessions, id)
		}
	}
	s.mu.Unlock()
}

func (s *Store) Clear() {
	s.mu.Lock()
	for id, sess := range s.sessions {
		sess.ActiveNote = nil
		delete(s.sessions, id)
	}
	s.sessions = make(map[string]*Session)
	s.mu.Unlock()
}

type rateEntry struct {
	Count       int
	WindowStart time.Time
	LockedUntil time.Time
}

type RateLimiter struct {
	mu          sync.Mutex
	maxAttempts int
	window      time.Duration
	lockout     time.Duration
	entries     map[string]*rateEntry
}

func NewRateLimiter(maxAttempts int, window, lockout time.Duration) *RateLimiter {
	return &RateLimiter{
		maxAttempts: maxAttempts,
		window:      window,
		lockout:     lockout,
		entries:     make(map[string]*rateEntry),
	}
}

func (r *RateLimiter) Check(scope, key string) int {
	now := time.Now()
	k := scope + "|" + key
	r.mu.Lock()
	defer r.mu.Unlock()

	e, ok := r.entries[k]
	if !ok {
		return 0
	}
	if e.LockedUntil.After(now) {
		return int(e.LockedUntil.Sub(now).Seconds()) + 1
	}
	if now.Sub(e.WindowStart) > r.window {
		delete(r.entries, k)
	}
	return 0
}

func (r *RateLimiter) Failure(scope, key string) int {
	now := time.Now()
	k := scope + "|" + key
	r.mu.Lock()
	defer r.mu.Unlock()

	e, ok := r.entries[k]
	if !ok || now.Sub(e.WindowStart) > r.window {
		e = &rateEntry{WindowStart: now}
		r.entries[k] = e
	}
	e.Count++
	if e.Count >= r.maxAttempts {
		e.LockedUntil = now.Add(r.lockout)
		e.Count = 0
		e.WindowStart = now
		return int(r.lockout.Seconds())
	}
	return 0
}

func (r *RateLimiter) Reset(scope, key string) {
	r.mu.Lock()
	delete(r.entries, scope+"|"+key)
	r.mu.Unlock()
}

type Challenge struct {
	ID        string
	Purpose   string
	User      string
	Nonce     string
	ExpiresAt time.Time
}

type ChallengeStore struct {
	mu       sync.Mutex
	ttl      time.Duration
	maxItems int
	items    map[string]*Challenge
}

func NewChallengeStore(ttl time.Duration) *ChallengeStore {
	if ttl < 10*time.Second {
		ttl = 2 * time.Minute
	}
	return &ChallengeStore{
		ttl:      ttl,
		maxItems: 4096,
		items:    make(map[string]*Challenge),
	}
}

func (c *ChallengeStore) Issue(purpose, user string) *Challenge {
	now := time.Now()
	ch := &Challenge{
		ID:        randomToken(16),
		Purpose:   purpose,
		User:      user,
		Nonce:     randomToken(32),
		ExpiresAt: now.Add(c.ttl),
	}
	c.mu.Lock()
	for id, v := range c.items {
		if !v.ExpiresAt.After(now) {
			delete(c.items, id)
		}
	}
	if len(c.items) >= c.maxItems {
		// Evict oldest entry to enforce strict memory ceiling against DoS
		var oldestID string
		var oldestExp time.Time
		for id, v := range c.items {
			if oldestID == "" || v.ExpiresAt.Before(oldestExp) {
				oldestID = id
				oldestExp = v.ExpiresAt
			}
		}
		if oldestID != "" {
			delete(c.items, oldestID)
		}
	}
	c.items[ch.ID] = ch
	c.mu.Unlock()
	return ch
}

// Consume atomically retrieves and deletes a single-use challenge to prevent replay attacks.
func (c *ChallengeStore) Consume(id, purpose, user string) (*Challenge, bool) {
	if id == "" {
		return nil, false
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	ch, ok := c.items[id]
	if !ok {
		return nil, false
	}
	delete(c.items, id)
	if !ch.ExpiresAt.After(now) || ch.Purpose != purpose || ch.User != user {
		return nil, false
	}
	return ch, true
}

func (s *Store) RefreshDecoyCheckin(sessionID string, timeoutSecs int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[sessionID]; ok && sess.Decoy {
		sess.CreatedAt = time.Now()
		if timeoutSecs > 0 {
			sess.DecoyTimeout = timeoutSecs
		}
	}
}
