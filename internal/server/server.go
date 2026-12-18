package server

import (
	"context"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"aegis-vault/internal/audit"
	"aegis-vault/internal/config"
	"aegis-vault/internal/crypto"
	"aegis-vault/internal/notes"
	"aegis-vault/internal/session"
	"aegis-vault/web"
)

type Server struct {
	cfg           *config.Config
	cm            *crypto.Manager
	nm            *notes.Manager
	al            *audit.Logger
	sessions      *session.Store
	challenges    *session.ChallengeStore
	limiter          *session.RateLimiter
	globalLimiter    *session.RateLimiter
	challengeLimiter *session.RateLimiter
	mux              *http.ServeMux
}

func New(cfg *config.Config) *Server {
	crypto.SetAdminUser(cfg.AdminUser)
	cm := crypto.NewManager(cfg.DataDir, cfg.AuditLogDir, cfg.CheckinTimeout, cfg.PBKDF2Iterations)
	_ = cm.EnsureDirs()
	s := &Server{
		cfg:           cfg,
		cm:            cm,
		nm:            notes.NewManager(cm),
		al:            audit.NewLogger(cfg.AuditLogDir),
		sessions:      session.NewStore(cfg.SessionTTL),
		challenges:    session.NewChallengeStore(2 * time.Minute),
		limiter:          session.NewRateLimiter(5, 10*time.Minute, 15*time.Minute),
		globalLimiter:    session.NewRateLimiter(20, 10*time.Minute, 15*time.Minute),
		challengeLimiter: session.NewRateLimiter(60, time.Minute, 2*time.Minute),
		mux:              http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.securityHeaders(s.mux)
}

func (s *Server) StartMonitor(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(s.cfg.MonitorInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.runMonitorTick()
			}
		}
	}()
}

func (s *Server) runMonitorTick() {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("monitor panic recovered: %v", r)
		}
	}()
	s.sessions.Cleanup()
	if !s.cm.AdminInitialized() || s.cm.RequiresZKReinit() {
		return
	}
	st := s.cm.GetStatus()
	if st.Destroyed {
		if st.Tampered {
			s.cm.DestroyAll()
			s.sessions.Clear()
			s.al.Log(audit.EventSystemDestroyed, "", "", map[string]any{"reason": "status_file_tampered"}, true)
		}
		return
	}
	if st.TimeoutSeconds <= 0 {
		return
	}
	elapsed := time.Now().Unix() - st.LastCheckin
	if elapsed > st.TimeoutSeconds {
		s.cm.DestroyAll()
		s.sessions.Clear()
		s.al.Log(audit.EventSystemDestroyed, "", "", map[string]any{
			"reason":          "checkin_timeout",
			"elapsed_seconds": elapsed,
			"timeout_seconds": st.TimeoutSeconds,
		}, true)
	}
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		h.Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
		h.Set("Pragma", "no-cache")
		h.Set("Expires", "0")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none';")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	staticSub, err := fs.Sub(web.StaticFS, "static")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(staticSub))
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", fileServer))
	s.mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		data, err := fs.ReadFile(staticSub, "index.html")
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("POST /api/auth/challenge", s.handleAuthChallenge)
	s.mux.HandleFunc("POST /api/setup", s.handleSetup)
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/logout", s.handleLogout)
	s.mux.HandleFunc("POST /api/checkin", s.handleCheckin)
	s.mux.HandleFunc("POST /api/reset", s.handleReset)
	s.mux.HandleFunc("GET /api/keys/me", s.handleGetMyKeys)
	s.mux.HandleFunc("POST /api/keys/rotate", s.handleRotateMyKey)

	s.mux.HandleFunc("GET /api/files/manifest", s.handleGetManifest)
	s.mux.HandleFunc("POST /api/files/upload", s.handleUploadFile)
	s.mux.HandleFunc("POST /api/files/download", s.handleDownloadFile)
	s.mux.HandleFunc("POST /api/files/delete", s.handleDeleteFile)
	s.mux.HandleFunc("POST /api/admin/user", s.handleManageUser)
	s.mux.HandleFunc("POST /api/admin/notes-feature", s.handleManageNotesFeature)
	s.mux.HandleFunc("POST /api/admin/checkin-code", s.handleUpdateCheckinCode)
	s.mux.HandleFunc("POST /api/admin/duress-code", s.handleUpdateDuressCode)
	s.mux.HandleFunc("POST /api/admin/timeout", s.handleUpdateTimeout)
	s.mux.HandleFunc("GET /api/admin/logs", s.handleGetLogs)

	s.mux.HandleFunc("POST /api/notes/enter", s.handleEnterNotes)
	s.mux.HandleFunc("POST /api/notes/leave", s.handleLeaveNotes)
	s.mux.HandleFunc("GET /api/notes", s.handleListNotes)
	s.mux.HandleFunc("POST /api/notes/blob", s.handleGetNoteBlob)
	s.mux.HandleFunc("POST /api/notes/save", s.handleSaveNote)
	s.mux.HandleFunc("POST /api/notes/delete", s.handleDeleteNote)
	s.mux.HandleFunc("POST /api/notes/attachment/upload", s.handleUploadNoteAttachment)
	s.mux.HandleFunc("POST /api/notes/attachment/download", s.handleDownloadNoteAttachment)
	s.mux.HandleFunc("POST /api/notes/attachment/delete", s.handleDeleteNoteAttachment)
}

func (s *Server) isTrustedProxy(addr netip.Addr) bool {
	for _, prefix := range s.cfg.TrustedProxies {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if !s.isTrustedProxy(addr) {
		return addr.String()
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			if parsed, pErr := netip.ParseAddr(cand); pErr == nil && !s.isTrustedProxy(parsed) {
				return parsed.String()
			}
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if parsed, pErr := netip.ParseAddr(xri); pErr == nil {
			return parsed.String()
		}
	}
	return addr.String()
}

func redactName(name string) string {
	sum := sha3.Sum256([]byte(name))
	return "sha3:" + hex.EncodeToString(sum[:8])
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4*1024*1024))
	return dec.Decode(dst)
}

func (s *Server) setSessionCookie(w http.ResponseWriter, sessionID string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.SessionCookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.SessionCookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.SessionCookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (s *Server) currentSession(r *http.Request) (*session.Session, bool) {
	c, err := r.Cookie(s.cfg.SessionCookieName)
	if err != nil || c.Value == "" {
		return nil, false
	}
	sess, fpMismatch := s.sessions.Get(c.Value, s.clientIP(r), r.UserAgent())
	if sess == nil {
		return nil, false
	}
	if !sess.Decoy {
		st := s.cm.GetStatus()
		if st.Destroyed {
			s.sessions.Clear()
			return nil, false
		}
	}
	return sess, fpMismatch
}

func (s *Server) requireSession(w http.ResponseWriter, r *http.Request, requiredMode string, adminOnly bool, checkCSRF bool) *session.Session {
	sess, fpMismatch := s.currentSession(r)
	if sess == nil {
		writeErr(w, http.StatusForbidden, "session expired; login required")
		return nil
	}
	if fpMismatch {
		s.al.Log(audit.EventInvalidRequest, sess.User, s.clientIP(r), map[string]any{"reason": "fingerprint_mismatch"}, false)
		s.sessions.Destroy(sess.ID)
		s.clearSessionCookie(w)
		writeErr(w, http.StatusForbidden, "session fingerprint mismatch")
		return nil
	}
	if !sess.Decoy {
		var keyPath string
		if sess.Mode == "notes" {
			keyPath, _ = s.cm.NoteKeyPath(sess.User)
		} else {
			keyPath, _ = s.cm.UserKeyPath(sess.User)
		}
		if _, err := os.Stat(keyPath); err != nil {
			s.sessions.Destroy(sess.ID)
			s.clearSessionCookie(w)
			writeErr(w, http.StatusForbidden, "key unavailable")
			return nil
		}
	}
	if requiredMode != "" && sess.Mode != requiredMode {
		writeErr(w, http.StatusForbidden, "permission denied for current mode")
		return nil
	}
	if adminOnly && sess.User != crypto.AdminUser {
		writeErr(w, http.StatusForbidden, "root/admin privileges required")
		return nil
	}
	if checkCSRF {
		token := r.Header.Get("X-CSRF-Token")
		if token == "" {
			token = r.FormValue("csrf_token")
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRFToken)) != 1 {
			s.sessions.Destroy(sess.ID)
			s.clearSessionCookie(w)
			writeErr(w, http.StatusForbidden, "invalid csrf token")
			return nil
		}
	}
	return sess
}

func parseDurationSpec(spec string) (time.Duration, error) {
	s := strings.TrimSpace(strings.ToLower(spec))
	if s == "" || s == "0" || s == "off" || s == "none" || s == "disable" || s == "disabled" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n <= 0 {
			return 0, errors.New("invalid days")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return time.Duration(n) * time.Hour, nil
	}
	return 0, errors.New("invalid duration (use e.g. 72h, 3d, 30m, 120s)")
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := s.cm.GetStatus()
	if st.Tampered {
		s.cm.DestroyAll()
		s.sessions.Clear()
		s.al.Log(audit.EventSystemDestroyed, "", s.clientIP(r), map[string]any{"reason": "status_file_tampered"}, true)
		st = s.cm.GetStatus()
	}
	initialized := s.cm.AdminInitialized()
	reinit := s.cm.RequiresZKReinit()

	autoEnabled := st.TimeoutSeconds > 0
	var rem int64
	if autoEnabled {
		elapsed := time.Now().Unix() - st.LastCheckin
		rem = st.TimeoutSeconds - elapsed
		if rem < 0 {
			rem = 0
		}
	}

	// Stealth plausible deniability: never expose "destroyed: true" to the UI.
	duressOnly := !initialized && s.cm.DuressExists()
	publicInit := initialized || st.Destroyed || duressOnly
	resp := map[string]any{
		"ok":                    true,
		"hostname":              s.cfg.Hostname,
		"initialized":           publicInit,
		"destroyed":             false,
		"reinit_required":       reinit && !st.Destroyed,
		"authenticated":         false,
		"zk_e2ee":               true,
		"auto_destruct_enabled": autoEnabled,
	}
	if (initialized || duressOnly) && !st.Destroyed && !reinit && autoEnabled {
		resp["remaining_seconds"] = rem
	}
	if s.cfg.BootstrapToken != "" && (!publicInit || (reinit && !st.Destroyed)) {
		resp["bootstrap_token_required"] = true
	}

	sess, fpMismatch := s.currentSession(r)
	if sess != nil && !fpMismatch && sess.Decoy {
		decoyTimeout := sess.DecoyTimeout
		decoyEnabled := decoyTimeout > 0
		var decoyRem int64
		if decoyEnabled {
			decoyElapsed := int64(time.Since(sess.CreatedAt).Seconds())
			decoyRem = decoyTimeout - decoyElapsed
			if decoyRem < 0 {
				decoyRem = 0
			}
		}
		resp["initialized"] = true
		resp["destroyed"] = false
		resp["reinit_required"] = false
		resp["authenticated"] = true
		resp["user"] = sess.User
		resp["mode"] = sess.Mode
		resp["is_admin"] = sess.User == crypto.AdminUser
		resp["csrf_token"] = sess.CSRFToken
		resp["auto_destruct_enabled"] = decoyEnabled
		if decoyEnabled {
			resp["remaining_seconds"] = decoyRem
		}
		resp["timeout_seconds"] = decoyTimeout
		resp["last_checkin"] = sess.CreatedAt.Unix()
		resp["cipher_suite"] = crypto.CipherSuiteName + " (Client-Side ZK-E2EE)"
		resp["max_upload_bytes"] = s.cfg.MaxUploadSizeBytes
		resp["max_vault_bytes"] = s.cfg.MaxVaultSizeBytes
		resp["supported_users"] = crypto.SupportedUsers
		if sess.User == crypto.AdminUser && sess.Mode == "vault" {
			resp["vault_size_bytes"] = int64(0)
			noteMap := make(map[string]bool)
			for _, u := range crypto.SupportedUsers {
				noteMap[u] = (u == crypto.AdminUser)
			}
			resp["note_enabled_map"] = noteMap
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	if sess != nil && !fpMismatch && initialized && !st.Destroyed && !reinit {
		resp["authenticated"] = true
		resp["user"] = sess.User
		resp["mode"] = sess.Mode
		resp["is_admin"] = sess.User == crypto.AdminUser
		resp["csrf_token"] = sess.CSRFToken
		if autoEnabled {
			resp["remaining_seconds"] = rem
		}
		resp["timeout_seconds"] = st.TimeoutSeconds
		resp["last_checkin"] = st.LastCheckin
		resp["cipher_suite"] = crypto.CipherSuiteName + " (Client-Side ZK-E2EE)"
		resp["max_upload_bytes"] = s.cfg.MaxUploadSizeBytes
		resp["max_vault_bytes"] = s.cfg.MaxVaultSizeBytes
		resp["supported_users"] = crypto.SupportedUsers
		if sess.User == crypto.AdminUser && sess.Mode == "vault" {
			resp["vault_size_bytes"] = s.cm.VaultSizeBytes()
			noteMap := make(map[string]bool)
			for _, u := range crypto.SupportedUsers {
				noteMap[u] = s.nm.IsEnabled(u)
			}
			resp["note_enabled_map"] = noteMap
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthChallenge(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if retry := s.challengeLimiter.Check("challenge", ip); retry > 0 {
		writeErr(w, http.StatusTooManyRequests, "rate limited: "+strconv.Itoa(retry)+"s")
		return
	}
	s.challengeLimiter.Failure("challenge", ip)

	var req struct {
		Purpose  string `json:"purpose"`
		Username string `json:"username"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	duressKDF := func() *crypto.KDFParams {
		if dkdf, _, ok := s.cm.GetSecretKDF(s.cm.DuressHashPath()); ok {
			return dkdf
		}
		return s.cm.FakeKDF("duress")
	}
	switch req.Purpose {
	case "login":
		user := strings.TrimSpace(req.Username)
		ch := s.challenges.Issue("login", user)
		var vaultKDF *crypto.KDFParams
		if kp, err := s.cm.UserKeyPath(user); err == nil {
			if kdf, _, ok := s.cm.GetKeyKDF(kp); ok {
				vaultKDF = kdf
			}
		}
		if vaultKDF == nil {
			vaultKDF = s.cm.FakeKDF("vault:" + user)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"challenge_id": ch.ID,
			"nonce":        ch.Nonce,
			"vault_kdf":    vaultKDF,
			"duress_kdf":   duressKDF(),
		})
	case "checkin":
		ch := s.challenges.Issue("checkin", "")
		ckdf, _, ok := s.cm.GetSecretKDF(s.cm.CheckinHashPath())
		if !ok {
			ckdf = s.cm.FakeKDF("checkin")
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"challenge_id": ch.ID,
			"nonce":        ch.Nonce,
			"checkin_kdf":  ckdf,
			"duress_kdf":   duressKDF(),
		})
	case "action_vault":
		sess := s.requireSession(w, r, "", false, true)
		if sess == nil {
			return
		}
		ch := s.challenges.Issue("action_vault", sess.User)
		if sess.Decoy {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "challenge_id": ch.ID, "nonce": ch.Nonce, "vault_kdf": s.cm.FakeKDF("action:" + sess.User),
			})
			return
		}
		kp, _ := s.cm.UserKeyPath(sess.User)
		kdf, _, ok := s.cm.GetKeyKDF(kp)
		if !ok {
			writeErr(w, http.StatusForbidden, "key unavailable")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "challenge_id": ch.ID, "nonce": ch.Nonce, "vault_kdf": kdf,
		})
	case "action_note":
		sess := s.requireSession(w, r, "", false, true)
		if sess == nil {
			return
		}
		ch := s.challenges.Issue("action_note", sess.User)
		if sess.Decoy {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "challenge_id": ch.ID, "nonce": ch.Nonce, "note_kdf": s.cm.FakeKDF("action_note:" + sess.User),
			})
			return
		}
		kp, _ := s.cm.NoteKeyPath(sess.User)
		kdf, _, ok := s.cm.GetKeyKDF(kp)
		if !ok {
			writeErr(w, http.StatusForbidden, "note key unavailable")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "challenge_id": ch.ID, "nonce": ch.Nonce, "note_kdf": kdf,
		})
	default:
		writeErr(w, http.StatusBadRequest, "unsupported challenge purpose")
	}
}

func (s *Server) handleGetMyKeys(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "", false, false)
	if sess == nil {
		return
	}
	if sess.Decoy {
		vPriv, vPub, nPriv, nPub := s.cm.FormatDecoyKeyEnvelope(sess.DecoyBundle)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"vault_priv_json": vPriv,
			"vault_pub_json":  vPub,
			"note_enabled":    true,
			"note_priv_json":  nPriv,
			"note_pub_json":   nPub,
		})
		return
	}
	vkp, _ := s.cm.UserKeyPath(sess.User)
	vpp, _ := s.cm.UserPubPath(sess.User)
	vPriv, err1 := s.cm.ReadRawFile(vkp)
	vPub, err2 := s.cm.ReadRawFile(vpp)
	if err1 != nil || err2 != nil {
		writeErr(w, http.StatusInternalServerError, "vault keys unavailable")
		return
	}
	resp := map[string]any{
		"ok":              true,
		"vault_priv_json": vPriv,
		"vault_pub_json":  vPub,
		"note_enabled":    s.nm.IsEnabled(sess.User),
	}
	if s.nm.IsEnabled(sess.User) {
		nkp, _ := s.cm.NoteKeyPath(sess.User)
		npp, _ := s.cm.NotePubPath(sess.User)
		if nPriv, e1 := s.cm.ReadRawFile(nkp); e1 == nil {
			if nPub, e2 := s.cm.ReadRawFile(npp); e2 == nil {
				resp["note_priv_json"] = nPriv
				resp["note_pub_json"] = nPub
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if (s.cm.AdminInitialized() && !s.cm.RequiresZKReinit()) || s.cm.DuressExists() {
		writeErr(w, http.StatusConflict, "system already initialized")
		return
	}
	var req struct {
		PrivKeyJSON     string `json:"priv_key_json"`
		PubKeyJSON      string `json:"pub_key_json"`
		CheckinAuthJSON string `json:"checkin_auth_json"`
		Timeout         string `json:"timeout"`
		BootstrapToken  string `json:"bootstrap_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if s.cfg.BootstrapToken != "" && subtle.ConstantTimeCompare([]byte(req.BootstrapToken), []byte(s.cfg.BootstrapToken)) != 1 {
		writeErr(w, http.StatusForbidden, "invalid bootstrap token")
		return
	}
	var timeout time.Duration
	if strings.TrimSpace(req.Timeout) != "" {
		d, err := parseDurationSpec(req.Timeout)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if d != 0 && (d < time.Minute || d > 365*24*time.Hour) {
			writeErr(w, http.StatusBadRequest, crypto.ErrInvalidTimeout.Error())
			return
		}
		timeout = d
	}
	if err := s.cm.InitAdminZK(req.PrivKeyJSON, req.PubKeyJSON, req.CheckinAuthJSON, timeout); err != nil {
		writeErr(w, http.StatusBadRequest, "initialization failed: "+err.Error())
		return
	}
	s.al.Log(audit.EventSystemReset, crypto.AdminUser, s.clientIP(r), map[string]any{"action": "zk_initialization"}, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "initialized", "admin_user": crypto.AdminUser})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if retry := s.limiter.Check("login", ip); retry > 0 {
		s.al.Log(audit.EventRateLimitExceeded, "", ip, map[string]any{"action": "login"}, false)
		writeErr(w, http.StatusTooManyRequests, "Login incorrect (rate limited: "+strconv.Itoa(retry)+"s)")
		return
	}
	if retry := s.globalLimiter.Check("login_global", "all"); retry > 0 {
		s.al.Log(audit.EventRateLimitExceeded, "", ip, map[string]any{"action": "login_global"}, false)
		writeErr(w, http.StatusTooManyRequests, "Login incorrect (rate limited: "+strconv.Itoa(retry)+"s)")
		return
	}
	var req struct {
		Username        string `json:"username"`
		ChallengeID     string `json:"challenge_id"`
		Signature       string `json:"signature"`
		DuressSignature string `json:"duress_signature"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "Login incorrect")
		return
	}
	user := strings.TrimSpace(req.Username)
	ch, ok := s.challenges.Consume(req.ChallengeID, "login", user)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Login incorrect")
		return
	}
	if _, dPub, hasDuress := s.cm.GetSecretKDF(s.cm.DuressHashPath()); hasDuress {
		if crypto.VerifyEd25519Challenge(dPub, "duress:"+ch.Nonce, req.DuressSignature) {
			timeoutSecs := s.cm.GetStatus().TimeoutSeconds
			decoyBundle, _ := s.cm.ReadRawFile(s.cm.DuressHashPath())
			s.sessions.Clear()
			s.limiter.Reset("login", ip)
			s.cm.DestroyForDuress(timeoutSecs)
			decoyUser := user
			if decoyUser == "" {
				decoyUser = crypto.AdminUser
			}
			sess := s.sessions.CreateDecoy(decoyUser, "vault", ip, r.UserAgent(), timeoutSecs, decoyBundle)
			s.setSessionCookie(w, sess.ID)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "user": sess.User, "mode": "vault", "csrf_token": sess.CSRFToken,
			})
			return
		}
	}
	if kp, err := s.cm.UserKeyPath(user); err == nil {
		if _, authPub, ok := s.cm.GetKeyKDF(kp); ok {
			if crypto.VerifyEd25519Challenge(authPub, "login:"+user+":"+ch.Nonce, req.Signature) {
				s.limiter.Reset("login", ip)
				sess := s.sessions.Create(user, "vault", ip, r.UserAgent())
				s.setSessionCookie(w, sess.ID)
				s.al.Log(audit.EventAuthLoginSuccess, user, ip, map[string]any{"mode": "vault", "zk": true}, true)
				writeJSON(w, http.StatusOK, map[string]any{
					"ok": true, "user": user, "mode": "vault", "csrf_token": sess.CSRFToken,
				})
				return
			}
		}
	}
	retry := s.limiter.Failure("login", ip)
	if gRetry := s.globalLimiter.Failure("login_global", "all"); gRetry > retry {
		retry = gRetry
	}
	s.al.Log(audit.EventAuthLoginFailed, user, ip, map[string]any{"reason": "invalid_signature"}, false)
	if retry > 0 {
		writeErr(w, http.StatusTooManyRequests, "Login incorrect (locked: "+strconv.Itoa(retry)+"s)")
		return
	}
	writeErr(w, http.StatusUnauthorized, "Login incorrect")
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess, _ := s.currentSession(r)
	if sess != nil {
		s.al.Log(audit.EventAuthLogout, sess.User, s.clientIP(r), nil, true)
		s.sessions.Destroy(sess.ID)
	}
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleCheckin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if retry := s.limiter.Check("checkin", ip); retry > 0 {
		s.al.Log(audit.EventRateLimitExceeded, "", ip, map[string]any{"action": "checkin"}, false)
		writeErr(w, http.StatusTooManyRequests, "rate limited: "+strconv.Itoa(retry)+"s")
		return
	}
	if retry := s.globalLimiter.Check("checkin_global", "all"); retry > 0 {
		s.al.Log(audit.EventRateLimitExceeded, "", ip, map[string]any{"action": "checkin_global"}, false)
		writeErr(w, http.StatusTooManyRequests, "rate limited: "+strconv.Itoa(retry)+"s")
		return
	}
	var req struct {
		ChallengeID     string `json:"challenge_id"`
		Signature       string `json:"signature"`
		DuressSignature string `json:"duress_signature"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ch, ok := s.challenges.Consume(req.ChallengeID, "checkin", "")
	if !ok {
		writeErr(w, http.StatusUnauthorized, "checkin failed")
		return
	}
	if _, dPub, hasDuress := s.cm.GetSecretKDF(s.cm.DuressHashPath()); hasDuress {
		if crypto.VerifyEd25519Challenge(dPub, "duress:"+ch.Nonce, req.DuressSignature) {
			timeoutSecs := s.cm.GetStatus().TimeoutSeconds
			if timeoutSecs <= 0 {
				timeoutSecs = int64(s.cfg.CheckinTimeout.Seconds())
			}
			curSess, fpMismatch := s.currentSession(r)
			s.limiter.Reset("checkin", ip)
			if curSess != nil && !fpMismatch && curSess.Decoy {
				s.sessions.RefreshDecoyCheckin(curSess.ID, timeoutSecs)
				s.cm.DestroyForDuress(timeoutSecs)
			} else {
				s.sessions.Clear()
				s.cm.DestroyForDuress(timeoutSecs)
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "timeout_seconds": timeoutSecs, "remaining_seconds": timeoutSecs,
			})
			return
		}
	}
	if _, cPub, ok := s.cm.GetSecretKDF(s.cm.CheckinHashPath()); ok {
		if crypto.VerifyEd25519Challenge(cPub, "checkin:"+ch.Nonce, req.Signature) {
			_ = s.cm.UpdateCheckin(-1)
			s.limiter.Reset("checkin", ip)
			s.al.Log(audit.EventCheckinSuccess, "", ip, nil, true)
			st := s.cm.GetStatus()
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "timeout_seconds": st.TimeoutSeconds, "remaining_seconds": st.TimeoutSeconds,
			})
			return
		}
	}
	retry := s.limiter.Failure("checkin", ip)
	if gRetry := s.globalLimiter.Failure("checkin_global", "all"); gRetry > retry {
		retry = gRetry
	}
	s.al.Log(audit.EventCheckinFailed, "", ip, nil, false)
	if retry > 0 {
		writeErr(w, http.StatusTooManyRequests, "checkin locked: "+strconv.Itoa(retry)+"s")
		return
	}
	writeErr(w, http.StatusUnauthorized, "checkin failed")
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	st := s.cm.GetStatus()
	duressOnly := !s.cm.AdminInitialized() && s.cm.DuressExists()
	user := ""
	if !st.Destroyed && !s.cm.RequiresZKReinit() && !duressOnly {
		sess := s.requireSession(w, r, "vault", true, true)
		if sess == nil {
			return
		}
		if sess.Decoy {
			s.sessions.Destroy(sess.ID)
			s.clearSessionCookie(w)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		user = sess.User
	} else {
		if curSess, fpMismatch := s.currentSession(r); curSess != nil && !fpMismatch && curSess.Decoy {
			s.sessions.Destroy(curSess.ID)
			s.clearSessionCookie(w)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		if s.cfg.BootstrapToken != "" {
			var req struct {
				BootstrapToken string `json:"bootstrap_token"`
			}
			_ = decodeJSON(r, &req)
			if subtle.ConstantTimeCompare([]byte(req.BootstrapToken), []byte(s.cfg.BootstrapToken)) != 1 {
				writeErr(w, http.StatusForbidden, "invalid bootstrap token")
				return
			}
		}
	}
	s.sessions.Clear()
	s.cm.ResetSystem()
	s.clearSessionCookie(w)
	s.al.Log(audit.EventSystemReset, user, s.clientIP(r), map[string]any{"action": "manual_reset"}, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
