package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"aegis-vault/internal/audit"
	"aegis-vault/internal/crypto"
)

func (s *Server) handleGetManifest(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "vault", false, false)
	if sess == nil {
		return
	}
	if sess.Decoy {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	ct, err := s.cm.ReadEncryptedManifest(sess.User)
	if err != nil {
		if errors.Is(err, crypto.ErrNotFound) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeErr(w, http.StatusInternalServerError, "failed to read manifest")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(ct)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ct)
}

func (s *Server) handleUploadFile(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "vault", false, true)
	if sess == nil {
		return
	}
	if sess.Decoy {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "file_id": "00000000000000000000000000000000", "disk_bytes": 0})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadSizeBytes+4*1024*1024)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "upload exceeds limit or invalid multipart")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "missing encrypted file blob")
		return
	}
	defer file.Close()

	ct, err := io.ReadAll(io.LimitReader(file, s.cfg.MaxUploadSizeBytes+1024*1024))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed to read upload")
		return
	}
	if int64(len(ct)) > s.cfg.MaxUploadSizeBytes+65536 {
		writeErr(w, http.StatusBadRequest, "file exceeds max upload size")
		return
	}

	mFile, _, err := r.FormFile("manifest")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "missing encrypted manifest")
		return
	}
	defer mFile.Close()
	manifestCT, err := io.ReadAll(io.LimitReader(mFile, 4*1024*1024))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed to read manifest")
		return
	}

	if s.cm.VaultSizeBytes()+int64(len(ct)) > s.cfg.MaxVaultSizeBytes {
		writeErr(w, http.StatusBadRequest, "vault quota exceeded")
		return
	}

	reqFID := r.FormValue("file_id")
	existed := s.cm.EncryptedFileExists(sess.User, reqFID)
	fid, diskBytes, err := s.cm.SaveEncryptedFileBlob(sess.User, reqFID, ct)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid ciphertext or file id")
		return
	}
	if err := s.cm.SaveEncryptedManifest(sess.User, manifestCT); err != nil {
		if !existed {
			_ = s.cm.DeleteEncryptedFileBlob(sess.User, fid)
		}
		writeErr(w, http.StatusBadRequest, "invalid manifest ciphertext")
		return
	}

	s.al.Log(audit.EventFileUploaded, sess.User, s.clientIP(r), map[string]any{
		"file_id":    fid,
		"disk_bytes": diskBytes,
		"zk_e2ee":    true,
	}, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "file_id": fid, "disk_bytes": diskBytes})
}

func (s *Server) handleDownloadFile(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "vault", false, true)
	if sess == nil {
		return
	}
	if sess.Decoy {
		writeErr(w, http.StatusNotFound, "file not found")
		return
	}
	var req struct {
		FileID string `json:"file_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ct, err := s.cm.ReadEncryptedFileBlob(sess.User, req.FileID)
	if err != nil {
		if errors.Is(err, crypto.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "file not found")
			return
		}
		writeErr(w, http.StatusBadRequest, "read failed")
		return
	}
	s.al.Log(audit.EventFileDownloaded, sess.User, s.clientIP(r), map[string]any{
		"file_id":    req.FileID,
		"disk_bytes": len(ct),
		"zk_e2ee":    true,
	}, true)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(ct)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ct)
}

func (s *Server) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "vault", false, true)
	if sess == nil {
		return
	}
	if sess.Decoy {
		writeErr(w, http.StatusNotFound, "file not found")
		return
	}
	ip := s.clientIP(r)
	scopeKey := ip + ":" + sess.User
	if retry := s.limiter.Check("delete_file", scopeKey); retry > 0 {
		s.al.Log(audit.EventRateLimitExceeded, sess.User, ip, map[string]any{"action": "delete_file"}, false)
		writeErr(w, http.StatusTooManyRequests, "rate limited: "+strconv.Itoa(retry)+"s")
		return
	}
	var req struct {
		FileID      string `json:"file_id"`
		ChallengeID string `json:"challenge_id"`
		Signature   string `json:"signature"`
		ManifestB64 string `json:"manifest_b64"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ch, ok := s.challenges.Consume(req.ChallengeID, "action_vault", sess.User)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "invalid challenge")
		return
	}
	kp, _ := s.cm.UserKeyPath(sess.User)
	_, authPub, ok := s.cm.GetKeyKDF(kp)
	if !ok || !crypto.VerifyEd25519Challenge(authPub, "action_vault:"+sess.User+":"+ch.Nonce, req.Signature) {
		retry := s.limiter.Failure("delete_file", scopeKey)
		s.al.Log(audit.EventFileDeleted, sess.User, ip, map[string]any{"status": "invalid_signature"}, false)
		if retry > 0 {
			writeErr(w, http.StatusTooManyRequests, "locked: "+strconv.Itoa(retry)+"s")
			return
		}
		writeErr(w, http.StatusUnauthorized, "invalid password")
		return
	}
	if err := s.cm.DeleteEncryptedFileBlob(sess.User, req.FileID); err != nil {
		if errors.Is(err, crypto.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "file not found")
			return
		}
		writeErr(w, http.StatusBadRequest, "delete failed")
		return
	}
	if req.ManifestB64 != "" {
		if mBytes, err := base64.StdEncoding.DecodeString(req.ManifestB64); err == nil {
			_ = s.cm.SaveEncryptedManifest(sess.User, mBytes)
		}
	}
	s.limiter.Reset("delete_file", scopeKey)
	s.al.Log(audit.EventFileDeleted, sess.User, ip, map[string]any{"file_id": req.FileID, "zk_e2ee": true}, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "file_id": req.FileID})
}

func (s *Server) handleManageUser(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "vault", true, true)
	if sess == nil {
		return
	}
	var req struct {
		TargetUser  string `json:"target_user"`
		PrivKeyJSON string `json:"priv_key_json"`
		PubKeyJSON  string `json:"pub_key_json"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := crypto.ValidateUsername(req.TargetUser); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if sess.Decoy {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target_user": req.TargetUser, "relogin": false})
		return
	}
	kp, _ := s.cm.UserKeyPath(req.TargetUser)
	if _, err := os.Stat(kp); err == nil && s.cm.UserHasEncryptedFiles(req.TargetUser) {
		writeErr(w, http.StatusConflict, "target user already has encrypted files; refusing key overwrite")
		return
	}
	if err := s.cm.StoreZKUserKeys(req.TargetUser, req.PrivKeyJSON, req.PubKeyJSON); err != nil {
		writeErr(w, http.StatusBadRequest, "failed to store user keys: "+err.Error())
		return
	}
	s.sessions.InvalidateUser(req.TargetUser)
	s.al.Log(audit.EventUserPasswordUpdated, sess.User, s.clientIP(r), map[string]any{"target_user": req.TargetUser, "zk": true}, true)
	if req.TargetUser == crypto.AdminUser {
		s.clearSessionCookie(w)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target_user": req.TargetUser, "relogin": req.TargetUser == crypto.AdminUser})
}

func (s *Server) handleManageNotesFeature(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "vault", true, true)
	if sess == nil {
		return
	}
	var req struct {
		TargetUser  string `json:"target_user"`
		Enabled     bool   `json:"enabled"`
		PrivKeyJSON string `json:"priv_key_json"`
		PubKeyJSON  string `json:"pub_key_json"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := crypto.ValidateUsername(req.TargetUser); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if sess.Decoy {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target_user": req.TargetUser, "enabled": req.Enabled})
		return
	}
	if req.Enabled {
		hasNew := strings.TrimSpace(req.PrivKeyJSON) != "" && strings.TrimSpace(req.PubKeyJSON) != ""
		if !s.nm.NoteKeysExist(req.TargetUser) || hasNew {
			if !hasNew {
				writeErr(w, http.StatusBadRequest, "missing note key bundle")
				return
			}
			if s.nm.NoteKeysExist(req.TargetUser) && s.nm.HasAnyNotes(req.TargetUser) {
				writeErr(w, http.StatusConflict, "target user already has encrypted notes; refusing key overwrite")
				return
			}
			if err := s.cm.StoreZKNoteKeys(req.TargetUser, req.PrivKeyJSON, req.PubKeyJSON); err != nil {
				writeErr(w, http.StatusBadRequest, "failed to store note keys: "+err.Error())
				return
			}
		}
	}
	if err := s.nm.SetEnabled(req.TargetUser, req.Enabled); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to update notes feature")
		return
	}
	s.al.Log(audit.EventNoteFeatureUpdated, sess.User, s.clientIP(r), map[string]any{
		"target_user": req.TargetUser,
		"enabled":     req.Enabled,
	}, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target_user": req.TargetUser, "enabled": req.Enabled})
}

func (s *Server) handleUpdateCheckinCode(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "vault", true, true)
	if sess == nil {
		return
	}
	var req struct {
		SecretAuthJSON string `json:"secret_auth_json"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if sess.Decoy {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if err := s.cm.StoreZKSecretAuth(s.cm.CheckinHashPath(), req.SecretAuthJSON); err != nil {
		writeErr(w, http.StatusBadRequest, "failed to update checkin auth: "+err.Error())
		return
	}
	s.al.Log(audit.EventCheckinCodeUpdated, sess.User, s.clientIP(r), nil, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUpdateDuressCode(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "vault", true, true)
	if sess == nil {
		return
	}
	var req struct {
		SecretAuthJSON string `json:"secret_auth_json"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024*1024))
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request or decoy bundle too large")
		return
	}
	if sess.Decoy {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if err := s.cm.StoreZKSecretAuth(s.cm.DuressHashPath(), req.SecretAuthJSON); err != nil {
		writeErr(w, http.StatusBadRequest, "failed to update duress auth: "+err.Error())
		return
	}
	s.al.Log(audit.EventDuressCodeUpdated, sess.User, s.clientIP(r), nil, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUpdateTimeout(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "vault", true, true)
	if sess == nil {
		return
	}
	var req struct {
		Duration string `json:"duration"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	d, err := parseDurationSpec(req.Duration)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if sess.Decoy {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "timeout_seconds": int64(d.Seconds())})
		return
	}
	st, err := s.cm.SetCheckinTimeout(d)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.al.Log(audit.EventTimeoutUpdated, sess.User, s.clientIP(r), map[string]any{
		"timeout_seconds": st.TimeoutSeconds,
	}, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "timeout_seconds": st.TimeoutSeconds,
	})
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "vault", true, false)
	if sess == nil {
		return
	}
	if sess.Decoy {
		ip := s.clientIP(r)
		t0 := sess.CreatedAt.UTC()
		fakeLogs := []map[string]any{
			{
				"timestamp":  t0.Format(time.RFC3339Nano),
				"event_type": audit.EventAuthLoginSuccess,
				"user":       sess.User,
				"client_ip":  ip,
				"success":    true,
				"details":    map[string]any{"mode": "vault", "zk": true},
			},
			{
				"timestamp":  t0.Add(-19 * time.Hour).Format(time.RFC3339Nano),
				"event_type": audit.EventCheckinSuccess,
				"user":       "anonymous",
				"client_ip":  ip,
				"success":    true,
				"details":    map[string]any{},
			},
			{
				"timestamp":  t0.Add(-53 * time.Hour).Format(time.RFC3339Nano),
				"event_type": audit.EventAuthLogout,
				"user":       sess.User,
				"client_ip":  ip,
				"success":    true,
				"details":    map[string]any{},
			},
			{
				"timestamp":  t0.Add(-54 * time.Hour).Format(time.RFC3339Nano),
				"event_type": audit.EventAuthLoginSuccess,
				"user":       sess.User,
				"client_ip":  ip,
				"success":    true,
				"details":    map[string]any{"mode": "vault", "zk": true},
			},
			{
				"timestamp":  t0.Add(-96 * time.Hour).Format(time.RFC3339Nano),
				"event_type": audit.EventCheckinSuccess,
				"user":       "anonymous",
				"client_ip":  ip,
				"success":    true,
				"details":    map[string]any{},
			},
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "audit_chain_ok": true, "logs": fakeLogs,
		})
		return
	}
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	s.al.Log(audit.EventAuditViewed, sess.User, s.clientIP(r), nil, true)
	logs := s.al.GetLogs(limit, r.URL.Query().Get("type"))
	chainOK := s.al.VerifyChain()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "audit_chain_ok": chainOK, "logs": logs,
	})
}

func (s *Server) handleRotateMyKey(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "", false, true)
	if sess == nil {
		return
	}
	ip := s.clientIP(r)
	scopeKey := ip + ":" + sess.User
	if retry := s.limiter.Check("rotate_key", scopeKey); retry > 0 {
		s.al.Log(audit.EventRateLimitExceeded, sess.User, ip, map[string]any{"action": "rotate_key"}, false)
		writeErr(w, http.StatusTooManyRequests, "locked: "+strconv.Itoa(retry)+"s")
		return
	}
	var req struct {
		Target      string `json:"target"`
		ChallengeID string `json:"challenge_id"`
		Signature   string `json:"signature"`
		PrivKeyJSON string `json:"priv_key_json"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	target := strings.TrimSpace(strings.ToLower(req.Target))
	if target != "vault" && target != "notes" {
		writeErr(w, http.StatusBadRequest, "target must be vault or notes")
		return
	}
	if sess.Decoy {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target": target})
		return
	}
	purpose := "action_vault"
	keyPath, _ := s.cm.UserKeyPath(sess.User)
	if target == "notes" {
		if !s.nm.IsEnabled(sess.User) {
			writeErr(w, http.StatusForbidden, "notes feature not enabled")
			return
		}
		purpose = "action_note"
		keyPath, _ = s.cm.NoteKeyPath(sess.User)
	}
	ch, ok := s.challenges.Consume(req.ChallengeID, purpose, sess.User)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "invalid challenge")
		return
	}
	_, authPub, ok := s.cm.GetKeyKDF(keyPath)
	if !ok || !crypto.VerifyEd25519Challenge(authPub, purpose+":"+sess.User+":"+ch.Nonce, req.Signature) {
		retry := s.limiter.Failure("rotate_key", scopeKey)
		s.al.Log(audit.EventUserPasswordUpdated, sess.User, ip, map[string]any{"target": target, "status": "invalid_signature"}, false)
		if retry > 0 {
			writeErr(w, http.StatusTooManyRequests, "locked: "+strconv.Itoa(retry)+"s")
			return
		}
		writeErr(w, http.StatusUnauthorized, "invalid current password")
		return
	}
	if err := s.cm.UpdateZKPrivateKeyOnly(keyPath, req.PrivKeyJSON); err != nil {
		writeErr(w, http.StatusBadRequest, "failed to update key: "+err.Error())
		return
	}
	s.limiter.Reset("rotate_key", scopeKey)
	s.al.Log(audit.EventUserPasswordUpdated, sess.User, ip, map[string]any{"target": target, "action": "rewrap_zk"}, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target": target})
}
