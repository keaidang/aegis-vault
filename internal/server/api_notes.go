package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"aegis-vault/internal/audit"
	"aegis-vault/internal/crypto"
	"aegis-vault/internal/session"
)

func (s *Server) requireNoteSession(w http.ResponseWriter, r *http.Request, checkCSRF bool) *session.Session {
	sess := s.requireSession(w, r, "notes", false, checkCSRF)
	if sess == nil {
		return nil
	}
	if sess.Decoy {
		return sess
	}
	if !s.nm.IsEnabled(sess.User) {
		s.sessions.Destroy(sess.ID)
		s.clearSessionCookie(w)
		writeErr(w, http.StatusForbidden, "notes feature disabled for this user")
		return nil
	}
	return sess
}

func (s *Server) handleListNotes(w http.ResponseWriter, r *http.Request) {
	sess := s.requireNoteSession(w, r, false)
	if sess == nil {
		return
	}
	if sess.Decoy {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "notes": []any{}})
		return
	}
	entries, err := s.nm.ListEntries(sess.User)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list notes")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "notes": entries})
}

func (s *Server) handleGetNoteBlob(w http.ResponseWriter, r *http.Request) {
	sess := s.requireNoteSession(w, r, true)
	if sess == nil {
		return
	}
	var req struct {
		NoteID string `json:"note_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	noteID, err := s.nm.ResolveNoteID(sess.User, req.NoteID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "note not found")
		return
	}
	ct, err := s.nm.ReadEncryptedNoteBlob(sess.User, noteID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "note not found")
		return
	}
	s.al.Log(audit.EventNoteAccessSuccess, sess.User, s.clientIP(r), map[string]any{"action": "fetch_blob", "note_id": noteID, "zk": true}, true)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Aegis-Note-ID", noteID)
	w.Header().Set("Content-Length", strconv.Itoa(len(ct)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ct)
}

func (s *Server) handleSaveNote(w http.ResponseWriter, r *http.Request) {
	sess := s.requireNoteSession(w, r, true)
	if sess == nil {
		return
	}
	if sess.Decoy {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "note_id": "00000000000000000000000000000000"})
		return
	}
	var req struct {
		NoteID        string `json:"note_id"`
		CiphertextB64 string `json:"ciphertext_b64"`
		ChallengeID   string `json:"challenge_id"`
		Signature     string `json:"signature"`
	}
	maxBody := s.cfg.MaxUploadSizeBytes*4/3 + 4*1024*1024
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request or note too large")
		return
	}
	reqID := strings.TrimSpace(req.NoteID)
	ip := s.clientIP(r)
	if reqID != "" && s.nm.NoteExists(sess.User, reqID) {
		scopeKey := ip + ":" + sess.User
		if retry := s.limiter.Check("save_note", scopeKey); retry > 0 {
			s.al.Log(audit.EventRateLimitExceeded, sess.User, ip, map[string]any{"action": "save_note"}, false)
			writeErr(w, http.StatusTooManyRequests, "locked: "+strconv.Itoa(retry)+"s")
			return
		}
		ch, ok := s.challenges.Consume(req.ChallengeID, "action_note", sess.User)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "note password signature required to modify existing note")
			return
		}
		kp, _ := s.cm.NoteKeyPath(sess.User)
		_, authPub, ok := s.cm.GetKeyKDF(kp)
		if !ok || !crypto.VerifyEd25519Challenge(authPub, "action_note:"+sess.User+":"+ch.Nonce, req.Signature) {
			retry := s.limiter.Failure("save_note", scopeKey)
			s.al.Log(audit.EventNoteSaved, sess.User, ip, map[string]any{"note_id": reqID, "status": "invalid_signature"}, false)
			if retry > 0 {
				writeErr(w, http.StatusTooManyRequests, "locked: "+strconv.Itoa(retry)+"s")
				return
			}
			writeErr(w, http.StatusUnauthorized, "invalid note password")
			return
		}
		s.limiter.Reset("save_note", scopeKey)
	}
	ct, err := base64.StdEncoding.DecodeString(req.CiphertextB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid ciphertext encoding")
		return
	}
	if int64(len(ct)) > s.cfg.MaxUploadSizeBytes {
		writeErr(w, http.StatusBadRequest, "note exceeds max size")
		return
	}
	if s.cm.VaultSizeBytes()+int64(len(ct)) > s.cfg.MaxVaultSizeBytes {
		writeErr(w, http.StatusBadRequest, "vault quota exceeded")
		return
	}
	noteID, err := s.nm.SaveEncryptedNoteBlob(sess.User, reqID, ct)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed to save encrypted note")
		return
	}
	s.al.Log(audit.EventNoteSaved, sess.User, ip, map[string]any{"note_id": noteID, "zk": true}, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "note_id": noteID})
}

func (s *Server) handleDeleteNote(w http.ResponseWriter, r *http.Request) {
	sess := s.requireNoteSession(w, r, true)
	if sess == nil {
		return
	}
	var req struct {
		NoteID      string `json:"note_id"`
		ChallengeID string `json:"challenge_id"`
		Signature   string `json:"signature"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	noteID, err := s.nm.ResolveNoteID(sess.User, req.NoteID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "note not found")
		return
	}
	ip := s.clientIP(r)
	scopeKey := ip + ":" + sess.User
	if retry := s.limiter.Check("delete_note", scopeKey); retry > 0 {
		s.al.Log(audit.EventRateLimitExceeded, sess.User, ip, map[string]any{"action": "delete_note"}, false)
		writeErr(w, http.StatusTooManyRequests, "locked: "+strconv.Itoa(retry)+"s")
		return
	}
	ch, ok := s.challenges.Consume(req.ChallengeID, "action_note", sess.User)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "invalid challenge")
		return
	}
	kp, _ := s.cm.NoteKeyPath(sess.User)
	_, authPub, ok := s.cm.GetKeyKDF(kp)
	if !ok || !crypto.VerifyEd25519Challenge(authPub, "action_note:"+sess.User+":"+ch.Nonce, req.Signature) {
		retry := s.limiter.Failure("delete_note", scopeKey)
		s.al.Log(audit.EventNoteDeleted, sess.User, ip, map[string]any{"note_id": noteID, "status": "invalid_signature"}, false)
		if retry > 0 {
			writeErr(w, http.StatusTooManyRequests, "locked: "+strconv.Itoa(retry)+"s")
			return
		}
		writeErr(w, http.StatusUnauthorized, "invalid note password")
		return
	}
	if err := s.nm.DeleteNote(sess.User, noteID); err != nil {
		writeErr(w, http.StatusNotFound, "note not found")
		return
	}
	s.limiter.Reset("delete_note", scopeKey)
	s.al.Log(audit.EventNoteDeleted, sess.User, ip, map[string]any{"note_id": noteID, "zk": true}, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "note_id": noteID})
}

func (s *Server) handleUploadNoteAttachment(w http.ResponseWriter, r *http.Request) {
	sess := s.requireNoteSession(w, r, true)
	if sess == nil {
		return
	}
	if sess.Decoy {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "attachment_id": "00000000000000000000000000000000"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadSizeBytes+4*1024*1024)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid upload")
		return
	}
	noteID := strings.TrimSpace(r.FormValue("note_id"))
	attID := strings.TrimSpace(r.FormValue("attachment_id"))
	ip := s.clientIP(r)
	scopeKey := ip + ":" + sess.User
	if retry := s.limiter.Check("upload_note_att", scopeKey); retry > 0 {
		s.al.Log(audit.EventRateLimitExceeded, sess.User, ip, map[string]any{"action": "upload_note_attachment"}, false)
		writeErr(w, http.StatusTooManyRequests, "locked: "+strconv.Itoa(retry)+"s")
		return
	}
	ch, ok := s.challenges.Consume(strings.TrimSpace(r.FormValue("challenge_id")), "action_note", sess.User)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "note password signature required")
		return
	}
	kp, _ := s.cm.NoteKeyPath(sess.User)
	_, authPub, ok := s.cm.GetKeyKDF(kp)
	if !ok || !crypto.VerifyEd25519Challenge(authPub, "action_note:"+sess.User+":"+ch.Nonce, strings.TrimSpace(r.FormValue("signature"))) {
		retry := s.limiter.Failure("upload_note_att", scopeKey)
		s.al.Log(audit.EventNoteAttachUploaded, sess.User, ip, map[string]any{"note_id": noteID, "status": "invalid_signature"}, false)
		if retry > 0 {
			writeErr(w, http.StatusTooManyRequests, "locked: "+strconv.Itoa(retry)+"s")
			return
		}
		writeErr(w, http.StatusUnauthorized, "invalid note password")
		return
	}
	s.limiter.Reset("upload_note_att", scopeKey)
	file, _, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "missing encrypted attachment")
		return
	}
	defer file.Close()

	ct, err := io.ReadAll(io.LimitReader(file, s.cfg.MaxUploadSizeBytes+1024*1024))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed to read upload")
		return
	}
	if int64(len(ct)) > s.cfg.MaxUploadSizeBytes+65536 {
		writeErr(w, http.StatusBadRequest, "attachment exceeds max size")
		return
	}
	if s.cm.VaultSizeBytes()+int64(len(ct)) > s.cfg.MaxVaultSizeBytes {
		writeErr(w, http.StatusBadRequest, "vault quota exceeded")
		return
	}

	savedAttID, err := s.nm.SaveEncryptedAttachmentBlob(sess.User, noteID, attID, ct)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed to save attachment")
		return
	}
	if noteFile, _, nErr := r.FormFile("note_blob"); nErr == nil {
		defer noteFile.Close()
		if noteCT, rErr := io.ReadAll(io.LimitReader(noteFile, 4*1024*1024)); rErr == nil {
			_, _ = s.nm.SaveEncryptedNoteBlob(sess.User, noteID, noteCT)
		}
	}
	s.al.Log(audit.EventNoteAttachUploaded, sess.User, s.clientIP(r), map[string]any{
		"note_id":       noteID,
		"attachment_id": savedAttID,
		"zk":            true,
	}, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "attachment_id": savedAttID})
}

func (s *Server) handleDownloadNoteAttachment(w http.ResponseWriter, r *http.Request) {
	sess := s.requireNoteSession(w, r, true)
	if sess == nil {
		return
	}
	var req struct {
		NoteID       string `json:"note_id"`
		AttachmentID string `json:"attachment_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	noteID, err := s.nm.ResolveNoteID(sess.User, req.NoteID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "note not found")
		return
	}
	ct, err := s.nm.ReadEncryptedAttachmentBlob(sess.User, noteID, req.AttachmentID)
	if err != nil {
		if errors.Is(err, crypto.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "attachment not found")
			return
		}
		writeErr(w, http.StatusBadRequest, "read failed")
		return
	}
	s.al.Log(audit.EventNoteAttachDownloaded, sess.User, s.clientIP(r), map[string]any{
		"note_id":       noteID,
		"attachment_id": req.AttachmentID,
		"zk":            true,
	}, true)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(ct)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ct)
}

func (s *Server) handleDeleteNoteAttachment(w http.ResponseWriter, r *http.Request) {
	sess := s.requireNoteSession(w, r, true)
	if sess == nil {
		return
	}
	ip := s.clientIP(r)
	scopeKey := ip + ":" + sess.User
	if retry := s.limiter.Check("delete_note_att", scopeKey); retry > 0 {
		s.al.Log(audit.EventRateLimitExceeded, sess.User, ip, map[string]any{"action": "delete_note_attachment"}, false)
		writeErr(w, http.StatusTooManyRequests, "locked: "+strconv.Itoa(retry)+"s")
		return
	}
	var req struct {
		NoteID        string `json:"note_id"`
		AttachmentID  string `json:"attachment_id"`
		ChallengeID   string `json:"challenge_id"`
		Signature     string `json:"signature"`
		NoteCipherB64 string `json:"note_ciphertext_b64"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	noteID, err := s.nm.ResolveNoteID(sess.User, req.NoteID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "note not found")
		return
	}
	ch, ok := s.challenges.Consume(req.ChallengeID, "action_note", sess.User)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "invalid challenge")
		return
	}
	kp, _ := s.cm.NoteKeyPath(sess.User)
	_, authPub, ok := s.cm.GetKeyKDF(kp)
	if !ok || !crypto.VerifyEd25519Challenge(authPub, "action_note:"+sess.User+":"+ch.Nonce, req.Signature) {
		retry := s.limiter.Failure("delete_note_att", scopeKey)
		s.al.Log(audit.EventNoteAttachDeleted, sess.User, ip, map[string]any{"status": "invalid_signature"}, false)
		if retry > 0 {
			writeErr(w, http.StatusTooManyRequests, "locked: "+strconv.Itoa(retry)+"s")
			return
		}
		writeErr(w, http.StatusUnauthorized, "invalid note password")
		return
	}
	if err := s.nm.DeleteEncryptedAttachmentBlob(sess.User, noteID, req.AttachmentID); err != nil {
		if errors.Is(err, crypto.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "attachment not found")
			return
		}
		writeErr(w, http.StatusBadRequest, "delete failed")
		return
	}
	if req.NoteCipherB64 != "" {
		if ct, dErr := base64.StdEncoding.DecodeString(req.NoteCipherB64); dErr == nil {
			_, _ = s.nm.SaveEncryptedNoteBlob(sess.User, noteID, ct)
		}
	}
	s.limiter.Reset("delete_note_att", scopeKey)
	s.al.Log(audit.EventNoteAttachDeleted, sess.User, ip, map[string]any{
		"note_id":       noteID,
		"attachment_id": req.AttachmentID,
		"zk":            true,
	}, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "attachment_id": req.AttachmentID})
}

func (s *Server) handleEnterNotes(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "", false, true)
	if sess == nil {
		return
	}
	if sess.Decoy {
		s.sessions.SetMode(sess.ID, "notes")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": "notes", "user": sess.User})
		return
	}
	if !s.nm.IsEnabled(sess.User) {
		writeErr(w, http.StatusForbidden, "notes feature is not enabled for this user (admin: run 'notes-ctl "+sess.User+" on')")
		return
	}
	s.sessions.SetMode(sess.ID, "notes")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": "notes", "user": sess.User})
}

func (s *Server) handleLeaveNotes(w http.ResponseWriter, r *http.Request) {
	sess := s.requireSession(w, r, "", false, true)
	if sess == nil {
		return
	}
	s.sessions.SetMode(sess.ID, "vault")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": "vault", "user": sess.User})
}
