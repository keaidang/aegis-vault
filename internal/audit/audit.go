package audit

import (
	"bufio"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	EventAuthLoginSuccess      = "AUTH_LOGIN_SUCCESS"
	EventAuthLoginFailed       = "AUTH_LOGIN_FAILED"
	EventAuthLogout            = "AUTH_LOGOUT"
	EventCheckinSuccess        = "CHECKIN_SUCCESS"
	EventCheckinFailed         = "CHECKIN_FAILED"
	EventDuressTriggered       = "DURESS_TRIGGERED"
	EventFileUploaded          = "FILE_UPLOADED"
	EventFileDownloaded        = "FILE_DOWNLOADED"
	EventFileDeleted           = "FILE_DELETED"
	EventNoteAccessSuccess     = "NOTE_ACCESS_SUCCESS"
	EventNoteAccessFailed      = "NOTE_ACCESS_FAILED"
	EventNoteFeatureUpdated    = "NOTE_FEATURE_UPDATED"
	EventNoteSaved             = "NOTE_SAVED"
	EventNoteDeleted           = "NOTE_DELETED"
	EventNoteAttachUploaded    = "NOTE_ATTACHMENT_UPLOADED"
	EventNoteAttachDownloaded  = "NOTE_ATTACHMENT_DOWNLOADED"
	EventNoteAttachDeleted     = "NOTE_ATTACHMENT_DELETED"
	EventAuditViewed           = "AUDIT_VIEWED"
	EventSystemDestroyed       = "SYSTEM_DESTROYED"
	EventSystemReset           = "SYSTEM_RESET"
	EventUserPasswordUpdated   = "USER_PASSWORD_UPDATED"
	EventCheckinCodeUpdated    = "CHECKIN_CODE_UPDATED"
	EventDuressCodeUpdated     = "DURESS_CODE_UPDATED"
	EventTimeoutUpdated        = "TIMEOUT_UPDATED"
	EventRateLimitExceeded     = "RATE_LIMIT_EXCEEDED"
	EventInvalidRequest        = "INVALID_REQUEST"
)

type EventBody struct {
	Timestamp string         `json:"timestamp"`
	EventType string         `json:"event_type"`
	User      string         `json:"user"`
	ClientIP  string         `json:"client_ip"`
	Success   bool           `json:"success"`
	Details   map[string]any `json:"details"`
}

type EventRecord struct {
	EventBody
	Hash      string `json:"_hash"`
	ChainHash string `json:"_chain_hash"`
}

type Logger struct {
	mu       sync.Mutex
	logPath  string
	hashPath string
}

func NewLogger(dir string) *Logger {
	_ = os.MkdirAll(dir, 0o700)
	return &Logger{
		logPath:  filepath.Join(dir, "audit.log"),
		hashPath: filepath.Join(dir, "audit.hash"),
	}
}

func computeEventHash(body EventBody) (string, error) {
	if body.Details == nil {
		body.Details = map[string]any{}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	sum := sha3.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func computeChainHash(eventHash, prevChainHash string) string {
	sum := sha3.Sum256([]byte(prevChainHash + ":" + eventHash))
	return hex.EncodeToString(sum[:])
}

func (l *Logger) readPrevHash() string {
	b, err := os.ReadFile(l.hashPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (l *Logger) Log(eventType, user, clientIP string, details map[string]any, success bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	_ = os.MkdirAll(filepath.Dir(l.logPath), 0o700)
	if user == "" {
		user = "anonymous"
	}
	if clientIP == "" {
		clientIP = "unknown"
	}
	if details == nil {
		details = map[string]any{}
	}

	body := EventBody{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		EventType: eventType,
		User:      user,
		ClientIP:  clientIP,
		Success:   success,
		Details:   details,
	}
	evHash, err := computeEventHash(body)
	if err != nil {
		return
	}
	chainHash := computeChainHash(evHash, l.readPrevHash())
	rec := EventRecord{
		EventBody: body,
		Hash:      evHash,
		ChainHash: chainHash,
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}

	f, err := os.OpenFile(l.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(line, '\n'))
	_ = f.Sync()
	_ = f.Close()

	tmp := l.hashPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(chainHash), 0o600); err == nil {
		_ = os.Rename(tmp, l.hashPath)
	}
}

// VerifyChain recomputes every event body hash, verifies the SHA3-256 chain link,
// and confirms the final chain hash matches audit.hash (preventing tail truncation).
func (l *Logger) VerifyChain() bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	info, err := os.Stat(l.logPath)
	if os.IsNotExist(err) {
		_, hErr := os.Stat(l.hashPath)
		return os.IsNotExist(hErr)
	}
	if err != nil {
		return false
	}
	if info.Size() == 0 {
		return l.readPrevHash() == ""
	}

	f, err := os.Open(l.logPath)
	if err != nil {
		return false
	}
	defer f.Close()

	prev := ""
	count := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec EventRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return false
		}
		expectedEventHash, err := computeEventHash(rec.EventBody)
		if err != nil || rec.Hash != expectedEventHash {
			return false
		}
		expectedChain := computeChainHash(expectedEventHash, prev)
		if rec.ChainHash != expectedChain {
			return false
		}
		prev = rec.ChainHash
		count++
	}
	if err := scanner.Err(); err != nil || count == 0 {
		return false
	}

	storedTail := l.readPrevHash()
	return storedTail != "" && storedTail == prev
}

func (l *Logger) GetLogs(limit int, eventType string) []EventRecord {
	l.mu.Lock()
	defer l.mu.Unlock()

	if limit <= 0 {
		limit = 100
	}
	f, err := os.Open(l.logPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var all []EventRecord
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec EventRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if eventType == "" || rec.EventType == eventType {
			all = append(all, rec)
		}
	}

	// Return newest first, up to limit
	out := make([]EventRecord, 0, min(limit, len(all)))
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, all[i])
	}
	return out
}
