package notes

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"aegis-vault/internal/crypto"
)

type Attachment struct {
	AttachmentID string `json:"attachment_id"`
	Name         string `json:"name"`
	SizeBytes    int64  `json:"size_bytes"`
	CreatedAt    int64  `json:"created_at"`
}

type Note struct {
	NoteID              string       `json:"note_id"`
	Title               string       `json:"title"`
	Content             string       `json:"content"`
	CreatedAt           int64        `json:"created_at"`
	UpdatedAt           int64        `json:"updated_at"`
	ModificationHistory []int64      `json:"modification_history"`
	Attachments         []Attachment `json:"attachments"`
}

type NoteEntry struct {
	NoteID    string `json:"note_id"`
	Label     string `json:"label"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

type notesConfig struct {
	EnabledUsers []string `json:"enabled_users"`
}

type Manager struct {
	cm *crypto.Manager
	mu sync.Mutex
}

func NewManager(cm *crypto.Manager) *Manager {
	return &Manager{cm: cm}
}

func randomHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (nm *Manager) loadConfigUnlocked() notesConfig {
	raw, err := os.ReadFile(nm.cm.NotesConfigFile())
	if err != nil {
		return notesConfig{}
	}
	var cfg notesConfig
	_ = json.Unmarshal(raw, &cfg)
	return cfg
}

func (nm *Manager) saveConfigUnlocked(cfg notesConfig) error {
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return crypto.AtomicWrite(nm.cm.NotesConfigFile(), b, 0o600)
}

func (nm *Manager) IsEnabled(username string) bool {
	if err := crypto.ValidateUsername(username); err != nil {
		return false
	}
	nm.mu.Lock()
	defer nm.mu.Unlock()
	cfg := nm.loadConfigUnlocked()
	for _, u := range cfg.EnabledUsers {
		if u == username {
			return true
		}
	}
	return false
}

func (nm *Manager) SetEnabled(username string, enabled bool) error {
	if err := crypto.ValidateUsername(username); err != nil {
		return err
	}
	nm.mu.Lock()
	defer nm.mu.Unlock()
	cfg := nm.loadConfigUnlocked()
	set := make(map[string]bool)
	for _, u := range cfg.EnabledUsers {
		if crypto.ValidateUsername(u) == nil {
			set[u] = true
		}
	}
	if enabled {
		set[username] = true
	} else {
		delete(set, username)
	}
	var list []string
	for u := range set {
		list = append(list, u)
	}
	sort.Strings(list)
	return nm.saveConfigUnlocked(notesConfig{EnabledUsers: list})
}

func (nm *Manager) NoteKeysExist(username string) bool {
	kp, err1 := nm.cm.NoteKeyPath(username)
	pp, err2 := nm.cm.NotePubPath(username)
	if err1 != nil || err2 != nil {
		return false
	}
	_, e1 := os.Stat(kp)
	_, e2 := os.Stat(pp)
	return e1 == nil && e2 == nil
}

func (nm *Manager) HasAnyNotes(username string) bool {
	root, err := nm.cm.NotesRoot(username)
	if err != nil {
		return false
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			return true
		}
	}
	return false
}

func (nm *Manager) AuthenticateUser(username, password string) bool {
	if !nm.IsEnabled(username) || password == "" {
		return false
	}
	priv, err := nm.cm.LoadNotePrivateKey(username, password)
	if err != nil {
		return false
	}
	priv.Zeroize()
	return true
}

func (nm *Manager) ListEntries(username string) ([]NoteEntry, error) {
	root, err := nm.cm.NotesRoot(username)
	if err != nil {
		return nil, err
	}
	dirs, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	type rawEntry struct {
		id      string
		created int64
		updated int64
	}
	var raw []rawEntry
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		notePath := filepath.Join(root, d.Name(), "note.aes")
		info, err := os.Stat(notePath)
		if err != nil {
			continue
		}
		ts := info.ModTime().Unix()
		raw = append(raw, rawEntry{id: d.Name(), created: ts, updated: ts})
	}
	sort.Slice(raw, func(i, j int) bool {
		if raw[i].updated == raw[j].updated {
			return raw[i].id > raw[j].id
		}
		return raw[i].updated > raw[j].updated
	})
	out := make([]NoteEntry, 0, len(raw))
	for i, r := range raw {
		out = append(out, NoteEntry{
			NoteID:    r.id,
			Label:     "note-" + pad2(i+1),
			CreatedAt: r.created,
			UpdatedAt: r.updated,
		})
	}
	return out, nil
}

func pad2(n int) string {
	if n < 10 {
		return "0" + string(rune('0'+n))
	}
	b := []byte{}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func (nm *Manager) ResolveNoteID(username, identifier string) (string, error) {
	entries, err := nm.ListEntries(username)
	if err != nil {
		return "", err
	}
	ident := strings.TrimSpace(identifier)
	if ident == "" {
		return "", crypto.ErrNotFound
	}
	for _, e := range entries {
		if e.NoteID == ident || e.Label == ident {
			return e.NoteID, nil
		}
	}
	if len(ident) >= 4 {
		var matches []string
		for _, e := range entries {
			if strings.HasPrefix(e.NoteID, ident) {
				matches = append(matches, e.NoteID)
			}
		}
		if len(matches) == 1 {
			return matches[0], nil
		}
	}
	return "", crypto.ErrNotFound
}

func (nm *Manager) GetNote(username, noteID string, priv *crypto.HybridPrivateKey) (*Note, error) {
	dir, err := nm.cm.NoteDir(username, noteID)
	if err != nil {
		return nil, err
	}
	plain, err := nm.cm.DecryptPayload(filepath.Join(dir, "note.aes"), priv)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	var note Note
	if err := json.Unmarshal(plain, &note); err != nil {
		return nil, err
	}
	note.NoteID = noteID
	if note.Title == "" {
		note.Title = "untitled"
	}
	if note.Attachments == nil {
		note.Attachments = []Attachment{}
	}
	return &note, nil
}

func (nm *Manager) SaveNote(username, noteID, title, content string, existing *Note) (*Note, error) {
	title = strings.TrimSpace(title)
	if title == "" {
		title = "untitled"
	}
	if len(title) > 120 {
		title = title[:120]
	}
	if len(content) > 200000 {
		content = content[:200000]
	}
	now := time.Now().Unix()

	note := &Note{
		Title:               title,
		Content:             content,
		CreatedAt:           now,
		UpdatedAt:           now,
		ModificationHistory: []int64{now},
		Attachments:         []Attachment{},
	}
	if noteID != "" {
		if existing == nil {
			return nil, errors.New("note_unlock_required")
		}
		note.NoteID = noteID
		note.CreatedAt = existing.CreatedAt
		if note.CreatedAt == 0 {
			note.CreatedAt = now
		}
		note.Attachments = append([]Attachment{}, existing.Attachments...)
		hist := append([]int64{}, existing.ModificationHistory...)
		hist = append(hist, now)
		if len(hist) > 200 {
			hist = hist[len(hist)-200:]
		}
		note.ModificationHistory = hist
	} else {
		note.NoteID = randomHex()
	}

	if err := nm.persistNote(username, note); err != nil {
		return nil, err
	}
	return note, nil
}

func (nm *Manager) persistNote(username string, note *Note) error {
	dir, err := nm.cm.NoteDir(username, note.NoteID)
	if err != nil {
		return err
	}
	pubPath, err := nm.cm.NotePubPath(username)
	if err != nil {
		return err
	}
	b, err := json.Marshal(note)
	if err != nil {
		return err
	}
	defer clear(b)
	return nm.cm.EncryptPayload(b, pubPath, filepath.Join(dir, "note.aes"))
}

func (nm *Manager) DeleteNote(username, noteID string) error {
	dir, err := nm.cm.NoteDir(username, noteID)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "note.aes")); os.IsNotExist(err) {
		return crypto.ErrNotFound
	}
	nm.cm.SecureDeletePath(dir, 1)
	return nil
}

func (nm *Manager) AddAttachment(username, noteID, filename string, content []byte, existing *Note) (Attachment, *Note, error) {
	safeName, err := crypto.NormalizeFilename(filename)
	if err != nil {
		return Attachment{}, nil, err
	}
	dir, err := nm.cm.NoteDir(username, noteID)
	if err != nil {
		return Attachment{}, nil, err
	}
	pubPath, err := nm.cm.NotePubPath(username)
	if err != nil {
		return Attachment{}, nil, err
	}
	attDir := filepath.Join(dir, "attachments")
	if err := os.MkdirAll(attDir, 0o700); err != nil {
		return Attachment{}, nil, err
	}
	attID := randomHex()
	attPath := filepath.Join(attDir, attID+".aes")
	if err := nm.cm.EncryptPayload(content, pubPath, attPath); err != nil {
		return Attachment{}, nil, err
	}
	att := Attachment{
		AttachmentID: attID,
		Name:         safeName,
		SizeBytes:    int64(len(content)),
		CreatedAt:    time.Now().Unix(),
	}
	updated := *existing
	updated.NoteID = noteID
	updated.UpdatedAt = time.Now().Unix()
	updated.Attachments = append(append([]Attachment{}, existing.Attachments...), att)
	updated.ModificationHistory = append(append([]int64{}, existing.ModificationHistory...), updated.UpdatedAt)
	if err := nm.persistNote(username, &updated); err != nil {
		return Attachment{}, nil, err
	}
	return att, &updated, nil
}

func (nm *Manager) GetAttachment(username, noteID, attID string, priv *crypto.HybridPrivateKey) (Attachment, []byte, error) {
	note, err := nm.GetNote(username, noteID, priv)
	if err != nil {
		return Attachment{}, nil, err
	}
	var found *Attachment
	for i := range note.Attachments {
		if note.Attachments[i].AttachmentID == attID || strings.HasPrefix(note.Attachments[i].AttachmentID, attID) {
			found = &note.Attachments[i]
			break
		}
	}
	if found == nil {
		return Attachment{}, nil, crypto.ErrNotFound
	}
	dir, err := nm.cm.NoteDir(username, noteID)
	if err != nil {
		return Attachment{}, nil, err
	}
	plain, err := nm.cm.DecryptPayload(filepath.Join(dir, "attachments", found.AttachmentID+".aes"), priv)
	if err != nil {
		return Attachment{}, nil, err
	}
	return *found, plain, nil
}

func (nm *Manager) DeleteAttachment(username, noteID, attID string, priv *crypto.HybridPrivateKey) (Attachment, *Note, error) {
	note, err := nm.GetNote(username, noteID, priv)
	if err != nil {
		return Attachment{}, nil, err
	}
	var found *Attachment
	remaining := make([]Attachment, 0, len(note.Attachments))
	for _, a := range note.Attachments {
		if found == nil && (a.AttachmentID == attID || strings.HasPrefix(a.AttachmentID, attID)) {
			cp := a
			found = &cp
		} else {
			remaining = append(remaining, a)
		}
	}
	if found == nil {
		return Attachment{}, nil, crypto.ErrNotFound
	}
	dir, err := nm.cm.NoteDir(username, noteID)
	if err != nil {
		return Attachment{}, nil, err
	}
	nm.cm.SecureDeletePath(filepath.Join(dir, "attachments", found.AttachmentID+".aes"), 1)
	note.Attachments = remaining
	note.UpdatedAt = time.Now().Unix()
	note.ModificationHistory = append(note.ModificationHistory, note.UpdatedAt)
	if err := nm.persistNote(username, note); err != nil {
		return Attachment{}, nil, err
	}
	return *found, note, nil
}

func validateHex(id string) (string, error) {
	id = strings.TrimSpace(strings.ToLower(id))
	if len(id) != 32 {
		return "", crypto.ErrInvalidFilename
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", crypto.ErrInvalidFilename
	}
	return id, nil
}

func (nm *Manager) SaveEncryptedNoteBlob(username, noteID string, ciphertext []byte) (string, error) {
	if len(ciphertext) < 1632 || string(ciphertext[:4]) != "AGV4" {
		return "", crypto.ErrCorruptedData
	}
	nid := strings.TrimSpace(noteID)
	if nid == "" {
		nid = randomHex()
	} else {
		var err error
		nid, err = validateHex(nid)
		if err != nil {
			return "", err
		}
	}
	dir, err := nm.cm.NoteDir(username, nid)
	if err != nil {
		return "", err
	}
	if err := crypto.AtomicWrite(filepath.Join(dir, "note.aes"), ciphertext, 0o600); err != nil {
		return "", err
	}
	return nid, nil
}

func (nm *Manager) ReadEncryptedNoteBlob(username, noteID string) ([]byte, error) {
	nid, err := validateHex(noteID)
	if err != nil {
		return nil, crypto.ErrNotFound
	}
	dir, err := nm.cm.NoteDir(username, nid)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "note.aes"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, crypto.ErrNotFound
		}
		return nil, err
	}
	return b, nil
}

func (nm *Manager) SaveEncryptedAttachmentBlob(username, noteID, attID string, ciphertext []byte) (string, error) {
	if len(ciphertext) < 1632 || string(ciphertext[:4]) != "AGV4" {
		return "", crypto.ErrCorruptedData
	}
	nid, err := validateHex(noteID)
	if err != nil {
		return "", err
	}
	aid := strings.TrimSpace(attID)
	if aid == "" {
		aid = randomHex()
	} else {
		aid, err = validateHex(aid)
		if err != nil {
			return "", err
		}
	}
	dir, err := nm.cm.NoteDir(username, nid)
	if err != nil {
		return "", err
	}
	attDir := filepath.Join(dir, "attachments")
	if err := os.MkdirAll(attDir, 0o700); err != nil {
		return "", err
	}
	if err := crypto.AtomicWrite(filepath.Join(attDir, aid+".aes"), ciphertext, 0o600); err != nil {
		return "", err
	}
	return aid, nil
}

func (nm *Manager) ReadEncryptedAttachmentBlob(username, noteID, attID string) ([]byte, error) {
	nid, err := validateHex(noteID)
	if err != nil {
		return nil, crypto.ErrNotFound
	}
	aid, err := validateHex(attID)
	if err != nil {
		return nil, crypto.ErrNotFound
	}
	dir, err := nm.cm.NoteDir(username, nid)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "attachments", aid+".aes"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, crypto.ErrNotFound
		}
		return nil, err
	}
	return b, nil
}

func (nm *Manager) DeleteEncryptedAttachmentBlob(username, noteID, attID string) error {
	nid, err := validateHex(noteID)
	if err != nil {
		return crypto.ErrNotFound
	}
	aid, err := validateHex(attID)
	if err != nil {
		return crypto.ErrNotFound
	}
	dir, err := nm.cm.NoteDir(username, nid)
	if err != nil {
		return err
	}
	p := filepath.Join(dir, "attachments", aid+".aes")
	if _, err := os.Stat(p); os.IsNotExist(err) {
		return crypto.ErrNotFound
	}
	nm.cm.SecureDeletePath(p, 1)
	return nil
}

func (nm *Manager) NoteExists(username, noteID string) bool {
	nid, err := validateHex(noteID)
	if err != nil {
		return false
	}
	root, err := nm.cm.NotesRoot(username)
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(root, nid, "note.aes"))
	return err == nil
}
