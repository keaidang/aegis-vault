package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"golang.org/x/crypto/argon2"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	PrivateKeyVersion = "aegis-key-v4-pq"
	PublicKeyVersion  = "aegis-pub-v4-pq"
	SecretHashVersion = "argon2id-v1"
	LegacyHashVersion = "pbkdf2-sha3-256-v1"

	Argon2Time    uint32 = 3
	Argon2Memory  uint32 = 32 * 1024 // 32 MiB (OWASP compliant & fast in browser WASM)
	Argon2Threads uint8  = 1
	CipherSuiteName   = "X25519+ML-KEM-1024+HKDF-SHA3-256+AES-256-GCM"

	payloadMagic   = "AGV4"
	x25519PubLen   = 32
	gcmNonceLen    = 12
	saltLen        = 16
	keyLen         = 32
	hkdfInfo       = "aegis-vault-v4-x25519-mlkem1024-aes256gcm"
	minTimeoutSecs = 60
	maxTimeoutSecs = 365 * 24 * 3600
)

var (
	AdminUser      = "admin"
	SupportedUsers = []string{AdminUser, "user1", "user2", "user3"}

	ErrUnsupportedUser  = errors.New("unsupported user")
	ErrInvalidFilename  = errors.New("invalid filename")
	ErrInvalidPassword  = errors.New("invalid password")
	ErrNotFound         = errors.New("not found")
	ErrCorruptedData    = errors.New("corrupted ciphertext")
	ErrSystemDestroyed  = errors.New("system destroyed")
	ErrInvalidTimeout   = errors.New("timeout must be off (0) or between 60s and 365d")
	ErrDuressTriggered  = errors.New("duress triggered")
)

type HybridPrivateKey struct {
	X25519    *ecdh.PrivateKey
	MLKEMSeed []byte // 64-byte FIPS 203 ML-KEM-1024 seed
}

func (k *HybridPrivateKey) Zeroize() {
	if k == nil {
		return
	}
	clear(k.MLKEMSeed)
	k.MLKEMSeed = nil
	k.X25519 = nil
}

type HybridPublicKey struct {
	X25519    *ecdh.PublicKey
	MLKEMEKey *mlkem.EncapsulationKey1024
}

type Status struct {
	LastCheckin    int64 `json:"last_checkin"`
	Destroyed      bool  `json:"destroyed"`
	TimeoutSeconds int64 `json:"timeout_seconds"`
	HMACValid      bool  `json:"-"`
	Tampered       bool  `json:"-"`
}

type FileEntry struct {
	FileID     string `json:"file_id"`
	Name       string `json:"name"`
	SizeBytes  int64  `json:"size_bytes"`
	DiskBytes  int64  `json:"disk_bytes"`
	UploadedAt int64  `json:"uploaded_at"`
}

type manifestMeta struct {
	Name       string `json:"name"`
	SizeBytes  int64  `json:"size_bytes"`
	UploadedAt int64  `json:"uploaded_at"`
}

type Manager struct {
	BaseDir        string
	AuditDir       string
	DefaultTimeout time.Duration
	KDFMinIter     int

	statusMu      sync.RWMutex
	destroyMu     sync.Mutex
	manifestMu    sync.Mutex
	statusHMACKey []byte
}

func NewManager(baseDir, auditDir string, defaultTimeout time.Duration, kdfIter int) *Manager {
	if defaultTimeout < 0 {
		defaultTimeout = 0
	}
	if kdfIter < 10000 {
		kdfIter = 310000
	}
	return &Manager{
		BaseDir:        baseDir,
		AuditDir:       auditDir,
		DefaultTimeout: defaultTimeout,
		KDFMinIter:     kdfIter,
	}
}

func (m *Manager) KeyDir() string         { return filepath.Join(m.BaseDir, "keys") }
func (m *Manager) VaultDir() string       { return filepath.Join(m.BaseDir, "vault") }
func (m *Manager) StatusFile() string     { return filepath.Join(m.BaseDir, "status.json") }
func (m *Manager) StatusHMACFile() string { return filepath.Join(m.BaseDir, "status.hmac") }
func (m *Manager) StatusKeyFile() string  { return filepath.Join(m.KeyDir(), "status.key") }
func (m *Manager) NotesConfigFile() string {
	return filepath.Join(m.BaseDir, "notes_config.json")
}
func (m *Manager) CheckinHashPath() string { return filepath.Join(m.KeyDir(), "checkin.hash") }
func (m *Manager) DuressHashPath() string  { return filepath.Join(m.KeyDir(), "duress.hash") }

func (m *Manager) EnsureDirs() error {
	if err := os.MkdirAll(m.KeyDir(), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(m.VaultDir(), 0o700); err != nil {
		return err
	}
	_ = os.Chmod(m.KeyDir(), 0o700)
	_ = os.Chmod(m.VaultDir(), 0o700)
	return nil
}

func SetAdminUser(name string) {
	n := strings.TrimSpace(name)
	valid := len(n) >= 2 && len(n) <= 32 && n != "user1" && n != "user2" && n != "user3"
	if valid {
		for _, r := range n {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
				valid = false
				break
			}
		}
	}
	if !valid {
		n = "admin"
	}
	AdminUser = n
	SupportedUsers = []string{AdminUser, "user1", "user2", "user3"}
}

func ValidateUsername(username string) error {
	for _, u := range SupportedUsers {
		if u == username {
			return nil
		}
	}
	return ErrUnsupportedUser
}

func NormalizeFilename(filename string) (string, error) {
	if filename == "" {
		return "", ErrInvalidFilename
	}
	base := filepath.Base(filename)
	if base != filename || base == "." || base == ".." || strings.ContainsAny(base, `/\`) {
		return "", ErrInvalidFilename
	}
	for _, r := range base {
		if r < 32 {
			return "", ErrInvalidFilename
		}
	}
	return base, nil
}

func AtomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	_ = tmp.Chmod(mode)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	_ = os.Chmod(path, mode)
	return nil
}

func (m *Manager) UserKeyPath(username string) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	return filepath.Join(m.KeyDir(), username+".key"), nil
}

func (m *Manager) UserPubPath(username string) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	return filepath.Join(m.KeyDir(), username+".pub"), nil
}

func (m *Manager) NoteKeyPath(username string) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	return filepath.Join(m.KeyDir(), username+".notes.key"), nil
}

func (m *Manager) NotePubPath(username string) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	return filepath.Join(m.KeyDir(), username+".notes.pub"), nil
}

func (m *Manager) UserVaultPath(username string) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	p := filepath.Join(m.VaultDir(), username)
	if err := os.MkdirAll(p, 0o700); err != nil {
		return "", err
	}
	return p, nil
}

func (m *Manager) NotesRoot(username string) (string, error) {
	vp, err := m.UserVaultPath(username)
	if err != nil {
		return "", err
	}
	p := filepath.Join(vp, "notes")
	if err := os.MkdirAll(p, 0o700); err != nil {
		return "", err
	}
	return p, nil
}

func (m *Manager) NoteDir(username, noteID string) (string, error) {
	safeID, err := NormalizeFilename(noteID)
	if err != nil {
		return "", err
	}
	root, err := m.NotesRoot(username)
	if err != nil {
		return "", err
	}
	p := filepath.Join(root, safeID)
	if filepath.Dir(p) != root {
		return "", ErrInvalidFilename
	}
	if err := os.MkdirAll(p, 0o700); err != nil {
		return "", err
	}
	return p, nil
}

func (m *Manager) AdminInitialized() bool {
	kp, _ := m.UserKeyPath(AdminUser)
	_, err := os.Stat(kp)
	return err == nil
}

func (m *Manager) PrivateKeyIsCurrent(keyPath string) bool {
	b, err := os.ReadFile(keyPath)
	if err != nil {
		return false
	}
	var rec struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return false
	}
	return rec.Version == ZKPrivateKeyVersion || rec.Version == PrivateKeyVersion
}

func (m *Manager) RequiresReinit() bool {
	kp, _ := m.UserKeyPath(AdminUser)
	if _, err := os.Stat(kp); err != nil {
		return false
	}
	return !m.PrivateKeyIsCurrent(kp)
}

type secretHashRecord struct {
	Version string `json:"version"`
	KDF     string `json:"kdf"`
	Iter    int    `json:"iter,omitempty"`
	Time    uint32 `json:"time,omitempty"`
	Memory  uint32 `json:"memory,omitempty"`
	Threads uint8  `json:"threads,omitempty"`
	Salt    string `json:"salt"`
	Hash    string `json:"hash"`
}

func (m *Manager) encodeSecretHash(secret string) ([]byte, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	dk := argon2.IDKey([]byte(secret), salt, Argon2Time, Argon2Memory, Argon2Threads, keyLen)
	defer clear(dk)
	rec := secretHashRecord{
		Version: SecretHashVersion,
		KDF:     "argon2id",
		Time:    Argon2Time,
		Memory:  Argon2Memory,
		Threads: Argon2Threads,
		Salt:    base64.StdEncoding.EncodeToString(salt),
		Hash:    base64.StdEncoding.EncodeToString(dk),
	}
	return json.Marshal(rec)
}

func (m *Manager) verifySecretFile(path, secret string) bool {
	if secret == "" {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var rec secretHashRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(rec.Salt)
	if err != nil {
		return false
	}
	expected, err := base64.StdEncoding.DecodeString(rec.Hash)
	if err != nil || len(expected) == 0 {
		return false
	}
	if rec.Version == SecretHashVersion && rec.KDF == "argon2id" {
		if rec.Time < 1 || rec.Memory < 8*1024 || rec.Threads < 1 {
			return false
		}
		dk := argon2.IDKey([]byte(secret), salt, rec.Time, rec.Memory, rec.Threads, uint32(len(expected)))
		defer clear(dk)
		return hmac.Equal(dk, expected)
	}
	if rec.Version == LegacyHashVersion && rec.Iter >= 10000 {
		dk, err := pbkdf2.Key(sha3.New256, secret, salt, rec.Iter, len(expected))
		if err != nil {
			return false
		}
		defer clear(dk)
		return hmac.Equal(dk, expected)
	}
	return false
}

type privateKeyRecord struct {
	Version    string `json:"version"`
	Suite      string `json:"suite"`
	KDF        string `json:"kdf"`
	Iter       int    `json:"iter,omitempty"`
	Time       uint32 `json:"time,omitempty"`
	Memory     uint32 `json:"memory,omitempty"`
	Threads    uint8  `json:"threads,omitempty"`
	Cipher     string `json:"cipher"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type privateKeyInner struct {
	X25519Priv string `json:"x25519_priv"`
	MLKEMSeed  string `json:"mlkem1024_seed"`
}

type publicKeyRecord struct {
	Version   string `json:"version"`
	Suite     string `json:"suite"`
	X25519Pub string `json:"x25519_pub"`
	MLKEMEK   string `json:"mlkem1024_ek"`
}

func (m *Manager) CreateUserKeys(username, password string) error {
	kp, err := m.UserKeyPath(username)
	if err != nil {
		return err
	}
	pp, err := m.UserPubPath(username)
	if err != nil {
		return err
	}
	return m.createKeyPair(kp, pp, password)
}

func (m *Manager) CreateNoteKeys(username, password string) error {
	kp, err := m.NoteKeyPath(username)
	if err != nil {
		return err
	}
	pp, err := m.NotePubPath(username)
	if err != nil {
		return err
	}
	return m.createKeyPair(kp, pp, password)
}

func (m *Manager) createKeyPair(privPath, pubPath, password string) error {
	if err := m.EnsureDirs(); err != nil {
		return err
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return err
	}
	seed := dk.Bytes()
	defer clear(seed)

	innerBytes, err := json.Marshal(privateKeyInner{
		X25519Priv: base64.StdEncoding.EncodeToString(xPriv.Bytes()),
		MLKEMSeed:  base64.StdEncoding.EncodeToString(seed),
	})
	if err != nil {
		return err
	}
	defer clear(innerBytes)

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	nonce := make([]byte, gcmNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	kek := argon2.IDKey([]byte(password), salt, Argon2Time, Argon2Memory, Argon2Threads, keyLen)
	defer clear(kek)

	block, err := aes.NewCipher(kek)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce, innerBytes, []byte(PrivateKeyVersion))

	privRec, err := json.Marshal(privateKeyRecord{
		Version:    PrivateKeyVersion,
		Suite:      CipherSuiteName,
		KDF:        "argon2id",
		Time:       Argon2Time,
		Memory:     Argon2Memory,
		Threads:    Argon2Threads,
		Cipher:     "AES-256-GCM",
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	})
	if err != nil {
		return err
	}
	if err := AtomicWrite(privPath, privRec, 0o600); err != nil {
		return err
	}

	pubRec, err := json.Marshal(publicKeyRecord{
		Version:   PublicKeyVersion,
		Suite:     CipherSuiteName,
		X25519Pub: base64.StdEncoding.EncodeToString(xPriv.PublicKey().Bytes()),
		MLKEMEK:   base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
	})
	if err != nil {
		return err
	}
	return AtomicWrite(pubPath, pubRec, 0o644)
}

func (m *Manager) LoadPrivateKey(username, password string) (*HybridPrivateKey, error) {
	kp, err := m.UserKeyPath(username)
	if err != nil {
		return nil, err
	}
	return m.loadPrivateKeyFile(kp, password)
}

func (m *Manager) LoadNotePrivateKey(username, password string) (*HybridPrivateKey, error) {
	kp, err := m.NoteKeyPath(username)
	if err != nil {
		return nil, err
	}
	return m.loadPrivateKeyFile(kp, password)
}

func (m *Manager) loadPrivateKeyFile(keyPath, password string) (*HybridPrivateKey, error) {
	if password == "" {
		return nil, ErrInvalidPassword
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var rec privateKeyRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Version != PrivateKeyVersion {
		return nil, ErrInvalidPassword
	}
	salt, err := base64.StdEncoding.DecodeString(rec.Salt)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	nonce, err := base64.StdEncoding.DecodeString(rec.Nonce)
	if err != nil || len(nonce) != gcmNonceLen {
		return nil, ErrInvalidPassword
	}
	ct, err := base64.StdEncoding.DecodeString(rec.Ciphertext)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	var kek []byte
	if rec.KDF == "argon2id" {
		if rec.Time < 1 || rec.Memory < 8*1024 || rec.Threads < 1 {
			return nil, ErrInvalidPassword
		}
		kek = argon2.IDKey([]byte(password), salt, rec.Time, rec.Memory, rec.Threads, keyLen)
	} else {
		if rec.Iter < 10000 {
			return nil, ErrInvalidPassword
		}
		kek, err = pbkdf2.Key(sha3.New256, password, salt, rec.Iter, keyLen)
		if err != nil {
			return nil, ErrInvalidPassword
		}
	}
	defer clear(kek)

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(PrivateKeyVersion))
	if err != nil {
		return nil, ErrInvalidPassword
	}
	defer clear(plain)

	var inner privateKeyInner
	if err := json.Unmarshal(plain, &inner); err != nil {
		return nil, ErrInvalidPassword
	}
	xBytes, err := base64.StdEncoding.DecodeString(inner.X25519Priv)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	defer clear(xBytes)
	xPriv, err := ecdh.X25519().NewPrivateKey(xBytes)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	seed, err := base64.StdEncoding.DecodeString(inner.MLKEMSeed)
	if err != nil || len(seed) != mlkem.SeedSize {
		return nil, ErrInvalidPassword
	}
	return &HybridPrivateKey{X25519: xPriv, MLKEMSeed: seed}, nil
}

func (m *Manager) loadPublicKeyFile(pubPath string) (*HybridPublicKey, error) {
	raw, err := os.ReadFile(pubPath)
	if err != nil {
		return nil, err
	}
	var rec publicKeyRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Version != PublicKeyVersion {
		return nil, ErrCorruptedData
	}
	xBytes, err := base64.StdEncoding.DecodeString(rec.X25519Pub)
	if err != nil {
		return nil, ErrCorruptedData
	}
	xPub, err := ecdh.X25519().NewPublicKey(xBytes)
	if err != nil {
		return nil, ErrCorruptedData
	}
	ekBytes, err := base64.StdEncoding.DecodeString(rec.MLKEMEK)
	if err != nil {
		return nil, ErrCorruptedData
	}
	ek, err := mlkem.NewEncapsulationKey1024(ekBytes)
	if err != nil {
		return nil, ErrCorruptedData
	}
	return &HybridPublicKey{X25519: xPub, MLKEMEKey: ek}, nil
}

func deriveHybridAESKey(ssX25519, ssPQ, ephemPub, mlkemCT []byte) ([]byte, error) {
	ctHash := sha3.Sum256(mlkemCT)
	salt := make([]byte, 0, len(ephemPub)+len(ctHash))
	salt = append(salt, ephemPub...)
	salt = append(salt, ctHash[:]...)

	ikm := make([]byte, 0, len(ssX25519)+len(ssPQ))
	ikm = append(ikm, ssX25519...)
	ikm = append(ikm, ssPQ...)
	defer clear(ikm)

	return hkdf.Key(sha3.New256, ikm, salt, hkdfInfo, keyLen)
}

func (m *Manager) EncryptPayload(plaintext []byte, pubKeyPath, targetPath string) error {
	pub, err := m.loadPublicKeyFile(pubKeyPath)
	if err != nil {
		return err
	}

	ephemPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ephemPubBytes := ephemPriv.PublicKey().Bytes()
	ssX25519, err := ephemPriv.ECDH(pub.X25519)
	if err != nil {
		return err
	}
	defer clear(ssX25519)

	ssPQ, mlkemCT := pub.MLKEMEKey.Encapsulate()
	defer clear(ssPQ)

	aesKey, err := deriveHybridAESKey(ssX25519, ssPQ, ephemPubBytes, mlkemCT)
	if err != nil {
		return err
	}
	defer clear(aesKey)

	nonce := make([]byte, gcmNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}

	headerLen := len(payloadMagic) + x25519PubLen + mlkem.CiphertextSize1024 + gcmNonceLen
	out := make([]byte, 0, headerLen+len(plaintext)+16)
	out = append(out, payloadMagic...)
	out = append(out, ephemPubBytes...)
	out = append(out, mlkemCT...)
	out = append(out, nonce...)
	header := out[:headerLen]

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	out = gcm.Seal(out, nonce, plaintext, header)
	return AtomicWrite(targetPath, out, 0o600)
}

func (m *Manager) DecryptPayload(encryptedPath string, priv *HybridPrivateKey) ([]byte, error) {
	if priv == nil || priv.X25519 == nil || len(priv.MLKEMSeed) != mlkem.SeedSize {
		return nil, ErrInvalidPassword
	}
	data, err := os.ReadFile(encryptedPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	headerLen := len(payloadMagic) + x25519PubLen + mlkem.CiphertextSize1024 + gcmNonceLen
	if len(data) < headerLen+16 {
		return nil, ErrCorruptedData
	}
	if string(data[:len(payloadMagic)]) != payloadMagic {
		return nil, ErrCorruptedData
	}

	off := len(payloadMagic)
	ephemPubBytes := data[off : off+x25519PubLen]
	off += x25519PubLen
	mlkemCT := data[off : off+mlkem.CiphertextSize1024]
	off += mlkem.CiphertextSize1024
	nonce := data[off : off+gcmNonceLen]
	header := data[:headerLen]
	ciphertext := data[headerLen:]

	ephemPub, err := ecdh.X25519().NewPublicKey(ephemPubBytes)
	if err != nil {
		return nil, ErrCorruptedData
	}
	ssX25519, err := priv.X25519.ECDH(ephemPub)
	if err != nil {
		return nil, ErrCorruptedData
	}
	defer clear(ssX25519)

	dk, err := mlkem.NewDecapsulationKey1024(priv.MLKEMSeed)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	ssPQ, err := dk.Decapsulate(mlkemCT)
	if err != nil {
		return nil, ErrCorruptedData
	}
	defer clear(ssPQ)

	aesKey, err := deriveHybridAESKey(ssX25519, ssPQ, ephemPubBytes, mlkemCT)
	if err != nil {
		return nil, err
	}
	defer clear(aesKey)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	return plain, nil
}

func (m *Manager) InitAdmin(password, checkinCode string, timeout time.Duration) error {
	_ = os.RemoveAll(m.KeyDir())
	m.resetStatusKeyCache()
	if err := m.EnsureDirs(); err != nil {
		return err
	}
	if err := m.CreateUserKeys(AdminUser, password); err != nil {
		return err
	}
	if _, err := m.UserVaultPath(AdminUser); err != nil {
		return err
	}
	if err := m.SetCheckinCode(checkinCode); err != nil {
		return err
	}
	return m.UpdateCheckin(timeout)
}

func (m *Manager) SetCheckinCode(code string) error {
	if code == "" {
		return nil
	}
	b, err := m.encodeSecretHash(code)
	if err != nil {
		return err
	}
	return AtomicWrite(m.CheckinHashPath(), b, 0o600)
}

func (m *Manager) SetDuressCode(code string) error {
	if code == "" {
		return nil
	}
	b, err := m.encodeSecretHash(code)
	if err != nil {
		return err
	}
	return AtomicWrite(m.DuressHashPath(), b, 0o600)
}

func (m *Manager) VerifyCheckin(code string) bool {
	return m.verifySecretFile(m.CheckinHashPath(), code)
}

func (m *Manager) VerifyDuress(code string) bool {
	return m.verifySecretFile(m.DuressHashPath(), code)
}

func (m *Manager) AuthenticateUser(username, password string) (string, error) {
	if password == "" {
		return "", ErrInvalidPassword
	}
	if m.VerifyDuress(password) {
		m.DestroyAll()
		return "", ErrDuressTriggered
	}
	if err := ValidateUsername(username); err != nil {
		return "", ErrInvalidPassword
	}
	priv, err := m.LoadPrivateKey(username, password)
	if err != nil {
		return "", ErrInvalidPassword
	}
	priv.Zeroize()
	return username, nil
}

func randomHexID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (m *Manager) manifestPath(username string) (string, error) {
	vp, err := m.UserVaultPath(username)
	if err != nil {
		return "", err
	}
	return filepath.Join(vp, ".manifest.json"), nil
}

func (m *Manager) loadManifestUnlocked(username string) map[string]manifestMeta {
	mp, err := m.manifestPath(username)
	if err != nil {
		return map[string]manifestMeta{}
	}
	raw, err := os.ReadFile(mp)
	if err != nil {
		return map[string]manifestMeta{}
	}
	out := map[string]manifestMeta{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func (m *Manager) saveManifestUnlocked(username string, manifest map[string]manifestMeta) error {
	mp, err := m.manifestPath(username)
	if err != nil {
		return err
	}
	b, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	return AtomicWrite(mp, b, 0o600)
}

func (m *Manager) ListUserFiles(username string) ([]FileEntry, error) {
	vp, err := m.UserVaultPath(username)
	if err != nil {
		return nil, err
	}
	m.manifestMu.Lock()
	defer m.manifestMu.Unlock()

	manifest := m.loadManifestUnlocked(username)
	entries := make([]FileEntry, 0, len(manifest))
	for fid, meta := range manifest {
		diskPath := filepath.Join(vp, fid+".aes")
		info, err := os.Stat(diskPath)
		if err != nil || info.IsDir() {
			continue
		}
		entries = append(entries, FileEntry{
			FileID:     fid,
			Name:       meta.Name,
			SizeBytes:  meta.SizeBytes,
			DiskBytes:  info.Size(),
			UploadedAt: meta.UploadedAt,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].UploadedAt == entries[j].UploadedAt {
			return entries[i].Name < entries[j].Name
		}
		return entries[i].UploadedAt > entries[j].UploadedAt
	})
	return entries, nil
}

func (m *Manager) UserHasFiles(username string) bool {
	files, err := m.ListUserFiles(username)
	return err == nil && len(files) > 0
}

func (m *Manager) ResolveUserFile(username, identifier string) (fileID, displayName, diskPath string, err error) {
	vp, err := m.UserVaultPath(username)
	if err != nil {
		return "", "", "", err
	}
	ident := strings.TrimSpace(identifier)
	if ident == "" {
		return "", "", "", ErrNotFound
	}
	m.manifestMu.Lock()
	defer m.manifestMu.Unlock()

	manifest := m.loadManifestUnlocked(username)
	if meta, ok := manifest[ident]; ok {
		dp := filepath.Join(vp, ident+".aes")
		if info, sErr := os.Stat(dp); sErr == nil && !info.IsDir() {
			return ident, meta.Name, dp, nil
		}
	}
	if len(ident) >= 6 {
		var matches []string
		for fid := range manifest {
			if strings.HasPrefix(fid, ident) {
				matches = append(matches, fid)
			}
		}
		if len(matches) == 1 {
			fid := matches[0]
			dp := filepath.Join(vp, fid+".aes")
			if info, sErr := os.Stat(dp); sErr == nil && !info.IsDir() {
				return fid, manifest[fid].Name, dp, nil
			}
		}
	}
	stripped := strings.TrimSuffix(ident, ".aes")
	for fid, meta := range manifest {
		if meta.Name == ident || meta.Name == stripped {
			dp := filepath.Join(vp, fid+".aes")
			if info, sErr := os.Stat(dp); sErr == nil && !info.IsDir() {
				return fid, meta.Name, dp, nil
			}
		}
	}
	return "", "", "", ErrNotFound
}

func (m *Manager) EncryptFile(content []byte, filename, username string) (FileEntry, error) {
	safeName, err := NormalizeFilename(filename)
	if err != nil {
		return FileEntry{}, err
	}
	pubPath, err := m.UserPubPath(username)
	if err != nil {
		return FileEntry{}, err
	}
	vp, err := m.UserVaultPath(username)
	if err != nil {
		return FileEntry{}, err
	}

	m.manifestMu.Lock()
	defer m.manifestMu.Unlock()

	manifest := m.loadManifestUnlocked(username)
	fileID := ""
	for fid, meta := range manifest {
		if meta.Name == safeName {
			fileID = fid
			break
		}
	}
	if fileID == "" {
		fileID = randomHexID()
	}

	targetPath := filepath.Join(vp, fileID+".aes")
	if err := m.EncryptPayload(content, pubPath, targetPath); err != nil {
		return FileEntry{}, err
	}
	now := time.Now().Unix()
	meta := manifestMeta{
		Name:       safeName,
		SizeBytes:  int64(len(content)),
		UploadedAt: now,
	}
	manifest[fileID] = meta
	if err := m.saveManifestUnlocked(username, manifest); err != nil {
		return FileEntry{}, err
	}
	info, _ := os.Stat(targetPath)
	diskBytes := int64(0)
	if info != nil {
		diskBytes = info.Size()
	}
	return FileEntry{
		FileID:     fileID,
		Name:       safeName,
		SizeBytes:  meta.SizeBytes,
		DiskBytes:  diskBytes,
		UploadedAt: now,
	}, nil
}

func (m *Manager) DecryptFile(identifier, username string, priv *HybridPrivateKey) (string, []byte, error) {
	_, displayName, diskPath, err := m.ResolveUserFile(username, identifier)
	if err != nil {
		return "", nil, err
	}
	plain, err := m.DecryptPayload(diskPath, priv)
	if err != nil {
		return "", nil, err
	}
	return displayName, plain, nil
}

func (m *Manager) DeleteFile(identifier, username string) (string, string, error) {
	fileID, displayName, diskPath, err := m.ResolveUserFile(username, identifier)
	if err != nil {
		return "", "", err
	}
	m.SecureDeletePath(diskPath, 1)
	m.manifestMu.Lock()
	defer m.manifestMu.Unlock()
	manifest := m.loadManifestUnlocked(username)
	delete(manifest, fileID)
	_ = m.saveManifestUnlocked(username, manifest)
	return fileID, displayName, nil
}

func (m *Manager) VaultSizeBytes() int64 {
	var total int64
	_ = filepath.Walk(m.VaultDir(), func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

func (m *Manager) resetStatusKeyCache() {
	m.statusMu.Lock()
	clear(m.statusHMACKey)
	m.statusHMACKey = nil
	m.statusMu.Unlock()
}

func (m *Manager) getOrGenStatusKeyUnlocked() []byte {
	if len(m.statusHMACKey) == 32 {
		if _, err := os.Stat(m.StatusKeyFile()); os.IsNotExist(err) {
			_ = AtomicWrite(m.StatusKeyFile(), m.statusHMACKey, 0o600)
		}
		return m.statusHMACKey
	}
	if b, err := os.ReadFile(m.StatusKeyFile()); err == nil && len(b) == 32 {
		m.statusHMACKey = b
		return b
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	_ = AtomicWrite(m.StatusKeyFile(), key, 0o600)
	m.statusHMACKey = key
	return key
}

func (m *Manager) computeStatusHMACUnlocked(st Status) string {
	key := m.getOrGenStatusKeyUnlocked()
	raw, _ := json.Marshal(st)
	mac := hmac.New(func() hash.Hash { return sha3.New256() }, key)
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

func (m *Manager) writeStatusUnlocked(st Status) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := AtomicWrite(m.StatusFile(), raw, 0o600); err != nil {
		return err
	}
	mac := m.computeStatusHMACUnlocked(st)
	return AtomicWrite(m.StatusHMACFile(), []byte(mac), 0o600)
}

// UpdateCheckin refreshes LastCheckin.
// Pass timeout < 0 to preserve existing TimeoutSeconds; timeout == 0 disables auto-destruct; timeout > 0 sets it explicitly.
func (m *Manager) UpdateCheckin(timeout time.Duration) error {
	_ = os.MkdirAll(m.BaseDir, 0o700)
	m.statusMu.Lock()
	defer m.statusMu.Unlock()

	var timeoutSecs int64
	if timeout < 0 {
		if raw, err := os.ReadFile(m.StatusFile()); err == nil {
			var prev Status
			if json.Unmarshal(raw, &prev) == nil && prev.TimeoutSeconds >= 0 {
				timeoutSecs = prev.TimeoutSeconds
			}
		}
	} else {
		timeoutSecs = int64(timeout.Seconds())
	}
	st := Status{
		LastCheckin:    time.Now().Unix(),
		Destroyed:      false,
		TimeoutSeconds: timeoutSecs,
	}
	return m.writeStatusUnlocked(st)
}

func (m *Manager) SetCheckinTimeout(timeout time.Duration) (Status, error) {
	secs := int64(timeout.Seconds())
	if secs != 0 && (secs < minTimeoutSecs || secs > maxTimeoutSecs) {
		return Status{}, ErrInvalidTimeout
	}
	m.statusMu.Lock()
	defer m.statusMu.Unlock()

	cur := m.getStatusUnlocked()
	if cur.Destroyed || cur.Tampered {
		return Status{}, ErrSystemDestroyed
	}
	last := cur.LastCheckin
	// Reset timer when enabling auto-destruct from disabled state
	if last == 0 || (cur.TimeoutSeconds == 0 && secs > 0) {
		last = time.Now().Unix()
	}
	st := Status{
		LastCheckin:    last,
		Destroyed:      false,
		TimeoutSeconds: secs,
		HMACValid:      true,
	}
	if err := m.writeStatusUnlocked(st); err != nil {
		return Status{}, err
	}
	return st, nil
}

func (m *Manager) GetStatus() Status {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	return m.getStatusUnlocked()
}

func (m *Manager) getStatusUnlocked() Status {
	defSecs := int64(m.DefaultTimeout.Seconds())
	raw, err := os.ReadFile(m.StatusFile())
	if os.IsNotExist(err) {
		return Status{LastCheckin: 0, Destroyed: false, TimeoutSeconds: defSecs}
	}
	if err != nil {
		return Status{Destroyed: true, TimeoutSeconds: defSecs, Tampered: true}
	}

	var st Status
	if err := json.Unmarshal(raw, &st); err != nil {
		return Status{Destroyed: true, TimeoutSeconds: defSecs, Tampered: true}
	}

	// Fail closed: missing status.hmac when status.json exists is treated as tampering
	hmacRaw, err := os.ReadFile(m.StatusHMACFile())
	if err != nil {
		return Status{Destroyed: true, TimeoutSeconds: defSecs, Tampered: true}
	}
	storedHMAC := strings.TrimSpace(string(hmacRaw))
	expectedHMAC := m.computeStatusHMACUnlocked(st)
	if !hmac.Equal([]byte(storedHMAC), []byte(expectedHMAC)) {
		return Status{Destroyed: true, TimeoutSeconds: defSecs, Tampered: true}
	}

	if st.TimeoutSeconds < 0 {
		st.TimeoutSeconds = 0
	}
	st.HMACValid = true
	return st
}

func (m *Manager) ShredFile(path string, passes int) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return
	}
	if shredBin, err := exec.LookPath("shred"); err == nil {
		_ = exec.Command(shredBin, "-u", "-z", "-n", fmt.Sprintf("%d", max(1, passes)), path).Run()
		if _, err := os.Stat(path); err == nil {
			_ = os.Remove(path)
		}
		return
	}
	size := info.Size()
	if size > 0 {
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			buf := make([]byte, 64*1024)
			for p := 0; p < max(1, passes); p++ {
				_, _ = f.Seek(0, 0)
				rem := size
				for rem > 0 {
					chunk := int64(len(buf))
					if rem < chunk {
						chunk = rem
					}
					_, _ = rand.Read(buf[:chunk])
					_, _ = f.Write(buf[:chunk])
					rem -= chunk
				}
				_ = f.Sync()
			}
			clear(buf)
			_, _ = f.Seek(0, 0)
			rem := size
			for rem > 0 {
				chunk := int64(len(buf))
				if rem < chunk {
					chunk = rem
				}
				_, _ = f.Write(buf[:chunk])
				rem -= chunk
			}
			_ = f.Sync()
			_ = f.Close()
		}
	}
	_ = os.Remove(path)
}

func (m *Manager) shredTree(root string, passes int) {
	var files []string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	for i := len(files) - 1; i >= 0; i-- {
		m.ShredFile(files[i], passes)
	}
}

func (m *Manager) SecureDeletePath(path string, passes int) {
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if !info.IsDir() {
		m.ShredFile(path, passes)
		return
	}
	m.shredTree(path, passes)
	_ = os.RemoveAll(path)
}

func (m *Manager) wipeArtifacts() {
	candidates := []string{
		m.NotesConfigFile(),
		filepath.Join(m.AuditDir, "audit.log"),
		filepath.Join(m.AuditDir, "audit.hash"),
		filepath.Join(m.BaseDir, "runtime_state.sqlite3"),
		filepath.Join(m.BaseDir, "runtime_state.sqlite3-wal"),
		filepath.Join(m.BaseDir, "runtime_state.sqlite3-shm"),
	}
	for _, c := range candidates {
		m.ShredFile(c, 1)
	}
}

func (m *Manager) DestroyAll() {
	m.destroyMu.Lock()
	defer m.destroyMu.Unlock()

	m.shredTree(m.KeyDir(), 3)
	_ = os.RemoveAll(m.KeyDir())

	m.shredTree(m.VaultDir(), 1)
	_ = os.RemoveAll(m.VaultDir())

	m.wipeArtifacts()

	_ = os.MkdirAll(m.BaseDir, 0o700)
	m.resetStatusKeyCache()
	m.statusMu.Lock()
	_ = m.writeStatusUnlocked(Status{
		LastCheckin:    0,
		Destroyed:      true,
		TimeoutSeconds: int64(m.DefaultTimeout.Seconds()),
	})
	m.statusMu.Unlock()
}

func (m *Manager) ResetSystem() {
	m.destroyMu.Lock()
	defer m.destroyMu.Unlock()

	_ = os.MkdirAll(m.BaseDir, 0o700)
	_ = os.RemoveAll(m.KeyDir())
	_ = os.RemoveAll(m.VaultDir())
	m.wipeArtifacts()
	m.resetStatusKeyCache()

	m.statusMu.Lock()
	_ = m.writeStatusUnlocked(Status{
		LastCheckin:    0,
		Destroyed:      false,
		TimeoutSeconds: int64(m.DefaultTimeout.Seconds()),
	})
	m.statusMu.Unlock()
	_ = m.EnsureDirs()
}
