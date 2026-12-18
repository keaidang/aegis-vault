package crypto

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ZKPrivateKeyVersion = "aegis-key-v5-zk"
	ZKPublicKeyVersion  = "aegis-pub-v5-zk"
	ZKSecretAuthVersion = "ed25519-argon2id-v1"
	ZKDuressAuthVersion = "ed25519-argon2id-duress-v2"
)

type KDFParams struct {
	KDF     string `json:"kdf"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
	Salt    string `json:"salt"`
}

type zkPrivKeyRecord struct {
	Version    string `json:"version"`
	Suite      string `json:"suite"`
	KDF        string `json:"kdf"`
	Time       uint32 `json:"time"`
	Memory     uint32 `json:"memory"`
	Threads    uint8  `json:"threads"`
	Salt       string `json:"salt"`
	AuthPub    string `json:"auth_pub"`
	Cipher     string `json:"cipher"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type zkPubKeyRecord struct {
	Version   string `json:"version"`
	Suite     string `json:"suite"`
	X25519Pub string `json:"x25519_pub"`
	MLKEMEK   string `json:"mlkem1024_ek"`
}

type zkSecretAuthRecord struct {
	Version    string `json:"version"`
	KDF        string `json:"kdf"`
	Time       uint32 `json:"time"`
	Memory     uint32 `json:"memory"`
	Threads    uint8  `json:"threads"`
	Salt       string `json:"salt"`
	AuthPub    string `json:"auth_pub"`
	DecoyNonce string `json:"decoy_nonce,omitempty"`
	DecoyCT    string `json:"decoy_ct,omitempty"`
}

func validateHexID(id string) (string, error) {
	id = strings.TrimSpace(strings.ToLower(id))
	if len(id) != 32 {
		return "", ErrInvalidFilename
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", ErrInvalidFilename
	}
	return id, nil
}

func validateAGV4Ciphertext(data []byte) error {
	headerLen := len(payloadMagic) + x25519PubLen + mlkem.CiphertextSize1024 + gcmNonceLen
	if len(data) < headerLen+16 || string(data[:len(payloadMagic)]) != payloadMagic {
		return ErrCorruptedData
	}
	return nil
}

func (m *Manager) validateAndStoreZKKeyPair(privPath, pubPath, privJSON, pubJSON string) error {
	if err := m.EnsureDirs(); err != nil {
		return err
	}
	var priv zkPrivKeyRecord
	if err := json.Unmarshal([]byte(privJSON), &priv); err != nil {
		return errors.New("invalid private key json")
	}
	if priv.Version != ZKPrivateKeyVersion || priv.KDF != "argon2id" || priv.Time < 1 || priv.Memory < 8*1024 || priv.Threads < 1 {
		return errors.New("invalid private key parameters")
	}
	if salt, err := base64.StdEncoding.DecodeString(priv.Salt); err != nil || len(salt) < 8 {
		return errors.New("invalid private key salt")
	}
	if ap, err := base64.StdEncoding.DecodeString(priv.AuthPub); err != nil || len(ap) != ed25519.PublicKeySize {
		return errors.New("invalid auth public key")
	}
	if nonce, err := base64.StdEncoding.DecodeString(priv.Nonce); err != nil || len(nonce) != gcmNonceLen {
		return errors.New("invalid private key nonce")
	}
	if ct, err := base64.StdEncoding.DecodeString(priv.Ciphertext); err != nil || len(ct) < 32 {
		return errors.New("invalid private key ciphertext")
	}

	var pub zkPubKeyRecord
	if err := json.Unmarshal([]byte(pubJSON), &pub); err != nil {
		return errors.New("invalid public key json")
	}
	if pub.Version != ZKPublicKeyVersion {
		return errors.New("invalid public key version")
	}
	xBytes, err := base64.StdEncoding.DecodeString(pub.X25519Pub)
	if err != nil {
		return errors.New("invalid x25519 pub")
	}
	if _, err := ecdh.X25519().NewPublicKey(xBytes); err != nil {
		return errors.New("invalid x25519 pub")
	}
	ekBytes, err := base64.StdEncoding.DecodeString(pub.MLKEMEK)
	if err != nil {
		return errors.New("invalid mlkem ek")
	}
	if _, err := mlkem.NewEncapsulationKey1024(ekBytes); err != nil {
		return errors.New("invalid mlkem ek")
	}

	privOut, _ := json.Marshal(priv)
	pubOut, _ := json.Marshal(pub)
	if err := AtomicWrite(privPath, privOut, 0o600); err != nil {
		return err
	}
	return AtomicWrite(pubPath, pubOut, 0o644)
}

func (m *Manager) StoreZKUserKeys(username, privJSON, pubJSON string) error {
	kp, err := m.UserKeyPath(username)
	if err != nil {
		return err
	}
	pp, err := m.UserPubPath(username)
	if err != nil {
		return err
	}
	return m.validateAndStoreZKKeyPair(kp, pp, privJSON, pubJSON)
}

func (m *Manager) StoreZKNoteKeys(username, privJSON, pubJSON string) error {
	kp, err := m.NoteKeyPath(username)
	if err != nil {
		return err
	}
	pp, err := m.NotePubPath(username)
	if err != nil {
		return err
	}
	return m.validateAndStoreZKKeyPair(kp, pp, privJSON, pubJSON)
}

func (m *Manager) StoreZKSecretAuth(path, secretAuthJSON string) error {
	var rec zkSecretAuthRecord
	if err := json.Unmarshal([]byte(secretAuthJSON), &rec); err != nil {
		return errors.New("invalid secret auth json")
	}
	if (rec.Version != ZKSecretAuthVersion && rec.Version != ZKDuressAuthVersion) || rec.KDF != "argon2id" || rec.Time < 1 || rec.Memory < 8*1024 || rec.Threads < 1 {
		return errors.New("invalid secret auth parameters")
	}
	if salt, err := base64.StdEncoding.DecodeString(rec.Salt); err != nil || len(salt) < 8 {
		return errors.New("invalid secret salt")
	}
	if ap, err := base64.StdEncoding.DecodeString(rec.AuthPub); err != nil || len(ap) != ed25519.PublicKeySize {
		return errors.New("invalid secret auth pubkey")
	}
	if rec.DecoyCT != "" {
		if dn, err := base64.StdEncoding.DecodeString(rec.DecoyNonce); err != nil || len(dn) != gcmNonceLen {
			return errors.New("invalid decoy nonce")
		}
		if dc, err := base64.StdEncoding.DecodeString(rec.DecoyCT); err != nil || len(dc) < 16 {
			return errors.New("invalid decoy ciphertext")
		}
	}
	out, _ := json.Marshal(rec)
	return AtomicWrite(path, out, 0o600)
}

func (m *Manager) InitAdminZK(privJSON, pubJSON, checkinAuthJSON string, timeout time.Duration) error {
	_ = os.RemoveAll(m.KeyDir())
	m.resetStatusKeyCache()
	if err := m.EnsureDirs(); err != nil {
		return err
	}
	if err := m.StoreZKUserKeys(AdminUser, privJSON, pubJSON); err != nil {
		return err
	}
	if _, err := m.UserVaultPath(AdminUser); err != nil {
		return err
	}
	if strings.TrimSpace(checkinAuthJSON) != "" {
		if err := m.StoreZKSecretAuth(m.CheckinHashPath(), checkinAuthJSON); err != nil {
			return err
		}
	}
	return m.UpdateCheckin(timeout)
}

func (m *Manager) GetKeyKDF(keyPath string) (*KDFParams, ed25519.PublicKey, bool) {
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, false
	}
	var rec zkPrivKeyRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Version != ZKPrivateKeyVersion {
		return nil, nil, false
	}
	ap, err := base64.StdEncoding.DecodeString(rec.AuthPub)
	if err != nil || len(ap) != ed25519.PublicKeySize {
		return nil, nil, false
	}
	return &KDFParams{
		KDF:     rec.KDF,
		Time:    rec.Time,
		Memory:  rec.Memory,
		Threads: rec.Threads,
		Salt:    rec.Salt,
	}, ed25519.PublicKey(ap), true
}

func (m *Manager) GetSecretKDF(path string) (*KDFParams, ed25519.PublicKey, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, false
	}
	var rec zkSecretAuthRecord
	if err := json.Unmarshal(raw, &rec); err != nil || (rec.Version != ZKSecretAuthVersion && rec.Version != ZKDuressAuthVersion) {
		return nil, nil, false
	}
	ap, err := base64.StdEncoding.DecodeString(rec.AuthPub)
	if err != nil || len(ap) != ed25519.PublicKeySize {
		return nil, nil, false
	}
	return &KDFParams{
		KDF:     rec.KDF,
		Time:    rec.Time,
		Memory:  rec.Memory,
		Threads: rec.Threads,
		Salt:    rec.Salt,
	}, ed25519.PublicKey(ap), true
}

// FakeKDF generates deterministic Argon2id KDF parameters for non-existent users
// so attackers cannot distinguish valid vs invalid usernames via challenge responses.
func (m *Manager) FakeKDF(label string) *KDFParams {
	m.statusMu.Lock()
	key := m.getOrGenStatusKeyUnlocked()
	m.statusMu.Unlock()
	mac := hmac.New(func() hash.Hash { return sha3.New256() }, key)
	mac.Write([]byte("fake-kdf:" + label))
	sum := mac.Sum(nil)
	return &KDFParams{
		KDF:     "argon2id",
		Time:    Argon2Time,
		Memory:  Argon2Memory,
		Threads: Argon2Threads,
		Salt:    base64.StdEncoding.EncodeToString(sum[:saltLen]),
	}
}

func VerifyEd25519Challenge(pub ed25519.PublicKey, msg, sigB64 string) bool {
	if len(pub) != ed25519.PublicKeySize || sigB64 == "" {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, []byte(msg), sig)
}

func (m *Manager) ReadRawFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (m *Manager) EncryptedManifestPath(username string) (string, error) {
	vp, err := m.UserVaultPath(username)
	if err != nil {
		return "", err
	}
	return filepath.Join(vp, ".manifest.aes"), nil
}

func (m *Manager) ReadEncryptedManifest(username string) ([]byte, error) {
	p, err := m.EncryptedManifestPath(username)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return b, nil
}

func (m *Manager) SaveEncryptedManifest(username string, ciphertext []byte) error {
	if err := validateAGV4Ciphertext(ciphertext); err != nil {
		return err
	}
	p, err := m.EncryptedManifestPath(username)
	if err != nil {
		return err
	}
	m.manifestMu.Lock()
	defer m.manifestMu.Unlock()
	return AtomicWrite(p, ciphertext, 0o600)
}

func (m *Manager) SaveEncryptedFileBlob(username, fileID string, ciphertext []byte) (string, int64, error) {
	if err := validateAGV4Ciphertext(ciphertext); err != nil {
		return "", 0, err
	}
	fid := strings.TrimSpace(fileID)
	if fid == "" {
		fid = randomHexID()
	} else {
		var err error
		fid, err = validateHexID(fid)
		if err != nil {
			return "", 0, err
		}
	}
	vp, err := m.UserVaultPath(username)
	if err != nil {
		return "", 0, err
	}
	target := filepath.Join(vp, fid+".aes")
	if err := AtomicWrite(target, ciphertext, 0o600); err != nil {
		return "", 0, err
	}
	return fid, int64(len(ciphertext)), nil
}

func (m *Manager) ReadEncryptedFileBlob(username, fileID string) ([]byte, error) {
	fid, err := validateHexID(fileID)
	if err != nil {
		return nil, ErrNotFound
	}
	vp, err := m.UserVaultPath(username)
	if err != nil {
		return nil, err
	}
	p := filepath.Join(vp, fid+".aes")
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return b, nil
}

func (m *Manager) DeleteEncryptedFileBlob(username, fileID string) error {
	fid, err := validateHexID(fileID)
	if err != nil {
		return ErrNotFound
	}
	vp, err := m.UserVaultPath(username)
	if err != nil {
		return err
	}
	p := filepath.Join(vp, fid+".aes")
	if _, err := os.Stat(p); os.IsNotExist(err) {
		return ErrNotFound
	}
	m.SecureDeletePath(p, 1)
	return nil
}

func (m *Manager) UserHasEncryptedFiles(username string) bool {
	vp, err := m.UserVaultPath(username)
	if err != nil {
		return false
	}
	entries, err := os.ReadDir(vp)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".aes") && e.Name() != ".manifest.aes" {
			return true
		}
	}
	return false
}

func (m *Manager) RequiresZKReinit() bool {
	kp, _ := m.UserKeyPath(AdminUser)
	b, err := os.ReadFile(kp)
	if err != nil {
		return false
	}
	var rec struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return true
	}
	return rec.Version != ZKPrivateKeyVersion
}

func (m *Manager) DuressExists() bool {
	_, err := os.Stat(m.DuressHashPath())
	return err == nil
}

// DestroyForDuress synchronously shreds all real user/note private keys (<10ms)
// so encrypted data is mathematically dead immediately even on sudden power-off,
// preserves duress.hash + refreshes status.json so decoy re-login/refresh stays seamless,
// and asynchronously shreds vault ciphertexts and audit artifacts in the background.
func (m *Manager) DestroyForDuress(timeoutSecs int64) {
	if timeoutSecs < 0 {
		timeoutSecs = 0
	}
	m.destroyMu.Lock()
	duressBase := filepath.Base(m.DuressHashPath())
	if entries, err := os.ReadDir(m.KeyDir()); err == nil {
		for _, e := range entries {
			if e.Name() == duressBase {
				continue
			}
			full := filepath.Join(m.KeyDir(), e.Name())
			if e.IsDir() {
				m.SecureDeletePath(full, 3)
			} else {
				m.ShredFile(full, 3)
			}
		}
	}
	m.resetStatusKeyCache()
	m.statusMu.Lock()
	_ = m.writeStatusUnlocked(Status{
		LastCheckin:    time.Now().Unix(),
		Destroyed:      false,
		TimeoutSeconds: timeoutSecs,
	})
	m.statusMu.Unlock()
	m.destroyMu.Unlock()

	go func() {
		m.destroyMu.Lock()
		defer m.destroyMu.Unlock()
		m.shredTree(m.VaultDir(), 1)
		_ = os.RemoveAll(m.VaultDir())
		m.wipeArtifacts()
		_ = os.MkdirAll(m.VaultDir(), 0o700)
	}()
}

// FormatDecoyKeyEnvelope formats a duress.hash record into wire-identical aegis-key-v5-zk
// and aegis-pub-v5-zk JSON envelopes. Only vaultPrivEnv carries the decoy ciphertext;
// notePrivEnv is a compact normal-sized envelope to avoid doubling payload size.
func (m *Manager) FormatDecoyKeyEnvelope(duressJSON string) (vaultPriv, vaultPub, notePriv, notePub string) {
	var rec zkSecretAuthRecord
	if err := json.Unmarshal([]byte(duressJSON), &rec); err != nil {
		return "", "", "", ""
	}
	nonce := rec.DecoyNonce
	ct := rec.DecoyCT
	if nonce == "" {
		b := make([]byte, gcmNonceLen)
		_, _ = rand.Read(b)
		nonce = base64.StdEncoding.EncodeToString(b)
	}
	if ct == "" {
		b := make([]byte, 192)
		_, _ = rand.Read(b)
		ct = base64.StdEncoding.EncodeToString(b)
	}
	vPrivRec := zkPrivKeyRecord{
		Version:    ZKPrivateKeyVersion,
		Suite:      CipherSuiteName,
		KDF:        rec.KDF,
		Time:       rec.Time,
		Memory:     rec.Memory,
		Threads:    rec.Threads,
		Salt:       rec.Salt,
		AuthPub:    rec.AuthPub,
		Cipher:     "AES-256-GCM",
		Nonce:      nonce,
		Ciphertext: ct,
	}
	vpb, _ := json.Marshal(vPrivRec)

	nNonce := make([]byte, gcmNonceLen)
	nCT := make([]byte, 192)
	_, _ = rand.Read(nNonce)
	_, _ = rand.Read(nCT)
	nPrivRec := zkPrivKeyRecord{
		Version:    ZKPrivateKeyVersion,
		Suite:      CipherSuiteName,
		KDF:        rec.KDF,
		Time:       rec.Time,
		Memory:     rec.Memory,
		Threads:    rec.Threads,
		Salt:       rec.Salt,
		AuthPub:    rec.AuthPub,
		Cipher:     "AES-256-GCM",
		Nonce:      base64.StdEncoding.EncodeToString(nNonce),
		Ciphertext: base64.StdEncoding.EncodeToString(nCT),
	}
	npb, _ := json.Marshal(nPrivRec)

	genFakePub := func() string {
		xPriv, err1 := ecdh.X25519().GenerateKey(rand.Reader)
		dk, err2 := mlkem.GenerateKey1024()
		var xPubB64, ekB64 string
		if err1 == nil {
			xPubB64 = base64.StdEncoding.EncodeToString(xPriv.PublicKey().Bytes())
		}
		if err2 == nil {
			ekB64 = base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
		}
		pub := zkPubKeyRecord{
			Version:   ZKPublicKeyVersion,
			Suite:     CipherSuiteName,
			X25519Pub: xPubB64,
			MLKEMEK:   ekB64,
		}
		b, _ := json.Marshal(pub)
		return string(b)
	}
	return string(vpb), genFakePub(), string(npb), genFakePub()
}

func (m *Manager) UpdateZKPrivateKeyOnly(privPath, privJSON string) error {
	var priv zkPrivKeyRecord
	if err := json.Unmarshal([]byte(privJSON), &priv); err != nil {
		return errors.New("invalid private key json")
	}
	if priv.Version != ZKPrivateKeyVersion || priv.KDF != "argon2id" || priv.Time < 1 || priv.Memory < 8*1024 || priv.Threads < 1 {
		return errors.New("invalid private key parameters")
	}
	if salt, err := base64.StdEncoding.DecodeString(priv.Salt); err != nil || len(salt) < 8 {
		return errors.New("invalid private key salt")
	}
	if ap, err := base64.StdEncoding.DecodeString(priv.AuthPub); err != nil || len(ap) != ed25519.PublicKeySize {
		return errors.New("invalid auth public key")
	}
	if nonce, err := base64.StdEncoding.DecodeString(priv.Nonce); err != nil || len(nonce) != gcmNonceLen {
		return errors.New("invalid private key nonce")
	}
	if ct, err := base64.StdEncoding.DecodeString(priv.Ciphertext); err != nil || len(ct) < 32 {
		return errors.New("invalid private key ciphertext")
	}
	privOut, _ := json.Marshal(priv)
	return AtomicWrite(privPath, privOut, 0o600)
}

func (m *Manager) EncryptedFileExists(username, fileID string) bool {
	fid, err := validateHexID(fileID)
	if err != nil {
		return false
	}
	vp, err := m.UserVaultPath(username)
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(vp, fid+".aes"))
	return err == nil
}
