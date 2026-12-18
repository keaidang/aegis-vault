//go:build js && wasm

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"syscall/js"

	"golang.org/x/crypto/argon2"
)

const (
	privKeyVersion     = "aegis-key-v5-zk"
	pubKeyVersion      = "aegis-pub-v5-zk"
	secretAuthVer      = "ed25519-argon2id-v1"
	duressAuthVer      = "ed25519-argon2id-duress-v2"
	suiteName          = "X25519+ML-KEM-1024+HKDF-SHA3-256+AES-256-GCM"
	payloadMagic       = "AGV4"
	hkdfEncInfo        = "aegis-vault-v4-x25519-mlkem1024-aes256gcm"
	hkdfKEKInfo        = "aegis-zk-v5-kek"
	hkdfAuthInfo       = "aegis-zk-v5-auth"
	hkdfDuressAuthInfo = "aegis-zk-v5-duress-auth"
	hkdfDecoyKEKInfo   = "aegis-zk-v5-decoy-kek"

	argonTime    uint32 = 3
	argonMemory  uint32 = 32 * 1024
	argonThreads uint8  = 1

	x25519PubLen = 32
	gcmNonceLen  = 12
	saltLen      = 16
	keyLen       = 32
)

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

type zkPrivInner struct {
	X25519Priv string `json:"x25519_priv"`
	MLKEMSeed  string `json:"mlkem1024_seed"`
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

type unlockedKey struct {
	x25519    *ecdh.PrivateKey
	mlkemSeed []byte
}

func (k *unlockedKey) zeroize() {
	if k == nil {
		return
	}
	clear(k.mlkemSeed)
	k.mlkemSeed = nil
	k.x25519 = nil
}

var (
	keyMu    sync.Mutex
	keyStore = map[string]*unlockedKey{}
)

func buildPrivKeyAAD(version, suite, kdf string, t, m uint32, p uint8, saltB64, authPubB64 string) []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%d|%d|%d|%s|%s", version, suite, kdf, t, m, p, saltB64, authPubB64))
}

func deriveUserMasterKeys(password string, salt []byte, t, m uint32, p uint8) (kek, authSeed []byte, err error) {
	master := argon2.IDKey([]byte(password), salt, t, m, p, 64)
	defer clear(master)
	kek, err = hkdf.Key(sha3.New256, master, salt, hkdfKEKInfo, keyLen)
	if err != nil {
		return nil, nil, err
	}
	authSeed, err = hkdf.Key(sha3.New256, master, salt, hkdfAuthInfo, ed25519.SeedSize)
	if err != nil {
		clear(kek)
		return nil, nil, err
	}
	return kek, authSeed, nil
}

func deriveDuressMasterKeys(secret string, salt []byte, t, m uint32, p uint8) (authSeed, decoyKEK []byte, err error) {
	master := argon2.IDKey([]byte(secret), salt, t, m, p, 64)
	defer clear(master)
	authSeed, err = hkdf.Key(sha3.New256, master, salt, hkdfDuressAuthInfo, ed25519.SeedSize)
	if err != nil {
		return nil, nil, err
	}
	decoyKEK, err = hkdf.Key(sha3.New256, master, salt, hkdfDecoyKEKInfo, keyLen)
	if err != nil {
		clear(authSeed)
		return nil, nil, err
	}
	return authSeed, decoyKEK, nil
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
	return hkdf.Key(sha3.New256, ikm, salt, hkdfEncInfo, keyLen)
}

func decryptPrivRecord(password, privJSON string) (*unlockedKey, error) {
	var rec zkPrivKeyRecord
	if err := json.Unmarshal([]byte(privJSON), &rec); err != nil || rec.Version != privKeyVersion {
		return nil, errors.New("invalid private key record")
	}
	salt, err := base64.StdEncoding.DecodeString(rec.Salt)
	if err != nil || len(salt) < 8 {
		return nil, errors.New("invalid salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(rec.Nonce)
	if err != nil || len(nonce) != gcmNonceLen {
		return nil, errors.New("invalid nonce")
	}
	ct, err := base64.StdEncoding.DecodeString(rec.Ciphertext)
	if err != nil {
		return nil, errors.New("invalid ciphertext")
	}
	if rec.Time < 1 || rec.Memory < 8*1024 || rec.Threads < 1 {
		return nil, errors.New("invalid kdf params")
	}
	kek, authSeed, err := deriveUserMasterKeys(password, salt, rec.Time, rec.Memory, rec.Threads)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	defer clear(authSeed)

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := buildPrivKeyAAD(rec.Version, rec.Suite, rec.KDF, rec.Time, rec.Memory, rec.Threads, rec.Salt, rec.AuthPub)
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("invalid password")
	}
	defer clear(plain)

	var inner zkPrivInner
	if err := json.Unmarshal(plain, &inner); err != nil {
		return nil, errors.New("corrupted key payload")
	}
	xBytes, err := base64.StdEncoding.DecodeString(inner.X25519Priv)
	if err != nil {
		return nil, errors.New("invalid x25519 key")
	}
	defer clear(xBytes)
	xPriv, err := ecdh.X25519().NewPrivateKey(xBytes)
	if err != nil {
		return nil, errors.New("invalid x25519 key")
	}
	seed, err := base64.StdEncoding.DecodeString(inner.MLKEMSeed)
	if err != nil || len(seed) != mlkem.SeedSize {
		return nil, errors.New("invalid mlkem seed")
	}
	return &unlockedKey{x25519: xPriv, mlkemSeed: seed}, nil
}

func encryptAGV4(pubJSON string, plaintext []byte) ([]byte, error) {
	var pub zkPubKeyRecord
	if err := json.Unmarshal([]byte(pubJSON), &pub); err != nil || pub.Version != pubKeyVersion {
		return nil, errors.New("invalid public key record")
	}
	xBytes, err := base64.StdEncoding.DecodeString(pub.X25519Pub)
	if err != nil {
		return nil, errors.New("invalid x25519 pub")
	}
	xPub, err := ecdh.X25519().NewPublicKey(xBytes)
	if err != nil {
		return nil, errors.New("invalid x25519 pub")
	}
	ekBytes, err := base64.StdEncoding.DecodeString(pub.MLKEMEK)
	if err != nil {
		return nil, errors.New("invalid mlkem ek")
	}
	ek, err := mlkem.NewEncapsulationKey1024(ekBytes)
	if err != nil {
		return nil, errors.New("invalid mlkem ek")
	}

	ephemPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ephemPubBytes := ephemPriv.PublicKey().Bytes()
	ssX25519, err := ephemPriv.ECDH(xPub)
	if err != nil {
		return nil, err
	}
	defer clear(ssX25519)

	ssPQ, mlkemCT := ek.Encapsulate()
	defer clear(ssPQ)

	aesKey, err := deriveHybridAESKey(ssX25519, ssPQ, ephemPubBytes, mlkemCT)
	if err != nil {
		return nil, err
	}
	defer clear(aesKey)

	nonce := make([]byte, gcmNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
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
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out = gcm.Seal(out, nonce, plaintext, header)
	return out, nil
}

func decryptAGV4(k *unlockedKey, data []byte) ([]byte, error) {
	headerLen := len(payloadMagic) + x25519PubLen + mlkem.CiphertextSize1024 + gcmNonceLen
	if len(data) < headerLen+16 || string(data[:len(payloadMagic)]) != payloadMagic {
		return nil, errors.New("corrupted ciphertext")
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
		return nil, errors.New("corrupted ciphertext")
	}
	ssX25519, err := k.x25519.ECDH(ephemPub)
	if err != nil {
		return nil, errors.New("corrupted ciphertext")
	}
	defer clear(ssX25519)

	dk, err := mlkem.NewDecapsulationKey1024(k.mlkemSeed)
	if err != nil {
		return nil, errors.New("invalid private key")
	}
	ssPQ, err := dk.Decapsulate(mlkemCT)
	if err != nil {
		return nil, errors.New("corrupted ciphertext")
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
		return nil, errors.New("decryption failed")
	}
	return plain, nil
}

func jsBytesFromGo(b []byte) js.Value {
	arr := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(arr, b)
	return arr
}

func goBytesFromJS(v js.Value) []byte {
	n := v.Get("byteLength").Int()
	out := make([]byte, n)
	js.CopyBytesToGo(out, v)
	return out
}

func jsGenerateKeyBundle(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return map[string]any{"error": "missing password"}
	}
	password := args[0].String()
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return map[string]any{"error": err.Error()}
	}
	kek, authSeed, err := deriveUserMasterKeys(password, salt, argonTime, argonMemory, argonThreads)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer clear(kek)
	defer clear(authSeed)

	edPriv := ed25519.NewKeyFromSeed(authSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)
	clear(edPriv)

	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	seed := dk.Bytes()
	defer clear(seed)

	innerBytes, err := json.Marshal(zkPrivInner{
		X25519Priv: base64.StdEncoding.EncodeToString(xPriv.Bytes()),
		MLKEMSeed:  base64.StdEncoding.EncodeToString(seed),
	})
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer clear(innerBytes)

	nonce := make([]byte, gcmNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return map[string]any{"error": err.Error()}
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	saltB64 := base64.StdEncoding.EncodeToString(salt)
	authPubB64 := base64.StdEncoding.EncodeToString(edPub)
	aad := buildPrivKeyAAD(privKeyVersion, suiteName, "argon2id", argonTime, argonMemory, argonThreads, saltB64, authPubB64)
	ct := gcm.Seal(nil, nonce, innerBytes, aad)

	privRec := zkPrivKeyRecord{
		Version:    privKeyVersion,
		Suite:      suiteName,
		KDF:        "argon2id",
		Time:       argonTime,
		Memory:     argonMemory,
		Threads:    argonThreads,
		Salt:       saltB64,
		AuthPub:    authPubB64,
		Cipher:     "AES-256-GCM",
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	pubRec := zkPubKeyRecord{
		Version:   pubKeyVersion,
		Suite:     suiteName,
		X25519Pub: base64.StdEncoding.EncodeToString(xPriv.PublicKey().Bytes()),
		MLKEMEK:   base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
	}
	pb, _ := json.Marshal(privRec)
	pubb, _ := json.Marshal(pubRec)
	return map[string]any{
		"priv_key_json": string(pb),
		"pub_key_json":  string(pubb),
	}
}

func jsGenerateSecretAuth(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return map[string]any{"error": "missing secret"}
	}
	secret := args[0].String()
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return map[string]any{"error": err.Error()}
	}
	authSeed := argon2.IDKey([]byte(secret), salt, argonTime, argonMemory, argonThreads, ed25519.SeedSize)
	defer clear(authSeed)
	edPriv := ed25519.NewKeyFromSeed(authSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)
	clear(edPriv)

	rec := zkSecretAuthRecord{
		Version: secretAuthVer,
		KDF:     "argon2id",
		Time:    argonTime,
		Memory:  argonMemory,
		Threads: argonThreads,
		Salt:    base64.StdEncoding.EncodeToString(salt),
		AuthPub: base64.StdEncoding.EncodeToString(edPub),
	}
	b, _ := json.Marshal(rec)
	return map[string]any{"secret_auth_json": string(b)}
}

func jsSignUserChallenge(_ js.Value, args []js.Value) any {
	if len(args) < 6 {
		return map[string]any{"error": "invalid args"}
	}
	password := args[0].String()
	saltB64 := args[1].String()
	t := uint32(args[2].Int())
	m := uint32(args[3].Int())
	p := uint8(args[4].Int())
	msg := args[5].String()

	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return map[string]any{"error": "invalid salt"}
	}
	kek, authSeed, err := deriveUserMasterKeys(password, salt, t, m, p)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	clear(kek)
	defer clear(authSeed)

	edPriv := ed25519.NewKeyFromSeed(authSeed)
	sig := ed25519.Sign(edPriv, []byte(msg))
	clear(edPriv)
	return map[string]any{"signature": base64.StdEncoding.EncodeToString(sig)}
}

func jsSignSecretChallenge(_ js.Value, args []js.Value) any {
	if len(args) < 6 {
		return map[string]any{"error": "invalid args"}
	}
	secret := args[0].String()
	saltB64 := args[1].String()
	t := uint32(args[2].Int())
	m := uint32(args[3].Int())
	p := uint8(args[4].Int())
	msg := args[5].String()

	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return map[string]any{"error": "invalid salt"}
	}
	authSeed := argon2.IDKey([]byte(secret), salt, t, m, p, ed25519.SeedSize)
	defer clear(authSeed)
	edPriv := ed25519.NewKeyFromSeed(authSeed)
	sig := ed25519.Sign(edPriv, []byte(msg))
	clear(edPriv)
	return map[string]any{"signature": base64.StdEncoding.EncodeToString(sig)}
}

func jsUnlockKey(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return map[string]any{"error": "invalid args"}
	}
	pw := args[0].String()
	rawJSON := args[1].String()
	k, err := decryptPrivRecord(pw, rawJSON)
	if err == nil {
		idBytes := make([]byte, 16)
		_, _ = rand.Read(idBytes)
		handle := hex.EncodeToString(idBytes)
		keyMu.Lock()
		keyStore[handle] = k
		keyMu.Unlock()
		return map[string]any{"handle": handle, "decoy": false}
	}
	// Seamless fallback: check if the disguised aegis-key-v5-zk envelope is a duress decoy bundle
	if plain, dErr := openDecoyEnvelope(pw, rawJSON); dErr == nil {
		out := jsBytesFromGo(plain)
		clear(plain)
		return map[string]any{"decoy": true, "data": out}
	}
	return map[string]any{"error": err.Error()}
}

func jsLockKey(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return nil
	}
	handle := args[0].String()
	keyMu.Lock()
	if k, ok := keyStore[handle]; ok {
		k.zeroize()
		delete(keyStore, handle)
	}
	keyMu.Unlock()
	return nil
}

func jsLockAll(_ js.Value, _ []js.Value) any {
	keyMu.Lock()
	for id, k := range keyStore {
		k.zeroize()
		delete(keyStore, id)
	}
	keyMu.Unlock()
	return nil
}

func jsEncryptBytes(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return map[string]any{"error": "invalid args"}
	}
	plain := goBytesFromJS(args[1])
	defer clear(plain)
	ct, err := encryptAGV4(args[0].String(), plain)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	return map[string]any{"data": jsBytesFromGo(ct)}
}

func jsDecryptBytes(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return map[string]any{"error": "invalid args"}
	}
	handle := args[0].String()
	keyMu.Lock()
	k := keyStore[handle]
	keyMu.Unlock()
	if k == nil {
		return map[string]any{"error": "key locked"}
	}
	ct := goBytesFromJS(args[1])
	plain, err := decryptAGV4(k, ct)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	out := jsBytesFromGo(plain)
	clear(plain)
	return map[string]any{"data": out}
}

func jsDecryptBytesWithPassword(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return map[string]any{"error": "invalid args"}
	}
	k, err := decryptPrivRecord(args[0].String(), args[1].String())
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer k.zeroize()
	ct := goBytesFromJS(args[2])
	plain, err := decryptAGV4(k, ct)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	out := jsBytesFromGo(plain)
	clear(plain)
	return map[string]any{"data": out}
}

func jsGenerateDuressAuth(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return map[string]any{"error": "missing secret"}
	}
	secret := args[0].String()
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return map[string]any{"error": err.Error()}
	}
	authSeed, kek, err := deriveDuressMasterKeys(secret, salt, argonTime, argonMemory, argonThreads)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer clear(authSeed)
	defer clear(kek)

	edPriv := ed25519.NewKeyFromSeed(authSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)
	clear(edPriv)

	saltB64 := base64.StdEncoding.EncodeToString(salt)
	authPubB64 := base64.StdEncoding.EncodeToString(edPub)
	rec := zkSecretAuthRecord{
		Version: duressAuthVer,
		KDF:     "argon2id",
		Time:    argonTime,
		Memory:  argonMemory,
		Threads: argonThreads,
		Salt:    saltB64,
		AuthPub: authPubB64,
	}

	if len(args) >= 2 && !args[1].IsNull() && !args[1].IsUndefined() && args[1].Get("byteLength").Int() > 0 {
		payload := goBytesFromJS(args[1])
		defer clear(payload)
		nonce := make([]byte, gcmNonceLen)
		if _, err := rand.Read(nonce); err != nil {
			return map[string]any{"error": err.Error()}
		}
		block, err := aes.NewCipher(kek)
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		aad := []byte(duressAuthVer + ":decoy|" + saltB64 + "|" + authPubB64)
		ct := gcm.Seal(nil, nonce, payload, aad)
		rec.DecoyNonce = base64.StdEncoding.EncodeToString(nonce)
		rec.DecoyCT = base64.StdEncoding.EncodeToString(ct)
	}

	b, _ := json.Marshal(rec)
	return map[string]any{"secret_auth_json": string(b)}
}

func jsSignDuressChallenge(_ js.Value, args []js.Value) any {
	if len(args) < 6 {
		return map[string]any{"error": "invalid args"}
	}
	secret := args[0].String()
	saltB64 := args[1].String()
	t := uint32(args[2].Int())
	m := uint32(args[3].Int())
	p := uint8(args[4].Int())
	msg := args[5].String()

	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return map[string]any{"error": "invalid salt"}
	}
	authSeed, kek, err := deriveDuressMasterKeys(secret, salt, t, m, p)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	clear(kek)
	defer clear(authSeed)
	edPriv := ed25519.NewKeyFromSeed(authSeed)
	sig := ed25519.Sign(edPriv, []byte(msg))
	clear(edPriv)
	return map[string]any{"signature": base64.StdEncoding.EncodeToString(sig)}
}

func jsRewrapKeyBundle(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return map[string]any{"error": "invalid args"}
	}
	oldPW := args[0].String()
	newPW := args[1].String()
	oldPrivJSON := args[2].String()

	k, err := decryptPrivRecord(oldPW, oldPrivJSON)
	if err != nil {
		return map[string]any{"error": "invalid current password"}
	}
	defer k.zeroize()

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return map[string]any{"error": err.Error()}
	}
	kek, authSeed, err := deriveUserMasterKeys(newPW, salt, argonTime, argonMemory, argonThreads)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer clear(kek)
	defer clear(authSeed)

	edPriv := ed25519.NewKeyFromSeed(authSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)
	clear(edPriv)

	innerBytes, err := json.Marshal(zkPrivInner{
		X25519Priv: base64.StdEncoding.EncodeToString(k.x25519.Bytes()),
		MLKEMSeed:  base64.StdEncoding.EncodeToString(k.mlkemSeed),
	})
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer clear(innerBytes)

	nonce := make([]byte, gcmNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return map[string]any{"error": err.Error()}
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	saltB64 := base64.StdEncoding.EncodeToString(salt)
	authPubB64 := base64.StdEncoding.EncodeToString(edPub)
	aad := buildPrivKeyAAD(privKeyVersion, suiteName, "argon2id", argonTime, argonMemory, argonThreads, saltB64, authPubB64)
	ct := gcm.Seal(nil, nonce, innerBytes, aad)

	privRec := zkPrivKeyRecord{
		Version:    privKeyVersion,
		Suite:      suiteName,
		KDF:        "argon2id",
		Time:       argonTime,
		Memory:     argonMemory,
		Threads:    argonThreads,
		Salt:       saltB64,
		AuthPub:    authPubB64,
		Cipher:     "AES-256-GCM",
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	pb, _ := json.Marshal(privRec)
	return map[string]any{"priv_key_json": string(pb)}
}

func openDecoyEnvelope(secret, rawJSON string) ([]byte, error) {
	var env struct {
		Version    string `json:"version"`
		Time       uint32 `json:"time"`
		Memory     uint32 `json:"memory"`
		Threads    uint8  `json:"threads"`
		Salt       string `json:"salt"`
		AuthPub    string `json:"auth_pub"`
		Nonce      string `json:"nonce"`
		Ciphertext string `json:"ciphertext"`
		DecoyNonce string `json:"decoy_nonce"`
		DecoyCT    string `json:"decoy_ct"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &env); err != nil {
		return nil, errors.New("invalid bundle")
	}
	if env.Version != duressAuthVer && env.Version != secretAuthVer && env.Version != privKeyVersion {
		return nil, errors.New("invalid bundle version")
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) < 8 {
		return nil, errors.New("invalid salt")
	}
	expectedPub, err := base64.StdEncoding.DecodeString(env.AuthPub)
	if err != nil || len(expectedPub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid pubkey")
	}
	if env.Time < 1 || env.Memory < 8*1024 || env.Threads < 1 {
		return nil, errors.New("invalid kdf params")
	}
	authSeed, kek, err := deriveDuressMasterKeys(secret, salt, env.Time, env.Memory, env.Threads)
	if err != nil {
		return nil, err
	}
	defer clear(authSeed)
	defer clear(kek)

	edPriv := ed25519.NewKeyFromSeed(authSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)
	clear(edPriv)
	if !edPub.Equal(ed25519.PublicKey(expectedPub)) {
		return nil, errors.New("invalid password")
	}

	nonceB64 := env.DecoyNonce
	ctB64 := env.DecoyCT
	if ctB64 == "" {
		nonceB64 = env.Nonce
		ctB64 = env.Ciphertext
	}
	if ctB64 == "" {
		return nil, nil
	}
	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil || len(nonce) != gcmNonceLen {
		return nil, nil
	}
	ct, err := base64.StdEncoding.DecodeString(ctB64)
	if err != nil {
		return nil, nil
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := []byte(duressAuthVer + ":decoy|" + env.Salt + "|" + env.AuthPub)
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, nil
	}
	return plain, nil
}

func jsOpenDuressBundle(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return map[string]any{"error": "invalid args"}
	}
	plain, err := openDecoyEnvelope(args[0].String(), args[1].String())
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	out := jsBytesFromGo(plain)
	clear(plain)
	return map[string]any{"data": out}
}

func main() {
	api := js.Global().Get("Object").New()
	api.Set("generateKeyBundle", js.FuncOf(jsGenerateKeyBundle))
	api.Set("generateSecretAuth", js.FuncOf(jsGenerateSecretAuth))
	api.Set("generateDuressAuth", js.FuncOf(jsGenerateDuressAuth))
	api.Set("openDuressBundle", js.FuncOf(jsOpenDuressBundle))
	api.Set("signUserChallenge", js.FuncOf(jsSignUserChallenge))
	api.Set("signSecretChallenge", js.FuncOf(jsSignSecretChallenge))
	api.Set("signDuressChallenge", js.FuncOf(jsSignDuressChallenge))
	api.Set("rewrapKeyBundle", js.FuncOf(jsRewrapKeyBundle))
	api.Set("unlockKey", js.FuncOf(jsUnlockKey))
	api.Set("lockKey", js.FuncOf(jsLockKey))
	api.Set("lockAll", js.FuncOf(jsLockAll))
	api.Set("encryptBytes", js.FuncOf(jsEncryptBytes))
	api.Set("decryptBytes", js.FuncOf(jsDecryptBytes))
	api.Set("decryptBytesWithPassword", js.FuncOf(jsDecryptBytesWithPassword))
	js.Global().Set("AegisPQ", api)
	select {}
}
