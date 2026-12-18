package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	BindAddr             string
	Port                 int
	DataDir              string
	AuditLogDir          string
	CheckinTimeout       time.Duration
	MonitorInterval      time.Duration
	SessionTTL           time.Duration
	SessionCookieName    string
	SessionCookieSecure  bool
	MaxVaultSizeBytes    int64
	MaxUploadSizeBytes   int64
	TrustedProxies       []netip.Prefix
	PBKDF2Iterations     int
	TLSCertFile          string
	TLSKeyFile           string
	Hostname             string
	BootstrapToken       string
	AdminUser            string
}

func Load() *Config {
	dataDir := envStr("AEGIS_DATA_DIR", "./data")
	auditDir := envStr("AUDIT_LOG_DIR", dataDir)

	cfg := &Config{
		BindAddr:            envStr("BIND_ADDR", "127.0.0.1"),
		Port:                envInt("PORT", 46746),
		DataDir:             filepath.Clean(dataDir),
		AuditLogDir:         filepath.Clean(auditDir),
		CheckinTimeout:      loadCheckinTimeout(),
		MonitorInterval:     time.Duration(envInt("MONITOR_INTERVAL_SECONDS", 5)) * time.Second,
		SessionTTL:          time.Duration(envInt("SESSION_TTL_HOURS", 12)) * time.Hour,
		SessionCookieName:   envStr("SESSION_COOKIE_NAME", "aegis_session"),
		SessionCookieSecure: strings.EqualFold(envStr("SESSION_COOKIE_SECURE", "false"), "true"),
		MaxVaultSizeBytes:   int64(envInt("MAX_VAULT_SIZE_MB", 30720)) * 1024 * 1024,
		MaxUploadSizeBytes:  int64(envInt("MAX_UPLOAD_SIZE_MB", 64)) * 1024 * 1024,
		TrustedProxies:      parseTrustedProxies(envStr("TRUSTED_PROXY_IPS", "127.0.0.1,::1")),
		PBKDF2Iterations:    envInt("SECRET_KDF_ITERATIONS", 310000),
		TLSCertFile:         strings.TrimSpace(os.Getenv("TLS_CERT_FILE")),
		TLSKeyFile:          strings.TrimSpace(os.Getenv("TLS_KEY_FILE")),
		Hostname:            envStr("TERMINAL_HOSTNAME", "debian"),
		BootstrapToken:      strings.TrimSpace(os.Getenv("BOOTSTRAP_TOKEN")),
		AdminUser:           envStr("ADMIN_USER", "admin"),
	}
	if cfg.MonitorInterval < time.Second {
		cfg.MonitorInterval = time.Second
	}
	if cfg.PBKDF2Iterations < 10000 {
		cfg.PBKDF2Iterations = 10000
	}
	return cfg
}

func loadCheckinTimeout() time.Duration {
	if v := strings.TrimSpace(strings.ToLower(os.Getenv("CHECKIN_TIMEOUT_SECONDS"))); v != "" {
		if v == "0" || v == "off" || v == "none" || v == "disabled" {
			return 0
		}
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	if v := strings.TrimSpace(strings.ToLower(os.Getenv("CHECKIN_TIMEOUT_MINUTES"))); v != "" {
		if v == "0" || v == "off" || v == "none" || v == "disabled" {
			return 0
		}
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Minute
		}
	}
	raw := strings.TrimSpace(strings.ToLower(os.Getenv("CHECKIN_TIMEOUT")))
	if raw == "" || raw == "0" || raw == "off" || raw == "none" || raw == "disabled" {
		return 0
	}
	if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		return time.Duration(n) * time.Hour
	}
	return 0
}

func parseTrustedProxies(raw string) []netip.Prefix {
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "/") {
			if p, err := netip.ParsePrefix(part); err == nil {
				out = append(out, p)
			}
			continue
		}
		if addr, err := netip.ParseAddr(part); err == nil {
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
