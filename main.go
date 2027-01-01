//usr/bin/env go run "$0" "$@"; exit $?

//go:build go1.26

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 supersfera

// webhost is a universal production web server for hosting websites, ready out of the box.
//
// Since 2.0 one start (a double click) gives a complete site: pages and a blog
// edited in the browser, a control panel, data tables with SQL, mailboxes
// (SMTP, IMAP, web mail), forms, visitor accounts, statistics, HTTPS, backups.
//
// ONE file, zero external dependencies (stdlib only), without go.mod.
//
// Three ways to start it:
//
//  1. Straight from source, if Go is installed (nothing else is needed):
//     chmod +x main.go
//     ./main.go   # init on first start, then run
//
//     The first line of the file is a polyglot: a comment for Go and a command
//     for the shell. On ./main.go the kernel returns ENOEXEC (no "#!"), the shell
//     falls back to /bin/sh, and POSIX resolves "//usr/bin/env" to
//     "/usr/bin/env", which runs "go run" on this same file.
//
//  2. Build a binary for the current machine:
//     go build -o webhost main.go && ./webhost
//
//  3. Build binaries for all platforms, even without Go on the system.
//     The build subcommand downloads the Go toolchain into a temporary directory,
//     builds, and removes the toolchain afterwards:
//     ./main.go build -all   # or: ./webhost build -all
//
// A built binary needs neither Go, nor Internet access, nor libc: CGO is off.
// The build is static and works even in an empty FROM scratch container.
//
// Commands:
//
//	./webhost init   # create directory structure, config, CA, demo site
//	./webhost run    # start the server
//	./webhost        # the same: init if needed, then run
//
// Features:
//
//	Virtual hosts: static / spa / proxy / fastcgi (PHP-FPM) / redirect
//	TLS: local CA + self-signed over SNI, built-in ACME v2 (Let's Encrypt, http-01)
//	Cron scheduler, process supervisor (PHP-FPM etc.), outgoing mail with DKIM, backups
//	Static files: ETag, Range, Last-Modified, precompressed .br/.gz, Cache-Control, SPA fallback
//	On-the-fly gzip compression
//	Reverse proxy: upstream pool, round-robin/least-conn/ip-hash, health checks, retry, WebSocket
//	FastCGI client for PHP-FPM (WordPress, etc.)
//	Security headers, CORS, IP allow/deny (CIDR), basic auth (PBKDF2-SHA256)
//	Rate limiting (token bucket per IP), request body limit, slowloris protection
//	Access logs (combined + JSON) with rotation, Prometheus metrics, health endpoints
//	Admin API: status, reload, atomic tar.gz deploy, release rollback, site management
//	Graceful shutdown, reload on SIGHUP, systemd unit generation
package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"maps"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	// Embedded time zone database: on a bare system /usr/share/zoneinfo
	// may be missing entirely, and then time.LoadLocation fails, which breaks
	// time zones in cron and dates in feeds.
	// The import adds ~450 KB to the binary and removes the dependency on the OS.
	_ "time/tzdata"
)

import (
	"encoding/csv"
	"html"
	"html/template"
	"image"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"math"
	"mime/multipart"
	"mime/quotedprintable"
	netmail "net/mail"
	"regexp"
	"runtime/debug"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	appName = "webhost"
	version = "2.0.2"
)

// ============================================================================
// Configuration
// ============================================================================

// Config is the root server configuration (config.json).
type Config struct {
	DataDir  string         `json:"data_dir"`
	Listen   ListenConfig   `json:"listen"`
	Admin    AdminConfig    `json:"admin"`
	Log      LogConfig      `json:"log"`
	Limits   LimitsConfig   `json:"limits"`
	ACME     ACMEConfig     `json:"acme"`
	Database DatabaseConfig `json:"database"`
	Backup   BackupConfig   `json:"backup"`

	// Cron: jobs of the scheduler built into the process.
	Cron []CronJobConfig `json:"cron,omitempty"`
	// Processes are external processes under supervision (PHP-FPM and the like).
	Processes []ProcessConfig `json:"processes,omitempty"`

	// Mail - outgoing mail: feedback forms, notifications, password reset.
	Mail MailConfig `json:"mail"`

	Defaults SiteDefaults  `json:"defaults"`
	Sites    []*SiteConfig `json:"sites"`

	path string // file the config was loaded from
}

// CronJobConfig is a single scheduler task.
type CronJobConfig struct {
	Name string `json:"name"`
	// Spec is a five-field cron expression (*/5 * * * *) or a shorthand
	// (@hourly, @daily, @weekly, @monthly, @yearly, @reboot, @every 90s).
	Spec string `json:"spec"`
	// Task: backup | db-compact | mail-flush |
	// cert-renew | log-rotate | prune-releases. Mutually exclusive with Command.
	Task string `json:"task,omitempty"`
	// Command and Args: an external command.
	Command string   `json:"command,omitempty"`
	Args    []string `json:"args,omitempty"`
	Dir     string   `json:"dir,omitempty"`
	// TimeoutSec: after how many seconds the job is killed; 0 = no limit.
	TimeoutSec int   `json:"timeout_sec,omitempty"`
	Enabled    *bool `json:"enabled,omitempty"`
}

// MailConfig configures outgoing mail.
type MailConfig struct {
	Enabled bool `json:"enabled"`
	// From is the default sender address: "Website <noreply@example.com>".
	From string `json:"from"`
	// Relay is the SMTP relay host:port. Empty: deliver directly to the
	// recipients' MX hosts. That needs outbound port 25 open and a correct
	// PTR record, otherwise the mail ends up in spam.
	Relay    string `json:"relay,omitempty"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
	// StartTLS: auto | always | never | implicit. For a relay, "auto" means
	// "always" (a stripped STARTTLS must not downgrade the session and the
	// password), and port 465 or "implicit" use TLS from the first byte
	// (RFC 8314). For direct MX delivery "auto" is opportunistic TLS, unless
	// the recipient domain publishes an enforcing MTA-STS policy (RFC 8461).
	StartTLS string `json:"starttls,omitempty"`
	// InsecureSkipVerify accepts a self-signed relay certificate.
	InsecureSkipVerify bool `json:"insecure_skip_verify,omitempty"`
	// HELO is the name we introduce ourselves with. Empty: the host name.
	HELO string `json:"helo,omitempty"`
	// DKIM: domain, selector and private RSA key in PEM. The public part
	// must be in the TXT record <selector>._domainkey.<domain>.
	DKIMDomain   string `json:"dkim_domain,omitempty"`
	DKIMSelector string `json:"dkim_selector,omitempty"`
	DKIMKeyFile  string `json:"dkim_key_file,omitempty"`
	// DKIM with Ed25519 (RFC 8463), sent alongside the RSA signature (or
	// alone). Key: PKCS#8 PEM ("openssl genpkey -algorithm ed25519"); DNS:
	// "v=DKIM1; k=ed25519; p=<base64 of the 32-byte public key>".
	DKIMEd25519Selector string `json:"dkim_ed25519_selector,omitempty"`
	DKIMEd25519KeyFile  string `json:"dkim_ed25519_key_file,omitempty"`
	// MaxRetries: delivery attempts; RetrySec: the base pause between them.
	// TimeoutSec limits one SMTP session.
	MaxRetries int `json:"max_retries,omitempty"`
	RetrySec   int `json:"retry_sec,omitempty"`
	TimeoutSec int `json:"timeout_sec,omitempty"`
}

// BackupConfig: scheduled backups.
type BackupConfig struct {
	Enabled bool   `json:"enabled"`
	Dir     string `json:"dir,omitempty"`  // where to store; empty: <data dir>/backups
	Spec    string `json:"spec,omitempty"` // when; empty: @daily
	Keep    int    `json:"keep,omitempty"` // how many copies to keep
	// IncludeSites: whether to include site content in the backup. It can be
	// large, so it is a separate choice.
	IncludeSites bool `json:"include_sites"`
	// Extra: additional paths to back up.
	Extra []string `json:"extra,omitempty"`
}

// ProcessConfig is an external process supervised by the server (PHP-FPM,
// queue workers and the like).
type ProcessConfig struct {
	Name    string   `json:"name"`
	Command string   `json:"command"`
	Args    []string `json:"args,omitempty"`
	Dir     string   `json:"dir,omitempty"`
	Env     []string `json:"env,omitempty"`
	// Restart: always | on-failure | never.
	Restart string `json:"restart,omitempty"`
	// MaxRetries: how many restarts before giving up;
	// 0 = no limit.
	MaxRetries int `json:"max_retries,omitempty"`
	// BackoffSec: initial delay before a restart; it doubles
	// up to BackoffMaxSec.
	BackoffSec     int    `json:"backoff_sec,omitempty"`
	BackoffMaxSec  int    `json:"backoff_max_sec,omitempty"`
	StopTimeoutSec int    `json:"stop_timeout_sec,omitempty"`
	LogFile        string `json:"log_file,omitempty"`
	Enabled        *bool  `json:"enabled,omitempty"`
}

// DatabaseConfig: settings of the embedded storage.
type DatabaseConfig struct {
	// Sync: always = fsync after every transaction (nothing is lost on a
	// power failure); interval = once per second (faster, may lose the
	// last second); never = left to the OS.
	Sync string `json:"sync"`
	// CompactAtMB: journal size at which compaction runs.
	CompactAtMB int `json:"compact_at_mb"`
}

type ListenConfig struct {
	HTTP           string   `json:"http"`            // ":80"
	HTTPS          string   `json:"https"`           // ":443"
	RedirectHTTPS  bool     `json:"redirect_https"`  // 80 → 443
	TrustedProxies []string `json:"trusted_proxies"` // CIDR of TCP peers allowed to set forwarding headers

	// AllowWideTrustedProxies is an explicit opt-in to trusted proxies beyond loopback.
	// Without this flag, run/reload rejects configs whose trusted_proxies are wider than loopback.
	AllowWideTrustedProxies bool `json:"allow_wide_trusted_proxies,omitempty"`

	// DNSServers are fallback DNS servers (1.1.1.1:53), used only
	// when the system has no /etc/resolv.conf. Empty: public resolvers.
	DNSServers []string `json:"dns_servers,omitempty"`
}

type AdminConfig struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen"` // "127.0.0.1:9080"
	Token   string `json:"token"`  // Bearer token for the Admin API and /metrics
}

type LogConfig struct {
	Dir        string `json:"dir"`
	AccessFile string `json:"access_file"`
	ErrorFile  string `json:"error_file"`
	Format     string `json:"format"`      // "combined" | "json"
	MaxSizeMB  int    `json:"max_size_mb"` // rotate after this size
	MaxBackups int    `json:"max_backups"`
	Level      string `json:"level"` // debug|info|warn|error
	// SystemFormat is the format of the system (error) log: "text"
	// (log/slog key=value, the default) or "json".
	SystemFormat string `json:"system_format,omitempty"`
}

type LimitsConfig struct {
	ReadHeaderTimeoutSec int   `json:"read_header_timeout_sec"`
	ReadTimeoutSec       int   `json:"read_timeout_sec"`
	WriteTimeoutSec      int   `json:"write_timeout_sec"` // 0 = no limit (SSE/WebSocket)
	IdleTimeoutSec       int   `json:"idle_timeout_sec"`
	MaxHeaderBytes       int   `json:"max_header_bytes"`
	MaxBodyBytesMB       int64 `json:"max_body_bytes_mb"`
	MaxConnections       int   `json:"max_connections"`
	// MaxConnectionsPerIP caps simultaneous connections from one client:
	// an IPv4 address or an IPv6 prefix of conn_ipv6_prefix bits. Trusted
	// proxies are exempt. When a client is at the limit, its longest-idle
	// keep-alive connection is closed to admit the new one; only busy
	// connections make it refuse. 0 = default (64), -1 = no limit.
	MaxConnectionsPerIP int `json:"max_connections_per_ip,omitempty"`
	// ConnIPv6Prefix is how much of an IPv6 address is one client (a home
	// or office gets a whole /64 and its devices pick addresses in it
	// freely). 0 = default (64); 32 to 128.
	ConnIPv6Prefix int `json:"conn_ipv6_prefix,omitempty"`
	// MaxConnectionsPerIPv6Net caps all connections from one wider IPv6
	// network of conn_ipv6_net_prefix bits (default /48, a typical
	// assignment to one customer): its holder has 65536 /64s and could
	// otherwise reach the global max_connections alone. 0 = default
	// (4 × max_connections_per_ip), -1 = no limit.
	MaxConnectionsPerIPv6Net int `json:"max_connections_per_ipv6_net,omitempty"`
	// ConnIPv6NetPrefix: 0 = default (48); 16 up to conn_ipv6_prefix-1.
	ConnIPv6NetPrefix int `json:"conn_ipv6_net_prefix,omitempty"`
	// ConnectionLimitOverrides set another per-client limit for listed
	// networks, e.g. an office or carrier NAT address shared by many
	// people. The most specific match wins.
	ConnectionLimitOverrides []ConnLimitOverride `json:"connection_limit_overrides,omitempty"`
	// WriteIdleTimeoutSec closes a connection when a single write makes no
	// progress for this long (a client that stops reading). Unlike
	// write_timeout_sec it does not cut off long downloads, SSE or
	// WebSocket. 0 = default (60), -1 = off.
	WriteIdleTimeoutSec int `json:"write_idle_timeout_sec,omitempty"`
	ShutdownTimeoutSec  int `json:"shutdown_timeout_sec"`
}

// ConnLimitOverride is one entry of limits.connection_limit_overrides.
type ConnLimitOverride struct {
	CIDR string `json:"cidr"` // a network or a single address
	// Max replaces max_connections_per_ip for every client address (IPv6:
	// client prefix) inside CIDR; -1 = no per-client limit there.
	Max int `json:"max"`
}

type ACMEConfig struct {
	Enabled      bool   `json:"enabled"`
	DirectoryURL string `json:"directory_url"`
	Email        string `json:"email"`
	AgreeTOS     bool   `json:"agree_tos"`
	// RenewBeforeDays is used only when the CA offers no renewal information
	// (ARI, RFC 9773); it is capped at a third of the certificate lifetime.
	RenewBeforeDays int `json:"renew_before_days"`
	// Profile is the ACME certificate profile to request, e.g. "classic",
	// "tlsserver" or "shortlived" at Let's Encrypt. Empty = the CA default.
	Profile string `json:"profile,omitempty"`
}

// SiteDefaults are values inherited by all sites.
type SiteDefaults struct {
	Security  SecurityConfig  `json:"security"`
	Compress  CompressConfig  `json:"compress"`
	Cache     CacheConfig     `json:"cache"`
	RateLimit RateLimitConfig `json:"rate_limit"`
}

// SiteConfig is a virtual host.
type SiteConfig struct {
	Name     string   `json:"name"`
	Domains  []string `json:"domains"` // wildcards such as *.example.com are supported
	Disabled bool     `json:"disabled"`
	Default  bool     `json:"default"` // fallback if the host does not match

	Type string `json:"type"` // static | spa | proxy | fastcgi | redirect

	Root       string            `json:"root,omitempty"`
	Index      []string          `json:"index,omitempty"`
	TryFiles   []string          `json:"try_files,omitempty"`
	Listing    bool              `json:"dir_listing,omitempty"`
	ErrorPages map[string]string `json:"error_pages,omitempty"` // "404": "/404.html"

	Upstreams   []string     `json:"upstreams,omitempty"` // http://127.0.0.1:3000
	Balance     string       `json:"balance,omitempty"`   // roundrobin | leastconn | iphash
	HealthCheck HealthConfig `json:"health_check"`
	ProxyConfig ProxyConfig  `json:"proxy"`

	FastCGI FastCGIConfig `json:"fastcgi"`

	RedirectTo   string `json:"redirect_to,omitempty"`
	RedirectCode int    `json:"redirect_code,omitempty"`

	TLS       TLSConfig         `json:"tls"`
	Auth      AuthConfig        `json:"auth"`
	ACL       ACLConfig         `json:"acl"`
	CORS      CORSConfig        `json:"cors"`
	Headers   map[string]string `json:"headers,omitempty"`
	Security  *SecurityConfig   `json:"security,omitempty"`
	Compress  *CompressConfig   `json:"compress,omitempty"`
	Cache     *CacheConfig      `json:"cache,omitempty"`
	RateLimit *RateLimitConfig  `json:"rate_limit,omitempty"`

	Maintenance bool         `json:"maintenance,omitempty"`
	Deploy      DeployConfig `json:"deploy"`
}

type TLSConfig struct {
	Enabled    bool   `json:"enabled"`
	ACME       bool   `json:"acme"`
	CertFile   string `json:"cert_file,omitempty"`
	KeyFile    string `json:"key_file,omitempty"`
	MinVersion string `json:"min_version,omitempty"` // "1.2" | "1.3" (1.0 and 1.1 are treated as 1.2)
}

type AuthConfig struct {
	Enabled bool              `json:"enabled"`
	Realm   string            `json:"realm,omitempty"`
	Users   map[string]string `json:"users,omitempty"` // login -> pbkdf2-sha256$...
	Paths   []string          `json:"paths,omitempty"` // prefixes; empty = entire site
}

type ACLConfig struct {
	Allow []string `json:"allow,omitempty"` // CIDR
	Deny  []string `json:"deny,omitempty"`
}

type CORSConfig struct {
	Enabled          bool     `json:"enabled"`
	Origins          []string `json:"origins,omitempty"`
	Methods          []string `json:"methods,omitempty"`
	Headers          []string `json:"headers,omitempty"`
	ExposeHeaders    []string `json:"expose_headers,omitempty"`
	AllowCredentials bool     `json:"allow_credentials,omitempty"`
	MaxAgeSec        int      `json:"max_age_sec,omitempty"`
}

type SecurityConfig struct {
	Enabled               bool   `json:"enabled"`
	HSTSMaxAgeSec         int    `json:"hsts_max_age_sec"`
	HSTSIncludeSubdomains bool   `json:"hsts_include_subdomains"`
	HSTSPreload           bool   `json:"hsts_preload"`
	FrameOptions          string `json:"frame_options"`
	ContentTypeOptions    bool   `json:"content_type_options"`
	ReferrerPolicy        string `json:"referrer_policy"`
	PermissionsPolicy     string `json:"permissions_policy"`
	CSP                   string `json:"csp"`
	HideServerHeader      bool   `json:"hide_server_header"`
	BlockDotfiles         bool   `json:"block_dotfiles"`
}

type CompressConfig struct {
	Enabled       bool     `json:"enabled"`
	Level         int      `json:"level"`
	MinBytes      int      `json:"min_bytes"`
	Types         []string `json:"types"`
	Precompressed bool     `json:"precompressed"` // serve ready-made .br/.gz files
}

type CacheConfig struct {
	Enabled        bool              `json:"enabled"`
	HTMLControl    string            `json:"html_control"`
	AssetControl   string            `json:"asset_control"`
	DefaultControl string            `json:"default_control"`
	ByExtension    map[string]string `json:"by_extension,omitempty"`
	ETag           bool              `json:"etag"`
}

type RateLimitConfig struct {
	Enabled        bool     `json:"enabled"`
	RequestsPerSec float64  `json:"requests_per_sec"`
	Burst          int      `json:"burst"`
	Exempt         []string `json:"exempt,omitempty"` // CIDR
}

type HealthConfig struct {
	Enabled     bool   `json:"enabled"`
	Path        string `json:"path"`
	IntervalSec int    `json:"interval_sec"`
	TimeoutSec  int    `json:"timeout_sec"`
	FailAfter   int    `json:"fail_after"`
	RiseAfter   int    `json:"rise_after"`
}

type ProxyConfig struct {
	PreserveHost       bool              `json:"preserve_host"`
	StripPrefix        string            `json:"strip_prefix,omitempty"`
	Retries            int               `json:"retries"`
	DialTimeoutSec     int               `json:"dial_timeout_sec"`
	ResponseTimeoutSec int               `json:"response_timeout_sec"` // 0 = no limit
	SetHeaders         map[string]string `json:"set_headers,omitempty"`
	InsecureSkipVerify bool              `json:"insecure_skip_verify,omitempty"`
	// WebSocket is accepted so that existing configs load; WebSocket upgrades
	// are always proxied. Configs written by "init" up to 1.2.2 carry
	// "websocket": false in every site, so the key cannot mean "off".
	WebSocket bool `json:"websocket,omitempty"`
}

type FastCGIConfig struct {
	Address    string            `json:"address"`    // unix:/run/php/php-fpm.sock | 127.0.0.1:9000
	IndexFile  string            `json:"index_file"` // index.php
	SplitPath  string            `json:"split_path"` // ".php"
	Params     map[string]string `json:"params,omitempty"`
	TimeoutSec int               `json:"timeout_sec"`
	// ReadOnlyExt (static_extensions): when set, only files with these
	// extensions (".css", "js", ...) are served as files; anything else goes
	// to the application, so .env, *.sql or *.log in the root are never
	// handed out raw. Empty: every existing non-script file is served.
	ReadOnlyExt []string `json:"static_extensions,omitempty"`
}

type DeployConfig struct {
	Enabled      bool `json:"enabled"`
	KeepReleases int  `json:"keep_releases"`
}

// ---------------------------------------------------------------------------

func defaultConfig(dataDir string) *Config {
	httpAddr, httpsAddr, adminAddr := ":80", ":443", "127.0.0.1:9080"
	if os.Geteuid() != 0 {
		httpAddr, httpsAddr = ":8080", ":8443"
	}
	return &Config{
		DataDir: dataDir,
		Listen: ListenConfig{
			HTTP:          httpAddr,
			HTTPS:         httpsAddr,
			RedirectHTTPS: true,
			// Empty by default: with loopback trusted, any local process (or
			// an SSRF in an app on this host) could spoof X-Forwarded-For.
			// Add "127.0.0.0/8" and "::1/128" when a proxy really sits in front.
			TrustedProxies: []string{},
		},
		Admin: AdminConfig{Enabled: true, Listen: adminAddr, Token: randomToken(32)},
		Log: LogConfig{
			Dir: filepath.Join(dataDir, "logs"), AccessFile: "access.log", ErrorFile: "error.log",
			Format: "combined", MaxSizeMB: 100, MaxBackups: 7, Level: "info",
		},
		Limits: LimitsConfig{
			ReadHeaderTimeoutSec: 10, ReadTimeoutSec: 120, WriteTimeoutSec: 0, IdleTimeoutSec: 120,
			MaxHeaderBytes: 1 << 20, MaxBodyBytesMB: 64, MaxConnections: 8192, ShutdownTimeoutSec: 25,
			MaxConnectionsPerIP: 64, ConnIPv6Prefix: 64, ConnIPv6NetPrefix: 48,
			WriteIdleTimeoutSec: 60,
		},
		ACME: ACMEConfig{
			Enabled: false, DirectoryURL: acmeLetsEncryptProd, Email: "", AgreeTOS: false, RenewBeforeDays: 30,
		},
		Defaults: SiteDefaults{
			Security: SecurityConfig{
				Enabled: true, HSTSMaxAgeSec: 31536000, HSTSIncludeSubdomains: true, HSTSPreload: false,
				FrameOptions: "SAMEORIGIN", ContentTypeOptions: true, ReferrerPolicy: "strict-origin-when-cross-origin",
				PermissionsPolicy: "geolocation=(), microphone=(), camera=()", CSP: "",
				HideServerHeader: false, BlockDotfiles: true,
			},
			Compress: CompressConfig{
				Enabled: true, Level: 5, MinBytes: 1024, Precompressed: true,
				Types: []string{
					"text/html", "text/css", "text/plain", "text/xml", "text/javascript",
					"application/javascript", "application/json", "application/xml",
					"application/rss+xml", "image/svg+xml", "application/wasm", "application/manifest+json",
				},
			},
			Cache: CacheConfig{
				Enabled: true, ETag: true,
				HTMLControl:    "public, max-age=0, must-revalidate",
				AssetControl:   "public, max-age=31536000, immutable",
				DefaultControl: "public, max-age=604800",
			},
			RateLimit: RateLimitConfig{Enabled: true, RequestsPerSec: 50, Burst: 200},
		},
		Sites: []*SiteConfig{},
	}
}

func demoSite(dataDir string) *SiteConfig {
	return &SiteConfig{
		Name:       "default",
		Domains:    []string{"localhost", "127.0.0.1", "*"},
		Default:    true,
		Type:       "static",
		Root:       filepath.Join(dataDir, "sites", "default", "current"),
		Index:      []string{"index.html", "index.htm"},
		TLS:        TLSConfig{Enabled: true, ACME: false, MinVersion: "1.2"},
		Deploy:     DeployConfig{Enabled: true, KeepReleases: 5},
		ErrorPages: map[string]string{"404": "/404.html"},
	}
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseConfig(b, path)
}

// parseConfig decodes config.json content over the defaults and normalizes it.
func parseConfig(b []byte, path string) (*Config, error) {
	cfg := defaultConfig(filepath.Dir(path))
	cfg.Sites = nil
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	cfg.path = path
	if err := mergeSiteBlocks(b, cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func saveConfig(cfg *Config, path string) error {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// setSiteDisabled flips one site's "disabled" flag in config.json and leaves
// everything else as written. Round-tripping through loadConfig+saveConfig
// stored the normalized form: a copy of "defaults" inside every site, after
// which edits of "defaults" no longer reached any site.
func setSiteDisabled(path, name string, disabled bool) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	top, err := decodeOrderedObject(b)
	if err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}
	var sites []json.RawMessage
	if raw, ok := top.vals["sites"]; ok {
		if err := json.Unmarshal(raw, &sites); err != nil {
			return fmt.Errorf("parsing %s: sites: %w", path, err)
		}
	}
	found := false
	for i, raw := range sites {
		site, err := decodeOrderedObject(raw)
		if err != nil {
			continue
		}
		// Sites without a name are called site-N after their position (normalize).
		siteName := fmt.Sprintf("site-%d", i+1)
		if v, ok := site.vals["name"]; ok {
			var n string
			if json.Unmarshal(v, &n) == nil && n != "" {
				siteName = n
			}
		}
		if siteName != name {
			continue
		}
		site.set("disabled", json.RawMessage(strconv.FormatBool(disabled)))
		sites[i] = site.encode()
		found = true
	}
	if !found {
		return fmt.Errorf("site not found in %s: %s", path, name)
	}
	arr := bytes.NewBufferString("[")
	for i, raw := range sites {
		if i > 0 {
			arr.WriteByte(',')
		}
		arr.Write(raw)
	}
	arr.WriteByte(']')
	top.set("sites", arr.Bytes())

	var out bytes.Buffer
	if err := json.Indent(&out, top.encode(), "", "  "); err != nil {
		return err
	}
	out.WriteByte('\n')
	if _, err := parseConfig(out.Bytes(), path); err != nil {
		return err // never write a config the server would refuse to load
	}
	return writeFileAtomic(path, out.Bytes())
}

// orderedObject is a JSON object decoded with its key order kept, so that a
// targeted edit does not reshuffle a hand-written file.
type orderedObject struct {
	keys []string
	vals map[string]json.RawMessage
}

func decodeOrderedObject(b []byte) (*orderedObject, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return nil, errors.New("expected a JSON object")
	}
	o := &orderedObject{vals: map[string]json.RawMessage{}}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, ok := t.(string)
		if !ok {
			return nil, errors.New("expected an object key")
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		o.set(k, v)
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return o, nil
}

func (o *orderedObject) set(k string, v json.RawMessage) {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

func (o *orderedObject) encode() []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		b.Write(o.vals[k])
	}
	b.WriteByte('}')
	return b.Bytes()
}

// writeFileAtomic replaces path via a temporary file, keeping its mode.
func writeFileAtomic(path string, data []byte) error {
	mode := fs.FileMode(0o640)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// normalize fills in defaults and checks that the config makes sense.
func (c *Config) normalize() error {
	if c.DataDir == "" {
		c.DataDir = "."
	}
	abs, err := filepath.Abs(c.DataDir)
	if err == nil {
		c.DataDir = abs
	}
	if c.Log.Dir == "" {
		c.Log.Dir = filepath.Join(c.DataDir, "logs")
	}
	if c.Log.AccessFile == "" {
		c.Log.AccessFile = "access.log"
	}
	if c.Log.ErrorFile == "" {
		c.Log.ErrorFile = "error.log"
	}
	if c.Log.MaxSizeMB <= 0 {
		c.Log.MaxSizeMB = 100
	}
	if c.Limits.ReadHeaderTimeoutSec <= 0 {
		c.Limits.ReadHeaderTimeoutSec = 10
	}
	if c.Limits.IdleTimeoutSec <= 0 {
		c.Limits.IdleTimeoutSec = 120
	}
	if c.Limits.MaxHeaderBytes <= 0 {
		c.Limits.MaxHeaderBytes = 1 << 20
	}
	if c.Limits.MaxBodyBytesMB <= 0 {
		c.Limits.MaxBodyBytesMB = 64
	}
	if c.Limits.MaxConnectionsPerIP == 0 {
		c.Limits.MaxConnectionsPerIP = 64
	}
	if c.Limits.ConnIPv6Prefix == 0 {
		c.Limits.ConnIPv6Prefix = 64
	}
	if p := c.Limits.ConnIPv6Prefix; p < 32 || p > 128 {
		return fmt.Errorf("limits.conn_ipv6_prefix = %d: must be 32..128", p)
	}
	if c.Limits.ConnIPv6NetPrefix == 0 {
		c.Limits.ConnIPv6NetPrefix = min(48, c.Limits.ConnIPv6Prefix-1)
	}
	if p := c.Limits.ConnIPv6NetPrefix; p < 16 || p >= c.Limits.ConnIPv6Prefix {
		return fmt.Errorf("limits.conn_ipv6_net_prefix = %d: must be 16..%d (shorter than conn_ipv6_prefix)", p, c.Limits.ConnIPv6Prefix-1)
	}
	if c.Limits.MaxConnectionsPerIPv6Net == 0 {
		c.Limits.MaxConnectionsPerIPv6Net = -1
		if c.Limits.MaxConnectionsPerIP > 0 {
			c.Limits.MaxConnectionsPerIPv6Net = 4 * c.Limits.MaxConnectionsPerIP
		}
	}
	if n, p := c.Limits.MaxConnectionsPerIPv6Net, c.Limits.MaxConnectionsPerIP; n > 0 && p > 0 && n < p {
		return fmt.Errorf("limits.max_connections_per_ipv6_net (%d) is lower than max_connections_per_ip (%d)", n, p)
	}
	for i, o := range c.Limits.ConnectionLimitOverrides {
		if len(parseCIDRs([]string{o.CIDR})) != 1 {
			return fmt.Errorf("limits.connection_limit_overrides[%d]: invalid cidr %q", i, o.CIDR)
		}
		if o.Max == 0 || o.Max < -1 {
			return fmt.Errorf("limits.connection_limit_overrides[%d]: max must be positive, or -1 for no limit", i)
		}
	}
	if c.Limits.WriteIdleTimeoutSec == 0 {
		c.Limits.WriteIdleTimeoutSec = 60
	}
	if c.Limits.ShutdownTimeoutSec <= 0 {
		c.Limits.ShutdownTimeoutSec = 25
	}
	if c.ACME.DirectoryURL == "" {
		c.ACME.DirectoryURL = acmeLetsEncryptProd
	}
	if c.ACME.RenewBeforeDays <= 0 {
		c.ACME.RenewBeforeDays = 30
	}

	names := map[string]bool{}
	defaults := 0
	for i, s := range c.Sites {
		if s.Name == "" {
			s.Name = fmt.Sprintf("site-%d", i+1)
		}
		if names[s.Name] {
			return fmt.Errorf("duplicate site name: %s", s.Name)
		}
		names[s.Name] = true
		if s.Type == "" {
			s.Type = "static"
		}
		switch s.Type {
		case "cms":
			if s.Root == "" {
				s.Root = filepath.Join(c.DataDir, "sites", "default", "current")
			}
			if len(s.Index) == 0 {
				s.Index = []string{"index.html", "index.htm"}
			}
		case "static", "spa":
			if s.Root == "" {
				return fmt.Errorf("site %s: root is not set", s.Name)
			}
			if len(s.Index) == 0 {
				s.Index = []string{"index.html", "index.htm"}
			}
		case "proxy":
			if len(s.Upstreams) == 0 {
				return fmt.Errorf("site %s: upstreams are not set", s.Name)
			}
		case "fastcgi":
			if s.FastCGI.Address == "" {
				return fmt.Errorf("site %s: fastcgi.address is not set", s.Name)
			}
			if s.Root == "" {
				return fmt.Errorf("site %s: root is not set", s.Name)
			}
			if s.FastCGI.IndexFile == "" {
				s.FastCGI.IndexFile = "index.php"
			}
			if s.FastCGI.SplitPath == "" {
				s.FastCGI.SplitPath = ".php"
			}
			if s.FastCGI.TimeoutSec <= 0 {
				s.FastCGI.TimeoutSec = 60
			}
		case "redirect":
			if s.RedirectTo == "" {
				return fmt.Errorf("site %s: redirect_to is not set", s.Name)
			}
			if s.RedirectCode == 0 {
				s.RedirectCode = http.StatusMovedPermanently
			}
		default:
			return fmt.Errorf("site %s: unknown type %q", s.Name, s.Type)
		}
		if s.Balance == "" {
			s.Balance = "roundrobin"
		}
		if s.ProxyConfig.Retries == 0 {
			s.ProxyConfig.Retries = 2
		}
		if s.ProxyConfig.DialTimeoutSec == 0 {
			s.ProxyConfig.DialTimeoutSec = 10
		}
		if s.HealthCheck.Path == "" {
			s.HealthCheck.Path = "/"
		}
		if s.HealthCheck.IntervalSec <= 0 {
			s.HealthCheck.IntervalSec = 10
		}
		if s.HealthCheck.TimeoutSec <= 0 {
			s.HealthCheck.TimeoutSec = 3
		}
		if s.HealthCheck.FailAfter <= 0 {
			s.HealthCheck.FailAfter = 3
		}
		if s.HealthCheck.RiseAfter <= 0 {
			s.HealthCheck.RiseAfter = 2
		}
		if s.Auth.Realm == "" {
			s.Auth.Realm = "Restricted"
		}
		for _, addr := range append(slices.Clone(s.ACL.Allow), s.ACL.Deny...) {
			if len(parseCIDRs([]string{addr})) != 1 {
				return fmt.Errorf("site %s: acl: %q is not an address or a network", s.Name, addr)
			}
		}
		if s.Auth.Enabled {
			if len(s.Auth.Users) == 0 {
				return fmt.Errorf("site %s: auth.enabled is set, but auth.users is empty: the site would be open to everyone", s.Name)
			}
			for user, hash := range s.Auth.Users {
				if _, _, _, err := parsePasswordHash(hash); err != nil {
					return fmt.Errorf("site %s: auth.users[%q]: %v (generate one with: webhost hash)", s.Name, user, err)
				}
			}
		}
		if s.Deploy.KeepReleases <= 0 {
			s.Deploy.KeepReleases = 5
		}
		if s.Security == nil {
			cp := c.Defaults.Security
			s.Security = &cp
		}
		if s.Compress == nil {
			cp := c.Defaults.Compress
			s.Compress = &cp
		}
		if s.Cache == nil {
			cp := c.Defaults.Cache
			s.Cache = &cp
		}
		if s.RateLimit == nil {
			cp := c.Defaults.RateLimit
			s.RateLimit = &cp
		}
		if s.Compress.Level <= 0 || s.Compress.Level > 9 {
			s.Compress.Level = 5
		}
		if s.Compress.MinBytes <= 0 {
			s.Compress.MinBytes = 1024
		}
		if s.Default {
			defaults++
		}
		if len(s.Domains) == 0 && !s.Default {
			return fmt.Errorf("site %s: domains are not set", s.Name)
		}
	}
	if defaults > 1 {
		return errors.New("more than one site is marked as default")
	}
	return nil
}

// ============================================================================
// Utilities
// ============================================================================

// randomToken returns n random bytes as base64url. Since Go 1.24
// crypto/rand.Read never fails (the program crashes instead), so there is no
// time-based fallback: a predictable "random" token is worse than no token.
func randomToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// randomID returns 64 random bits as 16 hex characters (file names, IDs).
func randomID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// secureTokenEqual compares secrets in constant time, whatever their length.
func secureTokenEqual(provided, want string) bool {
	sumP := sha256.Sum256([]byte(provided))
	sumW := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(sumP[:], sumW[:]) == 1
}

// parseBearerToken extracts the token from Authorization: Bearer ... (without query-leak).
func parseBearerToken(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	const prefix = "bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(h[len(prefix):])
}

// isAllInterfacesListen is true for ":port" / "0.0.0.0:port" / "[::]:port".
func isAllInterfacesListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" || host == "[::]" {
		return true
	}
	ip := parseAddr(host)
	return ip.IsValid() && ip.IsUnspecified() || host == "0"
}

// resolveUnderRoot joins candidate onto root and returns the result only if,
// once cleaned and with symlinks resolved, it stays inside the root.
func resolveUnderRoot(root, candidate string) (string, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	rootEval := rootAbs
	if eval, err := filepath.EvalSymlinks(rootAbs); err == nil {
		rootEval = eval
	}

	within := func(base, p string) bool {
		rel, err := filepath.Rel(base, p)
		if err != nil {
			return false
		}
		return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}

	candidate = filepath.Clean(filepath.FromSlash(candidate))
	var full string
	switch {
	case candidate == "." || candidate == "" || candidate == string(filepath.Separator):
		full = rootAbs
	case filepath.IsAbs(candidate):
		if !within(rootEval, candidate) && !within(rootAbs, candidate) {
			return "", fmt.Errorf("path escapes site root")
		}
		full = candidate
	default:
		if candidate == ".." || strings.HasPrefix(candidate, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("path escapes site root")
		}
		// Join on the evaluated root: for a non-existent path EvalSymlinks
		// fails below, and callers compare against the evaluated root.
		full = filepath.Join(rootEval, candidate)
	}
	full = filepath.Clean(full)

	if eval, err := filepath.EvalSymlinks(full); err == nil {
		if !within(rootEval, eval) && !within(rootAbs, eval) {
			return "", fmt.Errorf("path escapes site root")
		}
		return eval, nil
	}
	if !within(rootEval, full) && !within(rootAbs, full) {
		return "", fmt.Errorf("path escapes site root")
	}
	return full, nil
}

// urlPathRel turns the URL path (“/a/b”) into a relative path for resolveUnderRoot.
func urlPathRel(upath string) string {
	upath = path.Clean("/" + upath)
	rel := strings.TrimPrefix(upath, "/")
	if rel == "" || rel == "." {
		return "."
	}
	return rel
}

// evalRootAbs returns Abs+EvalSymlinks to the root of the site (current→releases/...).
func evalRootAbs(root string) (string, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if eval, err := filepath.EvalSymlinks(rootAbs); err == nil {
		return eval, nil
	}
	return rootAbs, nil
}

// mustEvalRoot is evalRootAbs for serving paths: on error it returns the root as given.
func mustEvalRoot(root string) string {
	if b, err := evalRootAbs(root); err == nil {
		return b
	}
	return root
}

// ensureNoSymlinkComponents runs Lstat on every existing path segment from the
// root to target. Any symlink is an error (except the root itself, which may be current→releases).
func ensureNoSymlinkComponents(root, target string) error {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(rootAbs, targetAbs)
	if err != nil {
		return err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("path escapes root: %s", target)
	}
	if rel == "." {
		return nil
	}
	cur := rootAbs
	for seg := range strings.SplitSeq(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		st, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("rejected: path segment is a symbolic link: %s", cur)
		}
	}
	return nil
}

// validateTrustedProxies is fail-closed: anything wider than loopback needs allow_wide_trusted_proxies.
func validateTrustedProxies(cfg *ListenConfig) error {
	if cfg == nil {
		return nil
	}
	if trustedProxiesBeyondLoopback(cfg.TrustedProxies) && !cfg.AllowWideTrustedProxies {
		return fmt.Errorf("trusted_proxies is wider than loopback (only 127.0.0.0/8 and ::1/128 are allowed); set listen.allow_wide_trusted_proxies: true for explicit opt-in")
	}
	return nil
}

// trustedProxiesBeyondLoopback is true if the CIDR list is wider than loopback.
func trustedProxiesBeyondLoopback(list []string) bool {
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if ip := parseAddr(s); ip.IsValid() {
			if ip.IsLoopback() {
				continue
			}
			return true
		}
		n, err := parsePrefix(s)
		if err != nil {
			return true
		}
		if n.Addr().IsLoopback() && ((n.Addr().Is4() && n.Bits() >= 8) || (n.Addr().Is6() && n.Bits() == 128)) {
			continue
		}
		return true
	}
	return false
}

// pbkdf2SHA256 derives a key with the standard library's crypto/pbkdf2
// (Go 1.24+, part of the Go FIPS 140-3 module). It returns nil on error, which
// never compares equal to a stored key.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	dk, err := pbkdf2.Key(sha256.New, string(password), salt, iter, keyLen)
	if err != nil {
		return nil
	}
	return dk
}

// pbkdf2Iterations follows the OWASP Password Storage Cheat Sheet for
// PBKDF2-HMAC-SHA256 (600,000). Hashes with fewer iterations still verify;
// the server logs a reminder to regenerate them (see weakPasswordHashes).
const pbkdf2Iterations = 600000

// dummyPasswordHash equalises basic-auth timing for unknown users. Computed
// lazily: a 600k-iteration PBKDF2 at package init would slow every CLI command.
var dummyPasswordHash = sync.OnceValue(func() string { return hashPassword(randomToken(16)) })

func hashPassword(password string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	dk := pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk))
}

// Minimum salt and derived-key sizes accepted in a stored hash. "webhost hash"
// writes 16 and 32 bytes.
const (
	minPasswordSaltLen = 8
	minPasswordKeyLen  = 16
)

// parsePasswordHash splits "pbkdf2-sha256$<iter>$<salt>$<key>".
func parsePasswordHash(encoded string) (iter int, salt, key []byte, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return 0, nil, nil, errors.New("expected pbkdf2-sha256$<iterations>$<salt>$<key>")
	}
	iter, err = strconv.Atoi(parts[1])
	if err != nil || iter <= 0 || iter > 5000000 {
		return 0, nil, nil, errors.New("invalid iteration count")
	}
	salt, err = base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < minPasswordSaltLen {
		return 0, nil, nil, errors.New("salt is missing or too short")
	}
	// An empty (e.g. truncated) key used to compare equal to the empty
	// PBKDF2 output for ANY password, so short keys are rejected outright.
	key, err = base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(key) < minPasswordKeyLen {
		return 0, nil, nil, errors.New("derived key is missing or too short")
	}
	return iter, salt, key, nil
}

// weakPasswordHashes lists "site/user" for basic-auth hashes made with fewer
// than pbkdf2Iterations iterations (for example by an older webhost).
func weakPasswordHashes(cfg *Config) []string {
	var out []string
	for _, sc := range cfg.Sites {
		if sc == nil || !sc.Auth.Enabled {
			continue
		}
		for user, hash := range sc.Auth.Users {
			if iter, _, _, err := parsePasswordHash(hash); err == nil && iter < pbkdf2Iterations {
				out = append(out, sc.Name+"/"+user)
			}
		}
	}
	slices.Sort(out)
	return out
}

func verifyPassword(password, encoded string) bool {
	iter, salt, want, err := parsePasswordHash(encoded)
	if err != nil {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// parseAddr parses an IP address the way net.ParseIP did: no zones, and an
// IPv4-mapped IPv6 address ("::ffff:1.2.3.4") becomes plain IPv4, so it
// matches IPv4 prefixes. The zero Addr means "not an address".
func parseAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}
	}
	return a.Unmap()
}

// parsePrefix parses a CIDR into its masked form; IPv4-mapped prefixes
// become IPv4 prefixes.
func parsePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("%s: IPv4-mapped prefix shorter than /96", s)
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// parseCIDRs parses a list of CIDRs and single addresses into netip
// prefixes (net/netip, Go 1.18: comparable values, no allocations).
func parseCIDRs(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if ip := parseAddr(s); ip.IsValid() {
				out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
			}
			continue
		}
		if n, err := parsePrefix(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func ipInAny(ip netip.Addr, nets []netip.Prefix) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// netIPInAny is ipInAny for crypto/x509's *net.IPNet constraints.
func netIPInAny(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func hostOnly(hostport string) string {
	h := hostport
	if strings.HasPrefix(h, "[") { // IPv6 literal
		if i := strings.Index(h, "]"); i >= 0 {
			return strings.ToLower(h[1:i])
		}
	}
	if i := strings.LastIndex(h, ":"); i >= 0 {
		if !strings.Contains(h[:i], ":") {
			h = h[:i]
		}
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// clientIP is the resolved client address (see realIPFrom); the zero Addr
// when unknown.
func clientIP(r *http.Request) netip.Addr {
	if ip, ok := r.Context().Value(ctxRealIP).(netip.Addr); ok && ip.IsValid() {
		return ip
	}
	return peerIPFromRemoteAddr(r.RemoteAddr)
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// ============================================================================
// Logging (size-based rotation, levels, access log)
// ============================================================================

type rotatingWriter struct {
	mu         sync.Mutex
	path       string
	maxSize    int64
	maxBackups int
	size       int64
	f          *os.File
}

func newRotatingWriter(path string, maxSizeMB, maxBackups int) (*rotatingWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	w := &rotatingWriter{path: path, maxSize: int64(maxSizeMB) << 20, maxBackups: maxBackups}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingWriter) open() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.f = f
	w.size = st.Size()
	return nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	if w.maxSize > 0 && w.size+int64(len(p)) > w.maxSize {
		w.rotate()
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

// Rotate forces a rotation now (cron task "log-rotate"). rotate itself
// expects w.mu to be held, as Write does; calling it bare raced with writers.
func (w *rotatingWriter) Rotate() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.rotate()
}

// rotate must be called with w.mu held.
func (w *rotatingWriter) rotate() {
	_ = w.f.Close()
	w.f = nil
	for i := w.maxBackups - 1; i >= 1; i-- {
		older := fmt.Sprintf("%s.%d", w.path, i+1)
		newer := fmt.Sprintf("%s.%d", w.path, i)
		if fileExists(newer) {
			_ = os.Rename(newer, older)
		}
	}
	if w.maxBackups >= 1 {
		_ = os.Rename(w.path, w.path+".1")
	} else {
		_ = os.Remove(w.path)
	}
	_ = w.open()
}

func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil {
		err := w.f.Close()
		w.f = nil
		return err
	}
	return nil
}

func parseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// Logger is the system log, written to stdout and to a file. It is a thin
// printf-style wrapper over log/slog: the level is a slog.LevelVar (changed
// on reload), and the output is slog's text (logfmt) or JSON format.
type Logger struct {
	level *slog.LevelVar
	sl    *slog.Logger
}

func newLogger(level string, w io.Writer) *Logger {
	return newLoggerFormat(level, "text", w)
}

// newLoggerFormat makes a logger with format "text" (key=value) or "json".
func newLoggerFormat(level, format string, w io.Writer) *Logger {
	lv := new(slog.LevelVar)
	lv.Set(parseLevel(level))
	opts := &slog.HandlerOptions{Level: lv}
	var h slog.Handler = slog.NewTextHandler(w, opts)
	if strings.EqualFold(format, "json") {
		h = slog.NewJSONHandler(w, opts)
	}
	return &Logger{level: lv, sl: slog.New(h)}
}

// SetLevel changes the level at run time (reload).
func (l *Logger) SetLevel(level string) { l.level.Set(parseLevel(level)) }

// Slog returns the underlying structured logger.
func (l *Logger) Slog() *slog.Logger { return l.sl }

// StdLogger adapts the logger for APIs that take a *log.Logger, such as
// http.Server.ErrorLog; every line is logged at level lv.
func (l *Logger) StdLogger(lv slog.Level) *log.Logger { return slog.NewLogLogger(l.sl.Handler(), lv) }

func (l *Logger) logf(lv slog.Level, format string, args ...any) {
	ctx := context.Background()
	if !l.sl.Enabled(ctx, lv) {
		return
	}
	l.sl.Log(ctx, lv, fmt.Sprintf(format, args...))
}

func (l *Logger) Debugf(f string, a ...any) { l.logf(slog.LevelDebug, f, a...) }
func (l *Logger) Infof(f string, a ...any)  { l.logf(slog.LevelInfo, f, a...) }
func (l *Logger) Warnf(f string, a ...any)  { l.logf(slog.LevelWarn, f, a...) }
func (l *Logger) Errorf(f string, a ...any) { l.logf(slog.LevelError, f, a...) }

// accessLogger writes combined or JSON access lines.
type accessLogger struct {
	format atomic.Value // string; changes on reload
	w      io.Writer
	mu     sync.Mutex
}

type accessRecord struct {
	Time      string  `json:"time"`
	ID        string  `json:"id"`
	Site      string  `json:"site"`
	RemoteIP  string  `json:"remote_ip"`
	Method    string  `json:"method"`
	Host      string  `json:"host"`
	URI       string  `json:"uri"`
	Proto     string  `json:"proto"`
	Status    int     `json:"status"`
	Bytes     int64   `json:"bytes"`
	Duration  float64 `json:"duration_ms"`
	Referer   string  `json:"referer,omitempty"`
	UserAgent string  `json:"user_agent,omitempty"`
	Upstream  string  `json:"upstream,omitempty"`
	TLS       string  `json:"tls,omitempty"`
}

func newAccessLogger(format string, w io.Writer) *accessLogger {
	a := &accessLogger{w: w}
	a.format.Store(format)
	return a
}

func (a *accessLogger) log(rec *accessRecord) {
	if a == nil || a.w == nil {
		return
	}
	var line string
	if f, _ := a.format.Load().(string); f == "json" {
		b, err := json.Marshal(rec)
		if err != nil {
			return
		}
		line = string(b) + "\n"
	} else {
		// combined + response time and site name
		line = fmt.Sprintf("%s - - [%s] \"%s %s %s\" %d %d %q %q %.3fms %s\n",
			rec.RemoteIP, time.Now().Format("02/Jan/2006:15:04:05 -0700"),
			rec.Method, rec.URI, rec.Proto, rec.Status, rec.Bytes,
			rec.Referer, rec.UserAgent, rec.Duration, rec.Site)
	}
	a.mu.Lock()
	_, _ = io.WriteString(a.w, line)
	a.mu.Unlock()
}

// ============================================================================
// Metrics (Prometheus text format, without external dependencies)
// ============================================================================

var metricBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

type siteMetrics struct {
	mu          sync.Mutex
	requests    map[string]uint64 // "method|code" -> count
	bytesOut    uint64
	bytesIn     uint64
	durCount    uint64
	durSum      float64
	durBuckets  []uint64
	upstreamUp  map[string]int
	rateLimited uint64
	errors      uint64
}

func newSiteMetrics() *siteMetrics {
	return &siteMetrics{
		requests:   map[string]uint64{},
		durBuckets: make([]uint64, len(metricBuckets)),
		upstreamUp: map[string]int{},
	}
}

type Metrics struct {
	mu         sync.RWMutex
	sites      map[string]*siteMetrics
	started    time.Time
	inFlight   atomic.Int64
	totalConns atomic.Int64
	// connRejected: connections refused by a connection limit;
	// connEvicted: idle keep-alive connections closed to admit a new one
	// from the same client.
	connRejected atomic.Int64
	connEvicted  atomic.Int64
}

func newMetrics() *Metrics {
	return &Metrics{sites: map[string]*siteMetrics{}, started: time.Now()}
}

func (m *Metrics) site(name string) *siteMetrics {
	m.mu.RLock()
	sm := m.sites[name]
	m.mu.RUnlock()
	if sm != nil {
		return sm
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if sm = m.sites[name]; sm == nil {
		sm = newSiteMetrics()
		m.sites[name] = sm
	}
	return sm
}

func (m *Metrics) observe(site, method string, code int, bytesOut, bytesIn int64, dur time.Duration) {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
	default:
		method = "OTHER"
	}
	if bytesIn < 0 { // ContentLength = -1 for chunked/unknown bodies
		bytesIn = 0
	}
	if bytesOut < 0 {
		bytesOut = 0
	}
	sm := m.site(site)
	sm.mu.Lock()
	sm.requests[method+"|"+strconv.Itoa(code)]++
	sm.bytesOut += uint64(bytesOut)
	sm.bytesIn += uint64(bytesIn)
	sm.durCount++
	secs := dur.Seconds()
	sm.durSum += secs
	for i, b := range metricBuckets {
		if secs <= b {
			sm.durBuckets[i]++
		}
	}
	if code >= 500 {
		sm.errors++
	}
	sm.mu.Unlock()
}

func (m *Metrics) rateLimited(site string) {
	sm := m.site(site)
	sm.mu.Lock()
	sm.rateLimited++
	sm.mu.Unlock()
}

func (m *Metrics) setUpstream(site, up string, healthy bool) {
	sm := m.site(site)
	sm.mu.Lock()
	if healthy {
		sm.upstreamUp[up] = 1
	} else {
		sm.upstreamUp[up] = 0
	}
	sm.mu.Unlock()
}

func escapeLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return strings.ReplaceAll(s, "\n", `\n`)
}

func (m *Metrics) writeProm(w io.Writer) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# HELP webhost_build_info Build information\n# TYPE webhost_build_info gauge\n")
	fmt.Fprintf(&b, "webhost_build_info{version=%q,go=%q} 1\n", version, runtime.Version())
	fmt.Fprintf(&b, "# HELP webhost_uptime_seconds Uptime\n# TYPE webhost_uptime_seconds gauge\n")
	fmt.Fprintf(&b, "webhost_uptime_seconds %.3f\n", time.Since(m.started).Seconds())
	fmt.Fprintf(&b, "# HELP webhost_requests_in_flight In-flight requests\n# TYPE webhost_requests_in_flight gauge\n")
	fmt.Fprintf(&b, "webhost_requests_in_flight %d\n", m.inFlight.Load())
	fmt.Fprintf(&b, "# HELP webhost_connections_total Total accepted connections\n# TYPE webhost_connections_total counter\n")
	fmt.Fprintf(&b, "webhost_connections_total %d\n", m.totalConns.Load())
	fmt.Fprintf(&b, "# HELP webhost_connections_rejected_total Connections refused by a connection limit\n# TYPE webhost_connections_rejected_total counter\n")
	fmt.Fprintf(&b, "webhost_connections_rejected_total %d\n", m.connRejected.Load())
	fmt.Fprintf(&b, "# HELP webhost_connections_evicted_total Idle connections closed to admit a new one from the same client\n# TYPE webhost_connections_evicted_total counter\n")
	fmt.Fprintf(&b, "webhost_connections_evicted_total %d\n", m.connEvicted.Load())

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Fprintf(&b, "# HELP webhost_goroutines Number of goroutines\n# TYPE webhost_goroutines gauge\nwebhost_goroutines %d\n", runtime.NumGoroutine())
	fmt.Fprintf(&b, "# HELP webhost_memory_alloc_bytes Allocated memory\n# TYPE webhost_memory_alloc_bytes gauge\nwebhost_memory_alloc_bytes %d\n", ms.Alloc)
	fmt.Fprintf(&b, "# HELP webhost_memory_sys_bytes Memory obtained from the OS\n# TYPE webhost_memory_sys_bytes gauge\nwebhost_memory_sys_bytes %d\n", ms.Sys)
	fmt.Fprintf(&b, "# HELP webhost_gc_pause_seconds_total Total GC pause time\n# TYPE webhost_gc_pause_seconds_total counter\nwebhost_gc_pause_seconds_total %.6f\n", float64(ms.PauseTotalNs)/1e9)

	fmt.Fprintf(&b, "# HELP webhost_http_requests_total Number of requests\n# TYPE webhost_http_requests_total counter\n")
	m.mu.RLock()
	names := make([]string, 0, len(m.sites))
	for n := range m.sites {
		names = append(names, n)
	}
	m.mu.RUnlock()
	slices.Sort(names)

	type snapshot struct {
		name string
		sm   *siteMetrics
	}
	snaps := make([]snapshot, 0, len(names))
	for _, n := range names {
		snaps = append(snaps, snapshot{n, m.site(n)})
	}
	for _, s := range snaps {
		s.sm.mu.Lock()
		keys := make([]string, 0, len(s.sm.requests))
		for k := range s.sm.requests {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			parts := strings.SplitN(k, "|", 2)
			fmt.Fprintf(&b, "webhost_http_requests_total{site=%q,method=%q,code=%q} %d\n",
				escapeLabel(s.name), parts[0], parts[1], s.sm.requests[k])
		}
		s.sm.mu.Unlock()
	}

	fmt.Fprintf(&b, "# HELP webhost_http_request_duration_seconds Request duration histogram\n# TYPE webhost_http_request_duration_seconds histogram\n")
	for _, s := range snaps {
		s.sm.mu.Lock()
		for i, bk := range metricBuckets {
			fmt.Fprintf(&b, "webhost_http_request_duration_seconds_bucket{site=%q,le=%q} %d\n",
				escapeLabel(s.name), strconv.FormatFloat(bk, 'g', -1, 64), s.sm.durBuckets[i])
		}
		fmt.Fprintf(&b, "webhost_http_request_duration_seconds_bucket{site=%q,le=\"+Inf\"} %d\n", escapeLabel(s.name), s.sm.durCount)
		fmt.Fprintf(&b, "webhost_http_request_duration_seconds_sum{site=%q} %.6f\n", escapeLabel(s.name), s.sm.durSum)
		fmt.Fprintf(&b, "webhost_http_request_duration_seconds_count{site=%q} %d\n", escapeLabel(s.name), s.sm.durCount)
		s.sm.mu.Unlock()
	}

	fmt.Fprintf(&b, "# HELP webhost_response_bytes_total Bytes sent\n# TYPE webhost_response_bytes_total counter\n")
	for _, s := range snaps {
		s.sm.mu.Lock()
		fmt.Fprintf(&b, "webhost_response_bytes_total{site=%q} %d\n", escapeLabel(s.name), s.sm.bytesOut)
		fmt.Fprintf(&b, "webhost_request_bytes_total{site=%q} %d\n", escapeLabel(s.name), s.sm.bytesIn)
		fmt.Fprintf(&b, "webhost_rate_limited_total{site=%q} %d\n", escapeLabel(s.name), s.sm.rateLimited)
		fmt.Fprintf(&b, "webhost_server_errors_total{site=%q} %d\n", escapeLabel(s.name), s.sm.errors)
		ups := make([]string, 0, len(s.sm.upstreamUp))
		for u := range s.sm.upstreamUp {
			ups = append(ups, u)
		}
		slices.Sort(ups)
		for _, u := range ups {
			fmt.Fprintf(&b, "webhost_upstream_healthy{site=%q,upstream=%q} %d\n", escapeLabel(s.name), escapeLabel(u), s.sm.upstreamUp[u])
		}
		s.sm.mu.Unlock()
	}
	_, _ = w.Write(b.Bytes())
}

// ============================================================================
// RATE LIMITING (token bucket over IP)
// ============================================================================

type bucket struct {
	tokens float64
	last   time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[netip.Prefix]*bucket
	rate    float64
	burst   float64
	exempt  []netip.Prefix
}

func newRateLimiter(rps float64, burst int, exempt []string) *rateLimiter {
	if rps <= 0 {
		rps = 50
	}
	if burst <= 0 {
		burst = int(rps * 4)
	}
	return &rateLimiter{
		buckets: map[netip.Prefix]*bucket{},
		rate:    rps,
		burst:   float64(burst),
		exempt:  parseCIDRs(exempt),
	}
}

func (rl *rateLimiter) allow(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	if ipInAny(ip, rl.exempt) {
		return true
	}
	key := rateLimitKey(ip)
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b := rl.buckets[key]
	if b == nil {
		if len(rl.buckets) >= rateLimitMaxBuckets {
			rl.evictLocked(now)
		}
		b = &bucket{tokens: rl.burst, last: now}
		rl.buckets[key] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.tokens += elapsed * rl.rate
	if b.tokens > rl.burst {
		b.tokens = rl.burst
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// rateLimitMaxBuckets caps the number of tracked clients. Without it, a flood of
// requests from millions of addresses (IPv6 gives them away for free) would grow
// the map until OOM: the scheduled cleanup runs only every few minutes.
const rateLimitMaxBuckets = 100000

// rateLimitKey: IPv4 by address, IPv6 by /64 prefix, which is usually
// assigned to a single client as a whole.
func rateLimitKey(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32)
	}
	p, _ := ip.WithZone("").Prefix(64)
	return p
}

// evictLocked frees space in a full table. A full bucket is no different
// from a new one, so removing it is safe. If there are too few of those (an
// attack from many addresses), a tenth of the entries is removed at random:
// Go's map iteration order is random.
func (rl *rateLimiter) evictLocked(now time.Time) {
	refill := time.Duration(rl.burst / rl.rate * float64(time.Second))
	for k, b := range rl.buckets {
		if now.Sub(b.last) >= refill {
			delete(rl.buckets, k)
		}
	}
	if n := len(rl.buckets) - rateLimitMaxBuckets*9/10; n > 0 {
		for k := range rl.buckets {
			delete(rl.buckets, k)
			if n--; n == 0 {
				break
			}
		}
	}
}

func (rl *rateLimiter) cleanup(maxIdle time.Duration) {
	cutoff := time.Now().Add(-maxIdle)
	rl.mu.Lock()
	for k, b := range rl.buckets {
		if b.last.Before(cutoff) {
			delete(rl.buckets, k)
		}
	}
	rl.mu.Unlock()
}

// ============================================================================
// TLS: local CA, self-signed over SNI, built-in ACME v2 (RFC 8555)
// ============================================================================

const (
	acmeLetsEncryptProd    = "https://acme-v02.api.letsencrypt.org/directory"
	acmeLetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

type certManager struct {
	dir string
	log *Logger

	mu     sync.RWMutex
	cache  map[string]*tls.Certificate // host -> certificate (self-signed/ACME)
	manual map[string]*tls.Certificate // host -> certificate from the config (tls.cert_file)

	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte

	challenges sync.Map // token -> keyAuthorization

	acme      *acmeClient
	acmeHosts map[string]bool
	renewDays int
	caNames   []string             // extra names for a new CA's Name Constraints
	ari       map[string]ariWindow // ARI certificate ID -> suggested window

	// allowHost reports whether a self-signed certificate may be minted for
	// an SNI name and under which name: exact domains mint for themselves,
	// names matched by "*.example.com" mint ONE wildcard certificate (not one
	// per random subdomain). nil = allow all.
	allowHost   func(host string) (mintAs string, ok bool)
	renewCancel context.CancelFunc
	acmeNote    sync.Map // domain -> last certificate error, shown in the panel
}

func validSNIHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return !strings.Contains(h, "..")
}

// localCADomains are the names a newly created local CA may sign for (X.509
// Name Constraints), besides the configured non-ACME domains: development
// names and reserved TLDs. With constraints, a leaked ca.key cannot be used
// to forge a certificate for an outside site (a bank, a mail provider) on
// machines that trusted the CA.
var localCADomains = []string{"localhost", "test", "internal", "local", "lan", "home", "home.arpa",
	"invalid", "example", "localdomain", "corp", "intranet"}

// localCAIPRanges are the IP ranges the local CA may sign for.
var localCAIPRanges = []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
	"100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"}

// localCAValidity is the lifetime of a new local CA (it was 10 years). When
// it expires a new one is created and has to be trusted again.
const localCAValidity = 3 * 365 * 24 * time.Hour

// localCANames returns the extra names (beyond localCADomains) for the CA's
// constraints from a config: domains of TLS sites that do not use ACME.
func localCANames(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	var out []string
	for _, sc := range cfg.Sites {
		if sc == nil || !sc.TLS.Enabled || sc.TLS.ACME {
			continue
		}
		for _, d := range sc.Domains {
			d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			d = strings.TrimPrefix(d, "*.")
			if d == "" || d == "*" {
				continue
			}
			out = append(out, d)
		}
	}
	return out
}

func newCertManager(dir string, lg *Logger, caNames ...string) (*certManager, error) {
	for _, d := range []string{dir, filepath.Join(dir, "local"), filepath.Join(dir, "acme")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	cm := &certManager{
		dir: dir, log: lg,
		cache: map[string]*tls.Certificate{}, manual: map[string]*tls.Certificate{},
		acmeHosts: map[string]bool{}, renewDays: 30, ari: map[string]ariWindow{},
		caNames: caNames,
	}
	if err := cm.loadOrCreateCA(); err != nil {
		return nil, err
	}
	return cm, nil
}

// caConstraints builds the Name Constraints for a new local CA.
func (cm *certManager) caConstraints() ([]string, []*net.IPNet) {
	dns := slices.Clone(localCADomains)
	var ips []*net.IPNet
	for _, c := range localCAIPRanges {
		if _, n, err := net.ParseCIDR(c); err == nil {
			ips = append(ips, n)
		}
	}
	for _, name := range cm.caNames {
		if ip := net.ParseIP(name); ip != nil {
			if !netIPInAny(ip, ips) {
				bits := 128
				if ip.To4() != nil {
					ip, bits = ip.To4(), 32
				}
				ips = append(ips, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			}
			continue
		}
		if !caNamePermitted(dns, name) {
			dns = append(dns, name)
		}
	}
	return dns, ips
}

// caNamePermitted reports whether name falls under one of the permitted
// DNS constraints ("test" covers "test" and "a.test").
func caNamePermitted(permitted []string, name string) bool {
	name = strings.ToLower(strings.TrimPrefix(name, "*."))
	for _, p := range permitted {
		p = strings.ToLower(strings.TrimPrefix(p, "."))
		if name == p || strings.HasSuffix(name, "."+p) {
			return true
		}
	}
	return false
}

// caAllows reports whether the CA in use may sign for host: true for a CA
// without constraints (created by an older version).
func (cm *certManager) caAllows(host string) bool {
	ca := cm.caCert
	if ca == nil {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		if len(ca.PermittedIPRanges) == 0 {
			return true
		}
		return netIPInAny(ip, ca.PermittedIPRanges)
	}
	if len(ca.PermittedDNSDomains) == 0 {
		return true
	}
	return caNamePermitted(ca.PermittedDNSDomains, host)
}

func (cm *certManager) caPaths() (string, string) {
	return filepath.Join(cm.dir, "ca.crt"), filepath.Join(cm.dir, "ca.key")
}

func (cm *certManager) loadOrCreateCA() error {
	crtPath, keyPath := cm.caPaths()
	if fileExists(crtPath) && fileExists(keyPath) {
		crtPEM, err := os.ReadFile(crtPath)
		if err != nil {
			return err
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return err
		}
		blk, _ := pem.Decode(crtPEM)
		if blk == nil {
			return errors.New("corrupt ca.crt")
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return err
		}
		key, err := parseECKeyPEM(keyPEM)
		if err != nil {
			return fmt.Errorf("ca.key: %w", err)
		}
		if time.Now().Before(cert.NotAfter) {
			cm.caCert, cm.caKey, cm.caPEM = cert, key, crtPEM
			return nil
		}
		cm.log.Warnf("local CA expired, generating a new one")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	permittedDNS, permittedIPs := cm.caConstraints()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   appName + " local CA",
			Organization: []string{appName},
		},
		NotBefore:                   time.Now().Add(-time.Hour),
		NotAfter:                    time.Now().Add(localCAValidity),
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         permittedDNS,
		PermittedIPRanges:           permittedIPs,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true, // it signs only end-entity certificates
		// Only TLS server certificates: an EKU on the CA limits the chain,
		// and "invalid" admits no real e-mail address or URI, so a leaked key
		// cannot mint S/MIME or code-signing certificates either.
		ExtKeyUsage:             []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedEmailAddresses: []string{"invalid"},
		PermittedURIDomains:     []string{"invalid"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM, err := marshalECKeyPEM(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(crtPath, crtPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	cm.caCert, cm.caKey, cm.caPEM = cert, key, crtPEM
	cm.log.Infof("created local CA: %s", crtPath)
	return nil
}

// selfSigned issues a certificate for host, signed by the local CA.
func (cm *certManager) selfSigned(host string) (*tls.Certificate, error) {
	safe := strings.NewReplacer("*", "_wildcard", "/", "_", ":", "_").Replace(host)
	crtPath := filepath.Join(cm.dir, "local", safe+".crt")
	keyPath := filepath.Join(cm.dir, "local", safe+".key")

	if fileExists(crtPath) && fileExists(keyPath) {
		// Since Go 1.23 the key pair functions fill in c.Leaf themselves.
		if c, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil && c.Leaf != nil {
			if time.Now().Before(c.Leaf.NotAfter.Add(-24 * time.Hour)) {
				return &c, nil
			}
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{appName + " self-signed"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 0, 397),
		KeyUsage:     x509.KeyUsageDigitalSignature, // KeyEncipherment is for RSA key transport only
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		// Only the name itself. A "*.host" SAN used to be added to every
		// certificate; wildcard site domains mint their own wildcard.
		tpl.DNSNames = []string{host}
	}
	if !cm.caAllows(host) {
		cm.log.Warnf("tls: %s is outside the local CA's name constraints, browsers will reject its certificate; "+
			"move ca.crt/ca.key aside and restart to create a CA that includes it", host)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, cm.caCert, &key.PublicKey, cm.caKey)
	if err != nil {
		return nil, err
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	crtPEM = append(crtPEM, cm.caPEM...)
	keyPEM, err := marshalECKeyPEM(key)
	if err != nil {
		return nil, err
	}
	_ = os.WriteFile(crtPath, crtPEM, 0o644)
	_ = os.WriteFile(keyPath, keyPEM, 0o600)

	c, err := tls.X509KeyPair(crtPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// loadKeyPair loads a certificate configured in tls.cert_file / tls.key_file.
func loadKeyPair(certFile, keyFile string) (*tls.Certificate, error) {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// manualCert returns the configured certificate currently served for host.
func (cm *certManager) manualCert(host string) *tls.Certificate {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.manual[host]
}

// replaceManual installs the configured certificates of a new runtime state.
// The set is replaced, not merged: a domain that left the config, or a site
// that switched from cert_file to ACME, no longer gets the old certificate.
func (cm *certManager) replaceManual(m map[string]*tls.Certificate) {
	if m == nil {
		m = map[string]*tls.Certificate{}
	}
	cm.mu.Lock()
	cm.manual = m
	cm.mu.Unlock()
}

func (cm *certManager) lookup(host string) *tls.Certificate {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if c, ok := cm.manual[host]; ok {
		return c
	}
	if c, ok := cm.cache[host]; ok {
		return c
	}
	// wildcard *.example.com
	if i := strings.Index(host, "."); i > 0 {
		wc := "*" + host[i:]
		if c, ok := cm.manual[wc]; ok {
			return c
		}
		if c, ok := cm.cache[wc]; ok {
			return c
		}
	}
	return nil
}

func (cm *certManager) store(host string, c *tls.Certificate) {
	cm.mu.Lock()
	cm.cache[host] = c
	cm.mu.Unlock()
}

// GetCertificate is the tls.Config callback: it returns the certificate for the SNI name.
func (cm *certManager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	if host == "" {
		if h, _, err := net.SplitHostPort(hello.Conn.LocalAddr().String()); err == nil {
			host = h
		} else {
			host = "localhost"
		}
	}
	if c := cm.lookup(host); c != nil {
		if c.Leaf == nil || time.Now().Before(c.Leaf.NotAfter) {
			return c, nil
		}
	}
	// Unknown / malformed SNI (including arbitrary IP literals): never mint a new
	// key+cert per name (disk/memory DoS, path tricks like "..\\" on Windows).
	// Serve the listener-IP certificate instead.
	localIP := "localhost"
	if hello.Conn != nil {
		if h, _, err := net.SplitHostPort(hello.Conn.LocalAddr().String()); err == nil {
			localIP = h
		}
	}
	allowed := host == localIP
	if !allowed && (parseAddr(host).IsValid() || validSNIHost(host)) {
		if cm.allowHost == nil {
			allowed = true
		} else if mintAs, ok := cm.allowHost(host); ok {
			allowed, host = true, mintAs
		}
	}
	if !allowed {
		host = localIP
	}
	if c := cm.lookup(host); c != nil && (c.Leaf == nil || time.Now().Before(c.Leaf.NotAfter)) {
		return c, nil
	}
	// ACME domains are renewed in the background; meanwhile a temporary self-signed certificate is issued.
	c, err := cm.selfSigned(host)
	if err != nil {
		return nil, err
	}
	cm.store(host, c)
	return c, nil
}

// --- ACME HTTP-01 ---

func (cm *certManager) acmeChallengeHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/.well-known/acme-challenge/"
		if after, ok := strings.CutPrefix(r.URL.Path, prefix); ok {
			token := after
			if v, ok := cm.challenges.Load(token); ok {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, v.(string))
				return
			}
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// acmeDirectory is the ACME directory object (RFC 8555 §7.1.1) with the
// renewalInfo endpoint (RFC 9773) and the profiles list (draft-ietf-acme-profiles).
type acmeDirectory struct {
	NewNonce    string `json:"newNonce"`
	NewAccount  string `json:"newAccount"`
	NewOrder    string `json:"newOrder"`
	RevokeCert  string `json:"revokeCert"`
	KeyChange   string `json:"keyChange"`
	RenewalInfo string `json:"renewalInfo"`
	Meta        struct {
		Profiles map[string]string `json:"profiles"`
	} `json:"meta"`
}

type acmeClient struct {
	dirURL   string
	email    string
	agreeTOS bool
	profile  string
	dir      acmeDirectory
	key      *ecdsa.PrivateKey
	kid      string
	nonce    string
	mu       sync.Mutex
	client   *http.Client
	cm       *certManager
	log      *Logger
}

func newACMEClient(cm *certManager, cfg ACMEConfig, lg *Logger) (*acmeClient, error) {
	// webhost's outbound client: system roots plus imported/baked ones and the
	// fallback resolver. The default client ignored both, so on a system
	// without a CA bundle "webhost roots -import" did not help ACME.
	client, err := newOutboundClient(45 * time.Second)
	if err != nil {
		lg.Warnf("acme: %v — falling back to the default HTTP client", err)
		client = &http.Client{Timeout: 45 * time.Second}
	}
	a := &acmeClient{
		dirURL: cfg.DirectoryURL, email: cfg.Email, agreeTOS: cfg.AgreeTOS,
		profile: strings.TrimSpace(cfg.Profile),
		client:  client, cm: cm, log: lg,
	}
	if err := cm.switchACMEDirectory(cfg.DirectoryURL); err != nil {
		lg.Warnf("acme: %v", err)
	}
	keyPath := filepath.Join(cm.dir, "acme", "account.key")
	if fileExists(keyPath) {
		b, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, err
		}
		k, err := parseECKeyPEM(b)
		if err != nil {
			return nil, fmt.Errorf("account.key: %w", err)
		}
		if k.Curve != elliptic.P256() {
			return nil, errors.New("account.key: only P-256 (ES256) account keys are supported")
		}
		a.key = k
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		keyPEM, err := marshalECKeyPEM(k)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			return nil, err
		}
		a.key = k
	}
	if b, err := os.ReadFile(filepath.Join(cm.dir, "acme", "account.kid")); err == nil {
		a.kid = strings.TrimSpace(string(b))
	}
	return a, nil
}

// switchACMEDirectory keeps one ACME server's account and certificates apart
// from another's. After directory_url changed (staging → production) the old
// account.kid broke every request, and staging certificates kept being served
// until they neared expiry. They are moved aside to acme/previous-<host>-<time>/;
// account.key stays (one key may hold accounts at several CAs).
func (cm *certManager) switchACMEDirectory(dirURL string) error {
	acmeDir := filepath.Join(cm.dir, "acme")
	marker := filepath.Join(acmeDir, "directory.txt")
	b, err := os.ReadFile(marker)
	prev := strings.TrimSpace(string(b))
	if err == nil && prev == dirURL {
		return nil
	}
	if err == nil && prev != "" {
		host := "unknown"
		if u, perr := url.Parse(prev); perr == nil && u.Host != "" {
			host = strings.NewReplacer(":", "_", "/", "_").Replace(u.Host)
		}
		old := filepath.Join(acmeDir, "previous-"+host+"-"+time.Now().Format("20060102-150405"))
		if err := os.MkdirAll(old, 0o700); err != nil {
			return err
		}
		ents, _ := os.ReadDir(acmeDir)
		for _, e := range ents {
			n := e.Name()
			if e.IsDir() || n == "account.key" {
				continue
			}
			if n == "account.kid" || strings.HasSuffix(n, ".crt") || strings.HasSuffix(n, ".key") {
				if err := os.Rename(filepath.Join(acmeDir, n), filepath.Join(old, n)); err != nil {
					return err
				}
			}
		}
		if cm.log != nil {
			cm.log.Infof("acme: directory changed from %s to %s — previous account and certificates moved to %s", prev, dirURL, old)
		}
	}
	if err := os.MkdirAll(acmeDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(marker, []byte(dirURL+"\n"), 0o600)
}

// marshalECKeyPEM encodes an EC private key as PKCS#8 ("PRIVATE KEY"),
// the format most tools expect today. parseECKeyPEM also reads the older
// SEC 1 "EC PRIVATE KEY" files written by earlier versions.
func marshalECKeyPEM(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func parseECKeyPEM(b []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("not a PEM file")
	}
	switch blk.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(blk.Bytes)
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		ek, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key type %T, want ECDSA", k)
		}
		return ek, nil
	}
	return nil, fmt.Errorf("unexpected PEM block %q", blk.Type)
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (a *acmeClient) jwk() map[string]string {
	// PublicKey.Bytes (Go 1.25) is the uncompressed point 0x04 || X || Y with
	// fixed-size coordinates; the big.Int X and Y fields are deprecated.
	pt, err := a.key.PublicKey.Bytes()
	if err != nil || len(pt) != 65 {
		panic("acme: account key is not a valid P-256 key")
	}
	return map[string]string{"crv": "P-256", "kty": "EC", "x": b64u(pt[1:33]), "y": b64u(pt[33:])}
}

func (a *acmeClient) thumbprint() string {
	j := a.jwk()
	canon := fmt.Sprintf(`{"crv":"%s","kty":"%s","x":"%s","y":"%s"}`, j["crv"], j["kty"], j["x"], j["y"])
	sum := sha256.Sum256([]byte(canon))
	return b64u(sum[:])
}

func (a *acmeClient) loadDirectory(ctx context.Context) error {
	a.mu.Lock()
	loaded := a.dir.NewOrder != ""
	a.mu.Unlock()
	if loaded {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.dirURL, nil)
	if err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var dir acmeDirectory
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&dir); err != nil {
		return err
	}
	if dir.NewOrder == "" || dir.NewNonce == "" || dir.NewAccount == "" {
		return errors.New("acme: directory is missing newNonce/newAccount/newOrder")
	}
	a.mu.Lock()
	a.dir = dir
	a.mu.Unlock()
	if a.profile != "" && len(dir.Meta.Profiles) > 0 {
		if _, ok := dir.Meta.Profiles[a.profile]; !ok {
			a.log.Warnf("acme: the server does not offer profile %q (offered: %s) — ordering without a profile",
				a.profile, strings.Join(slices.Sorted(maps.Keys(dir.Meta.Profiles)), ", "))
		}
	}
	return nil
}

// orderProfile is the profile to put into newOrder: the configured one, if
// the server lists it in its directory (servers without profile support list
// none, and an unknown "profile" field would make them reject the order).
func (a *acmeClient) orderProfile() string {
	if _, ok := a.dir.Meta.Profiles[a.profile]; ok && a.profile != "" {
		return a.profile
	}
	return ""
}

func (a *acmeClient) getNonce(ctx context.Context) (string, error) {
	a.mu.Lock()
	n := a.nonce
	a.nonce = ""
	a.mu.Unlock()
	if n != "" {
		return n, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, a.dir.NewNonce, nil)
	if err != nil {
		return "", err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	n = resp.Header.Get("Replay-Nonce")
	if n == "" {
		return "", errors.New("acme: empty Replay-Nonce")
	}
	return n, nil
}

// post sends a signed JWS request (payload == nil → POST-as-GET).
func (a *acmeClient) post(ctx context.Context, url string, payload any) (*http.Response, []byte, error) {
	var lastErr error
	for range 3 {
		nonce, err := a.getNonce(ctx)
		if err != nil {
			return nil, nil, err
		}
		protected := map[string]any{"alg": "ES256", "nonce": nonce, "url": url}
		if a.kid != "" {
			protected["kid"] = a.kid
		} else {
			protected["jwk"] = a.jwk()
		}
		ph, err := json.Marshal(protected)
		if err != nil {
			return nil, nil, err
		}
		var pl string
		if payload != nil {
			pb, err := json.Marshal(payload)
			if err != nil {
				return nil, nil, err
			}
			pl = b64u(pb)
		}
		signing := b64u(ph) + "." + pl
		sum := sha256.Sum256([]byte(signing))
		// JWS ES256 wants the raw r || s form (RFC 7518 §3.4), not ASN.1.
		r, s, err := ecdsa.Sign(rand.Reader, a.key, sum[:])
		if err != nil {
			return nil, nil, err
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		body, err := json.Marshal(map[string]string{"protected": b64u(ph), "payload": pl, "signature": b64u(sig)})
		if err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		req.Header.Set("User-Agent", appName+"/"+version)
		resp, err := a.client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			lastErr = err
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if n := resp.Header.Get("Replay-Nonce"); n != "" {
			a.mu.Lock()
			a.nonce = n
			a.mu.Unlock()
		}
		if resp.StatusCode >= 400 && bytes.Contains(data, []byte("badNonce")) {
			lastErr = fmt.Errorf("acme: badNonce")
			continue
		}
		if resp.StatusCode >= 400 {
			return resp, data, &acmeError{url: url, status: resp.StatusCode, body: strings.TrimSpace(string(data))}
		}
		return resp, data, nil
	}
	if lastErr == nil {
		lastErr = errors.New("acme: request failed")
	}
	return nil, nil, lastErr
}

// acmeError is an error response from the ACME server (RFC 8555 §6.7).
type acmeError struct {
	url    string
	status int
	body   string
}

func (e *acmeError) Error() string { return fmt.Sprintf("acme %s: %d %s", e.url, e.status, e.body) }

// acmeRetryAfter returns how long the server asked us to wait before polling
// again (RFC 8555 §8.2, RFC 9773 §4.3), clamped to [min, max]; def if absent.
func acmeRetryAfter(resp *http.Response, def, minD, maxD time.Duration) time.Duration {
	d := def
	if resp != nil {
		if v := strings.TrimSpace(resp.Header.Get("Retry-After")); v != "" {
			if sec, err := strconv.Atoi(v); err == nil && sec >= 0 {
				d = time.Duration(sec) * time.Second
			} else if t, err := http.ParseTime(v); err == nil {
				d = time.Until(t)
			}
		}
	}
	return min(max(d, minD), maxD)
}

// sleepCtx waits for d or until ctx is done.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (a *acmeClient) register(ctx context.Context) error {
	if err := a.loadDirectory(ctx); err != nil {
		return err
	}
	if a.kid != "" {
		return nil
	}
	payload := map[string]any{"termsOfServiceAgreed": a.agreeTOS}
	if a.email != "" {
		payload["contact"] = []string{"mailto:" + a.email}
	}
	resp, _, err := a.post(ctx, a.dir.NewAccount, payload)
	if err != nil {
		return err
	}
	kid := resp.Header.Get("Location")
	if kid == "" {
		return errors.New("acme: server did not return account Location")
	}
	a.kid = kid
	_ = os.WriteFile(filepath.Join(a.cm.dir, "acme", "account.kid"), []byte(kid), 0o600)
	a.log.Infof("acme: account registered")
	return nil
}

type acmeOrder struct {
	Status         string   `json:"status"`
	Expires        string   `json:"expires"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate"`
}

type acmeAuthz struct {
	Status     string `json:"status"`
	Identifier struct {
		Value string `json:"value"`
	} `json:"identifier"`
	Challenges []struct {
		Type   string `json:"type"`
		URL    string `json:"url"`
		Token  string `json:"token"`
		Status string `json:"status"`
	} `json:"challenges"`
}

// obtain gets a certificate for a set of domains. replaces is the ARI
// certificate ID of the certificate being renewed ("" for a new one).
func (a *acmeClient) obtain(ctx context.Context, domains []string, replaces string) (*tls.Certificate, error) {
	if !a.agreeTOS {
		return nil, errors.New("acme: terms of service not accepted (acme.agree_tos=false)")
	}
	if err := a.register(ctx); err != nil {
		return nil, err
	}
	ids := make([]map[string]string, 0, len(domains))
	for _, d := range domains {
		ids = append(ids, map[string]string{"type": "dns", "value": d})
	}
	newOrder := map[string]any{"identifiers": ids}
	if p := a.orderProfile(); p != "" {
		newOrder["profile"] = p
	}
	if replaces != "" && a.dir.RenewalInfo != "" {
		newOrder["replaces"] = replaces // RFC 9773 §5
	}
	resp, data, err := a.post(ctx, a.dir.NewOrder, newOrder)
	if err != nil && newOrder["replaces"] != nil {
		// The predecessor may already be replaced or unknown to this
		// account (e.g. after a directory switch): order without it.
		var ae *acmeError
		if errors.As(err, &ae) && ae.status < 500 {
			delete(newOrder, "replaces")
			resp, data, err = a.post(ctx, a.dir.NewOrder, newOrder)
		}
	}
	if err != nil {
		return nil, err
	}
	orderURL := resp.Header.Get("Location")
	var order acmeOrder
	if err := json.Unmarshal(data, &order); err != nil {
		return nil, err
	}

	for _, authzURL := range order.Authorizations {
		_, ad, err := a.post(ctx, authzURL, nil)
		if err != nil {
			return nil, err
		}
		var az acmeAuthz
		if err := json.Unmarshal(ad, &az); err != nil {
			return nil, err
		}
		if az.Status == "valid" {
			continue
		}
		var chURL, token string
		for _, ch := range az.Challenges {
			if ch.Type == "http-01" {
				chURL, token = ch.URL, ch.Token
				break
			}
		}
		if chURL == "" {
			return nil, fmt.Errorf("acme: no http-01 challenge for %s", az.Identifier.Value)
		}
		keyAuth := token + "." + a.thumbprint()
		a.cm.challenges.Store(token, keyAuth)
		err = a.waitAuthz(ctx, chURL, authzURL, az.Identifier.Value)
		a.cm.challenges.Delete(token)
		if err != nil {
			return nil, err
		}
	}

	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	// No CommonName: the names live in the SAN extension, and CAs such as
	// Let's Encrypt leave CN out of certificates from their newer profiles.
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: domains}, certKey)
	if err != nil {
		return nil, err
	}
	fresp, fd, err := a.post(ctx, order.Finalize, map[string]string{"csr": b64u(csrDER)})
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(fd, &order); err != nil {
		return nil, err
	}

	deadline := time.Now().Add(2 * time.Minute)
	last := fresp
	for order.Status != "valid" {
		if order.Status == "invalid" {
			return nil, errors.New("acme: order rejected")
		}
		if time.Now().After(deadline) {
			return nil, errors.New("acme: order finalization timeout")
		}
		if err := sleepCtx(ctx, acmeRetryAfter(last, 2*time.Second, time.Second, 30*time.Second)); err != nil {
			return nil, err
		}
		oresp, od, err := a.post(ctx, orderURL, nil)
		if err != nil {
			return nil, err
		}
		last = oresp
		if err := json.Unmarshal(od, &order); err != nil {
			return nil, err
		}
	}
	if order.Certificate == "" {
		return nil, errors.New("acme: empty certificate URL")
	}
	_, chain, err := a.post(ctx, order.Certificate, nil)
	if err != nil {
		return nil, err
	}
	keyPEM, err := marshalECKeyPEM(certKey)
	if err != nil {
		return nil, err
	}

	safe := strings.ReplaceAll(domains[0], "*", "_wildcard")
	_ = os.WriteFile(filepath.Join(a.cm.dir, "acme", safe+".crt"), chain, 0o644)
	_ = os.WriteFile(filepath.Join(a.cm.dir, "acme", safe+".key"), keyPEM, 0o600)

	c, err := tls.X509KeyPair(chain, keyPEM)
	if err != nil {
		return nil, err
	}
	a.log.Infof("acme: obtained certificate for %s (valid until %s)", domains[0], c.Leaf.NotAfter.Format(time.RFC3339))
	return &c, nil
}

// waitAuthz triggers the challenge and polls the authorization until it is
// valid, honouring Retry-After.
func (a *acmeClient) waitAuthz(ctx context.Context, chURL, authzURL, name string) error {
	resp, _, err := a.post(ctx, chURL, map[string]string{})
	if err != nil {
		return err
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		if err := sleepCtx(ctx, acmeRetryAfter(resp, 2*time.Second, time.Second, 30*time.Second)); err != nil {
			return err
		}
		var pd []byte
		resp, pd, err = a.post(ctx, authzURL, nil)
		if err != nil {
			return err
		}
		var st acmeAuthz
		if err := json.Unmarshal(pd, &st); err != nil {
			return err
		}
		switch st.Status {
		case "valid":
			return nil
		case "invalid", "revoked", "expired", "deactivated":
			return fmt.Errorf("acme: validation for %s finished with status %s", name, st.Status)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("acme: validation timeout for %s", name)
		}
	}
}

// ariCertID is the ACME Renewal Information certificate identifier
// (RFC 9773 §4.1): base64url(AKI keyIdentifier) "." base64url(serial DER).
func ariCertID(leaf *x509.Certificate) string {
	if leaf == nil || len(leaf.AuthorityKeyId) == 0 || leaf.SerialNumber == nil {
		return ""
	}
	serial := leaf.SerialNumber.Bytes()
	if len(serial) == 0 || serial[0]&0x80 != 0 {
		serial = append([]byte{0}, serial...) // DER INTEGER is two's complement
	}
	return b64u(leaf.AuthorityKeyId) + "." + b64u(serial)
}

// ariWindow is the CA's suggested renewal window for one certificate.
type ariWindow struct {
	Start, End time.Time
	Explain    string
	// renewAt is a point picked uniformly inside the window (RFC 9773 §4.2),
	// kept for as long as the window does not change.
	renewAt   time.Time
	nextCheck time.Time
}

// renewalInfo asks the CA when to renew (unauthenticated GET, RFC 9773 §4.2).
// ok is false if the server has no ARI or the request failed.
func (a *acmeClient) renewalInfo(ctx context.Context, leaf *x509.Certificate) (w ariWindow, ok bool) {
	if err := a.loadDirectory(ctx); err != nil || a.dir.RenewalInfo == "" {
		return w, false
	}
	id := ariCertID(leaf)
	if id == "" {
		return w, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(a.dir.RenewalInfo, "/")+"/"+id, nil)
	if err != nil {
		return w, false
	}
	req.Header.Set("User-Agent", appName+"/"+version)
	resp, err := a.client.Do(req)
	if err != nil {
		a.log.Debugf("acme: renewalInfo: %v", err)
		return w, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		a.log.Debugf("acme: renewalInfo: HTTP %d", resp.StatusCode)
		return w, false
	}
	var body struct {
		SuggestedWindow struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
		ExplanationURL string `json:"explanationURL"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body); err != nil {
		return w, false
	}
	if body.SuggestedWindow.Start.IsZero() || body.SuggestedWindow.End.Before(body.SuggestedWindow.Start) {
		return w, false
	}
	w.Start, w.End, w.Explain = body.SuggestedWindow.Start, body.SuggestedWindow.End, body.ExplanationURL
	w.nextCheck = time.Now().Add(acmeRetryAfter(resp, 6*time.Hour, time.Minute, 24*time.Hour))
	return w, true
}

// renewFallback is when to renew without ARI: renew_before_days before
// expiry, but never later than a third of the lifetime before it (Let's
// Encrypt's advice for 45-day and 6-day certificates).
func renewFallback(leaf *x509.Certificate, renewDays int) time.Time {
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	before := time.Duration(renewDays) * 24 * time.Hour
	if renewDays <= 0 || before > life/3 {
		before = life / 3
	}
	return leaf.NotAfter.Add(-before)
}

// renewTime decides when the certificate should be renewed: from the CA's
// ARI window when available, otherwise from renewFallback.
func (cm *certManager) renewTime(ctx context.Context, domain string, leaf *x509.Certificate) (time.Time, string) {
	id := ariCertID(leaf)
	cm.mu.Lock()
	prev, have := cm.ari[id]
	cm.mu.Unlock()
	now := time.Now()
	if have && now.Before(prev.nextCheck) {
		return prev.renewAt, "ARI"
	}
	w, ok := cm.acme.renewalInfo(ctx, leaf)
	if !ok {
		if have {
			return prev.renewAt, "ARI (cached)"
		}
		return renewFallback(leaf, cm.renewDays), "fallback"
	}
	if have && prev.Start.Equal(w.Start) && prev.End.Equal(w.End) {
		w.renewAt = prev.renewAt
	} else {
		span := w.End.Sub(w.Start)
		w.renewAt = w.Start
		if span > 0 {
			var b [8]byte
			rand.Read(b[:])
			w.renewAt = w.Start.Add(time.Duration(binary.BigEndian.Uint64(b[:]) % uint64(span)))
		}
		if w.Explain != "" && w.End.Before(renewFallback(leaf, cm.renewDays)) {
			cm.log.Warnf("acme: %s: the CA asks for early renewal: %s", domain, w.Explain)
		}
	}
	cm.mu.Lock()
	for k, v := range cm.ari { // forget windows of certificates long gone
		if now.Sub(v.End) > 30*24*time.Hour {
			delete(cm.ari, k)
		}
	}
	cm.ari[id] = w
	cm.mu.Unlock()
	return w.renewAt, "ARI"
}

// ensureACME loads the certificate from disk or issues a new one if needed.
// A still-valid certificate keeps being served while its renewal is attempted.
func (cm *certManager) ensureACME(ctx context.Context, domain string) {
	if cm.acme == nil {
		return
	}
	safe := strings.ReplaceAll(domain, "*", "_wildcard")
	crtPath := filepath.Join(cm.dir, "acme", safe+".crt")
	keyPath := filepath.Join(cm.dir, "acme", safe+".key")
	replaces := ""
	if fileExists(crtPath) && fileExists(keyPath) {
		if c, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil && c.Leaf != nil {
			if time.Now().Before(c.Leaf.NotAfter) {
				cm.store(domain, &c)
				at, how := cm.renewTime(ctx, domain, c.Leaf)
				if time.Now().Before(at) {
					cm.log.Debugf("acme: %s: renewal due %s (%s)", domain, at.Format(time.RFC3339), how)
					return
				}
				cm.log.Infof("acme: %s: renewing (%s, expires %s)", domain, how, c.Leaf.NotAfter.Format(time.RFC3339))
			}
			replaces = ariCertID(c.Leaf)
		}
	}
	cm.log.Infof("acme: requesting certificate for %s", domain)
	c, err := cm.acme.obtain(ctx, []string{domain}, replaces)
	if err != nil {
		cm.log.Errorf("acme: %s: %v", domain, err)
		cm.acmeNote.Store(domain, err.Error())
		return
	}
	cm.acmeNote.Delete(domain)
	cm.store(domain, c)
}

// acmeCheckInterval is how often certificates are re-checked. Let's Encrypt
// asks ARI clients to check at least twice a day; with 6-day certificates a
// fallback decision also needs to be re-made more often than every 12 hours.
const acmeCheckInterval = 6 * time.Hour

func (cm *certManager) startRenewal(ctx context.Context, domains []string) {
	if cm.acme == nil {
		return
	}
	cm.mu.Lock()
	if cm.renewCancel != nil {
		cm.renewCancel()
		cm.renewCancel = nil
	}
	if len(domains) == 0 {
		cm.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	cm.renewCancel = cancel
	cm.mu.Unlock()
	go func() {
		run := func() {
			for _, d := range domains {
				if ctx.Err() != nil {
					return
				}
				cm.ensureACME(ctx, d)
			}
		}
		run()
		t := time.NewTicker(acmeCheckInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				run()
			}
		}
	}()
}

func isPublicDomain(h string) bool {
	h = strings.TrimPrefix(h, "*.")
	if h == "" || h == "localhost" || parseAddr(h).IsValid() {
		return false
	}
	if !strings.Contains(h, ".") {
		return false
	}
	for _, suf := range []string{".local", ".localhost", ".test", ".invalid", ".internal", ".lan", ".home"} {
		if strings.HasSuffix(h, suf) {
			return false
		}
	}
	return true
}

// tlsMinVersion maps tls.min_version to a protocol version. TLS 1.0 and 1.1
// are deprecated (RFC 8996) and no longer offered: "1.0" and "1.1" mean 1.2.
func tlsMinVersion(s string) uint16 {
	if s == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// ============================================================================
// FASTCGI (PHP-FPM client)
// ============================================================================

const (
	fcgiVersion      = 1
	fcgiBeginRequest = 1
	fcgiEndRequest   = 3
	fcgiParams       = 4
	fcgiStdin        = 5
	fcgiStdout       = 6
	fcgiStderr       = 7
	fcgiResponder    = 1
	fcgiMaxContent   = 65528
)

func parseFCGIAddr(addr string) (string, string) {
	if after, ok := strings.CutPrefix(addr, "unix:"); ok {
		return "unix", after
	}
	if strings.HasPrefix(addr, "/") {
		return "unix", addr
	}
	if after, ok := strings.CutPrefix(addr, "tcp://"); ok {
		return "tcp", after
	}
	return "tcp", addr
}

func writeFCGIRecord(w io.Writer, recType byte, reqID uint16, content []byte) error {
	hdr := make([]byte, 8)
	hdr[0] = fcgiVersion
	hdr[1] = recType
	binary.BigEndian.PutUint16(hdr[2:4], reqID)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(content)))
	hdr[6] = 0
	hdr[7] = 0
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(content) > 0 {
		if _, err := w.Write(content); err != nil {
			return err
		}
	}
	return nil
}

func writeFCGIStream(w io.Writer, recType byte, reqID uint16, data []byte) error {
	for len(data) > 0 {
		n := min(len(data), fcgiMaxContent)
		if err := writeFCGIRecord(w, recType, reqID, data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func encodeFCGIParams(params map[string]string) []byte {
	var buf bytes.Buffer
	putLen := func(n int) {
		if n < 128 {
			buf.WriteByte(byte(n))
			return
		}
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, uint32(n)|1<<31)
		buf.Write(b)
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := params[k]
		putLen(len(k))
		putLen(len(v))
		buf.WriteString(k)
		buf.WriteString(v)
	}
	return buf.Bytes()
}

func writeFCGIRequest(conn net.Conn, reqID uint16, params map[string]string, body io.Reader) error {
	bw := bufio.NewWriterSize(conn, 32*1024)
	begin := make([]byte, 8)
	binary.BigEndian.PutUint16(begin[0:2], fcgiResponder)
	begin[2] = fcgiKeepConn // The connection is reused, the backend does not close it
	if err := writeFCGIRecord(bw, fcgiBeginRequest, reqID, begin); err != nil {
		return err
	}
	if err := writeFCGIStream(bw, fcgiParams, reqID, encodeFCGIParams(params)); err != nil {
		return err
	}
	if err := writeFCGIRecord(bw, fcgiParams, reqID, nil); err != nil {
		return err
	}
	if body != nil {
		buf := make([]byte, 32*1024)
		for {
			n, err := body.Read(buf)
			if n > 0 {
				if werr := writeFCGIStream(bw, fcgiStdin, reqID, buf[:n]); werr != nil {
					return werr
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
		}
	}
	if err := writeFCGIRecord(bw, fcgiStdin, reqID, nil); err != nil {
		return err
	}
	return bw.Flush()
}

// errFCGIClosed: the backend closed the connection without FCGI_END_REQUEST. The
// response is there and counts as complete, but the connection is not returned to the pool.
var errFCGIClosed = errors.New("fastcgi: connection closed without END_REQUEST")

func readFCGIResponse(conn net.Conn, reqID uint16, stdout io.Writer, stderr *bytes.Buffer) error {
	br := bufio.NewReaderSize(conn, 32*1024)
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(br, hdr); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return errFCGIClosed
			}
			return err
		}
		recType := hdr[1]
		id := binary.BigEndian.Uint16(hdr[2:4])
		length := int(binary.BigEndian.Uint16(hdr[4:6]))
		padding := int(hdr[6]) // paddingLength; hdr[7] reserved (PHP-FPM aligns records to 8 bytes)
		content := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(br, content); err != nil {
				return err
			}
		}
		if padding > 0 {
			if _, err := io.CopyN(io.Discard, br, int64(padding)); err != nil {
				return err
			}
		}
		if id != reqID {
			continue
		}
		switch recType {
		case fcgiStdout:
			if length > 0 {
				if _, err := stdout.Write(content); err != nil {
					return err
				}
			}
		case fcgiStderr:
			if stderr.Len() < 64*1024 {
				stderr.Write(content)
			}
		case fcgiEndRequest:
			return nil
		}
	}
}

// fcgiParamsFor collects the CGI variables for a request. Behind a trusted
// proxy PHP sees the client, not the proxy: REMOTE_ADDR is the resolved client
// IP, and HTTPS / REQUEST_SCHEME / SERVER_PORT follow X-Forwarded-Proto and
// X-Forwarded-Port (both only survive ServeHTTP when the peer is trusted).
func fcgiParamsFor(r *http.Request, scriptFile, scriptName, pathInfo, docRoot string, extra map[string]string, listenAddr string) map[string]string {
	host, port, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host, port = r.RemoteAddr, ""
	}
	if ip := clientIP(r); ip.IsValid() {
		if peer := parseAddr(host); peer != ip {
			host, port = ip.String(), "" // the client's port is not known
		}
	}
	scheme := schemeOf(r)
	isTLS := scheme == "https"
	serverPort := "80"
	if isTLS {
		serverPort = "443"
	}
	if fp := strings.TrimSpace(r.Header.Get("X-Forwarded-Port")); validPortString(fp) {
		serverPort = fp
	} else if isTLS == (r.TLS != nil) {
		// The client talked to this listener directly: its port is the one.
		if _, p, err := net.SplitHostPort(listenAddr); err == nil && p != "" {
			serverPort = p
		}
	}
	p := map[string]string{
		"GATEWAY_INTERFACE": "CGI/1.1",
		"SERVER_SOFTWARE":   appName + "/" + version,
		"SERVER_PROTOCOL":   r.Proto,
		"SERVER_NAME":       hostOnly(r.Host),
		"SERVER_PORT":       serverPort,
		"REQUEST_METHOD":    r.Method,
		"REQUEST_URI":       r.URL.RequestURI(),
		"DOCUMENT_URI":      r.URL.Path,
		"DOCUMENT_ROOT":     docRoot,
		"SCRIPT_FILENAME":   scriptFile,
		"SCRIPT_NAME":       scriptName,
		"PATH_INFO":         pathInfo,
		"QUERY_STRING":      r.URL.RawQuery,
		"REMOTE_ADDR":       host,
		"REMOTE_PORT":       port,
		"CONTENT_TYPE":      r.Header.Get("Content-Type"),
		"REQUEST_SCHEME":    scheme,
	}
	if pathInfo != "" {
		p["PATH_TRANSLATED"] = filepath.Join(docRoot, filepath.FromSlash(pathInfo))
	}
	if r.ContentLength > 0 {
		p["CONTENT_LENGTH"] = strconv.FormatInt(r.ContentLength, 10)
	} else {
		p["CONTENT_LENGTH"] = ""
	}
	if isTLS {
		p["HTTPS"] = "on"
	}
	for k, vs := range r.Header {
		if strings.Contains(k, "_") {
			continue // "X-Forwarded_For" would alias HTTP_X_FORWARDED_FOR (trust-model bypass)
		}
		key := "HTTP_" + strings.ToUpper(strings.ReplaceAll(k, "-", "_"))
		if key == "HTTP_PROXY" { // httpoxy protection
			continue
		}
		p[key] = strings.Join(vs, ", ")
	}
	// Go moves the Host header into r.Host, so the loop above never sees it;
	// WordPress, Laravel and Symfony read HTTP_HOST first.
	p["HTTP_HOST"] = r.Host
	maps.Copy(p, extra)
	return p
}

// Pool of idle FastCGI connections (FCGI_KEEP_CONN). Without it every
// request opened a new TCP connection, and under load the local ports
// ran out (TIME_WAIT). An idle connection holds a PHP-FPM worker, so
// the pool is bounded and closes connections idle longer than fcgiIdleTimeout.
const (
	fcgiKeepConn       = 1
	fcgiMaxIdlePerAddr = 32
	fcgiIdleTimeout    = 30 * time.Second
)

type fcgiIdleConn struct {
	c     net.Conn
	since time.Time
}

var (
	fcgiIdleMu    sync.Mutex
	fcgiIdle      = map[string][]fcgiIdleConn{}
	fcgiSweepOnce sync.Once
)

func fcgiGetConn(network, address string) (net.Conn, error) {
	key := network + "|" + address
	for {
		fcgiIdleMu.Lock()
		list := fcgiIdle[key]
		if len(list) == 0 {
			fcgiIdleMu.Unlock()
			break
		}
		ic := list[len(list)-1]
		fcgiIdle[key] = list[:len(list)-1]
		fcgiIdleMu.Unlock()
		if time.Since(ic.since) < fcgiIdleTimeout && fcgiConnAlive(ic.c) {
			return ic.c, nil
		}
		_ = ic.c.Close()
	}
	return net.DialTimeout(network, address, 10*time.Second)
}

// fcgiConnAlive: the backend may have closed an idle connection (e.g.
// PHP-FPM after pm.max_requests); such a connection cannot be reused.
func fcgiConnAlive(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(time.Millisecond))
	var one [1]byte
	_, err := c.Read(one[:])
	_ = c.SetReadDeadline(time.Time{})
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func fcgiPutConn(network, address string, c net.Conn) {
	fcgiSweepOnce.Do(func() { go fcgiSweep() })
	_ = c.SetDeadline(time.Time{})
	key := network + "|" + address
	fcgiIdleMu.Lock()
	if len(fcgiIdle[key]) < fcgiMaxIdlePerAddr {
		fcgiIdle[key] = append(fcgiIdle[key], fcgiIdleConn{c: c, since: time.Now()})
		c = nil
	}
	fcgiIdleMu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

// fcgiSweep closes connections idle for too long and frees their workers.
func fcgiSweep() {
	for range time.Tick(fcgiIdleTimeout / 2) {
		var stale []net.Conn
		fcgiIdleMu.Lock()
		for key, list := range fcgiIdle {
			keep := list[:0]
			for _, ic := range list {
				if time.Since(ic.since) >= fcgiIdleTimeout {
					stale = append(stale, ic.c)
				} else {
					keep = append(keep, ic)
				}
			}
			if len(keep) == 0 {
				delete(fcgiIdle, key)
			} else {
				fcgiIdle[key] = keep
			}
		}
		fcgiIdleMu.Unlock()
		for _, c := range stale {
			_ = c.Close()
		}
	}
}

func serveFastCGI(w http.ResponseWriter, r *http.Request, addr string, params map[string]string, timeout time.Duration) error {
	network, address := parseFCGIAddr(addr)
	conn, err := fcgiGetConn(network, address)
	if err != nil {
		return fmt.Errorf("fastcgi dial %s: %w", addr, err)
	}
	reusable := false
	defer func() {
		if reusable {
			fcgiPutConn(network, address, conn)
		} else {
			_ = conn.Close()
		}
	}()
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	const reqID uint16 = 1
	writeErr := make(chan error, 1)
	go func() { writeErr <- writeFCGIRequest(conn, reqID, params, r.Body) }()

	var stderr bytes.Buffer
	pr, pw := io.Pipe()
	readErr := make(chan error, 1)
	go func() {
		err := readFCGIResponse(conn, reqID, pw, &stderr)
		readErr <- err
		if errors.Is(err, errFCGIClosed) {
			err = nil
		}
		pw.CloseWithError(err)
	}()
	defer pr.Close()

	br := bufio.NewReader(pr)
	mh, err := textproto.NewReader(br).ReadMIMEHeader()
	if err != nil {
		if e := <-writeErr; e != nil {
			return fmt.Errorf("fastcgi write: %w", e)
		}
		if stderr.Len() > 0 {
			return fmt.Errorf("fastcgi: %s", strings.TrimSpace(stderr.String()))
		}
		return fmt.Errorf("fastcgi response: %w", err)
	}

	status := http.StatusOK
	if s := mh.Get("Status"); s != "" {
		if code, err := strconv.Atoi(strings.Fields(s)[0]); err == nil && code >= 100 && code < 600 {
			status = code
		}
		mh.Del("Status")
	}
	h := w.Header()
	for k, vs := range mh {
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	w.WriteHeader(status)
	_, copyErr := io.Copy(w, br)
	wErr := <-writeErr
	// Back to the pool only after a clean exchange: the request was written in full
	// and the response read up to FCGI_END_REQUEST.
	if copyErr == nil && wErr == nil {
		select {
		case rErr := <-readErr:
			reusable = rErr == nil
		default:
		}
	}
	return copyErr
}

// ============================================================================
// UPSTREAM POOL / REVERSE PROXY
// ============================================================================

type upstream struct {
	raw      string
	url      *url.URL
	healthy  int32 // 1 = healthy
	fails    atomic.Int32
	rises    atomic.Int32
	inflight atomic.Int64
	proxy    *httputil.ReverseProxy
}

func (u *upstream) isHealthy() bool { return atomic.LoadInt32(&u.healthy) == 1 }

type upstreamPool struct {
	name  string
	ups   []*upstream
	rr    atomic.Uint64
	mode  string
	check HealthConfig
	// transport is shared by the proxy and the health checks, so both see
	// the same TLS settings (insecure_skip_verify, roots) and dial timeout.
	transport *http.Transport
}

type ctxKey string

const (
	ctxRealIP    ctxKey = "real_ip"
	ctxSiteName  ctxKey = "site"
	ctxRequestID ctxKey = "req_id"
	ctxAttempt   ctxKey = "proxy_attempt"
	ctxUpstream  ctxKey = "upstream"
	ctxScheme    ctxKey = "scheme"
	ctxAuthOK    ctxKey = "auth_ok"
)

type proxyAttempt struct {
	err error
}

// rewriteProxyPath maps the request path onto the upstream. strip_prefix is
// removed only at a segment boundary ("/api" covers "/api" and "/api/x", not
// "/apiary"), then the upstream URL's own path is prepended. RawPath is kept
// in step, so encoded characters such as %2F reach the upstream as sent.
func rewriteProxyPath(u *url.URL, strip string, target *url.URL) {
	p, raw := u.Path, u.EscapedPath()
	if strip = strings.TrimSuffix(strip, "/"); strip != "" && (p == strip || strings.HasPrefix(p, strip+"/")) {
		p = strings.TrimPrefix(p, strip)
		esc := (&url.URL{Path: strip}).EscapedPath()
		if raw == esc || strings.HasPrefix(raw, esc+"/") {
			raw = strings.TrimPrefix(raw, esc)
		} else {
			raw = (&url.URL{Path: p}).EscapedPath() // the prefix itself was percent-encoded
		}
		if p == "" {
			p, raw = "/", "/"
		}
	}
	if target.Path != "" && target.Path != "/" {
		p = strings.TrimSuffix(target.Path, "/") + p
		raw = strings.TrimSuffix(target.EscapedPath(), "/") + raw
	}
	u.Path, u.RawPath = p, ""
	if raw != (&url.URL{Path: p}).EscapedPath() {
		u.RawPath = raw
	}
}

func newUpstreamPool(site *SiteConfig, lg *Logger) (*upstreamPool, error) {
	p := &upstreamPool{name: site.Name, mode: site.Balance, check: site.HealthCheck}
	tlsCfg := &tls.Config{InsecureSkipVerify: site.ProxyConfig.InsecureSkipVerify}
	if pool, _, err := rootPool(); err == nil {
		// Same roots as all other outbound HTTPS: system store plus
		// imported/baked roots (the only ones on a system without a bundle).
		tlsCfg.RootCAs = pool
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   time.Duration(site.ProxyConfig.DialTimeoutSec) * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     false,
		TLSClientConfig:       tlsCfg,
	}
	if site.ProxyConfig.ResponseTimeoutSec > 0 {
		transport.ResponseHeaderTimeout = time.Duration(site.ProxyConfig.ResponseTimeoutSec) * time.Second
	}
	p.transport = transport

	for _, raw := range site.Upstreams {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("site %s: invalid upstream %q", site.Name, raw)
		}
		if u.Scheme == "" {
			u.Scheme = "http"
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("site %s: upstream scheme %q is not allowed (http/https only)", site.Name, u.Scheme)
		}
		up := &upstream{raw: raw, url: u, healthy: 1}
		target := u
		sc := site
		rp := &httputil.ReverseProxy{
			// Rewrite instead of the legacy Director: with Director a client could
			// strip X-Real-IP and other headers added by the proxy by naming them in
			// Connection. Here they are restored after the hop-by-hop headers are removed.
			Rewrite: func(pr *httputil.ProxyRequest) {
				r := pr.Out
				for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-Ip", "X-Request-Id"} {
					if vals := pr.In.Header.Values(k); len(vals) > 0 {
						r.Header.Del(k)
						for _, v := range vals {
							r.Header.Add(k, v)
						}
					}
				}
				r.URL.Scheme = target.Scheme
				r.URL.Host = target.Host
				rewriteProxyPath(r.URL, sc.ProxyConfig.StripPrefix, target)
				if !sc.ProxyConfig.PreserveHost {
					r.Host = target.Host
				}
				if _, ok := r.Header["User-Agent"]; !ok {
					r.Header.Set("User-Agent", appName+"/"+version)
				}
				for k, v := range sc.ProxyConfig.SetHeaders {
					r.Header.Set(k, v)
				}
			},
			Transport: transport,
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				if a, ok := r.Context().Value(ctxAttempt).(*proxyAttempt); ok {
					a.err = err
					return
				}
				lg.Warnf("proxy %s: %v", target.Host, err)
				http.Error(w, "502 Bad Gateway", http.StatusBadGateway)
			},
			ModifyResponse: func(resp *http.Response) error {
				resp.Header.Del("X-Powered-By")
				if resp.Request != nil {
					if ok, _ := resp.Request.Context().Value(ctxAuthOK).(bool); ok {
						setProtectedCacheHeaders(resp.Header)
					}
				}
				return nil
			},
			FlushInterval: 200 * time.Millisecond,
		}
		up.proxy = rp
		p.ups = append(p.ups, up)
	}
	return p, nil
}

func (p *upstreamPool) pick(r *http.Request, skip map[string]bool) *upstream {
	healthy := make([]*upstream, 0, len(p.ups))
	for _, u := range p.ups {
		if u.isHealthy() && !skip[u.raw] {
			healthy = append(healthy, u)
		}
	}
	if len(healthy) == 0 {
		for _, u := range p.ups { // all are down: try any upstream not tried yet
			if !skip[u.raw] {
				healthy = append(healthy, u)
			}
		}
	}
	if len(healthy) == 0 {
		return nil
	}
	switch p.mode {
	case "leastconn":
		best := healthy[0]
		for _, u := range healthy[1:] {
			if u.inflight.Load() < best.inflight.Load() {
				best = u
			}
		}
		return best
	case "iphash":
		ip := clientIP(r)
		key := "-"
		if ip.IsValid() {
			key = ip.String()
		}
		sum := sha256.Sum256([]byte(key))
		idx := int(binary.BigEndian.Uint32(sum[:4])) % len(healthy)
		if idx < 0 {
			idx = -idx
		}
		return healthy[idx]
	default:
		n := p.rr.Add(1)
		return healthy[int(n%uint64(len(healthy)))]
	}
}

func (p *upstreamPool) startHealthChecks(ctx context.Context, m *Metrics, lg *Logger) {
	if !p.check.Enabled || len(p.ups) == 0 {
		for _, u := range p.ups {
			m.setUpstream(p.name, u.raw, true)
		}
		return
	}
	client := &http.Client{
		// The proxy's own transport: with the default one, an upstream behind
		// a self-signed certificate (proxy.insecure_skip_verify) was proxied
		// fine but always reported unhealthy.
		Transport: p.transport,
		Timeout:   time.Duration(p.check.TimeoutSec) * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for _, u := range p.ups {
		up := u
		go func() {
			t := time.NewTicker(time.Duration(p.check.IntervalSec) * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				target := strings.TrimSuffix(up.url.String(), "/") + p.check.Path
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
				if err != nil {
					continue
				}
				resp, err := client.Do(req)
				ok := err == nil && resp.StatusCode < 500
				if resp != nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
					resp.Body.Close()
				}
				if ok {
					up.fails.Store(0)
					if !up.isHealthy() {
						if up.rises.Add(1) >= int32(p.check.RiseAfter) {
							atomic.StoreInt32(&up.healthy, 1)
							up.rises.Store(0)
							lg.Infof("upstream %s (%s) is available again", up.raw, p.name)
						}
					}
				} else {
					up.rises.Store(0)
					if up.isHealthy() {
						if up.fails.Add(1) >= int32(p.check.FailAfter) {
							atomic.StoreInt32(&up.healthy, 0)
							lg.Warnf("upstream %s (%s) marked unavailable: %v", up.raw, p.name, err)
						}
					}
				}
				m.setUpstream(p.name, up.raw, up.isHealthy())
			}
		}()
	}
}

// ============================================================================
// ResponseWriter wrappers + compression
// ============================================================================

type respWriter struct {
	http.ResponseWriter
	status        int
	size          int64
	wrote         bool
	upstream      string
	authOK        bool // successful site password check; final headers are applied in WriteHeader
	authProtected bool // request matched a password-protected path, including a 401
}

func (w *respWriter) WriteHeader(code int) {
	if w.wrote {
		return
	}
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		// 1xx (100 Continue, 103 Early Hints) is informational: the final
		// status is still to come, so do not mark the response as written.
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.wrote = true
	w.status = code
	// Apply after the handler and gzip/CORS have set Vary, so Authorization is
	// added to Accept-Encoding, Origin, Cookie, ... rather than replacing them.
	// serveError writes "no-store"; a protected 401 or 404 still has to be private.
	if w.authOK || w.authProtected {
		setProtectedCacheHeaders(w.Header())
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *respWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(b)
	w.size += int64(n)
	return n, err
}

func (w *respWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *respWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("hijack is not supported")
}

func (w *respWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type gzipResponseWriter struct {
	http.ResponseWriter
	site     *runtimeSite
	gz       *gzip.Writer
	wrote    bool
	compress bool
	status   int
}

func (g *gzipResponseWriter) shouldCompress() bool {
	h := g.Header()
	if h.Get("Content-Encoding") != "" {
		return false
	}
	if g.status == http.StatusNoContent || g.status == http.StatusNotModified || g.status == http.StatusPartialContent {
		return false
	}
	ct := h.Get("Content-Type")
	if i := strings.Index(ct, ";"); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "" {
		return false
	}
	if !g.site.compressTypes[ct] {
		return false
	}
	if cl := h.Get("Content-Length"); cl != "" {
		if n, err := strconv.Atoi(cl); err == nil && n < g.site.cfg.Compress.MinBytes {
			return false
		}
	}
	return true
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wrote {
		return
	}
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		g.ResponseWriter.WriteHeader(code) // informational, final status follows
		return
	}
	g.wrote = true
	g.status = code
	h := g.Header()
	h.Add("Vary", "Accept-Encoding")
	if g.shouldCompress() {
		g.compress = true
		h.Del("Content-Length")
		h.Set("Content-Encoding", "gzip")
		g.gz = g.site.gzPool.Get().(*gzip.Writer)
		g.gz.Reset(g.ResponseWriter)
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	if !g.wrote {
		if g.Header().Get("Content-Type") == "" {
			g.Header().Set("Content-Type", http.DetectContentType(b))
		}
		g.WriteHeader(http.StatusOK)
	}
	if g.compress {
		return g.gz.Write(b)
	}
	return g.ResponseWriter.Write(b)
}

func (g *gzipResponseWriter) Flush() {
	if g.compress && g.gz != nil {
		_ = g.gz.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := g.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("hijack is not supported")
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

func (g *gzipResponseWriter) close() {
	if g.compress && g.gz != nil {
		_ = g.gz.Close()
		g.site.gzPool.Put(g.gz)
		g.gz = nil
	}
}

// ============================================================================
// RUNTIME: compiled state of sites
// ============================================================================

type runtimeSite struct {
	cfg           *SiteConfig
	srv           *Server
	root          string
	handler       http.Handler
	pool          *upstreamPool
	limiter       *rateLimiter
	allow, deny   []netip.Prefix
	authPaths     []string
	compressTypes map[string]bool
	gzPool        *sync.Pool
	maintenance   int32
}

type wildcardEntry struct {
	suffix string // ".example.com"
	site   *runtimeSite
}

type runtimeState struct {
	cfg      *Config
	sites    []*runtimeSite
	exact    map[string]*runtimeSite
	wildcard []wildcardEntry
	fallback *runtimeSite
	trusted  []netip.Prefix
	maxBody  int64
	cancel   context.CancelFunc
	// manual: certificates from tls.cert_file/key_file by host, installed
	// into the cert manager together with this state.
	manual map[string]*tls.Certificate
}

func (s *runtimeState) match(host string) *runtimeSite {
	if rs, ok := s.exact[host]; ok {
		return rs
	}
	for _, w := range s.wildcard {
		if strings.HasSuffix(host, w.suffix) || host == strings.TrimPrefix(w.suffix, ".") {
			return w.site
		}
	}
	return s.fallback
}

func (s *Server) buildRuntime(cfg *Config, parent context.Context) (*runtimeState, error) {
	if weak := weakPasswordHashes(cfg); len(weak) > 0 && s.log != nil {
		s.log.Warnf("basic auth: password hashes with fewer than %d PBKDF2 iterations: %s — regenerate them with \"webhost hash\"",
			pbkdf2Iterations, strings.Join(weak, ", "))
	}
	for _, sc := range cfg.Sites {
		if sc != nil && (sc.TLS.MinVersion == "1.0" || sc.TLS.MinVersion == "1.1") && s.log != nil {
			s.log.Warnf("site %s: tls.min_version %q is no longer supported (RFC 8996), using \"1.2\"", sc.Name, sc.TLS.MinVersion)
		}
	}
	ctx, cancel := context.WithCancel(parent)
	st := &runtimeState{
		cfg:     cfg,
		exact:   map[string]*runtimeSite{},
		trusted: parseCIDRs(cfg.Listen.TrustedProxies),
		maxBody: cfg.Limits.MaxBodyBytesMB << 20,
		cancel:  cancel,
		manual:  map[string]*tls.Certificate{},
	}
	for _, sc := range cfg.Sites {
		if sc.Disabled {
			continue
		}
		rs := &runtimeSite{cfg: sc, srv: s}
		if sc.Root != "" {
			abs, err := filepath.Abs(sc.Root)
			if err != nil {
				cancel()
				return nil, err
			}
			rs.root = abs
		}
		rs.allow = parseCIDRs(sc.ACL.Allow)
		rs.deny = parseCIDRs(sc.ACL.Deny)
		rs.authPaths = sc.Auth.Paths
		if sc.Maintenance {
			rs.maintenance = 1
		}
		rs.compressTypes = map[string]bool{}
		for _, t := range sc.Compress.Types {
			rs.compressTypes[strings.ToLower(strings.TrimSpace(t))] = true
		}
		level := sc.Compress.Level
		rs.gzPool = &sync.Pool{New: func() any {
			zw, err := gzip.NewWriterLevel(io.Discard, level)
			if err != nil {
				zw = gzip.NewWriter(io.Discard)
			}
			return zw
		}}
		if sc.RateLimit.Enabled {
			rs.limiter = newRateLimiter(sc.RateLimit.RequestsPerSec, sc.RateLimit.Burst, sc.RateLimit.Exempt)
			lim := rs.limiter
			go func() {
				t := time.NewTicker(5 * time.Minute)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						lim.cleanup(15 * time.Minute)
					}
				}
			}()
		}
		if sc.Type == "proxy" {
			pool, err := newUpstreamPool(sc, s.log)
			if err != nil {
				cancel()
				return nil, err
			}
			rs.pool = pool
			pool.startHealthChecks(ctx, s.metrics, s.log)
		}
		rs.handler = rs.buildHandler()

		for _, d := range sc.Domains {
			d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			switch {
			case d == "" || d == "*":
				if st.fallback == nil {
					st.fallback = rs
				}
			case strings.HasPrefix(d, "*."):
				st.wildcard = append(st.wildcard, wildcardEntry{suffix: d[1:], site: rs})
			default:
				st.exact[d] = rs
			}
		}
		if sc.Default {
			st.fallback = rs
		}
		// TLS certificates from files. They take effect when this state is
		// installed (replaceManual), so removed domains stop using them.
		if sc.TLS.Enabled && sc.TLS.CertFile != "" && sc.TLS.KeyFile != "" {
			c, err := loadKeyPair(sc.TLS.CertFile, sc.TLS.KeyFile)
			if err != nil {
				s.log.Errorf("site %s: certificate: %v", sc.Name, err)
			}
			for _, d := range sc.Domains {
				d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
				if d == "" || d == "*" {
					continue
				}
				switch {
				case c != nil:
					st.manual[d] = c
				case s.certs != nil && s.certs.manualCert(d) != nil:
					// Unreadable file (mid-renewal?): keep serving the
					// certificate loaded before rather than none.
					st.manual[d] = s.certs.manualCert(d)
				}
			}
		}
		st.sites = append(st.sites, rs)
	}
	if st.fallback == nil && len(st.sites) > 0 {
		st.fallback = st.sites[0]
	}
	// The most specific wildcard wins ("*.a.example.com" before
	// "*.example.com"), not whichever comes first in the config.
	slices.SortStableFunc(st.wildcard, func(a, b wildcardEntry) int {
		return cmp.Compare(len(b.suffix), len(a.suffix))
	})
	return st, nil
}

// ============================================================================
// SITE MIDDLEWARE
// ============================================================================

func (rs *runtimeSite) buildHandler() http.Handler {
	var h http.Handler = http.HandlerFunc(rs.serveContent)
	h = rs.withCompression(h)
	h = rs.withResponseHeaders(h)
	h = rs.withCORS(h)
	h = rs.withAuth(h)
	h = rs.withACL(h)
	h = rs.withRateLimit(h)
	h = rs.withMaintenance(h)
	return h
}

func (rs *runtimeSite) withMaintenance(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.LoadInt32(&rs.maintenance) == 1 && !strings.HasPrefix(r.URL.Path, "/.well-known/") {
			w.Header().Set("Retry-After", "120")
			rs.serveError(w, r, http.StatusServiceUnavailable, "Under maintenance")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (rs *runtimeSite) withRateLimit(next http.Handler) http.Handler {
	if rs.limiter == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !rs.limiter.allow(clientIP(r)) {
			rs.srv.metrics.rateLimited(rs.cfg.Name)
			w.Header().Set("Retry-After", "1")
			rs.serveError(w, r, http.StatusTooManyRequests, "Too many requests")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (rs *runtimeSite) withACL(next http.Handler) http.Handler {
	if len(rs.allow) == 0 && len(rs.deny) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if ipInAny(ip, rs.deny) {
			rs.serveError(w, r, http.StatusForbidden, "Access denied")
			return
		}
		if len(rs.allow) > 0 && !ipInAny(ip, rs.allow) {
			rs.serveError(w, r, http.StatusForbidden, "Access denied")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (rs *runtimeSite) withAuth(next http.Handler) http.Handler {
	a := rs.cfg.Auth
	if !a.Enabled {
		return next
	}
	split := ""
	if rs.cfg.Type == "fastcgi" {
		split = strings.ToLower(rs.cfg.FastCGI.SplitPath)
	}
	// On a proxy site with partial protection the path is interpreted a second
	// time by the upstream, which may read it differently from path.Clean.
	upstreamCheck := rs.cfg.Type == "proxy" && len(rs.authPaths) > 0
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protected := len(rs.authPaths) == 0
		// Compare the cleaned path in lower case: otherwise "/./admin",
		// "//admin" or "/ADMIN" (on a case-insensitive file system) bypass the protection.
		// Treat "\" as "/" on every OS: some clients and the Windows file APIs
		// accept it as a separator, so "/\admin" must match the "/admin" prefix.
		cleanPath := strings.ToLower(path.Clean("/" + strings.ReplaceAll(r.URL.Path, "\\", "/")))
		candidates := authCandidatePaths(cleanPath, split)
		if len(rs.authPaths) > 0 && hasEncodedPathSeparator(r.URL.Path) {
			rs.serveError(w, r, http.StatusBadRequest, "Bad request path")
			return
		}
		if upstreamCheck {
			candidates = append(candidates, upstreamAuthPath(r.URL.Path))
		}
		for _, candidate := range candidates {
			for _, p := range rs.authPaths {
				lp := strings.ToLower(p)
				if strings.HasPrefix(candidate, lp) || strings.HasPrefix(candidate+"/", lp) {
					protected = true
					break
				}
			}
			if protected {
				break
			}
		}
		if !protected {
			next.ServeHTTP(w, r)
			return
		}
		// Mark the path before the password check so a 401 also ends up
		// private, no-store. serveError writes "no-store"; WriteHeader
		// replaces it after the error page has set its headers.
		if rw, ok := w.(*respWriter); ok {
			rw.authProtected = true
		} else {
			setProtectedCacheHeaders(w.Header())
		}
		user, pass, ok := r.BasicAuth()
		if ok {
			hash, found := a.Users[user]
			if !found {
				hash = dummyPasswordHash() // equalise timing: no user enumeration
			}
			if basicAuthVerifier().verify(r.Context(), user, pass, hash) && found {
				if rw, ok := w.(*respWriter); ok {
					rw.authOK = true
				} else {
					setProtectedCacheHeaders(w.Header())
				}
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxAuthOK, true)))
				return
			}
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf("Basic realm=%q, charset=\"UTF-8\"", a.Realm))
		rs.serveError(w, r, http.StatusUnauthorized, "Authorization required")
	})
}

// upstreamAuthPath is the path as common upstream servers resolve it, for
// matching auth.paths on proxy sites: Java servers (Tomcat, Jetty, Spring)
// drop ";params" from every segment, so "/static/..;/admin" is "/admin" to
// them, and IIS and some Node/Python stacks treat "\" as "/". path.Clean
// alone sees neither and let such requests past the protected prefix.
func upstreamAuthPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		segs[i], _, _ = strings.Cut(seg, ";")
	}
	return strings.ToLower(path.Clean("/" + strings.Join(segs, "/")))
}

// hasEncodedPathSeparator reports a decoded path that still holds an encoded
// ".", "/" or "\" (sent double-encoded, e.g. "%252e%252e"): an upstream that
// decodes once more would see a different path from the one auth checked.
func hasEncodedPathSeparator(p string) bool {
	lp := strings.ToLower(p)
	for _, enc := range []string{"%2e", "%2f", "%5c"} {
		if strings.Contains(lp, enc) {
			return true
		}
	}
	return false
}

// setProtectedCacheHeaders marks a password-protected response uncacheable by
// shared caches. A proxy backend may send its own Cache-Control; that value
// is replaced so a protected body is not stored as public.
func setProtectedCacheHeaders(h http.Header) {
	h.Set("Cache-Control", "private, no-store")
	var parts []string
	seen := map[string]bool{}
	add := func(v string) {
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if p == "" || seen[strings.ToLower(p)] {
				continue
			}
			seen[strings.ToLower(p)] = true
			parts = append(parts, p)
		}
	}
	for _, v := range h.Values("Vary") {
		add(v)
	}
	add("Authorization")
	h.Set("Vary", strings.Join(parts, ", "))
}

// authCandidatePaths lists the paths auth.paths must be matched against. On a
// FastCGI site "/index.php/admin" runs index.php with PATH_INFO "/admin", and
// front controllers (Laravel, Symfony, ...) route that to /admin, so every
// tail after "<split_path>/" counts as a requested path too.
func authCandidatePaths(cleanPath, split string) []string {
	out := []string{cleanPath}
	if split == "" {
		return out
	}
	rest := cleanPath
	for {
		i := strings.Index(rest, split+"/")
		if i < 0 {
			return out
		}
		rest = rest[i+len(split):]
		out = append(out, rest)
	}
}

// basicAuthCache remembers recent successful basic-auth checks: without it
// every request (each asset of a page) costs a 600k-iteration PBKDF2. It also
// bounds how many PBKDF2 computations run at once, so a flood of wrong
// passwords queues up instead of occupying every core.
type basicAuthCache struct {
	mu      sync.Mutex
	key     []byte
	entries map[[sha256.Size]byte]time.Time
	sem     chan struct{}
}

const (
	basicAuthCacheTTL = 5 * time.Minute
	basicAuthCacheMax = 4096
)

var basicAuthVerifier = sync.OnceValue(func() *basicAuthCache {
	n := max(runtime.NumCPU()/2, 1)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return &basicAuthCache{key: key, entries: map[[sha256.Size]byte]time.Time{}, sem: make(chan struct{}, n)}
})

func (c *basicAuthCache) verify(ctx context.Context, user, pass, encoded string) bool {
	// Keyed HMAC, not the password itself: the hash is part of the key, so a
	// password change in the config invalidates old entries by itself.
	m := hmac.New(sha256.New, c.key)
	for _, part := range []string{user, pass, encoded} {
		m.Write([]byte(part))
		m.Write([]byte{0})
	}
	var id [sha256.Size]byte
	copy(id[:], m.Sum(nil))

	now := time.Now()
	c.mu.Lock()
	exp, ok := c.entries[id]
	c.mu.Unlock()
	if ok && now.Before(exp) {
		return true
	}

	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	good := verifyPassword(pass, encoded)
	<-c.sem
	if !good {
		return false
	}
	c.mu.Lock()
	if len(c.entries) >= basicAuthCacheMax {
		for k, e := range c.entries {
			if now.After(e) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= basicAuthCacheMax {
			c.entries = map[[sha256.Size]byte]time.Time{}
		}
	}
	c.entries[id] = now.Add(basicAuthCacheTTL)
	c.mu.Unlock()
	return true
}

func (rs *runtimeSite) withCORS(next http.Handler) http.Handler {
	c := rs.cfg.CORS
	if !c.Enabled {
		return next
	}
	allowed := map[string]bool{}
	any := false
	for _, o := range c.Origins {
		if o == "*" {
			any = true
		}
		allowed[strings.ToLower(o)] = true
	}
	methods := strings.Join(c.Methods, ", ")
	if methods == "" {
		methods = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
	}
	headers := strings.Join(c.Headers, ", ")
	if headers == "" {
		headers = "Content-Type, Authorization, X-Requested-With"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Add("Vary", "Origin")
		}
		// "*" + credentials used to reflect ANY origin (even "null") with
		// Allow-Credentials, i.e. switch off SOP for cookie requests.
		// Reflection and credentials are only for explicitly listed origins.
		explicit := origin != "*" && origin != "null" && allowed[strings.ToLower(origin)]
		if origin != "" && (any || explicit) {
			h := w.Header()
			if explicit {
				h.Set("Access-Control-Allow-Origin", origin)
				if c.AllowCredentials {
					h.Set("Access-Control-Allow-Credentials", "true")
				}
			} else {
				h.Set("Access-Control-Allow-Origin", "*")
			}
			if len(c.ExposeHeaders) > 0 {
				h.Set("Access-Control-Expose-Headers", strings.Join(c.ExposeHeaders, ", "))
			}
			if r.Method == http.MethodOptions {
				h.Set("Access-Control-Allow-Methods", methods)
				h.Set("Access-Control-Allow-Headers", headers)
				if c.MaxAgeSec > 0 {
					h.Set("Access-Control-Max-Age", strconv.Itoa(c.MaxAgeSec))
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (rs *runtimeSite) withResponseHeaders(next http.Handler) http.Handler {
	sec := rs.cfg.Security
	custom := rs.cfg.Headers
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		if sec != nil && sec.Enabled {
			// Also behind a trusted proxy that terminated TLS for the client.
			if schemeOf(r) == "https" && sec.HSTSMaxAgeSec > 0 {
				v := "max-age=" + strconv.Itoa(sec.HSTSMaxAgeSec)
				if sec.HSTSIncludeSubdomains {
					v += "; includeSubDomains"
				}
				if sec.HSTSPreload {
					v += "; preload"
				}
				h.Set("Strict-Transport-Security", v)
			}
			if sec.FrameOptions != "" {
				h.Set("X-Frame-Options", sec.FrameOptions)
			}
			if sec.ContentTypeOptions {
				h.Set("X-Content-Type-Options", "nosniff")
			}
			if sec.ReferrerPolicy != "" {
				h.Set("Referrer-Policy", sec.ReferrerPolicy)
			}
			if sec.PermissionsPolicy != "" {
				h.Set("Permissions-Policy", sec.PermissionsPolicy)
			}
			if sec.CSP != "" {
				h.Set("Content-Security-Policy", sec.CSP)
			}
		}
		if sec == nil || !sec.HideServerHeader {
			h.Set("Server", appName+"/"+version)
		}
		for k, v := range custom {
			h.Set(k, v)
		}
		next.ServeHTTP(w, r)
	})
}

func (rs *runtimeSite) withCompression(next http.Handler) http.Handler {
	c := rs.cfg.Compress
	if c == nil || !c.Enabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !acceptsEncoding(r.Header.Get("Accept-Encoding"), "gzip") ||
			r.Header.Get("Range") != "" ||
			strings.EqualFold(r.Header.Get("Connection"), "Upgrade") ||
			r.Header.Get("Upgrade") != "" {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipResponseWriter{ResponseWriter: w, site: rs, status: http.StatusOK}
		defer gw.close()
		next.ServeHTTP(gw, r)
	})
}

// ============================================================================
// Content handlers
// ============================================================================

func (rs *runtimeSite) serveContent(w http.ResponseWriter, r *http.Request) {
	switch rs.cfg.Type {
	case "cms":
		rs.srv.app.serve(rs, w, r)
	case "proxy":
		rs.serveProxy(w, r)
	case "fastcgi":
		rs.serveFCGI(w, r)
	case "redirect":
		rs.serveRedirect(w, r)
	default:
		rs.serveStatic(w, r)
	}
}

func (rs *runtimeSite) serveRedirect(w http.ResponseWriter, r *http.Request) {
	target := rs.cfg.RedirectTo
	if u, err := url.Parse(target); err == nil && (u.Path == "" || strings.HasSuffix(target, "/")) && u.RawQuery == "" {
		uri := r.URL.RequestURI()
		if u.Host == "" && strings.HasPrefix(uri, "//") { // never build "//evil.com/..." from a relative redirect_to
			uri = "/" + strings.TrimLeft(uri, "/")
		}
		target = strings.TrimSuffix(target, "/") + uri
	}
	http.Redirect(w, r, target, rs.cfg.RedirectCode)
}

func hasDotSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if len(seg) > 1 && seg[0] == '.' {
			return true
		}
	}
	return false
}

func (rs *runtimeSite) cacheControlFor(name string) string {
	c := rs.cfg.Cache
	if c == nil || !c.Enabled {
		return ""
	}
	ext := strings.ToLower(filepath.Ext(name))
	if v, ok := c.ByExtension[ext]; ok {
		return v
	}
	switch ext {
	case ".html", ".htm", ".json", ".xml", ".txt", ".webmanifest":
		if c.HTMLControl != "" {
			return c.HTMLControl
		}
	case ".js", ".css", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".png", ".jpg", ".jpeg",
		".gif", ".webp", ".avif", ".svg", ".ico", ".mp4", ".webm", ".wasm", ".map":
		if c.AssetControl != "" {
			return c.AssetControl
		}
	}
	return c.DefaultControl
}

func etagFor(st os.FileInfo) string {
	return fmt.Sprintf(`W/"%x-%x"`, st.Size(), st.ModTime().UnixNano())
}

// tryFiles tries alternatives such as "$uri.html" or "/index.html".
func (rs *runtimeSite) tryFiles(w http.ResponseWriter, r *http.Request, upath string) bool {
	for _, tpl := range rs.cfg.TryFiles {
		cand := strings.ReplaceAll(tpl, "$uri", upath)
		if cand == "" || strings.Contains(cand, "..") {
			continue
		}
		full, err := resolveUnderRoot(rs.root, urlPathRel(cand))
		if err != nil || ensureNoSymlinkComponents(mustEvalRoot(rs.root), full) != nil {
			continue
		}
		if st, err := os.Lstat(full); err == nil && !st.IsDir() && st.Mode()&os.ModeSymlink == 0 && st.Mode().IsRegular() {
			rs.serveFile(w, r, full, st)
			return true
		}
	}
	return false
}

func (rs *runtimeSite) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		rs.serveError(w, r, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	upath := path.Clean("/" + r.URL.Path)
	if strings.ContainsRune(upath, 0) {
		rs.serveError(w, r, http.StatusBadRequest, "Invalid path")
		return
	}
	sec := rs.cfg.Security
	if sec != nil && sec.BlockDotfiles && hasDotSegment(upath) && !strings.HasPrefix(upath, "/.well-known/") {
		rs.serveError(w, r, http.StatusForbidden, "Access denied")
		return
	}
	// The site root may not exist at all: the directory was not created, the
	// volume is not mounted, or the first deploy has not happened yet. A plain
	// 404 would be misleading: the site exists, it is just not deployed. So the
	// home page gets the built-in placeholder (503), which explains what to do
	// next.
	if !dirExists(rs.root) {
		if upath == "/" || upath == "/index.html" {
			rs.servePlaceholder(w, r)
			return
		}
		rs.serveError(w, r, http.StatusNotFound, "Site is not deployed yet")
		return
	}

	full, err := resolveUnderRoot(rs.root, urlPathRel(upath))
	if err != nil {
		rs.serveError(w, r, http.StatusForbidden, "Access denied")
		return
	}
	if err := ensureNoSymlinkComponents(mustEvalRoot(rs.root), full); err != nil {
		rs.serveError(w, r, http.StatusForbidden, "Access denied")
		return
	}
	st, err := os.Lstat(full)
	if err == nil && st.Mode()&os.ModeSymlink != 0 {
		rs.serveError(w, r, http.StatusForbidden, "Access denied")
		return
	}

	if err == nil && st.IsDir() {
		if !strings.HasSuffix(r.URL.Path, "/") {
			// Only the cleaned path: the raw "//evil.com%2f..%2fdir" would make a
			// protocol-relative Location that leads to someone else's domain.
			target := upath
			if !strings.HasSuffix(target, "/") {
				target += "/"
			}
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		found := false
		for _, idx := range rs.cfg.Index {
			cand, cerr := resolveUnderRoot(full, idx)
			if cerr != nil || ensureNoSymlinkComponents(mustEvalRoot(rs.root), cand) != nil {
				continue
			}
			cst, cerr := os.Lstat(cand)
			if cerr == nil && !cst.IsDir() && cst.Mode()&os.ModeSymlink == 0 && cst.Mode().IsRegular() {
				full, st, found = cand, cst, true
				break
			}
		}
		if !found {
			if rs.cfg.Listing {
				rs.serveListing(w, r, full, upath)
				return
			}
			// An empty root is treated like a missing one: show the
			// built-in page instead of an error.
			if upath == "/" && dirIsEmpty(full) {
				rs.servePlaceholder(w, r)
				return
			}
			rs.serveError(w, r, http.StatusForbidden, "Directory listing is forbidden")
			return
		}
	} else if err != nil {
		if rs.tryFiles(w, r, upath) {
			return
		}
		if rs.cfg.Type == "spa" {
			index, ierr := resolveUnderRoot(rs.root, "index.html")
			if ierr == nil && ensureNoSymlinkComponents(mustEvalRoot(rs.root), index) == nil {
				if ist, ierr := os.Lstat(index); ierr == nil && ist.Mode()&os.ModeSymlink == 0 && ist.Mode().IsRegular() {
					if w.Header().Get("Cache-Control") == "" {
						w.Header().Set("Cache-Control", "no-cache")
					}
					rs.serveFile(w, r, index, ist)
					return
				}
			}
		}
		rs.serveError(w, r, http.StatusNotFound, "Page not found")
		return
	}
	rs.serveFile(w, r, full, st)
}

// dirIsEmpty reports whether the directory has no entries.
func dirIsEmpty(dir string) bool {
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	names, err := f.Readdirnames(1)
	return err == io.EOF || len(names) == 0
}

// servePlaceholder serves the built-in placeholder page from memory: it
// depends neither on the file system nor on whether the site is deployed.
func (rs *runtimeSite) servePlaceholder(w http.ResponseWriter, r *http.Request) {
	body := []byte(demoIndexHTML)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Webhost-Placeholder", "1")
	// The site is not deployed yet: 503 and noindex, so that search engines
	// do not index the placeholder and come back later.
	h.Set("Retry-After", "3600")
	h.Set("X-Robots-Tag", "noindex")
	w.WriteHeader(http.StatusServiceUnavailable)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func (rs *runtimeSite) serveFile(w http.ResponseWriter, r *http.Request, full string, st os.FileInfo) {
	h := w.Header()
	if cc := rs.cacheControlFor(full); cc != "" && h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", cc)
	}
	if rs.cfg.Cache != nil && rs.cfg.Cache.ETag {
		h.Set("ETag", etagFor(st))
	}

	// Precompressed variants (.br/.zst/.gz) if the client accepts them.
	if rs.cfg.Compress != nil && rs.cfg.Compress.Precompressed && r.Header.Get("Range") == "" {
		ae := r.Header.Get("Accept-Encoding")
		type variant struct{ suffix, encoding string }
		for _, v := range []variant{{".br", "br"}, {".zst", "zstd"}, {".gz", "gzip"}} {
			if !acceptsEncoding(ae, v.encoding) {
				continue
			}
			cand, cerr := resolveUnderRoot(filepath.Dir(full), filepath.Base(full)+v.suffix)
			if cerr != nil || ensureNoSymlinkComponents(mustEvalRoot(rs.root), cand) != nil {
				continue
			}
			cst, err := os.Lstat(cand)
			if err != nil || cst.IsDir() || cst.Mode()&os.ModeSymlink != 0 || !cst.Mode().IsRegular() {
				continue
			}
			if ctype := mime.TypeByExtension(filepath.Ext(full)); ctype != "" {
				h.Set("Content-Type", ctype)
			}
			f, err := rs.openInRoot(cand, cst)
			if err != nil {
				continue
			}
			h.Set("Content-Encoding", v.encoding)
			h.Add("Vary", "Accept-Encoding")
			h.Set("ETag", etagFor(cst))
			defer f.Close()
			http.ServeContent(w, r, "", cst.ModTime(), f)
			return
		}
	}

	if ensureNoSymlinkComponents(mustEvalRoot(rs.root), full) != nil {
		rs.serveError(w, r, http.StatusForbidden, "Access denied")
		return
	}
	f, err := rs.openInRoot(full, st)
	if err != nil {
		rs.serveError(w, r, http.StatusNotFound, "File unavailable")
		return
	}
	defer f.Close()
	http.ServeContent(w, r, st.Name(), st.ModTime(), f)
}

// openInRoot opens a file that the path checks above approved, through
// os.Root (Go 1.24+): the open itself cannot leave the site root, even if a
// directory on the way is swapped for a symlink after the checks (the old
// os.Open had that race). The opened file must still be the one that was
// checked (os.SameFile), and a regular file.
func (rs *runtimeSite) openInRoot(full string, checked os.FileInfo) (*os.File, error) {
	base := mustEvalRoot(rs.root)
	rel, err := filepath.Rel(base, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, errors.New("path outside the site root")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer root.Close() // an opened file stays valid after its Root is closed
	f, err := root.OpenFile(rel, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || (checked != nil && !os.SameFile(st, checked)) {
		f.Close()
		return nil, errors.New("file changed while being opened")
	}
	return f, nil
}

func (rs *runtimeSite) serveListing(w http.ResponseWriter, r *http.Request, dir, upath string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		rs.serveError(w, r, http.StatusForbidden, "Directory unavailable")
		return
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int {
		if a.IsDir() != b.IsDir() {
			if a.IsDir() {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name(), b.Name())
	})
	var b bytes.Buffer
	fmt.Fprintf(&b, "<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">"+
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"+
		"<title>Index of %s</title><style>body{font:14px/1.6 system-ui,sans-serif;max-width:900px;margin:40px auto;padding:0 16px}"+
		"table{width:100%%;border-collapse:collapse}td,th{padding:6px 10px;border-bottom:1px solid #e5e7eb;text-align:left}"+
		"a{color:#2563eb;text-decoration:none}a:hover{text-decoration:underline}</style></head><body>"+
		"<h1>Index of %s</h1><table><tr><th>Name</th><th>Size</th><th>Modified</th></tr>",
		htmlEscape(upath), htmlEscape(upath))
	if upath != "/" {
		b.WriteString(`<tr><td><a href="../">../</a></td><td>—</td><td>—</td></tr>`)
	}
	for _, e := range entries {
		if rs.cfg.Security != nil && rs.cfg.Security.BlockDotfiles && strings.HasPrefix(e.Name(), ".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		name := e.Name()
		size := humanBytes(info.Size())
		if e.IsDir() {
			name += "/"
			size = "—"
		}
		fmt.Fprintf(&b, "<tr><td><a href=\"%s\">%s</a></td><td>%s</td><td>%s</td></tr>",
			(&url.URL{Path: name}).String(), htmlEscape(name), size, info.ModTime().Format("2006-01-02 15:04"))
	}
	b.WriteString("</table></body></html>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b.Bytes())
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}

func (rs *runtimeSite) serveError(w http.ResponseWriter, r *http.Request, code int, msg string) {
	if rs.cfg.ErrorPages != nil && rs.root != "" {
		if p, ok := rs.cfg.ErrorPages[strconv.Itoa(code)]; ok {
			full, rerr := resolveUnderRoot(rs.root, urlPathRel(p))
			var data []byte
			err := rerr
			if err == nil {
				err = ensureNoSymlinkComponents(mustEvalRoot(rs.root), full)
			}
			if err == nil {
				if st, lerr := os.Lstat(full); lerr != nil || !st.Mode().IsRegular() {
					err = errors.New("error page is not a regular file")
				}
			}
			if err == nil {
				data, err = os.ReadFile(full)
			}
			if err == nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(code)
				_, _ = w.Write(data)
				return
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!doctype html><html lang="ru"><head><meta charset="utf-8">`+
		`<meta name="viewport" content="width=device-width,initial-scale=1"><title>%d</title>`+
		`<style>body{font:16px/1.6 system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;`+
		`justify-content:center;margin:0;background:#0b1020;color:#e5e7eb}.c{text-align:center;padding:32px}`+
		`h1{font-size:64px;margin:0;color:#60a5fa}p{opacity:.8}</style></head><body><div class="c">`+
		`<h1>%d</h1><p>%s</p><p style="font-size:12px;opacity:.5">%s</p></div></body></html>`,
		code, code, htmlEscape(msg), htmlEscape(http.StatusText(code)))
}

// --- proxy ---

// acceptsEncoding reports whether an Accept-Encoding header allows enc,
// honouring q-values ("gzip;q=0" refuses gzip) and "*" (RFC 9110 §12.5.3).
func acceptsEncoding(header, enc string) bool {
	star := false
	for part := range strings.SplitSeq(header, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		name = strings.ToLower(strings.TrimSpace(name))
		q := 1.0
		for p := range strings.SplitSeq(params, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = f
				}
			}
		}
		switch name {
		case enc:
			return q > 0
		case "*":
			star = q > 0
		}
	}
	return star
}

// unwrapRespWriter finds the accounting respWriter in the wrapper chain
// (gzip, http.maxBytesWriter and others). The depth limit guards against
// a wrapper that returns itself.
func unwrapRespWriter(w http.ResponseWriter) *respWriter {
	for range 8 {
		if rw, ok := w.(*respWriter); ok {
			return rw
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		next := u.Unwrap()
		if next == nil || next == w {
			return nil
		}
		w = next
	}
	return nil
}

func (rs *runtimeSite) serveProxy(w http.ResponseWriter, r *http.Request) {
	if rs.pool == nil || len(rs.pool.ups) == 0 {
		rs.serveError(w, r, http.StatusBadGateway, "No available backends")
		return
	}
	attempts := max(rs.cfg.ProxyConfig.Retries+1, 1)

	// Buffer a small body to be able to repeat the request.
	var bodyBytes []byte
	canRetry := true
	if r.Body != nil && r.ContentLength != 0 {
		if r.ContentLength > 0 && r.ContentLength <= 1<<20 {
			b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				rs.serveError(w, r, http.StatusBadRequest, "Failed to read request body")
				return
			}
			bodyBytes = b
			r.Body = io.NopCloser(bytes.NewReader(b))
		} else {
			canRetry = false
		}
	}
	isUpgrade := r.Header.Get("Upgrade") != ""
	if isUpgrade {
		canRetry = false
	}

	skip := map[string]bool{}
	var lastErr error
	for range attempts {
		up := rs.pool.pick(r, skip)
		if up == nil {
			break
		}
		att := &proxyAttempt{}
		req := r.WithContext(context.WithValue(r.Context(), ctxAttempt, att))
		if bodyBytes != nil {
			req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		}
		setForwardedHeaders(req, r)

		rw := &respWriter{ResponseWriter: w, status: http.StatusOK, upstream: up.raw}
		proxyThrough(up, rw, req)

		if att.err == nil {
			// Record the backend name for the access log. A type assertion
			// w.(*respWriter) does not work here: withCompression wraps the writer
			// in *gzipResponseWriter, so the accounting writer is found through the
			// Unwrap chain. Status and size are not copied: the top respWriter has
			// already counted them, since the response went through it.
			if top := unwrapRespWriter(w); top != nil {
				top.upstream = up.raw
			}
			return
		}
		lastErr = att.err
		skip[up.raw] = true
		rs.srv.log.Warnf("site %s: upstream %s: %v", rs.cfg.Name, up.raw, att.err)
		if rw.wrote {
			return
		}
		if !canRetry || (!idempotentMethod(r.Method) && !isDialError(att.err)) {
			break
		}
	}
	if _, ok := errors.AsType[*http.MaxBytesError](lastErr); ok {
		rs.serveError(w, r, http.StatusRequestEntityTooLarge, "Request body too large")
		return
	}
	if lastErr != nil {
		rs.srv.log.Errorf("site %s: all backends unavailable: %v", rs.cfg.Name, lastErr)
	}
	rs.serveError(w, r, http.StatusBadGateway, "Backend unavailable")
}

// proxyThrough runs one attempt and keeps up.inflight (leastconn) accurate.
// ReverseProxy ends a response whose client went away with
// panic(http.ErrAbortHandler), so the decrement has to be deferred: inline it
// was skipped and the counter grew with every aborted download.
func proxyThrough(up *upstream, w http.ResponseWriter, r *http.Request) {
	up.inflight.Add(1)
	defer up.inflight.Add(-1)
	up.proxy.ServeHTTP(w, r)
}

// idempotentMethod: requests that may be safely replayed on another upstream.
func idempotentMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace, http.MethodPut, http.MethodDelete:
		return true
	}
	return false
}

// isDialError: the request never reached the upstream (connect failed).
func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

func setForwardedHeaders(req *http.Request, orig *http.Request) {
	ip := clientIP(orig) // resolved real IP from context (never raw spoofable headers)
	ipStr := ""
	if ip.IsValid() {
		ipStr = ip.String()
	}
	req.Header = orig.Header.Clone()
	// Do not forward client-supplied Forwarded; rebuild from resolved IP.
	req.Header.Del("Forwarded")
	if ipStr != "" {
		if prior := forwardedForChain(orig.Header); prior != "" {
			// prior only exists when TCP peer was trusted (untrusted headers stripped).
			hop := ipStr
			if peer := peerIPFromRemoteAddr(orig.RemoteAddr); peer.IsValid() {
				hop = peer.String()
			}
			req.Header.Set("X-Forwarded-For", prior+", "+hop)
		} else {
			req.Header.Set("X-Forwarded-For", ipStr)
		}
		req.Header.Set("X-Real-IP", ipStr)
	}
	// The scheme and host the client used. When a trusted proxy in front of
	// us terminated TLS, its X-Forwarded-Proto/-Host are the truth: replacing
	// them with "http" and our Host sent apps into endless https redirects.
	// (From untrusted peers these headers were already stripped.)
	req.Header.Set("X-Forwarded-Proto", schemeOf(orig))
	if req.Header.Get("X-Forwarded-Host") == "" {
		req.Header.Set("X-Forwarded-Host", orig.Host)
	}
	if id, ok := orig.Context().Value(ctxRequestID).(string); ok && id != "" {
		req.Header.Set("X-Request-Id", id)
	}
}

// --- fastcgi ---

func (rs *runtimeSite) serveFCGI(w http.ResponseWriter, r *http.Request) {
	cfg := rs.cfg.FastCGI
	upath := path.Clean("/" + r.URL.Path)
	sec := rs.cfg.Security
	if sec != nil && sec.BlockDotfiles && hasDotSegment(upath) && !strings.HasPrefix(upath, "/.well-known/") {
		rs.serveError(w, r, http.StatusForbidden, "Access denied")
		return
	}

	// Static files are served directly, bypassing PHP.
	split := strings.ToLower(cfg.SplitPath)
	full, rerr := resolveUnderRoot(rs.root, urlPathRel(upath))
	if rerr == nil && ensureNoSymlinkComponents(mustEvalRoot(rs.root), full) == nil {
		if st, err := os.Lstat(full); err == nil && !st.IsDir() && st.Mode()&os.ModeSymlink == 0 && st.Mode().IsRegular() &&
			!strings.HasSuffix(strings.ToLower(upath), split) && staticExtAllowed(cfg.ReadOnlyExt, upath) {
			rs.serveFile(w, r, full, st)
			return
		}
	}

	scriptName, pathInfo := upath, ""
	if idx := indexFoldASCII(upath, split+"/"); idx >= 0 {
		scriptName = upath[:idx+len(split)]
		pathInfo = upath[idx+len(split):]
	}
	scriptFile, serr := resolveUnderRoot(rs.root, urlPathRel(scriptName))
	if serr != nil || ensureNoSymlinkComponents(mustEvalRoot(rs.root), scriptFile) != nil {
		rs.serveError(w, r, http.StatusForbidden, "Access denied")
		return
	}
	// Only scripts go to PHP by name; any other file (one left out by
	// static_extensions, say) is the front controller's business.
	if st, err := os.Lstat(scriptFile); err != nil || st.IsDir() || st.Mode()&os.ModeSymlink != 0 || !strings.HasSuffix(strings.ToLower(scriptName), split) {
		// front controller: /index.php
		scriptName = "/" + cfg.IndexFile
		var ierr error
		scriptFile, ierr = resolveUnderRoot(rs.root, cfg.IndexFile)
		if ierr != nil || ensureNoSymlinkComponents(mustEvalRoot(rs.root), scriptFile) != nil {
			rs.serveError(w, r, http.StatusForbidden, "Access denied")
			return
		}
		pathInfo = upath
		if _, err := os.Lstat(scriptFile); err != nil {
			rs.serveError(w, r, http.StatusNotFound, "Script not found")
			return
		}
	}

	listen := rs.srv.httpsAddr
	if r.TLS == nil {
		listen = rs.srv.httpAddr
	}
	if maxBody := rs.srv.getConfig().Limits.MaxBodyBytesMB << 20; maxBody > 0 && r.ContentLength > maxBody {
		rs.serveError(w, r, http.StatusRequestEntityTooLarge, "Request body too large")
		return
	}
	if r.ContentLength < 0 && r.Body != nil && r.Body != http.NoBody {
		// Chunked request: PHP reads exactly CONTENT_LENGTH bytes, so spool it
		// (already bounded by limits.max_body_bytes_mb via MaxBytesReader).
		// Up to 1 MiB in memory, the rest in a temp file: io.ReadAll of a
		// 64 MiB body per request lets clients exhaust RAM.
		body, n, err := spoolBody(r.Body, 1<<20)
		if err != nil {
			if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
				rs.serveError(w, r, http.StatusRequestEntityTooLarge, "Request body too large")
				return
			}
			rs.serveError(w, r, http.StatusBadRequest, "Failed to read request body")
			return
		}
		defer body.Close()
		r.Body = body
		r.ContentLength = n
	}
	params := fcgiParamsFor(r, scriptFile, scriptName, pathInfo, rs.root, cfg.Params, listen)
	if err := serveFastCGI(w, r, cfg.Address, params, time.Duration(cfg.TimeoutSec)*time.Second); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			if !responseStarted(w) {
				rs.serveError(w, r, http.StatusRequestEntityTooLarge, "Request body too large")
			}
			return
		}
		rs.srv.log.Errorf("site %s: fastcgi: %v", rs.cfg.Name, err)
		if !responseStarted(w) {
			rs.serveError(w, r, http.StatusBadGateway, "Application handler error")
		}
	}
}

// fcgiRiskyStatic are files a FastCGI site does not serve as-is when
// fastcgi.static_extensions is empty: backups, dumps, logs, editor leftovers
// and configuration (wp-config.php.bak, dump.sql, composer.lock, .env, ...).
var fcgiRiskyStatic = map[string]bool{
	".bak": true, ".backup": true, ".old": true, ".orig": true, ".save": true, ".swp": true, ".swo": true,
	".tmp": true, ".sql": true, ".sqlite": true, ".sqlite3": true, ".db": true, ".dump": true, ".log": true,
	".ini": true, ".conf": true, ".cnf": true, ".env": true, ".lock": true, ".dist": true, ".phps": true,
	".inc": true, ".yml": true, ".yaml": true, ".toml": true, ".sh": true, ".py": true, ".rb": true, ".pl": true,
	// archives (site backups left in the web root), keys, PHP source under other extensions
	".zip": true, ".tar": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true, ".7z": true, ".rar": true,
	".key": true, ".pem": true, ".p12": true, ".pfx": true, ".jks": true, ".kdbx": true,
	".phtml": true, ".php3": true, ".php4": true, ".php5": true, ".php7": true, ".php8": true, ".phar": true, ".pht": true,
}

// fcgiRiskyNames are never served as static files by a FastCGI site, even when
// their extension is in static_extensions (".json" is common there, and
// auth.json holds Composer credentials).
var fcgiRiskyNames = map[string]bool{
	"auth.json": true, "composer.json": true, "composer.lock": true, "package.json": true,
	"package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
}

// staticExtAllowed applies fastcgi.static_extensions to a request path. An
// empty list allows every extension except fcgiRiskyStatic and names ending
// in "~" (editor backups such as index.php~).
func staticExtAllowed(exts []string, upath string) bool {
	if fcgiRiskyNames[strings.ToLower(path.Base(upath))] {
		return false
	}
	if len(exts) == 0 {
		return !strings.HasSuffix(upath, "~") && !fcgiRiskyStatic[strings.ToLower(path.Ext(upath))]
	}
	ext := strings.ToLower(path.Ext(upath))
	if ext == "" {
		return false
	}
	for _, e := range exts {
		e = strings.ToLower(strings.TrimSpace(e))
		if e != "" && !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		if e == ext {
			return true
		}
	}
	return false
}

// responseStarted walks the wrapper chain (gzip, respWriter, ...) and reports
// whether a final status has already been sent.
func responseStarted(w http.ResponseWriter) bool {
	for i := 0; i < 8 && w != nil; i++ {
		switch t := w.(type) {
		case *respWriter:
			if t.wrote {
				return true
			}
		case *gzipResponseWriter:
			if t.wrote {
				return true
			}
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return false
		}
		w = u.Unwrap()
	}
	return false
}

// spoolBody reads r fully: up to memLimit bytes in memory, beyond that into
// an anonymous temp file. The returned ReadCloser removes the temp file.
func spoolBody(r io.Reader, memLimit int64) (io.ReadCloser, int64, error) {
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, memLimit+1))
	if err != nil {
		return nil, 0, err
	}
	if n <= memLimit {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), n, nil
	}
	f, err := os.CreateTemp("", appName+"-body-*")
	if err != nil {
		return nil, 0, err
	}
	cleanup := func() { f.Close(); os.Remove(f.Name()) }
	if _, err := f.Write(buf.Bytes()); err != nil {
		cleanup()
		return nil, 0, err
	}
	m, err := io.Copy(f, r)
	if err != nil {
		cleanup()
		return nil, 0, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, 0, err
	}
	return &tempFileBody{f}, n + m, nil
}

type tempFileBody struct{ *os.File }

func (t *tempFileBody) Close() error {
	err := t.File.Close()
	_ = os.Remove(t.File.Name())
	return err
}

// ============================================================================
// Server
// ============================================================================

type Server struct {
	mu      sync.RWMutex
	state   *runtimeState
	cfg     *Config
	cfgPath string

	log     *Logger
	access  *accessLogger
	metrics *Metrics
	certs   *certManager
	db      *DB
	sched   *scheduler
	sup     *supervisor
	mail    *mailer
	app     *siteApp

	httpAddr  string
	httpsAddr string

	httpSrv  *http.Server
	httpsSrv *http.Server
	adminSrv *http.Server
	// The public listeners, kept so that a reload can change their limits.
	httpLn, httpsLn *limitedListener

	startedAt time.Time
	ctx       context.Context
	cancel    context.CancelFunc
	closers   []io.Closer
	reloads   atomic.Int64

	reloadMu sync.Mutex // SIGHUP and the Admin API must not reload at the same time
	editMu   sync.Mutex // read-modify-write of config.json from the Admin API
}

func newServer(cfgPath string) (*Server, error) {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.Log.Dir, 0o755); err != nil {
		return nil, err
	}
	errW, err := newRotatingWriter(filepath.Join(cfg.Log.Dir, cfg.Log.ErrorFile), cfg.Log.MaxSizeMB, cfg.Log.MaxBackups)
	if err != nil {
		return nil, err
	}
	accW, err := newRotatingWriter(filepath.Join(cfg.Log.Dir, cfg.Log.AccessFile), cfg.Log.MaxSizeMB, cfg.Log.MaxBackups)
	if err != nil {
		return nil, err
	}
	lg := newLoggerFormat(cfg.Log.Level, cfg.Log.SystemFormat, io.MultiWriter(consoleLog(), errW))
	// Before anything asks rootPool (proxy transports, ACME): it is computed
	// once, and imported roots set only in Run arrived too late.
	extraRootsPath.Store(filepath.Join(cfg.DataDir, "certs", "roots.pem"))

	certs, err := newCertManager(filepath.Join(cfg.DataDir, "certs"), lg, localCANames(cfg)...)
	if err != nil {
		return nil, err
	}
	certs.renewDays = cfg.ACME.RenewBeforeDays

	db, err := openDB(filepath.Join(cfg.DataDir, "db"), dbSyncMode(cfg.Database.Sync), lg)
	if err != nil {
		return nil, err
	}
	if cfg.Database.CompactAtMB > 0 {
		db.compactAt = int64(cfg.Database.CompactAtMB) << 20
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg: cfg, cfgPath: cfgPath, log: lg,
		access:    newAccessLogger(cfg.Log.Format, accW),
		metrics:   newMetrics(),
		certs:     certs,
		db:        db,
		httpAddr:  cfg.Listen.HTTP,
		httpsAddr: cfg.Listen.HTTPS,
		startedAt: time.Now(),
		ctx:       ctx, cancel: cancel,
		closers: []io.Closer{errW, accW, db},
	}
	if cfg.ACME.Enabled {
		ac, err := newACMEClient(certs, cfg.ACME, lg)
		if err != nil {
			lg.Errorf("acme: initialization failed: %v", err)
		} else {
			certs.acme = ac
		}
	}
	certs.allowHost = func(h string) (string, bool) {
		st := s.getState()
		if st == nil {
			return "", false
		}
		// Certificates only for sites with tls.enabled: a site configured
		// for plain HTTP used to get a self-signed certificate anyway.
		if rs, ok := st.exact[h]; ok {
			return h, rs.cfg.TLS.Enabled
		}
		for _, w := range st.wildcard {
			if h == strings.TrimPrefix(w.suffix, ".") {
				return h, w.site.cfg.TLS.Enabled
			}
			// Only one label below the wildcard is covered by "*.example.com".
			if strings.HasSuffix(h, w.suffix) && !strings.Contains(strings.TrimSuffix(h, w.suffix), ".") {
				return "*" + w.suffix, w.site.cfg.TLS.Enabled
			}
		}
		return "", false
	}
	s.sched = newScheduler(s)
	s.sup = newSupervisor(s)
	s.mail = newMailer(s)
	if s.app, err = newSiteApp(s); err != nil {
		cancel()
		return nil, err
	}
	st, err := s.buildRuntime(cfg, ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	s.state = st
	s.certs.replaceManual(st.manual)
	return s, nil
}

func (s *Server) getState() *runtimeState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state
}

func (s *Server) getConfig() *Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// ServeHTTP is a root handler: routing over Host + shared middleware.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	state := s.getState()
	// Strip spoofable forwarding headers before handlers/proxy unless TCP peer is trusted.
	peer := peerIPFromRemoteAddr(r.RemoteAddr)
	if !ipInAny(peer, state.trusted) {
		stripUntrustedForwardingHeaders(r)
	}
	stripUnderscoreAliases(r)
	reqID := r.Header.Get("X-Request-Id")
	if !validRequestID(reqID) {
		reqID = randomID()
	}

	ctx := context.WithValue(r.Context(), ctxRequestID, reqID)
	if ip := realIPFrom(r, state.trusted); ip.IsValid() {
		ctx = context.WithValue(ctx, ctxRealIP, ip)
	}
	ctx = context.WithValue(ctx, ctxScheme, requestScheme(r, state.trusted))
	r = r.WithContext(ctx)

	host := hostOnly(r.Host)
	rs := state.match(host)

	rw := &respWriter{ResponseWriter: w, status: http.StatusOK}
	rw.Header().Set("X-Request-Id", reqID)

	if state.maxBody > 0 && r.Body != nil {
		r.Body = http.MaxBytesReader(rw, r.Body, state.maxBody)
	}

	siteName := "-"
	if rs != nil {
		siteName = rs.cfg.Name
	}
	s.metrics.inFlight.Add(1)

	defer func() {
		s.metrics.inFlight.Add(-1)
		rec := recover()
		// http.ErrAbortHandler (client gone mid-response, raised by
		// ReverseProxy) is re-raised for net/http, but only after the
		// request has been logged and counted: re-panicking first dropped
		// every aborted download from the access log and the metrics.
		aborted := rec == http.ErrAbortHandler
		if rec != nil && !aborted {
			buf := make([]byte, 8192)
			n := runtime.Stack(buf, false)
			s.log.Errorf("panic [%s] %s %s: %v\n%s", reqID, r.Method, r.URL.Path, rec, buf[:n])
			if !rw.wrote {
				http.Error(rw, "500 Internal Server Error", http.StatusInternalServerError)
			}
		}
		if aborted {
			defer panic(rec)
		}
		dur := time.Since(start)
		tlsInfo := ""
		if r.TLS != nil {
			tlsInfo = tlsVersionName(r.TLS.Version)
		}
		ipStr := ""
		if ip := clientIP(r); ip.IsValid() {
			ipStr = ip.String()
		}
		s.access.log(&accessRecord{
			Time: start.UTC().Format(time.RFC3339Nano), ID: reqID, Site: siteName,
			RemoteIP: ipStr, Method: r.Method, Host: r.Host, URI: r.URL.RequestURI(),
			Proto: r.Proto, Status: rw.status, Bytes: rw.size,
			Duration: float64(dur.Microseconds()) / 1000.0,
			Referer:  r.Referer(), UserAgent: r.UserAgent(), Upstream: rw.upstream, TLS: tlsInfo,
		})
		s.metrics.observe(siteName, r.Method, rw.status, rw.size, r.ContentLength, dur)
	}()

	if runtime.GOOS == "windows" && rs != nil && rs.cfg.Type != "proxy" && strings.Contains(r.URL.Path, ":") {
		http.Error(rw, "400 Bad Request", http.StatusBadRequest)
		return
	}
	if rs == nil {
		http.Error(rw, "404 — no site configured for this domain", http.StatusNotFound)
		return
	}
	// The TLS version was chosen from the SNI name, the site from Host. A
	// client with another site's SNI (or none) would otherwise reach a
	// "min_version": "1.3" site over TLS 1.2.
	if r.TLS != nil && rs.cfg.TLS.MinVersion != "" && r.TLS.Version < tlsMinVersion(rs.cfg.TLS.MinVersion) {
		http.Error(rw, "421 — this site requires a newer TLS version; connect with its own name (SNI)", http.StatusMisdirectedRequest)
		return
	}
	rs.handler.ServeHTTP(rw, r)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	}
	return "TLS"
}

// IP trust model (spoofing defense):
// Forwarding headers (X-Forwarded-For, X-Real-IP, Forwarded) are trusted ONLY when
// the TCP peer (RemoteAddr) is listed in listen.trusted_proxies. Otherwise they are
// ignored and stripped from the inbound request so handlers/upstreams cannot treat
// client-supplied values as truth. When the peer is trusted, XFF and RFC 7239
// Forwarded for= are walked right-to-left, skipping trusted hops, rejecting
// empty/invalid entries, with a chain length cap; the leftmost hop is never used
// blindly. Rate-limit and ACL always use the resolved IP from request context.
const maxForwardedChain = 20

func peerIPFromRemoteAddr(remoteAddr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().WithZone("").Unmap()
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return parseAddr(host)
}

func stripUntrustedForwardingHeaders(r *http.Request) {
	r.Header.Del("X-Forwarded-For")
	r.Header.Del("X-Real-IP")
	r.Header.Del("X-Real-Ip")
	r.Header.Del("Forwarded")
	// Scheme/host/port claims are just as spoofable: PHP gets them as
	// HTTP_X_FORWARDED_*, and apps that trust them build absolute URLs
	// (password reset links) for whatever host the client named.
	r.Header.Del("X-Forwarded-Proto")
	r.Header.Del("X-Forwarded-Host")
	r.Header.Del("X-Forwarded-Port")
	// URL overrides: some backends (IIS URL Rewrite, older Symfony/Zend,
	// some Spring setups) route by these instead of the request line, so
	// "GET /" with "X-Original-URL: /admin" passed auth.paths.
	r.Header.Del("X-Original-URL")
	r.Header.Del("X-Rewrite-URL")
	r.Header.Del("X-Original-URI")
}

// stripUnderscoreAliases drops headers such as "X-Forwarded_For" that many
// backends (CGI/PHP, some frameworks) normalise to a trusted forwarding header.
func stripUnderscoreAliases(r *http.Request) {
	for k := range r.Header {
		if strings.Contains(k, "_") {
			switch http.CanonicalHeaderKey(strings.ReplaceAll(k, "_", "-")) {
			case "X-Forwarded-For", "X-Real-Ip", "Forwarded", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Port":
				delete(r.Header, k)
			}
		}
	}
}

// validRequestID accepts a client X-Request-Id only if it is short and plain.
func validRequestID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

// parseForwardedIP parses a single hop from XFF or Forwarded for= (optional
// quotes, IPv6 brackets, and :port). Empty/invalid values yield the zero Addr.
func parseForwardedIP(s string) netip.Addr {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "unknown") {
		return netip.Addr{}
	}
	if strings.HasPrefix(s, "_") { // RFC 7239 obfuscated identifier
		return netip.Addr{}
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.Index(s, "]"); i > 0 {
			host := s[1:i]
			rest := s[i+1:]
			if rest == "" {
				return parseAddr(host)
			}
			if strings.HasPrefix(rest, ":") {
				return parseAddr(host)
			}
		}
		return netip.Addr{}
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return parseAddr(host)
	}
	return parseAddr(s)
}

// parseForwardedHeaderForIPs extracts for= addresses from RFC 7239 Forwarded
// header values, left-to-right (same order as XFF). Invalid hops are omitted.
func parseForwardedHeaderForIPs(values []string) []netip.Addr {
	var out []netip.Addr
	for _, hv := range values {
		for elem := range strings.SplitSeq(hv, ",") {
			elem = strings.TrimSpace(elem)
			if elem == "" {
				continue
			}
			for part := range strings.SplitSeq(elem, ";") {
				part = strings.TrimSpace(part)
				low := strings.ToLower(part)
				if !strings.HasPrefix(low, "for=") {
					continue
				}
				raw := strings.TrimSpace(part[len("for="):])
				if ip := parseForwardedIP(raw); ip.IsValid() {
					out = append(out, ip)
				}
				break
			}
		}
	}
	return out
}

func capForwardedChain(ips []netip.Addr) []netip.Addr {
	if len(ips) <= maxForwardedChain {
		return ips
	}
	// Keep the rightmost hops (closest to us); drop the client-spoofable left side.
	return ips[len(ips)-maxForwardedChain:]
}

func firstUntrustedFromRight(ips []netip.Addr, trusted []netip.Prefix) netip.Addr {
	for _, ip := range slices.Backward(ips) {
		if !ip.IsValid() {
			continue
		}
		if !ipInAny(ip, trusted) {
			return ip
		}
	}
	return netip.Addr{}
}

func realIPFrom(r *http.Request, trusted []netip.Prefix) netip.Addr {
	peer := peerIPFromRemoteAddr(r.RemoteAddr)
	if !ipInAny(peer, trusted) {
		// Untrusted peer: never honor client-supplied forwarding headers.
		return peer
	}
	// Trusted peer: walk X-Forwarded-For right-to-left, skipping trusted hops.
	// All header lines form one list (RFC 9110 §5.3): proxies such as HAProxy
	// ("option forwardfor") append their own line after the client's, so
	// reading only the first line would hand the choice of IP to the client.
	if xff := forwardedForChain(r.Header); xff != "" {
		raw := strings.Split(xff, ",")
		ips := make([]netip.Addr, 0, len(raw))
		for _, p := range raw {
			if ip := parseForwardedIP(p); ip.IsValid() {
				ips = append(ips, ip)
			}
			// empty/invalid hops are rejected (skipped), not trusted
		}
		ips = capForwardedChain(ips)
		if ip := firstUntrustedFromRight(ips, trusted); ip.IsValid() {
			return ip
		}
		// All remaining hops trusted — do not fall back to leftmost blindly.
	}
	// RFC 7239 Forwarded: for=...
	if vals := r.Header.Values("Forwarded"); len(vals) > 0 {
		ips := capForwardedChain(parseForwardedHeaderForIPs(vals))
		if ip := firstUntrustedFromRight(ips, trusted); ip.IsValid() {
			return ip
		}
	}
	// Single-hop X-Real-IP from a trusted peer only; ignore if invalid or trusted.
	// With several lines the last one was set closest to us.
	if vals := r.Header.Values("X-Real-IP"); len(vals) > 0 {
		if ip := parseForwardedIP(vals[len(vals)-1]); ip.IsValid() && !ipInAny(ip, trusted) {
			return ip
		}
	}
	return peer
}

// forwardedForChain joins every X-Forwarded-For line, in order, into one
// comma-separated chain (empty lines are dropped).
func forwardedForChain(h http.Header) string {
	vals := h.Values("X-Forwarded-For")
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, ", ")
}

// httpEntryHandler: ACME challenges + HTTPS redirect.
func (s *Server) httpEntryHandler() http.Handler {
	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := s.getConfig()
		if cfg.Listen.RedirectHTTPS && cfg.Listen.HTTPS != "" && s.shouldRedirectToHTTPS(r) {
			http.Redirect(w, r, httpsRedirectURL(r, cfg.Listen.HTTPS), http.StatusMovedPermanently)
			return
		}
		s.ServeHTTP(w, r)
	})
	return s.certs.acmeChallengeHandler(h)
}

// shouldRedirectToHTTPS: not for sites with tls.enabled=false (they are served
// over plain HTTP), and not when a trusted proxy already terminated TLS for
// the client (X-Forwarded-Proto: https) — redirecting that loops forever.
func (s *Server) shouldRedirectToHTTPS(r *http.Request) bool {
	host := hostOnly(r.Host)
	if host == "" {
		return false
	}
	st := s.getState()
	if st == nil {
		return true
	}
	if rs := st.match(host); rs != nil && !rs.cfg.TLS.Enabled {
		return false
	}
	// Without a publicly trusted certificate the visitor would get a browser
	// warning instead of the site.
	if rs := st.match(host); rs != nil && rs.cfg.Type == "cms" && !s.certs.hasTrusted(host) {
		return false
	}
	return requestScheme(r, st.trusted) != "https"
}

// httpsRedirectURL builds the https:// URL for r; IPv6 literals keep their
// brackets ("https://::1:8443/" is not a URL).
func httpsRedirectURL(r *http.Request, httpsListen string) string {
	host := hostOnly(r.Host)
	port := ""
	if _, p, err := net.SplitHostPort(httpsListen); err == nil && p != "443" {
		port = p
	}
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return "https://" + host + r.URL.RequestURI()
}

// requestScheme is "https" when r arrived over TLS, or when a trusted proxy
// terminated TLS and says so in X-Forwarded-Proto; otherwise "http".
func requestScheme(r *http.Request, trusted []netip.Prefix) string {
	if r.TLS != nil {
		return "https"
	}
	if peer := peerIPFromRemoteAddr(r.RemoteAddr); ipInAny(peer, trusted) {
		v := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
		if v == "https" || v == "http" {
			return v
		}
	}
	return "http"
}

// schemeOf is the scheme the client used, as resolved in ServeHTTP.
func schemeOf(r *http.Request) string {
	if v, ok := r.Context().Value(ctxScheme).(string); ok && v != "" {
		return v
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// validPortString reports whether s is a TCP port number (1-65535).
func validPortString(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == s
}

func (s *Server) tlsConfig() *tls.Config {
	base := &tls.Config{
		GetCertificate: s.certs.GetCertificate,
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1"}, // tls-alpn-01 is not implemented, so no "acme-tls/1"
	}
	// tls.min_version is per site: choose it from the SNI name at handshake
	// time (which also follows reloads). The single listener-wide minimum
	// used to be the lowest of all sites, so "1.3" on one site did nothing.
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		min := s.siteMinTLS(hello.ServerName)
		if min == base.MinVersion {
			return nil, nil
		}
		c := base.Clone()
		c.GetConfigForClient = nil
		c.MinVersion = min
		return c, nil
	}
	return base
}

// siteMinTLS returns the minimum TLS version of the site serving serverName.
func (s *Server) siteMinTLS(serverName string) uint16 {
	host := strings.ToLower(strings.TrimSuffix(serverName, "."))
	if st := s.getState(); st != nil {
		if rs := st.match(host); rs != nil && rs.cfg.TLS.MinVersion != "" {
			return tlsMinVersion(rs.cfg.TLS.MinVersion)
		}
	}
	return tls.VersionTLS12
}

func (s *Server) acmeDomains() []string {
	seen := map[string]bool{}
	var out []string
	for _, sc := range s.getConfig().Sites {
		if sc.Disabled || !sc.TLS.Enabled || !sc.TLS.ACME {
			continue
		}
		for _, d := range sc.Domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if !isPublicDomain(d) || strings.HasPrefix(d, "*.") || seen[d] {
				continue
			}
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func (s *Server) newHTTPServer(addr string, h http.Handler) *http.Server {
	c := s.getConfig().Limits
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: time.Duration(c.ReadHeaderTimeoutSec) * time.Second,
		ReadTimeout:       time.Duration(c.ReadTimeoutSec) * time.Second,
		WriteTimeout:      time.Duration(c.WriteTimeoutSec) * time.Second,
		IdleTimeout:       time.Duration(c.IdleTimeoutSec) * time.Second,
		MaxHeaderBytes:    c.MaxHeaderBytes,
		// Server errors (TLS handshakes, malformed requests) go to the system
		// log at debug level instead of being thrown away.
		ErrorLog: s.log.StdLogger(slog.LevelDebug),
		ConnState: func(c net.Conn, state http.ConnState) {
			if state == http.StateNew {
				s.metrics.totalConns.Add(1)
			}
			trackConnState(c, state)
		},
	}
	return srv
}

// connLimits are the per-listener connection limits (see LimitsConfig). They
// can change on reload; the listener reads them for every new connection.
type connLimits struct {
	max       int            // all connections; <= 0 = unlimited
	perIP     int            // per client: an IPv4 address or an IPv6 /v6Bits; <= 0 = unlimited
	v6Bits    int            // IPv6 client prefix length; 0 = 64
	perV6Net  int            // per wider IPv6 network (/v6NetBits); <= 0 = unlimited
	v6NetBits int            // 0 = 48
	writeIdle time.Duration  // per-write progress deadline; 0 = off
	exempt    []netip.Prefix // trusted proxies: no per-client limit
	overrides []connOverride // most specific first
}

// connOverride is one connection_limit_overrides entry; max -1 = no limit.
type connOverride struct {
	net netip.Prefix
	max int
}

// connCheck is one limit a new connection must fit under: the client key
// (and, for IPv6, the wider network key) with its maximum.
type connCheck struct {
	key netip.Prefix
	max int
}

func connLimitsFrom(c LimitsConfig, trusted []string) connLimits {
	l := connLimits{
		max: c.MaxConnections, perIP: c.MaxConnectionsPerIP,
		v6Bits: c.ConnIPv6Prefix, perV6Net: c.MaxConnectionsPerIPv6Net, v6NetBits: c.ConnIPv6NetPrefix,
		exempt: parseCIDRs(trusted),
	}
	for _, o := range c.ConnectionLimitOverrides {
		if ps := parseCIDRs([]string{o.CIDR}); len(ps) == 1 {
			l.overrides = append(l.overrides, connOverride{net: ps[0], max: o.Max})
		}
	}
	// Most specific first: an office /32 inside a provider /16 wins.
	slices.SortStableFunc(l.overrides, func(a, b connOverride) int { return cmp.Compare(b.net.Bits(), a.net.Bits()) })
	// With write_timeout_sec set, http.Server manages the write deadline
	// itself (one limit per response); a per-write deadline would extend it.
	if c.WriteIdleTimeoutSec > 0 && c.WriteTimeoutSec <= 0 {
		l.writeIdle = time.Duration(c.WriteIdleTimeoutSec) * time.Second
	}
	return l
}

// checksFor returns the per-client limits that apply to ip (none for an
// exempt address). The global limit is checked separately.
func (l *connLimits) checksFor(ip netip.Addr) []connCheck {
	if !ip.IsValid() || ipInAny(ip, l.exempt) {
		return nil
	}
	perIP, perNet := l.perIP, l.perV6Net
	for _, o := range l.overrides {
		if o.net.Contains(ip) {
			if o.max < 0 {
				return nil
			}
			perIP = o.max
			if perNet > 0 {
				perNet = max(perNet, o.max)
			}
			break
		}
	}
	var out []connCheck
	if ip.Is4() {
		if perIP > 0 {
			out = append(out, connCheck{netip.PrefixFrom(ip, 32), perIP})
		}
		return out
	}
	bits, netBits := l.v6Bits, l.v6NetBits
	if bits <= 0 {
		bits = 64
	}
	if netBits <= 0 {
		netBits = 48
	}
	if perIP > 0 {
		p, _ := ip.Prefix(bits)
		out = append(out, connCheck{p, perIP})
	}
	if perNet > 0 && netBits < bits {
		p, _ := ip.Prefix(netBits)
		out = append(out, connCheck{p, perNet})
	}
	return out
}

func listenLimited(addr string, lim connLimits) (*limitedListener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return newLimitedListener(ln, lim), nil
}

func newLimitedListener(ln net.Listener, lim connLimits) *limitedListener {
	l := &limitedListener{Listener: ln, groups: map[netip.Prefix]map[*limitedConn]struct{}{}}
	l.lim.Store(&lim)
	return l
}

// connEvictMinIdle: an idle keep-alive connection is closed in favour of a
// new one from the same client only after it has been idle this long, so a
// request that is just arriving on it is unlikely to be cut off.
const connEvictMinIdle = time.Second

// limitedListener enforces connection limits at Accept.
//
// A connection over a limit is closed at once instead of blocking Accept: a
// blocked Accept left every new client waiting in the kernel backlog. Before
// refusing a client that is at its per-client limit, the listener closes
// that client's own longest-idle keep-alive connection: many people behind
// one NAT address (an office, a mobile carrier) mostly hold idle connections,
// and they should not lock each other out. A connection busy with a request,
// a WebSocket or a download is never closed for this.
type limitedListener struct {
	net.Listener
	lim      atomic.Pointer[connLimits]
	mu       sync.Mutex
	total    int
	groups   map[netip.Prefix]map[*limitedConn]struct{}
	rejected atomic.Int64
	evicted  atomic.Int64
	metrics  *Metrics // optional
}

// setLimits applies new limits to connections accepted from now on.
func (l *limitedListener) setLimits(lim connLimits) { l.lim.Store(&lim) }

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if lc := l.admit(c); lc != nil {
			return lc, nil
		}
		_ = c.Close()
	}
}

// admit registers c under every limit that applies, closing idle
// connections of the same client to make room where it can. It returns nil
// when c must be refused.
func (l *limitedListener) admit(c net.Conn) *limitedConn {
	lim := l.lim.Load()
	var ip netip.Addr
	if tcp, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		ip = tcp.AddrPort().Addr().WithZone("").Unmap()
	}
	checks := lim.checksFor(ip)
	lc := &limitedConn{Conn: c, l: l, writeIdle: lim.writeIdle}
	for attempt := 0; attempt <= len(checks); attempt++ {
		l.mu.Lock()
		if lim.max > 0 && l.total >= lim.max {
			l.mu.Unlock()
			l.refuse()
			return nil
		}
		full := -1
		for i, ck := range checks {
			if len(l.groups[ck.key]) >= ck.max {
				full = i
				break
			}
		}
		if full < 0 {
			l.total++
			for _, ck := range checks {
				g := l.groups[ck.key]
				if g == nil {
					g = map[*limitedConn]struct{}{}
					l.groups[ck.key] = g
				}
				g[lc] = struct{}{}
				lc.keys = append(lc.keys, ck.key)
			}
			l.mu.Unlock()
			return lc
		}
		victim := l.oldestIdleLocked(checks[full].key)
		l.mu.Unlock()
		if victim == nil {
			l.refuse()
			return nil
		}
		l.evicted.Add(1)
		if l.metrics != nil {
			l.metrics.connEvicted.Add(1)
		}
		_ = victim.Close() // releases its slots before the next attempt
	}
	l.refuse()
	return nil
}

func (l *limitedListener) refuse() {
	l.rejected.Add(1)
	if l.metrics != nil {
		l.metrics.connRejected.Add(1)
	}
}

// oldestIdleLocked picks the connection in group key that has been idle
// (between requests) the longest, at least connEvictMinIdle; nil if none.
func (l *limitedListener) oldestIdleLocked(key netip.Prefix) *limitedConn {
	cutoff := time.Now().Add(-connEvictMinIdle).UnixNano()
	var best *limitedConn
	var bestAt int64
	for c := range l.groups[key] {
		at := c.idleSince.Load()
		if at == 0 || at > cutoff {
			continue
		}
		if best == nil || at < bestAt {
			best, bestAt = c, at
		}
	}
	return best
}

func (l *limitedListener) release(c *limitedConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	for _, k := range c.keys {
		if g := l.groups[k]; g != nil {
			delete(g, c)
			if len(g) == 0 {
				delete(l.groups, k)
			}
		}
	}
}

type limitedConn struct {
	net.Conn
	l         *limitedListener
	keys      []netip.Prefix // limit groups this connection counts in
	once      sync.Once
	writeIdle time.Duration
	// idleSince is when http.Server last reported the connection idle
	// (UnixNano); 0 while a request is in progress, before the first one,
	// or after a hijack (WebSocket).
	idleSince atomic.Int64
}

// trackConnState records idle periods of a listener's connections for
// eviction (http.Server.ConnState). TLS connections are unwrapped.
func trackConnState(c net.Conn, state http.ConnState) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	lc, ok := c.(*limitedConn)
	if !ok {
		return
	}
	if state == http.StateIdle {
		lc.idleSince.Store(time.Now().UnixNano())
	} else {
		lc.idleSince.Store(0)
	}
}

// Write gives every write its own deadline, so a client that stops reading
// cannot hold the connection (and its slot) forever. It also covers
// connections hijacked for WebSocket. When write_timeout_sec is set this is
// off and http.Server's own, total limit applies (see connLimitsFrom).
func (c *limitedConn) Write(p []byte) (int, error) {
	if c.writeIdle > 0 {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.writeIdle))
	}
	return c.Conn.Write(p)
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.l.release(c) })
	return err
}

// Run starts all listeners and blocks until a shutdown signal.
func (s *Server) Run() error {
	cfg := s.getConfig()
	var wg sync.WaitGroup

	if err := validateTrustedProxies(&cfg.Listen); err != nil {
		return err
	}
	if cfg.Admin.Enabled && cfg.Admin.Listen != "" && isAllInterfacesListen(cfg.Admin.Listen) {
		return fmt.Errorf("admin.listen %q binds all interfaces — use 127.0.0.1:… or a specific IP (not 0.0.0.0/::)", cfg.Admin.Listen)
	}
	if cfg.Admin.Enabled && cfg.Admin.Listen != "" && len(cfg.Admin.Token) < 16 {
		return fmt.Errorf("admin.token is too short (need ≥16 characters); recreate via init or set a longer secret")
	}

	// Prepare for a bare system: CA roots and a resolver of our own if the OS
	// provides neither. This must happen before the first outgoing
	// connections, that is, before ACME and upstream health checks.
	extraRootsPath.Store(filepath.Join(cfg.DataDir, "certs", "roots.pem"))
	if pool, from, err := rootPool(); err == nil {
		s.log.Debugf("trusted roots: %s", describeRoots(pool, from))
	} else if cfg.ACME.Enabled {
		s.log.Warnf("outbound HTTPS will not work: %v", err)
	}
	installFallbackResolver(cfg.Listen.DNSServers, s.log)

	if cfg.Listen.HTTPS != "" {
		ln, err := listenLimited(cfg.Listen.HTTPS, connLimitsFrom(cfg.Limits, cfg.Listen.TrustedProxies))
		if err != nil {
			return fmt.Errorf("HTTPS listener %s: %w", cfg.Listen.HTTPS, err)
		}
		ln.metrics, s.httpsLn = s.metrics, ln
		s.httpsSrv = s.newHTTPServer(cfg.Listen.HTTPS, s.certs.acmeChallengeHandler(s))
		s.httpsSrv.TLSConfig = s.tlsConfig()
		tlsLn := tls.NewListener(ln, s.httpsSrv.TLSConfig)
		wg.Go(func() {
			s.log.Infof("HTTPS listening on %s", cfg.Listen.HTTPS)
			if err := s.httpsSrv.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
				s.log.Errorf("HTTPS: %v", err)
			}
		})
	}

	if cfg.Listen.HTTP != "" {
		ln, err := listenLimited(cfg.Listen.HTTP, connLimitsFrom(cfg.Limits, cfg.Listen.TrustedProxies))
		if err != nil {
			return fmt.Errorf("HTTP listener %s: %w", cfg.Listen.HTTP, err)
		}
		ln.metrics, s.httpLn = s.metrics, ln
		s.httpSrv = s.newHTTPServer(cfg.Listen.HTTP, s.httpEntryHandler())
		wg.Go(func() {
			s.log.Infof("HTTP listening on %s", cfg.Listen.HTTP)
			if err := s.httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
				s.log.Errorf("HTTP: %v", err)
			}
		})
	}

	if cfg.Admin.Enabled && cfg.Admin.Listen != "" {
		if isAllInterfacesListen(cfg.Admin.Listen) {
			return fmt.Errorf("admin.listen %q binds all interfaces — use 127.0.0.1:… or a specific IP (not 0.0.0.0/::)", cfg.Admin.Listen)
		}
		if len(cfg.Admin.Token) < 16 {
			return fmt.Errorf("admin.token is too short (need ≥16 characters); recreate via init or set a longer secret")
		}
		ln, err := net.Listen("tcp", cfg.Admin.Listen)
		if err != nil {
			return fmt.Errorf("admin listener %s: %w", cfg.Admin.Listen, err)
		}
		s.adminSrv = s.newHTTPServer(cfg.Admin.Listen, s.adminHandler())
		wg.Go(func() {
			s.log.Infof("Admin API listening on http://%s", cfg.Admin.Listen)
			if err := s.adminSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
				s.log.Errorf("Admin: %v", err)
			}
		})
	}

	if s.certs.acme != nil {
		domains := s.acmeDomains()
		if len(domains) > 0 {
			s.log.Infof("acme: serving domains: %s", strings.Join(domains, ", "))
			s.certs.startRenewal(s.ctx, domains)
		}
	}

	// Scheduler, mail and external processes run on s.ctx: it is
	// cancelled when the server stops, and they shut down with it.
	s.sched.load(cfg)
	go s.sched.run(s.ctx)
	s.mail.start(s.ctx, cfg)
	s.app.start(s.ctx)
	s.sup.start(s.ctx, cfg)

	if !oneClickStart {
		s.printBanner()
	}
	s.app.welcome()
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		s.log.Warnf("running as root: cron jobs and supervised processes run as root too; " +
			"\"webhost service -install\" sets up an unprivileged \"" + appName + "\" user")
	}
	sdNotify("READY=1\nSTATUS=serving")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		<-s.app.quit // the "Stop" button in the panel
		sig <- syscall.SIGTERM
	}()
	for {
		sg := <-sig
		if sg == syscall.SIGHUP {
			sdNotify("RELOADING=1\nSTATUS=reloading")
			if err := s.Reload(); err != nil {
				s.log.Errorf("reload: %v", err)
			}
			sdNotify("READY=1\nSTATUS=serving")
			continue
		}
		s.log.Infof("received signal %s, shutting down...", sg)
		break
	}
	sdNotify("STOPPING=1")

	timeout := time.Duration(cfg.Limits.ShutdownTimeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for _, srv := range []*http.Server{s.httpSrv, s.httpsSrv, s.adminSrv} {
		if srv != nil {
			_ = srv.Shutdown(ctx)
		}
	}
	s.cancel()
	// External processes are stopped gracefully, before the logs are closed:
	// their last lines should still reach the log.
	s.app.stop()
	s.sup.stopAll()
	wg.Wait()
	for _, c := range s.closers {
		_ = c.Close()
	}
	s.log.Infof("stopped")
	return nil
}

// sdNotify sends a state change to systemd (sd_notify(3)) when it started us
// with Type=notify. Without $NOTIFY_SOCKET it does nothing. A leading "@"
// names an abstract socket, which the net package handles itself.
func sdNotify(state string) {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" || (addr[0] != '/' && addr[0] != '@') {
		return
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.Write([]byte(state))
}

// stdoutIsTerminal: escape sequences only for an interactive terminal, not
// for journald, log files or pipes (they showed up there as "^[[1m").
func stdoutIsTerminal() bool {
	if runtime.GOOS == "windows" || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func (s *Server) printBanner() {
	cfg := s.getConfig()
	title := appName + " " + version
	if stdoutIsTerminal() {
		title = "\x1b[1m" + title + "\x1b[0m" // bold, only for a person at a terminal
	}
	fmt.Printf("\n  %s — server started\n", title)
	fmt.Printf("  data directory : %s\n", cfg.DataDir)
	fmt.Printf("  config         : %s\n", s.cfgPath)
	if cfg.Listen.HTTP != "" {
		fmt.Printf("  HTTP           : %s\n", cfg.Listen.HTTP)
	}
	if cfg.Listen.HTTPS != "" {
		fmt.Printf("  HTTPS          : %s\n", cfg.Listen.HTTPS)
	}
	if cfg.Admin.Enabled {
		fmt.Printf("  Admin API      : http://%s (Bearer token in config)\n", cfg.Admin.Listen)
		fmt.Printf("  metrics        : http://%s/metrics\n", cfg.Admin.Listen)
	}
	fmt.Printf("  local CA       : %s/certs/ca.crt\n", cfg.DataDir)
	fmt.Printf("  sites (%d):\n", len(cfg.Sites))
	for _, sc := range cfg.Sites {
		mark := " "
		if sc.Disabled {
			mark = "×"
		}
		fmt.Printf("   %s %-16s %-8s %s\n", mark, sc.Name, sc.Type, strings.Join(sc.Domains, ", "))
	}
	fmt.Println()
}

// Reload rereads the config and atomically replaces the working state.
func (s *Server) Reload() error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	cfg, err := loadConfig(s.cfgPath)
	if err != nil {
		return err
	}
	if err := validateTrustedProxies(&cfg.Listen); err != nil {
		return err
	}
	newState, err := s.buildRuntime(cfg, s.ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	old := s.state
	s.state = newState
	s.cfg = cfg
	s.access.format.Store(cfg.Log.Format)
	s.log.SetLevel(cfg.Log.Level)
	s.mu.Unlock()
	s.certs.replaceManual(newState.manual)
	// Connection limits apply to new connections from now on; addresses
	// and max_connections_* need no restart (the listen addresses do).
	lim := connLimitsFrom(cfg.Limits, cfg.Listen.TrustedProxies)
	for _, ln := range []*limitedListener{s.httpLn, s.httpsLn} {
		if ln != nil {
			ln.setLimits(lim)
		}
	}
	if old != nil && old.cancel != nil {
		old.cancel()
	}
	s.reloads.Add(1)
	s.log.Infof("configuration reloaded: %d site(s)", len(cfg.Sites))
	if cfg.ACME.Enabled && s.certs.acme == nil {
		if ac, err := newACMEClient(s.certs, cfg.ACME, s.log); err != nil {
			s.log.Errorf("acme: initialization failed: %v", err)
		} else {
			s.certs.acme = ac
		}
	}
	if s.certs.acme != nil {
		s.certs.startRenewal(s.ctx, s.acmeDomains())
	}
	s.sched.load(cfg)
	s.mail.reload(cfg)
	s.sup.reload(s.ctx, cfg)
	return nil
}

// ============================================================================
// ADMIN API + Deploy
// ============================================================================

func (s *Server) adminHandler() http.Handler {
	mux := http.NewServeMux()

	// Method and wildcard patterns (Go 1.22): the mux answers 405 with an
	// Allow header by itself, and handlers read {name} with r.PathValue.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			// No version here: /healthz needs no token. /api/v1/status has it.
			"status": "ok", "uptime_sec": int64(time.Since(s.startedAt).Seconds()),
		})
	})
	mux.HandleFunc("GET /metrics", s.requireToken(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		s.metrics.writeProm(w)
	}))
	mux.HandleFunc("GET /api/v1/status", s.requireToken(s.handleStatus))
	mux.HandleFunc("GET /api/v1/sites", s.requireToken(s.handleSites))
	mux.HandleFunc("POST /api/v1/reload", s.requireToken(func(w http.ResponseWriter, r *http.Request) {
		if err := s.Reload(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
	}))
	mux.HandleFunc("GET /api/v1/certs", s.requireToken(s.handleCerts))
	// One route per site action, each with its method: reads are GET,
	// anything that changes state is POST only. The catch-all route that
	// used to take any method let "GET .../disable" switch a site off.
	siteRoutes := []struct{ method, action string }{
		{http.MethodGet, ""},
		{http.MethodGet, "releases"},
		{http.MethodPost, "deploy"},
		{http.MethodPost, "rollback"},
		{http.MethodPost, "enable"},
		{http.MethodPost, "disable"},
		{http.MethodPost, "maintenance/on"},
		{http.MethodPost, "maintenance/off"},
	}
	for _, rt := range siteRoutes {
		pattern := rt.method + " /api/v1/sites/{name}"
		if rt.action != "" {
			pattern += "/" + rt.action
		}
		mux.HandleFunc(pattern, s.requireToken(func(w http.ResponseWriter, r *http.Request) {
			s.handleSiteAction(w, r, rt.action)
		}))
	}
	mux.HandleFunc("GET /api/v1/backups", s.requireToken(s.handleBackups))
	mux.HandleFunc("POST /api/v1/backups", s.requireToken(s.handleBackups))
	mux.HandleFunc("GET /api/v1/backups/{name}", s.requireToken(s.handleBackupAction))
	mux.HandleFunc("POST /api/v1/backups/{name}/restore", s.requireToken(s.handleBackupAction))
	mux.HandleFunc("GET /api/v1/cron", s.requireToken(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.sched.jobsSnapshot())
	}))
	mux.HandleFunc("POST /api/v1/cron/{name}/run", s.requireToken(s.handleCronAction))
	mux.HandleFunc("GET /api/v1/mail/queue", s.requireToken(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		q := s.mail.queueSnapshot(limit)
		if q == nil {
			q = []map[string]any{}
		}
		writeJSON(w, http.StatusOK, q)
	}))
	mux.HandleFunc("POST /api/v1/mail/send", s.requireToken(s.handleMailSend))
	mux.HandleFunc("GET /api/v1/processes", s.requireToken(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.sup.snapshot())
	}))
	mux.HandleFunc("POST /api/v1/processes/{name}/restart", s.requireToken(s.handleProcessAction))
	// The HTML shell of the panel holds no data and needs no token, so a plain
	// browser can open it; it asks for the token and sends it as a Bearer
	// header to /api/v1/*. Every API route and /metrics stay token-only.
	mux.HandleFunc("GET /{$}", s.handleDashboard)
	// Anything the mux cannot route (unknown path → 404, wrong method → 405
	// with Allow) still needs the token first, so the API layout stays private.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, pattern := mux.Handler(r)
		if pattern == "" {
			s.requireToken(h.ServeHTTP)(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := s.getConfig().Admin.Token
		if token == "" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin.token is not set"})
			return
		}
		provided := parseBearerToken(r.Header.Get("Authorization"))
		if provided == "" || !secureTokenEqual(provided, token) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="webhost admin"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "a valid Bearer token is required"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.getConfig()
	state := s.getState()
	type upInfo struct {
		URL      string `json:"url"`
		Healthy  bool   `json:"healthy"`
		InFlight int64  `json:"in_flight"`
	}
	type siteInfo struct {
		Name        string   `json:"name"`
		Type        string   `json:"type"`
		Domains     []string `json:"domains"`
		Root        string   `json:"root,omitempty"`
		TLS         bool     `json:"tls"`
		ACME        bool     `json:"acme"`
		Disabled    bool     `json:"disabled"`
		Maintenance bool     `json:"maintenance"`
		Upstreams   []upInfo `json:"upstreams,omitempty"`
	}
	sites := []siteInfo{}
	for _, rs := range state.sites {
		si := siteInfo{
			Name: rs.cfg.Name, Type: rs.cfg.Type, Domains: rs.cfg.Domains, Root: rs.root,
			TLS: rs.cfg.TLS.Enabled, ACME: rs.cfg.TLS.ACME, Disabled: rs.cfg.Disabled,
			Maintenance: atomic.LoadInt32(&rs.maintenance) == 1,
		}
		if rs.pool != nil {
			for _, u := range rs.pool.ups {
				si.Upstreams = append(si.Upstreams, upInfo{u.raw, u.isHealthy(), u.inflight.Load()})
			}
		}
		sites = append(sites, si)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	writeJSON(w, http.StatusOK, map[string]any{
		"version":     version,
		"go":          runtime.Version(),
		"pid":         os.Getpid(),
		"uptime_sec":  int64(time.Since(s.startedAt).Seconds()),
		"reloads":     s.reloads.Load(),
		"in_flight":   s.metrics.inFlight.Load(),
		"conns_total": s.metrics.totalConns.Load(),
		"goroutines":  runtime.NumGoroutine(),
		"mem_alloc":   ms.Alloc,
		"listen":      cfg.Listen,
		"data_dir":    cfg.DataDir,
		"config":      s.cfgPath,
		"sites":       sites,
	})
}

func (s *Server) handleSites(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.getConfig().Sites)
}

// handleMailSend queues a message for delivery (POST JSON: to, subject,
// text and/or html; from and headers are optional). Until 1.2.3 nothing could
// put a message into the queue, so the mail settings had no effect.
func (s *Server) handleMailSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "use POST"})
		return
	}
	var in struct {
		From    string            `json:"from"`
		To      []string          `json:"to"`
		Subject string            `json:"subject"`
		Text    string            `json:"text"`
		HTML    string            `json:"html"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	id, err := s.mail.Send(r.Context(), outgoingMail{
		From: in.From, To: in.To, Subject: in.Subject, Text: in.Text, HTML: in.HTML, Headers: in.Headers,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"id": id, "state": "queued"})
}

func (s *Server) handleCerts(w http.ResponseWriter, r *http.Request) {
	type certInfo struct {
		Host     string `json:"host"`
		Source   string `json:"source"`
		Subject  string `json:"subject"`
		Issuer   string `json:"issuer"`
		NotAfter string `json:"not_after"`
		DaysLeft int    `json:"days_left"`
	}
	out := []certInfo{}
	add := func(host, src string, c *tls.Certificate) {
		if c == nil || c.Leaf == nil {
			return
		}
		out = append(out, certInfo{
			Host: host, Source: src, Subject: c.Leaf.Subject.CommonName, Issuer: c.Leaf.Issuer.CommonName,
			NotAfter: c.Leaf.NotAfter.Format(time.RFC3339),
			DaysLeft: int(time.Until(c.Leaf.NotAfter).Hours() / 24),
		})
	}
	s.certs.mu.RLock()
	for h, c := range s.certs.manual {
		add(h, "manual", c)
	}
	for h, c := range s.certs.cache {
		src := "self-signed"
		if c.Leaf != nil && c.Leaf.Issuer.CommonName != appName+" local CA" {
			src = "acme"
		}
		add(h, src, c)
	}
	s.certs.mu.RUnlock()
	slices.SortFunc(out, func(a, b certInfo) int { return strings.Compare(a.Host, b.Host) })
	writeJSON(w, http.StatusOK, map[string]any{"ca": filepath.Join(s.certs.dir, "ca.crt"), "certificates": out})
}

// /api/v1/backups: GET lists backups, POST creates one now.
func (s *Server) handleBackups(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list := listBackups(s.backupDir())
		if list == nil {
			list = []map[string]any{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"dir": s.backupDir(), "backups": list})
	case http.MethodPost:
		file, err := s.makeBackup()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		withSites := s.getConfig().Backup.IncludeSites
		contents := "config, certificates and database"
		if withSites {
			contents += ", site files"
		} else {
			contents += "; site files are NOT included (set backup.include_sites to true to include them)"
		}
		s.log.Infof("backup created via Admin API: %s (%s)", file, contents)
		writeJSON(w, http.StatusOK, map[string]any{
			"name": filepath.Base(file), "file": file,
			"with_sites": withSites, "contents": contents,
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET or POST required"})
	}
}

// /api/v1/backups/{name} GET - download the archive
// /api/v1/backups/{name}/restore POST - restore (?sites=1 also restores site content)
func (s *Server) handleBackupAction(w http.ResponseWriter, r *http.Request) {
	name, action := r.PathValue("name"), ""
	if r.Method == http.MethodPost {
		action = "restore" // routed only from POST /api/v1/backups/{name}/restore
	}
	if name == "" || name != filepath.Base(name) || !strings.HasPrefix(name, "backup-") || !strings.HasSuffix(name, ".tar.gz") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid backup name: " + name})
		return
	}
	archive := filepath.Join(s.backupDir(), name)
	if !fileExists(archive) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "backup not found: " + name})
		return
	}
	switch {
	case action == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
		http.ServeFile(w, r, archive)
	case action == "restore" && r.Method == http.MethodPost:
		v := r.URL.Query().Get("sites")
		withSites := v == "1" || v == "true"
		// Restore from a hard link (or a copy): the safety backup made
		// below triggers rotation, which may delete this very archive.
		work := archive + ".restoring"
		_ = os.Remove(work)
		if err := os.Link(archive, work); err != nil {
			if err := copyFile(archive, work, 0o600); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
		}
		defer os.Remove(work)
		safety, err := s.makeBackup()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "safety backup was not created, restore cancelled: " + err.Error()})
			return
		}
		report, err := s.restoreBackup(work, withSites)
		if report == nil {
			report = map[string]any{}
		}
		report["restored_from"] = name
		report["safety_backup"] = filepath.Base(safety)
		if err != nil {
			report["error"] = err.Error()
			writeJSON(w, http.StatusInternalServerError, report)
			return
		}
		s.app.afterRestore()
		if _, ok := report["config"]; ok {
			if err := s.Reload(); err != nil {
				report["reload_error"] = err.Error()
			} else {
				report["reloaded"] = true
			}
		}
		s.log.Infof("restoring from %s (sites: %v), safety backup: %s", name, withSites, filepath.Base(safety))
		writeJSON(w, http.StatusOK, report)
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "need GET /api/v1/backups/{name} or POST /api/v1/backups/{name}/restore"})
	}
}

// /api/v1/cron/{name}/run - run the job outside its schedule.
func (s *Server) handleCronAction(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "need POST /api/v1/cron/{name}/run"})
		return
	}
	if err := s.sched.runNow(s.ctx, name); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job": name, "started": true})
}

// /api/v1/processes/{name}/restart - restart the external process.
func (s *Server) handleProcessAction(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "need POST /api/v1/processes/{name}/restart"})
		return
	}
	if err := s.sup.restart(s.ctx, name); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"process": name, "restarted": true})
}

// /api/v1/sites/{name}/{action}
// handleSiteAction runs one site action; adminHandler routes each action
// with its own method, so the method is already checked here.
func (s *Server) handleSiteAction(w http.ResponseWriter, r *http.Request, action string) {
	name := r.PathValue("name")
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "site name not specified"})
		return
	}

	var target *SiteConfig
	for _, sc := range s.getConfig().Sites {
		if sc.Name == name {
			target = sc
			break
		}
	}
	if target == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "site not found: " + name})
		return
	}
	var rsite *runtimeSite
	for _, rs := range s.getState().sites {
		if rs.cfg.Name == name {
			rsite = rs
			break
		}
	}

	switch action {
	case "":
		writeJSON(w, http.StatusOK, target)
	case "deploy":
		s.handleDeploy(w, r, target)
	case "rollback":
		s.handleRollback(w, r, target)
	case "releases":
		rels, err := listReleases(target.Root)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"current":  currentRelease(target.Root),
			"releases": rels,
		})
	case "maintenance/on", "maintenance/off":
		if rsite == nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "site is not active"})
			return
		}
		on := strings.HasSuffix(action, "on")
		if on {
			atomic.StoreInt32(&rsite.maintenance, 1)
		} else {
			atomic.StoreInt32(&rsite.maintenance, 0)
		}
		writeJSON(w, http.StatusOK, map[string]any{"site": name, "maintenance": on})
	case "enable", "disable":
		disable := action == "disable"
		// Edit only this site's flag in the file on disk (not the live
		// config, which request handlers are reading right now).
		s.editMu.Lock()
		err := setSiteDisabled(s.cfgPath, name, disable)
		s.editMu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if err := s.Reload(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"site": name, "disabled": disable})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown action: " + action})
	}
}

func releasesDir(root string) string { return filepath.Join(filepath.Dir(root), "releases") }

func listReleases(root string) ([]string, error) {
	if root == "" {
		return nil, errors.New("site has no root set")
	}
	entries, err := os.ReadDir(releasesDir(root))
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}
	out := []string{}
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sortReleases(out)
	return out, nil
}

// swapSymlink atomically switches root to release.
func swapSymlink(root, releasePath string) error {
	tmp := root + ".tmp-" + randomID()
	if err := os.Symlink(releasePath, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, root); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// currentReleaseFile is where the active release name is recorded when symbolic
// links are not available.
func currentReleaseFile(root string) string {
	return filepath.Join(filepath.Dir(root), "current.txt")
}

// swapRelease switches the site to the specified release.
//
// The main path is a symbolic link: the switch is atomic, rollback is instant.
// But on Windows creating links needs administrator rights or Developer
// Mode, and some file systems (FAT32, some network mounts) have no links
// at all. Then a fallback is used: the directory is assembled next to the
// root and swapped in by renaming, also without a moment when the site is down.
func swapRelease(root, releasePath string) error {
	if err := swapSymlink(root, releasePath); err == nil {
		_ = os.Remove(currentReleaseFile(root))
		return nil
	}
	// Fallback: copy the release next to the root, then swap it in by renaming.
	staging := root + ".new-" + randomID()
	if err := copyTree(releasePath, staging); err != nil {
		_ = os.RemoveAll(staging)
		return fmt.Errorf("preparing release copy: %w", err)
	}
	old := root + ".old-" + randomID()
	if fileExists(root) || dirExists(root) {
		if err := os.Rename(root, old); err != nil {
			_ = os.RemoveAll(staging)
			return fmt.Errorf("freeing %s: %w", root, err)
		}
	} else {
		old = ""
	}
	if err := os.Rename(staging, root); err != nil {
		if old != "" {
			_ = os.Rename(old, root) // put the old one back
		}
		_ = os.RemoveAll(staging)
		return fmt.Errorf("replacing %s: %w", root, err)
	}
	if old != "" {
		_ = os.RemoveAll(old)
	}
	// Record which release is active (there is no symlink to tell).
	return os.WriteFile(currentReleaseFile(root), []byte(filepath.Base(releasePath)+"\n"), 0o644)
}

// releasesManaged reports whether webhost manages the "releases" directory
// next to root: root is a symlink into it, or current.txt (copy mode) exists.
func releasesManaged(root string) bool {
	rels := releasesDir(root)
	if target, err := os.Readlink(root); err == nil {
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(root), target)
		}
		target = filepath.Clean(target)
		return target != rels && pathInside(rels, target)
	}
	return fileExists(currentReleaseFile(root))
}

// currentRelease returns the active release name, whether the site uses a
// symlink or a copy.
func currentRelease(root string) string {
	if target, err := os.Readlink(root); err == nil && target != "" {
		return filepath.Base(target)
	}
	if b, err := os.ReadFile(currentReleaseFile(root)); err == nil {
		return strings.TrimSpace(string(b))
	}
	return ""
}

// copyTree recursively copies the directory, keeping permissions.
// Symbolic links inside the tree are recreated as links or, if the file system
// does not support them, as copies of their content.
func copyTree(src, dst string) error {
	top, err := filepath.EvalSymlinks(src)
	if err != nil {
		return err
	}
	return copyTreeIn(top, src, dst)
}

// copyTreeIn copies src to dst; top is the resolved top of the copy, which
// every copied symlink must resolve inside.
func copyTreeIn(top, src, dst string) error {
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !srcInfo.IsDir() {
		return copyFile(src, dst, srcInfo.Mode().Perm())
	}
	if err := os.MkdirAll(dst, srcInfo.Mode().Perm()|0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		sp := filepath.Join(src, e.Name())
		dp := filepath.Join(dst, e.Name())
		switch {
		case e.Type()&os.ModeSymlink != 0:
			target, err := os.Readlink(sp)
			if err != nil {
				continue
			}
			// Only relative links within the tree; absolute ones and ".." are skipped.
			if filepath.IsAbs(target) || target == ".." || strings.HasPrefix(target, ".."+string(filepath.Separator)) {
				continue
			}
			// Resolve the whole chain on disk: a lexical check passes links
			// that go through another link ("b -> ../..", "a -> b/../..").
			real, err := filepath.EvalSymlinks(sp)
			if err != nil || (real != top && !pathInside(top, real)) {
				continue
			}
			_ = os.Symlink(target, dp)
		case e.IsDir():
			if err := copyTreeIn(top, sp, dp); err != nil {
				return err
			}
		default:
			info, err := e.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				continue // Sockets, devices, etc. are not needed in the release
			}
			if err := copyFile(sp, dp, info.Mode().Perm()); err != nil {
				return err
			}
		}
	}
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if mode == 0 {
		mode = 0o644
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func unpackTarGz(r io.Reader, dest string, maxBytes int64) (int, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("not a gzip archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := 0
	var total int64
	destAbs, err := filepath.Abs(dest)
	if err != nil {
		return 0, err
	}
	// All checks use resolved paths: symbolic links from the archive
	// must not let a file be written or read outside the release directory.
	destReal, err := filepath.EvalSymlinks(destAbs)
	if err != nil {
		return 0, err
	}
	ensureDir := func(dir string) error {
		existing := dir
		for {
			if _, err := os.Lstat(existing); err == nil {
				break
			}
			parent := filepath.Dir(existing)
			if parent == existing {
				break
			}
			existing = parent
		}
		if real, err := filepath.EvalSymlinks(existing); err != nil || !pathInside(destReal, real) {
			return fmt.Errorf("unsafe path in archive: %s", dir)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if real, err := filepath.EvalSymlinks(dir); err != nil || !pathInside(destReal, real) {
			return fmt.Errorf("unsafe path in archive: %s", dir)
		}
		return nil
	}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, err
		}
		clean := filepath.Clean(hdr.Name)
		if clean == "." || clean == "/" {
			continue
		}
		if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
			return files, fmt.Errorf("unsafe path in archive: %s", hdr.Name)
		}
		target := filepath.Join(destAbs, clean)
		rel, err := filepath.Rel(destAbs, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return files, fmt.Errorf("unsafe path in archive: %s", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := ensureDir(target); err != nil {
				return files, err
			}
		case tar.TypeReg:
			if files >= 100000 {
				return files, errors.New("archive file count limit exceeded")
			}
			if err := ensureDir(filepath.Dir(target)); err != nil {
				return files, err
			}
			if st, err := os.Lstat(target); err == nil && !st.Mode().IsRegular() {
				return files, fmt.Errorf("unsafe path in archive: %s", hdr.Name)
			}
			// No world/group-writable files from an archive.
			f, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode)&0o777&^0o022)
			if err != nil {
				return files, err
			}
			limit := maxBytes - total
			if limit <= 0 {
				f.Close()
				return files, errors.New("archive size limit exceeded")
			}
			n, err := io.Copy(f, io.LimitReader(tr, limit+1))
			f.Close()
			if err != nil {
				return files, err
			}
			if n > limit {
				return files, errors.New("archive size limit exceeded")
			}
			total += n
			files++
		case tar.TypeSymlink, tar.TypeLink:
			return files, fmt.Errorf("symlinks in archive are forbidden: %s", hdr.Name)
		default:
			// FIFOs, devices etc. are ignored
		}
	}
	return files, nil
}

// pathInside reports whether p lies within base.
func pathInside(base, p string) bool {
	rel, err := filepath.Rel(base, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
}

// sortReleases orders releases from newest to oldest. "legacy-<stamp>" is
// sorted by its time and counts as older than a release with the same stamp.
func sortReleases(names []string) {
	slices.SortStableFunc(names, func(a, b string) int {
		sa, la := strings.CutPrefix(a, "legacy-")
		sb, lb := strings.CutPrefix(b, "legacy-")
		if c := strings.Compare(sb, sa); c != 0 {
			return c // newest first
		}
		switch {
		case !la && lb:
			return -1
		case la && !lb:
			return 1
		}
		return 0
	})
}

func (s *Server) handleDeploy(w http.ResponseWriter, r *http.Request, site *SiteConfig) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "need POST with tar.gz body"})
		return
	}
	if !site.Deploy.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "deploy is disabled for site " + site.Name})
		return
	}
	if site.Root == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "site has no root set"})
		return
	}
	root, err := filepath.Abs(site.Root)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	rels := releasesDir(root)
	if err := os.MkdirAll(rels, 0o755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	// Mkdir (not MkdirAll): two deploys within one second must not write
	// into one directory, least of all into the release that is already active.
	base := time.Now().Format("20060102-150405")
	stamp := base
	releasePath := filepath.Join(rels, stamp)
	for i := 2; ; i++ {
		err := os.Mkdir(releasePath, 0o755)
		if err == nil {
			break
		}
		if !os.IsExist(err) || i > 99 {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		stamp = fmt.Sprintf("%s-%02d", base, i)
		releasePath = filepath.Join(rels, stamp)
	}

	files, err := unpackTarGz(r.Body, releasePath, 1<<30)
	if err != nil {
		_ = os.RemoveAll(releasePath)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "extract: " + err.Error()})
		return
	}
	if files == 0 {
		_ = os.RemoveAll(releasePath)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "archive is empty"})
		return
	}

	// If root is a regular directory with content of its own, turn it into the
	// first release so that nothing is lost. But if releases are already managed
	// (current.txt means a system without symbolic links), the directory must
	// not be touched: it is a deployed copy of the previous release.
	if !fileExists(currentReleaseFile(root)) {
		if st, err := os.Lstat(root); err == nil && st.Mode()&os.ModeSymlink == 0 {
			if st.IsDir() {
				legacy := filepath.Join(rels, "legacy-"+stamp)
				if err := os.Rename(root, legacy); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "moving old directory: " + err.Error()})
					return
				}
			} else {
				_ = os.Remove(root)
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(root), 0o755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := swapRelease(root, releasePath); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "switching release: " + err.Error()})
		return
	}
	pruneReleases(rels, site.Deploy.KeepReleases)
	s.log.Infof("deploy site %s: release %s (%d files)", site.Name, stamp, files)
	writeJSON(w, http.StatusOK, map[string]any{
		"site": site.Name, "release": stamp, "files": files, "path": releasePath,
	})
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request, site *SiteConfig) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	root, err := filepath.Abs(site.Root)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rels, err := listReleases(root)
	if err != nil || len(rels) < 2 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "no previous release"})
		return
	}
	want := r.URL.Query().Get("release")
	currentName := currentRelease(root)
	if want == "" {
		// The previous release is the next older one relative to the current.
		idx := -1
		for i, rel := range rels {
			if rel == currentName {
				idx = i
				break
			}
		}
		switch {
		case idx < 0:
			want = rels[0]
		case idx+1 < len(rels):
			want = rels[idx+1]
		default:
			writeJSON(w, http.StatusConflict, map[string]string{"error": "no previous release"})
			return
		}
	}
	found := slices.Contains(rels, want)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "release not found: " + want})
		return
	}
	if err := swapRelease(root, filepath.Join(releasesDir(root), want)); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.log.Infof("rollback site %s to release %s", site.Name, want)
	writeJSON(w, http.StatusOK, map[string]any{"site": site.Name, "release": want})
}

func pruneReleases(rels string, keep int) {
	if keep <= 0 {
		keep = 5
	}
	entries, err := os.ReadDir(rels)
	if err != nil {
		return
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	sortReleases(dirs)
	for i, d := range dirs {
		if i >= keep && !releaseInUse(rels, d) {
			_ = os.RemoveAll(filepath.Join(rels, d))
		}
	}
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	// Static shell only: no version, no site list, no paths, no token. The
	// data is loaded by the script below from /api/v1/status, which needs the
	// Bearer token. The token lives in sessionStorage of this tab only and is
	// sent only in the Authorization header (no cookie, no query string).
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write([]byte(dashboardHTML))
}

const dashboardHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>webhost — panel</title>
<style>body{font:14px/1.6 system-ui,sans-serif;margin:0;background:#0b1020;color:#e5e7eb}
.wrap{max-width:1000px;margin:0 auto;padding:32px 16px}h1{font-size:22px}
table{width:100%;border-collapse:collapse;margin:16px 0;background:#111827;border-radius:8px;overflow:hidden}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid #1f2937;font-size:13px}
th{background:#1f2937;color:#9ca3af;font-weight:600}
.ok{color:#34d399}.bad{color:#f87171}.muted{color:#9ca3af}code{background:#1f2937;padding:2px 6px;border-radius:4px}
input{background:#111827;color:#e5e7eb;border:1px solid #374151;border-radius:4px;padding:6px 8px;min-width:320px}
button{background:#1f2937;color:#e5e7eb;border:1px solid #374151;border-radius:4px;padding:6px 12px;cursor:pointer}</style>
</head><body><div class="wrap"><h1>webhost — control panel</h1>
<form id="login"><label>Admin token: <input id="token" type="password" autocomplete="off" spellcheck="false"></label>
<button type="submit">Open</button> <span id="msg" class="bad"></span></form>
<div id="panel" hidden><p id="info" class="muted"></p>
<table><thead><tr><th>Site</th><th>Type</th><th>Domains</th><th>Source</th><th>Status</th></tr></thead><tbody id="sites"></tbody></table>
<p class="muted" id="paths"></p><p><button id="logout" type="button">Forget token</button></p></div>
</div>
<script>
(function () {
  var KEY = 'webhost.admin.token';
  var login = document.getElementById('login'), panel = document.getElementById('panel');
  var msg = document.getElementById('msg'), input = document.getElementById('token');
  function saved() { try { return sessionStorage.getItem(KEY) || ''; } catch (e) { return ''; } }
  function save(t) { try { if (t) { sessionStorage.setItem(KEY, t); } else { sessionStorage.removeItem(KEY); } } catch (e) {} }
  function cell(row, text, tag) {
    var td = document.createElement('td'), el = document.createElement(tag || 'span');
    el.textContent = text; td.appendChild(el); row.appendChild(td); return el;
  }
  function show(st) {
    document.getElementById('info').textContent = 'version ' + st.version + ' · uptime ' + st.uptime_sec +
      ' s · in-flight requests: ' + st.in_flight + ' · goroutines: ' + st.goroutines;
    var body = document.getElementById('sites');
    body.textContent = '';
    (st.sites || []).forEach(function (s) {
      var row = document.createElement('tr');
      var name = cell(row, s.name, 'b');
      cell(row, s.type);
      cell(row, (s.domains || []).join(', '));
      var src = s.root || '';
      if (s.type === 'proxy') { src = (s.upstreams || []).map(function (u) { return u.url; }).join(', '); }
      cell(row, src, 'code');
      var status = s.disabled ? 'disabled' : (s.maintenance ? 'maintenance' : 'active');
      var el = cell(row, status);
      el.className = (s.disabled || s.maintenance) ? 'bad' : 'ok';
      if (s.upstreams && s.upstreams.length) {
        var up = s.upstreams.filter(function (u) { return u.healthy; }).length;
        var m = cell(row, ' (backends ' + up + '/' + s.upstreams.length + ')');
        m.className = 'muted';
      }
      body.appendChild(row);
    });
    document.getElementById('paths').textContent = 'config: ' + (st.config || '') + ' · data: ' + (st.data_dir || '');
    login.hidden = true; panel.hidden = false;
  }
  function load(t) {
    msg.textContent = '';
    fetch('/api/v1/status', { headers: { 'Authorization': 'Bearer ' + t }, credentials: 'omit', cache: 'no-store' })
      .then(function (resp) {
        if (resp.status === 401 || resp.status === 403) {
          save(''); login.hidden = false; panel.hidden = true;
          msg.textContent = 'Invalid token';
          return null;
        }
        if (!resp.ok) { msg.textContent = 'Error ' + resp.status; return null; }
        return resp.json();
      })
      .then(function (st) { if (st) { save(t); show(st); } })
      .catch(function () { msg.textContent = 'Request failed'; });
  }
  login.addEventListener('submit', function (e) {
    e.preventDefault();
    var t = input.value.trim();
    input.value = '';
    if (t) { load(t); }
  });
  document.getElementById('logout').addEventListener('click', function () {
    save(''); panel.hidden = true; login.hidden = false;
  });
  var t = saved();
  if (t) { load(t); }
})();
</script>
</body></html>`

// ============================================================================
// CLI
// ============================================================================

func init() {
	_ = mime.AddExtensionType(".webmanifest", "application/manifest+json")
	_ = mime.AddExtensionType(".wasm", "application/wasm")
	_ = mime.AddExtensionType(".avif", "image/avif")
	_ = mime.AddExtensionType(".webp", "image/webp")
	_ = mime.AddExtensionType(".woff2", "font/woff2")
	_ = mime.AddExtensionType(".mjs", "application/javascript")
}

// defaultDataDir picks a data directory that is writable on any system:
// as root a system-wide path, otherwise the user's config directory
// (WEBHOST_DIR overrides both).
func baseDataDir() string {
	if v := os.Getenv("WEBHOST_DIR"); v != "" {
		return v
	}
	switch runtime.GOOS {
	case "windows":
		if pd := os.Getenv("ProgramData"); pd != "" && isRootUser() {
			return filepath.Join(pd, appName)
		}
	case "darwin":
		if isRootUser() {
			return filepath.Join("/usr/local/var", appName)
		}
	default:
		if isRootUser() {
			return filepath.Join("/srv", appName)
		}
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, appName)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "."+appName)
	}
	if exe, err := os.Executable(); err == nil {
		return filepath.Join(filepath.Dir(exe), appName+"-data")
	}
	return appName + "-data"
}

// isRootUser answers "are there enough rights for system-wide paths?"
// On Windows Geteuid returns -1, so it is checked differently: by trying
// to write to ProgramData, the real sign of administrator rights.
func isRootUser() bool {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			return false
		}
		probe := filepath.Join(pd, "."+appName+"-probe")
		f, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return false
		}
		f.Close()
		_ = os.Remove(probe)
		return true
	}
	return os.Geteuid() == 0
}

func usage() {
	fmt.Printf(`%s %s — universal production website hosting
Single file, stdlib only, no go.mod and no external dependencies.

With no arguments:
  webhost                                                           set up on first run, start, open the control panel

Deploy and build:
  webhost build     [-all] [-os OS] [-arch ARCH] [-out DIR]         build binaries (downloads Go if missing)
  webhost init      [-dir DIR] [-domain DOMAIN] [-email EMAIL]      prepare data dir, config, CA, demo site
  webhost run       [-config FILE]                                  start the server
  webhost service   [-install] [-uninstall] [-user USER]            autostart: systemd, rc.d, OpenRC, launchd, schtasks
  webhost doctor    [-config FILE] [-dir DIR]                       check config, CA, sites before start

Operations:
  webhost status    [-config FILE] [-url URL] [-token TOKEN]        status of a running server
  webhost deploy    SITE PATH [-config FILE] [-url URL] [-token T]  deploy a directory or tar.gz (atomic + rollback)
  webhost rollback  SITE [-release NAME] [-config FILE]             roll back to the previous release
  webhost reload    [-config FILE]                                  reload config without restart
  webhost backup    [create | list] [-config FILE]                  backup: create / list
  webhost restore   ARCHIVE [-sites] [-config FILE]                 restore (makes a safety backup first)
  webhost cron      [list | run JOB] [-config FILE]                 scheduler jobs
  webhost mail      [queue] [-limit N] [-config FILE]               outbound mail queue
  webhost mail send -to ADDR -subject TEXT -text TEXT|-text-file F  queue a message (also -html-file, -from)
  webhost ps        [list | restart NAME] [-config FILE]            supervised processes (PHP-FPM, etc.)
  webhost hash      [PASSWORD]                                      password hash for basic-auth (asks if omitted)
  webhost ca        [-config FILE]                                  local CA path and how to trust it
  webhost roots     [-import FILE.pem] [-config FILE]              trusted roots for outbound HTTPS
  webhost version

Quick start — three options:
  chmod +x main.go && ./main.go                 run straight from source (Go required on the system)
  go build -o webhost main.go && ./webhost      normal build
  ./main.go build -all                          binaries for all platforms in ./dist
`, appName, version)
}

func main() {
	// Starting without arguments means "set up and run": the first start
	// creates a data directory, a config, a local CA and a demo site, then
	// starts the server. Later starts just run it.
	if len(os.Args) < 2 {
		if err := oneClick(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "run", "serve":
		err = cmdRun(os.Args[2:])
	case "build":
		err = cmdBuild(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "deploy":
		err = cmdDeploy(os.Args[2:])
	case "rollback":
		err = cmdRollback(os.Args[2:])
	case "reload":
		err = cmdReload(os.Args[2:])
	case "backup":
		err = cmdBackup(os.Args[2:])
	case "restore":
		err = cmdRestore(os.Args[2:])
	case "cron":
		err = cmdCron(os.Args[2:])
	case "mail":
		err = cmdMail(os.Args[2:])
	case "ps":
		err = cmdPS(os.Args[2:])
	case "hash":
		err = cmdHash(os.Args[2:])
	case "ca":
		err = cmdCA(os.Args[2:])
	case "roots":
		err = cmdRoots(os.Args[2:])
	case "service", "systemd":
		err = cmdService(os.Args[2:])
	case "doctor":
		err = cmdDoctor(os.Args[2:])
	case "version", "-v", "--version":
		printVersion()
	case "help", "-h", "--help":
		usage()
	default:
		// A flag instead of a command ("webhost -config x") means run:
		// that is the most common case.
		if strings.HasPrefix(os.Args[1], "-") {
			err = cmdRun(os.Args[1:])
			break
		}
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printVersion() {
	fmt.Printf("%s %s\n", appName, version)
	fmt.Printf("  built:       %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	extraRootsPath.Store(filepath.Join(defaultDataDir(), "certs", "roots.pem"))
	if pool, from, err := rootPool(); err == nil {
		fmt.Printf("  CA roots:    %s\n", describeRoots(pool, from))
	} else {
		fmt.Printf("  CA roots:    none\n")
	}
	if systemHasResolvConf() {
		fmt.Printf("  DNS:         system\n")
	} else {
		fmt.Printf("  DNS:         custom resolver (no /etc/resolv.conf on system)\n")
	}
	fmt.Printf("  directory:   %s\n", defaultDataDir())
}

// cmdAuto is the start without arguments: init on the first run, then run.
// It has to work right away.
func cmdAuto(extra []string) error {
	dir := defaultDataDir()
	cfg := filepath.Join(dir, "config.json")
	if !fileExists(cfg) {
		fmt.Fprintf(os.Stderr, "first run: bootstrapping in %s\n", dir)
		if err := cmdInit([]string{"-dir", dir}); err != nil {
			return err
		}
	}
	return cmdRun(append([]string{"-config", cfg}, extra...))
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", defaultDataDir(), "data directory")
	domain := fs.String("domain", "", "primary domain (enables Let's Encrypt certificates and accepts its terms of service)")
	email := fs.String("email", "", "email for Let's Encrypt")
	force := fs.Bool("force", false, "overwrite existing config.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dataDir, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(dataDir, "config.json")
	if fileExists(cfgPath) && !*force {
		return fmt.Errorf("%s already exists (overwrite with -force)", cfgPath)
	}

	stamp := time.Now().Format("20060102-150405")
	siteDir := filepath.Join(dataDir, "sites", "default")
	release := filepath.Join(siteDir, "releases", stamp)
	for _, d := range []string{dataDir, filepath.Join(dataDir, "logs"), filepath.Join(dataDir, "certs"), release} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}

	if err := os.WriteFile(filepath.Join(release, "index.html"), []byte(demoIndexHTML), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(release, "404.html"), []byte(demo404HTML), 0o644); err != nil {
		return err
	}
	current := filepath.Join(siteDir, "current")
	_ = os.Remove(current)
	if err := os.Symlink(release, current); err != nil {
		return err
	}

	cfg := defaultConfig(dataDir)
	appDefaults(cfg)
	site := cmsSite(dataDir)
	if *domain != "" {
		site.Domains = []string{*domain, "www." + *domain, "localhost"}
		site.TLS.ACME = true
		cfg.ACME.Enabled = true
		cfg.ACME.Email = *email
		cfg.ACME.AgreeTOS = true
	}
	cfg.Sites = []*SiteConfig{site}

	// Examples of the other site types are disabled and serve as templates.
	cfg.Sites = append(cfg.Sites,
		&SiteConfig{
			Name: "app-proxy", Domains: []string{"app.localhost"}, Disabled: true, Type: "proxy",
			Upstreams: []string{"http://127.0.0.1:3000"}, Balance: "roundrobin",
			HealthCheck: HealthConfig{Enabled: true, Path: "/", IntervalSec: 10, TimeoutSec: 3, FailAfter: 3, RiseAfter: 2},
			ProxyConfig: ProxyConfig{PreserveHost: true, Retries: 2, DialTimeoutSec: 10},
			TLS:         TLSConfig{Enabled: true, MinVersion: "1.2"},
		},
		&SiteConfig{
			Name: "php-site", Domains: []string{"php.localhost"}, Disabled: true, Type: "fastcgi",
			Root: filepath.Join(dataDir, "sites", "php-site", "current"),
			FastCGI: FastCGIConfig{Address: "unix:/run/php/php-fpm.sock", IndexFile: "index.php", SplitPath: ".php", TimeoutSec: 60,
				ReadOnlyExt: []string{"css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico",
					"woff", "woff2", "ttf", "otf", "txt", "xml", "json", "pdf", "mp4", "webm", "mp3", "html", "htm"}},
			TLS:    TLSConfig{Enabled: true, MinVersion: "1.2"},
			Deploy: DeployConfig{Enabled: true, KeepReleases: 5},
		},
		&SiteConfig{
			Name: "spa", Domains: []string{"spa.localhost"}, Disabled: true, Type: "spa",
			Root: filepath.Join(dataDir, "sites", "spa", "current"), Index: []string{"index.html"},
			TLS:    TLSConfig{Enabled: true, MinVersion: "1.2"},
			Deploy: DeployConfig{Enabled: true, KeepReleases: 5},
		},
	)
	// Validate through the regular loader, but save the config as written:
	// the normalized form carries a copy of "defaults" in every site, and
	// with those copies on disk later edits of "defaults" changed nothing.
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if _, err := parseConfig(raw, cfgPath); err != nil {
		return err
	}
	if err := saveConfig(cfg, cfgPath); err != nil {
		return err
	}

	lg := newLogger("info", os.Stdout)
	if _, err := newCertManager(filepath.Join(dataDir, "certs"), lg, localCANames(cfg)...); err != nil {
		return err
	}

	fmt.Printf("\n  Done. Data directory: %s\n", dataDir)
	fmt.Printf("  Config       : %s\n", cfgPath)
	fmt.Printf("  Demo site    : %s\n", current)
	fmt.Printf("  Admin token  : %s\n", cfg.Admin.Token)
	fmt.Printf("  Local CA     : %s\n\n", filepath.Join(dataDir, "certs", "ca.crt"))
	fmt.Printf("  Start: webhost run -config %s\n\n", cfgPath)
	if *domain != "" {
		// Running init -domain is taken as the operator's choice to use
		// Let's Encrypt, so agree_tos stays true and the setup keeps working;
		// but the agreement is now stated explicitly, with how to undo it.
		fmt.Printf("  NOTICE: Let's Encrypt is enabled for %s, and 'acme.agree_tos' was set to true in\n", *domain)
		fmt.Printf("          %s. By using Let's Encrypt you agree to its Subscriber Agreement:\n", cfgPath)
		fmt.Printf("          https://letsencrypt.org/repository/\n")
		fmt.Printf("          If you do not agree, set 'agree_tos': false under 'acme' in the config;\n")
		fmt.Printf("          certificates will then not be requested.\n\n")
	}
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(defaultDataDir(), "config.json"), "path to config.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !fileExists(*cfgPath) {
		return fmt.Errorf("config %s not found — run: webhost init", *cfgPath)
	}
	srv, err := newServer(*cfgPath)
	if err != nil {
		return err
	}
	return srv.Run()
}

// CLI commands that talk to the Admin API

func adminEndpoint(cfgPath, urlFlag, tokenFlag string) (string, string, error) {
	base, token := urlFlag, tokenFlag
	if base == "" || token == "" {
		if cfg, err := loadConfig(cfgPath); err == nil {
			if base == "" {
				host := cfg.Admin.Listen
				if strings.HasPrefix(host, ":") {
					host = "127.0.0.1" + host
				}
				base = "http://" + host
			}
			if token == "" {
				token = cfg.Admin.Token
			}
		} else if base == "" {
			return "", "", fmt.Errorf("failed to read %s: %w (pass -url and -token)", cfgPath, err)
		}
	}
	if token == "" {
		return "", "", errors.New("admin token not set (-token or config.json)")
	}
	return strings.TrimSuffix(base, "/"), token, nil
}

func adminRequest(method, url, token string, body io.Reader, contentType string) ([]byte, int, error) {
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	client := &http.Client{Timeout: 30 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return data, resp.StatusCode, err
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(defaultDataDir(), "config.json"), "path to config.json")
	urlFlag := fs.String("url", "", "Admin API address")
	token := fs.String("token", "", "admin token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base, tok, err := adminEndpoint(*cfgPath, *urlFlag, *token)
	if err != nil {
		return err
	}
	data, code, err := adminRequest(http.MethodGet, base+"/api/v1/status", tok, nil, "")
	if err != nil {
		return fmt.Errorf("server is not responding at %s: %w", base, err)
	}
	if code != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(data)))
	}
	fmt.Println(string(data))
	return nil
}

// adminCmd is the common part of the CLI commands that work through the Admin API.
type adminCmd struct {
	fs                   *flag.FlagSet
	cfgPath, urlF, token *string
}

func newAdminCmd(name string) *adminCmd {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	return &adminCmd{
		fs:      fs,
		cfgPath: fs.String("config", filepath.Join(defaultDataDir(), "config.json"), "path to config.json"),
		urlF:    fs.String("url", "", "Admin API address"),
		token:   fs.String("token", "", "admin token"),
	}
}

// parse accepts flags anywhere: "webhost restore ARCHIVE -sites".
func (c *adminCmd) parse(args []string) ([]string, error) {
	var pos []string
	for {
		if err := c.fs.Parse(args); err != nil {
			return nil, err
		}
		if c.fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, c.fs.Arg(0))
		args = c.fs.Args()[1:]
	}
}

// call queries the Admin API and prints the answer.
func (c *adminCmd) call(method, apiPath string) error {
	return c.callWith(method, apiPath, nil, "")
}

// callWith is call with a request body.
func (c *adminCmd) callWith(method, apiPath string, body io.Reader, contentType string) error {
	base, tok, err := adminEndpoint(*c.cfgPath, *c.urlF, *c.token)
	if err != nil {
		return err
	}
	data, code, err := adminRequest(method, base+apiPath, tok, body, contentType)
	if err != nil {
		return fmt.Errorf("server is not responding at %s: %w", base, err)
	}
	if code < 200 || code > 299 {
		return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(data)))
	}
	fmt.Println(strings.TrimSpace(string(data)))
	return nil
}

func cmdBackup(args []string) error {
	c := newAdminCmd("backup")
	pos, err := c.parse(args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 0 || (len(pos) == 1 && pos[0] == "create"):
		return c.call(http.MethodPost, "/api/v1/backups")
	case len(pos) == 1 && pos[0] == "list":
		return c.call(http.MethodGet, "/api/v1/backups")
	}
	return errors.New("usage: webhost backup [create | list]")
}

func cmdRestore(args []string) error {
	c := newAdminCmd("restore")
	sites := c.fs.Bool("sites", false, "also restore site contents")
	pos, err := c.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: webhost restore ARCHIVE [-sites]   (backup names: webhost backup list)")
	}
	p := "/api/v1/backups/" + url.PathEscape(filepath.Base(pos[0])) + "/restore"
	if *sites {
		p += "?sites=1"
	}
	return c.call(http.MethodPost, p)
}

func cmdCron(args []string) error {
	c := newAdminCmd("cron")
	pos, err := c.parse(args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 0 || (len(pos) == 1 && pos[0] == "list"):
		return c.call(http.MethodGet, "/api/v1/cron")
	case len(pos) == 2 && pos[0] == "run":
		return c.call(http.MethodPost, "/api/v1/cron/"+url.PathEscape(pos[1])+"/run")
	}
	return errors.New("usage: webhost cron [list | run JOB]")
}

func cmdMail(args []string) error {
	if len(args) > 0 && args[0] == "send" {
		return cmdMailSend(args[1:])
	}
	c := newAdminCmd("mail")
	limit := c.fs.Int("limit", 100, "how many messages to show")
	pos, err := c.parse(args)
	if err != nil {
		return err
	}
	if len(pos) > 1 || (len(pos) == 1 && pos[0] != "queue") {
		return errors.New("usage: webhost mail [queue] [-limit N] | webhost mail send -to ADDR -subject TEXT -text TEXT")
	}
	return c.call(http.MethodGet, "/api/v1/mail/queue?limit="+strconv.Itoa(*limit))
}

// cmdMailSend queues a message through the running server.
func cmdMailSend(args []string) error {
	c := newAdminCmd("mail send")
	to := c.fs.String("to", "", "recipients, comma-separated")
	subject := c.fs.String("subject", "", "subject")
	from := c.fs.String("from", "", "sender (default: mail.from)")
	text := c.fs.String("text", "", `plain-text body ("-" reads standard input)`)
	textFile := c.fs.String("text-file", "", "file with the plain-text body")
	htmlFile := c.fs.String("html-file", "", "file with the HTML body")
	pos, err := c.parse(args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || strings.TrimSpace(*to) == "" {
		return errors.New("usage: webhost mail send -to ADDR[,ADDR] -subject TEXT (-text TEXT | -text-file FILE) [-html-file FILE] [-from ADDR]")
	}
	msg := map[string]any{"subject": *subject, "from": *from}
	var rcpts []string
	for a := range strings.SplitSeq(*to, ",") {
		if a = strings.TrimSpace(a); a != "" {
			rcpts = append(rcpts, a)
		}
	}
	msg["to"] = rcpts
	body := *text
	switch {
	case *textFile != "":
		b, err := os.ReadFile(*textFile)
		if err != nil {
			return err
		}
		body = string(b)
	case body == "-":
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 16<<20))
		if err != nil {
			return err
		}
		body = string(b)
	}
	if body != "" {
		msg["text"] = body
	}
	if *htmlFile != "" {
		b, err := os.ReadFile(*htmlFile)
		if err != nil {
			return err
		}
		msg["html"] = string(b)
	}
	payload, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return c.callWith(http.MethodPost, "/api/v1/mail/send", bytes.NewReader(payload), "application/json")
}

func cmdPS(args []string) error {
	c := newAdminCmd("ps")
	pos, err := c.parse(args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 0 || (len(pos) == 1 && pos[0] == "list"):
		return c.call(http.MethodGet, "/api/v1/processes")
	case len(pos) == 2 && pos[0] == "restart":
		return c.call(http.MethodPost, "/api/v1/processes/"+url.PathEscape(pos[1])+"/restart")
	}
	return errors.New("usage: webhost ps [list | restart NAME]")
}

func cmdReload(args []string) error {
	fs := flag.NewFlagSet("reload", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(defaultDataDir(), "config.json"), "path to config.json")
	urlFlag := fs.String("url", "", "Admin API address")
	token := fs.String("token", "", "admin token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base, tok, err := adminEndpoint(*cfgPath, *urlFlag, *token)
	if err != nil {
		return err
	}
	data, code, err := adminRequest(http.MethodPost, base+"/api/v1/reload", tok, nil, "")
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(data)))
	}
	fmt.Println("configuration reloaded")
	return nil
}

// tarGzDir packs the directory into tar.gz (paths do not include the directory itself).
func tarGzDir(dir string, w io.Writer) error {
	gz := gzip.NewWriter(w)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()
	root, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if d.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if d.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	})
}

func cmdDeploy(args []string) error {
	fs := flag.NewFlagSet("deploy", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(defaultDataDir(), "config.json"), "path to config.json")
	urlFlag := fs.String("url", "", "Admin API address")
	token := fs.String("token", "", "admin token")
	rest, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(rest) < 2 {
		return errors.New("usage: webhost deploy SITE PATH")
	}
	site, src := rest[0], rest[1]
	base, tok, err := adminEndpoint(*cfgPath, *urlFlag, *token)
	if err != nil {
		return err
	}

	var body io.Reader
	if dirExists(src) {
		tmp, err := os.CreateTemp("", "webhost-deploy-*.tar.gz")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		defer tmp.Close()
		if err := tarGzDir(src, tmp); err != nil {
			return err
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if st, err := tmp.Stat(); err == nil {
			fmt.Printf("packed %s from %s\n", humanBytes(st.Size()), src)
		}
		body = tmp
	} else if fileExists(src) {
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		defer f.Close()
		body = f
	} else {
		return fmt.Errorf("directory or archive not found: %s", src)
	}

	data, code, err := adminRequest(http.MethodPost, base+"/api/v1/sites/"+url.PathEscape(site)+"/deploy", tok, body, "application/gzip")
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(data)))
	}
	fmt.Println(string(data))
	return nil
}

// parseInterleaved parses flags placed before, between or after positional args.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos, tail []string
	for i, a := range args {
		if a == "--" { // everything after "--" is positional
			args, tail = args[:i], args[i+1:]
			break
		}
	}
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return append(pos, tail...), nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func cmdRollback(args []string) error {
	fs := flag.NewFlagSet("rollback", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(defaultDataDir(), "config.json"), "path to config.json")
	urlFlag := fs.String("url", "", "Admin API address")
	token := fs.String("token", "", "admin token")
	release := fs.String("release", "", "specific release")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 {
		return errors.New("usage: webhost rollback SITE [-release NAME]")
	}
	base, tok, err := adminEndpoint(*cfgPath, *urlFlag, *token)
	if err != nil {
		return err
	}
	u := base + "/api/v1/sites/" + url.PathEscape(pos[0]) + "/rollback"
	if *release != "" {
		u += "?release=" + url.QueryEscape(*release)
	}
	data, code, err := adminRequest(http.MethodPost, u, tok, nil, "")
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(data)))
	}
	fmt.Println(string(data))
	return nil
}

// cmdHash prints a password hash for auth.users. Without an argument the
// password is read from stdin (without echo on a terminal where stty
// exists): a password on the command line stays in the shell history and is
// visible in ps.
func cmdHash(args []string) error {
	if len(args) >= 1 && args[0] != "-" {
		fmt.Fprintln(os.Stderr, "note: a password on the command line is visible in ps and the shell history; "+
			"run \"webhost hash\" without arguments to type it instead")
		fmt.Println(hashPassword(args[0]))
		return nil
	}
	pw, err := readPassword("Password: ")
	if err != nil {
		return err
	}
	if pw == "" {
		return errors.New("empty password")
	}
	fmt.Println(hashPassword(pw))
	return nil
}

// readPassword reads one line from stdin. On a Unix terminal echo is turned
// off with stty for the duration (the standard library has no terminal API).
func readPassword(prompt string) (string, error) {
	interactive := false
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		interactive = true
	}
	if interactive {
		fmt.Fprint(os.Stderr, prompt)
		if runtime.GOOS != "windows" && commandExists("stty") {
			off := exec.Command("stty", "-echo")
			off.Stdin = os.Stdin
			if off.Run() == nil {
				defer func() {
					on := exec.Command("stty", "echo")
					on.Stdin = os.Stdin
					_ = on.Run()
					fmt.Fprintln(os.Stderr)
				}()
			}
		}
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func cmdCA(args []string) error {
	fs := flag.NewFlagSet("ca", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(defaultDataDir(), "config.json"), "path to config.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dataDir := filepath.Dir(*cfgPath)
	if cfg, err := loadConfig(*cfgPath); err == nil {
		dataDir = cfg.DataDir
	}
	ca := filepath.Join(dataDir, "certs", "ca.crt")
	if !fileExists(ca) {
		return fmt.Errorf("CA not found: %s (run webhost init)", ca)
	}
	fmt.Printf(`Local CA: %s

To make the browser trust local HTTPS certificates:

  Debian/Ubuntu:
    sudo cp %s /usr/local/share/ca-certificates/webhost-local-ca.crt
    sudo update-ca-certificates

  Fedora/RHEL:
    sudo cp %s /etc/pki/ca-trust/source/anchors/webhost-local-ca.crt
    sudo update-ca-trust

  Firefox/Chrome (user profile) — import the file manually
  under Settings → Privacy and security → Certificates → Authorities.
`, ca, ca, ca)
	return nil
}

// ============================================================================
// Systemd, OpenRC, BSD rc.d, launchd, schtasks
//
// The init system is detected automatically, or set explicitly with the -type flag.
// ============================================================================

// initSystem is how the OS starts services at boot.
type initSystem string

const (
	initSystemd  initSystem = "systemd"
	initOpenRC   initSystem = "openrc"
	initRunit    initSystem = "runit"
	initBSDRC    initSystem = "rc.d"
	initLaunchd  initSystem = "launchd"
	initSchtasks initSystem = "schtasks"
	initNone     initSystem = "none"
)

// detectInitSystem determines how services are managed on this machine.
func detectInitSystem() initSystem {
	switch runtime.GOOS {
	case "windows":
		return initSchtasks
	case "darwin":
		return initLaunchd
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		return initBSDRC
	case "linux":
		if dirExists("/run/systemd/system") {
			return initSystemd
		}
		if fileExists("/sbin/openrc-run") || fileExists("/usr/bin/openrc-run") || dirExists("/etc/conf.d") {
			return initOpenRC
		}
		if dirExists("/etc/sv") || fileExists("/usr/bin/sv") {
			return initRunit
		}
		// systemd may be installed without being the current PID 1.
		if fileExists("/usr/bin/systemctl") || fileExists("/bin/systemctl") {
			return initSystemd
		}
		return initNone
	}
	return initNone
}

// serviceUnit is the generated service definition and where to put it.
type serviceUnit struct {
	kind    initSystem
	path    string // where to write the file (empty for schtasks)
	mode    os.FileMode
	content string   // file content
	enable  []string // commands that enable and start it
	disable []string // commands that stop and disable it
	hint    string   // what to tell the user
}

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.json")
	dir := fs.String("dir", "", "data directory (if no -config)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := *cfgPath
	if path == "" {
		data := *dir
		if data == "" {
			data = defaultDataDir()
		}
		path = filepath.Join(data, "config.json")
	}
	fmt.Printf("webhost doctor %s\n", version)
	fmt.Printf("  go:          %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	ok := true
	check := func(name string, cond bool, detail string) {
		mark := "OK"
		if !cond {
			mark = "FAIL"
			ok = false
		}
		fmt.Printf("  %-14s %s  %s\n", name+":", mark, detail)
	}
	if st, err := os.Stat(path); err != nil {
		check("config", false, path+" — "+err.Error())
	} else {
		check("config", true, fmt.Sprintf("%s (%d B)", path, st.Size()))
		cfg, err := loadConfig(path)
		if err != nil {
			check("parse", false, err.Error())
		} else {
			check("parse", true, fmt.Sprintf("%d site(s)", len(cfg.Sites)))
			if err := validateTrustedProxies(&cfg.Listen); err != nil {
				check("proxies", false, err.Error())
			} else {
				check("proxies", true, "trusted_proxies looks OK")
			}
			if cfg.Admin.Enabled {
				if isAllInterfacesListen(cfg.Admin.Listen) {
					check("admin.bind", false, cfg.Admin.Listen+" — all interfaces")
				} else {
					check("admin.bind", true, cfg.Admin.Listen)
				}
				check("admin.token", len(cfg.Admin.Token) >= 16, fmt.Sprintf("length %d", len(cfg.Admin.Token)))
			} else {
				check("admin", true, "disabled")
			}
			for _, s := range cfg.Sites {
				if s.Root == "" {
					continue
				}
				if dirExists(s.Root) {
					check("site:"+s.Name, true, s.Root)
				} else if s.Disabled {
					fmt.Printf("  %-14s WARN %s missing (site disabled)\n", "site:"+s.Name+":", s.Root)
				} else {
					check("site:"+s.Name, false, s.Root+" missing (run will serve a stub)")
				}
			}
			if cfg.Listen.HTTP != "" {
				check("listen.http", true, cfg.Listen.HTTP)
			}
			if cfg.Listen.HTTPS != "" {
				check("listen.https", true, cfg.Listen.HTTPS)
			}
			ca := filepath.Join(cfg.DataDir, "certs", "ca.crt")
			check("local CA", fileExists(ca), ca)
			extraRootsPath.Store(filepath.Join(cfg.DataDir, "certs", "roots.pem"))
		}
	}
	if pool, from, err := rootPool(); err == nil {
		check("CA roots", true, describeRoots(pool, from))
	} else {
		check("CA roots", false, err.Error())
	}
	check("resolv.conf", systemHasResolvConf(), "/etc/resolv.conf")
	if !ok {
		return fmt.Errorf("doctor: problems found — fix the config before starting")
	}
	fmt.Println("  summary:     looks ready for run")
	return nil
}

func cmdService(args []string) error {
	fs := flag.NewFlagSet("service", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(defaultDataDir(), "config.json"), "path to config.json")
	install := fs.Bool("install", false, "write service file and enable autostart")
	uninstall := fs.Bool("uninstall", false, "disable autostart and remove service file")
	user := fs.String("user", "", "user the service runs as (default: current user; under root on Linux: a dedicated \""+appName+"\" system user, created on -install)")
	kindFlag := fs.String("type", "", "init system: systemd|openrc|runit|rc.d|launchd|schtasks")
	if err := fs.Parse(args); err != nil {
		return err
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	absCfg, err := filepath.Abs(*cfgPath)
	if err != nil {
		return err
	}
	dataDir := filepath.Dir(absCfg)

	kind := initSystem(*kindFlag)
	if kind == "" {
		kind = detectInitSystem()
	}

	runAs := *user
	dedicated := false
	if runAs == "" {
		if isRootUser() {
			// A service started by root used to run as root as well. On
			// Linux it now gets an unprivileged system user of its own; the
			// unit grants CAP_NET_BIND_SERVICE for ports 80 and 443.
			runAs = "root"
			if runtime.GOOS == "linux" && (kind == initSystemd || kind == initOpenRC) {
				runAs, dedicated = appName, true
			}
		} else if u := os.Getenv("USER"); u != "" {
			runAs = u
		} else if u := os.Getenv("USERNAME"); u != "" {
			runAs = u
		} else {
			runAs = "root"
		}
	}

	if kind == initNone {
		return fmt.Errorf("could not detect init system on %s; "+
			"specify it explicitly: -type systemd|openrc|runit|rc.d|launchd|schtasks", runtime.GOOS)
	}

	unit, err := buildServiceUnit(kind, exe, absCfg, dataDir, runAs, serviceWritablePaths(absCfg, dataDir))
	if err != nil {
		return err
	}

	switch {
	case *uninstall:
		return uninstallService(unit)
	case *install:
		if err := checkServiceConfig(absCfg, exe); err != nil {
			return err
		}
		if dedicated {
			if err := ensureServiceUser(runAs, dataDir); err != nil {
				return err
			}
			// Only the data directory is handed over. Paths outside it (the
			// parent of a site root such as /var/www, a log directory such as
			// /var/log) may hold system files: chowning them recursively gave
			// the service user root-owned files like /var/lib/dpkg/info/*.
			own, outside := splitServicePaths(serviceWritablePaths(absCfg, dataDir), dataDir)
			if err := chownRootOwned(own, runAs); err != nil {
				return err
			}
			for _, p := range outside {
				fmt.Fprintf(os.Stderr, "note: %s is outside the data directory and was not chowned; "+
					"give %s write access to the parts it needs (releases/, the site root) yourself\n", p, runAs)
			}
		}
		if runAs == "root" {
			fmt.Fprintln(os.Stderr, "warning: the service will run as root; pass -user NAME to run it unprivileged")
		}
		return installService(unit)
	default:
		fmt.Fprintf(os.Stderr, "init system: %s\n", unit.kind)
		if unit.path != "" {
			fmt.Fprintf(os.Stderr, "service file:         %s\n\n", unit.path)
			fmt.Print(unit.content)
		} else {
			fmt.Fprintf(os.Stderr, "\ninstall command:\n  %s\n", strings.Join(unit.enable, " "))
		}
		fmt.Fprintf(os.Stderr, "\n# install:  %s service -install -config %s\n", exe, absCfg)
		fmt.Fprintf(os.Stderr, "# remove:   %s service -uninstall -config %s\n", exe, absCfg)
		return nil
	}
}

// checkServiceConfig refuses to install a service whose config is missing or
// broken: such a service only fails at every boot. Under sudo the default
// path is the system one (/srv/webhost/...), not the invoking user's config.
func checkServiceConfig(cfgPath, exe string) error {
	if _, err := os.Stat(cfgPath); err != nil {
		return fmt.Errorf("config %s not found: create it with \"%s init -dir %s\" or pass -config FILE",
			cfgPath, exe, filepath.Dir(cfgPath))
	}
	if _, err := loadConfig(cfgPath); err != nil {
		return fmt.Errorf("config %s: %w", cfgPath, err)
	}
	return nil
}

// serviceProtectHome picks ProtectHome= for the unit: "true" hides /home,
// /root and /run/user entirely; "read-only" is used when the binary or one of
// the writable paths lives there (ReadWritePaths= then re-allows writes).
func serviceProtectHome(exe string, rw []string) string {
	for _, p := range append([]string{exe}, rw...) {
		for _, h := range []string{"/home", "/root", "/run/user"} {
			if p == h || strings.HasPrefix(p, h+"/") {
				return "read-only"
			}
		}
	}
	return "true"
}

// splitServicePaths separates the paths inside the data directory (handed to
// the service user on -install) from those outside it (left to the admin).
func splitServicePaths(paths []string, dataDir string) (own, outside []string) {
	for _, p := range paths {
		if p == dataDir || strings.HasPrefix(p, dataDir+string(filepath.Separator)) {
			own = append(own, p)
		} else {
			outside = append(outside, p)
		}
	}
	return own, outside
}

// serviceWritablePaths lists what the service must be able to write: the
// data directory plus, from the config when it loads, the log and backup
// directories and the parent of every site root (deploys put releases there).
func serviceWritablePaths(cfgPath, dataDir string) []string {
	paths := []string{dataDir}
	if cfg, err := loadConfig(cfgPath); err == nil {
		add := func(p string) {
			if p == "" {
				return
			}
			if !filepath.IsAbs(p) {
				p = filepath.Join(dataDir, p)
			}
			paths = append(paths, filepath.Clean(p))
		}
		add(cfg.DataDir)
		add(cfg.Log.Dir)
		add(cfg.Backup.Dir)
		for _, sc := range cfg.Sites {
			if sc != nil && sc.Root != "" {
				add(filepath.Dir(sc.Root))
			}
		}
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	// Drop paths inside another listed path.
	out := paths[:0]
	for _, p := range paths {
		if len(out) > 0 && strings.HasPrefix(p, out[len(out)-1]+string(filepath.Separator)) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func buildServiceUnit(kind initSystem, exe, cfg, dataDir, user string, rw []string) (*serviceUnit, error) {
	if len(rw) == 0 {
		rw = []string{dataDir}
	}
	switch kind {
	case initSystemd:
		// "-" before a path: a missing directory is not an error.
		rwLine := "-" + strings.Join(rw, " -")
		return &serviceUnit{
			kind: kind,
			path: "/etc/systemd/system/" + appName + ".service",
			mode: 0o644,
			content: fmt.Sprintf(`[Unit]
Description=%[1]s — universal site hosting server
After=network-online.target
Wants=network-online.target

[Service]
# webhost reports readiness (READY=1) and reloads over $NOTIFY_SOCKET.
Type=notify
User=%[2]s
ExecStart=%[3]s run -config %[4]s
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=2
LimitNOFILE=1048576
WorkingDirectory=%[5]s

# Ports 80/443 without root.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

# Sandbox. ProtectSystem=full keeps /usr, /boot and /etc read-only; "strict"
# would also break PHP-FPM and cron commands that write under /var or /run.
ProtectSystem=full
ProtectHome=%[7]s
ReadWritePaths=%[6]s
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
RestrictSUIDSGID=true
RestrictNamespaces=true
RestrictRealtime=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
`, appName, user, exe, cfg, dataDir, rwLine, serviceProtectHome(exe, rw)),
			enable:  []string{"systemctl", "daemon-reload"},
			disable: []string{"systemctl", "disable", "--now", appName},
			hint:    "systemctl status " + appName,
		}, nil

	case initOpenRC:
		return &serviceUnit{
			kind: kind,
			path: "/etc/init.d/" + appName,
			mode: 0o755,
			content: fmt.Sprintf(`#!/sbin/openrc-run

name="%[1]s"
description="Universal site hosting server"
command="%[2]s"
command_args="run -config %[3]s"
command_user="%[4]s"
# Ports 80/443 without root (OpenRC 0.45+).
capabilities="^cap_net_bind_service"
command_background="yes"
pidfile="/run/%[1]s.pid"
directory="%[5]s"
output_log="/var/log/%[1]s.log"
error_log="/var/log/%[1]s.err"

depend() {
    need net
    after firewall
}

reload() {
    ebegin "Reloading $name"
    start-stop-daemon --signal HUP --pidfile "$pidfile"
    eend $?
}
`, appName, exe, cfg, user, dataDir),
			enable:  []string{"rc-update", "add", appName, "default"},
			disable: []string{"rc-update", "del", appName, "default"},
			hint:    "rc-service " + appName + " start",
		}, nil

	case initRunit:
		return &serviceUnit{
			kind: kind,
			path: "/etc/sv/" + appName + "/run",
			mode: 0o755,
			content: fmt.Sprintf(`#!/bin/sh
exec 2>&1
cd %[4]s
exec chpst -u %[3]s %[1]s run -config %[2]s
`, exe, cfg, user, dataDir),
			enable:  []string{"ln", "-sf", "/etc/sv/" + appName, "/var/service/" + appName},
			disable: []string{"rm", "-f", "/var/service/" + appName},
			hint:    "sv status " + appName,
		}, nil

	case initBSDRC:
		return &serviceUnit{
			kind: kind,
			path: "/usr/local/etc/rc.d/" + appName,
			mode: 0o755,
			content: fmt.Sprintf(`#!/bin/sh
#
# PROVIDE: %[1]s
# REQUIRE: NETWORKING DAEMON
# KEYWORD: shutdown
#
# Enable autostart: sysrc %[1]s_enable=YES

. /etc/rc.subr

name="%[1]s"
rcvar="%[1]s_enable"

load_rc_config $name
: ${%[1]s_enable:="NO"}
: ${%[1]s_config:="%[3]s"}
: ${%[1]s_user:="%[4]s"}

pidfile="/var/run/${name}.pid"
procname="%[2]s"
command="/usr/sbin/daemon"
command_args="-P ${pidfile} -r -f -u ${%[1]s_user} %[2]s run -config ${%[1]s_config}"

extra_commands="reload"
reload_cmd="%[1]s_reload"

%[1]s_reload() {
    [ -f "$pidfile" ] && kill -HUP "$(cat $pidfile)"
}

run_rc_command "$1"
`, appName, exe, cfg, user),
			enable:  []string{"sysrc", appName + "_enable=YES"},
			disable: []string{"sysrc", appName + "_enable=NO"},
			hint:    "service " + appName + " start",
		}, nil

	case initLaunchd:
		plistDir := "/Library/LaunchDaemons"
		if !isRootUser() {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, err
			}
			plistDir = filepath.Join(home, "Library", "LaunchAgents")
		}
		label := "local." + appName
		plistPath := filepath.Join(plistDir, label+".plist")
		return &serviceUnit{
			kind: kind,
			path: plistPath,
			mode: 0o644,
			content: fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>            <string>%[1]s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%[2]s</string>
    <string>run</string>
    <string>-config</string>
    <string>%[3]s</string>
  </array>
  <key>WorkingDirectory</key> <string>%[4]s</string>
  <key>RunAtLoad</key>        <true/>
  <key>KeepAlive</key>        <true/>
  <key>StandardOutPath</key>  <string>%[4]s/logs/launchd.out.log</string>
  <key>StandardErrorPath</key><string>%[4]s/logs/launchd.err.log</string>
</dict>
</plist>
`, label, exe, cfg, dataDir),
			enable:  []string{"launchctl", "load", "-w", plistPath},
			disable: []string{"launchctl", "unload", "-w", plistPath},
			hint:    "launchctl list | grep " + label,
		}, nil

	case initSchtasks:
		// A real Windows service must answer the Service Control Manager
		// (StartServiceCtrlDispatcher), and those calls exist only in
		// Windows-specific syscall code, which needs a second file with a
		// "go:build windows" constraint and cannot live in this single file.
		// So autostart is the Task Scheduler's job here: it starts at
		// boot, survives user logoff and runs as SYSTEM.
		return &serviceUnit{
			kind: kind,
			enable: []string{
				"schtasks", "/create", "/f",
				"/tn", appName,
				"/sc", "onstart",
				"/ru", "SYSTEM",
				"/rl", "HIGHEST",
				"/tr", fmt.Sprintf(`"%s" run -config "%s"`, exe, cfg),
			},
			disable: []string{"schtasks", "/delete", "/f", "/tn", appName},
			hint:    "schtasks /query /tn " + appName,
		}, nil
	}
	return nil, fmt.Errorf("unknown init system: %s", kind)
}

func installService(u *serviceUnit) error {
	if u.path != "" {
		if err := os.MkdirAll(filepath.Dir(u.path), 0o755); err != nil {
			return fmt.Errorf("creating %s: %w", filepath.Dir(u.path), err)
		}
		if err := os.WriteFile(u.path, []byte(u.content), u.mode); err != nil {
			return fmt.Errorf("writing %s: %w (administrator privileges required)", u.path, err)
		}
		fmt.Printf("service file written: %s\n", u.path)
	}
	if len(u.enable) > 0 {
		if err := runServiceCmd(u.enable); err != nil {
			return err
		}
	}
	// systemd enables autostart after daemon-reload.
	if u.kind == initSystemd {
		if err := runServiceCmd([]string{"systemctl", "enable", "--now", appName}); err != nil {
			return err
		}
	}
	fmt.Printf("\nautostart enabled (%s)\ncheck: %s\n", u.kind, u.hint)
	return nil
}

func uninstallService(u *serviceUnit) error {
	if len(u.disable) > 0 {
		if err := runServiceCmd(u.disable); err != nil {
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
		}
	}
	if u.path != "" {
		if err := os.Remove(u.path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("removing %s: %w", u.path, err)
		}
		fmt.Printf("service file removed: %s\n", u.path)
	}
	if u.kind == initSystemd {
		_ = runServiceCmd([]string{"systemctl", "daemon-reload"})
	}
	fmt.Printf("autostart disabled (%s)\n", u.kind)
	return nil
}

func runServiceCmd(argv []string) error {
	bin, err := exec.LookPath(argv[0])
	if err != nil {
		return fmt.Errorf("command %s not found: run manually: %s", argv[0], strings.Join(argv, " "))
	}
	cmd := exec.Command(bin, argv[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
	}
	return nil
}

// ensureServiceUser creates the system user the service runs as, if it does
// not exist yet: no login shell, no home of its own (the data directory).
func ensureServiceUser(name, home string) error {
	if _, err := user.Lookup(name); err == nil {
		return nil
	}
	var argv []string
	switch {
	case commandExists("useradd"):
		argv = []string{"useradd", "--system", "--user-group", "--no-create-home",
			"--home-dir", home, "--shell", "/usr/sbin/nologin", name}
	case commandExists("adduser"): // Alpine / BusyBox
		argv = []string{"adduser", "-S", "-D", "-H", "-h", home, "-s", "/sbin/nologin", name}
	default:
		return fmt.Errorf("cannot create user %q: neither useradd nor adduser found; create it or pass -user", name)
	}
	if err := runServiceCmd(argv); err != nil {
		return err
	}
	fmt.Printf("system user created: %s\n", name)
	return nil
}

// fileOwnerUID reads the owner from a Unix stat result. It goes through
// reflect because syscall.Stat_t does not exist on Windows, and this single
// file must build for every target.
func fileOwnerUID(fi fs.FileInfo) (uint64, bool) {
	v := reflect.ValueOf(fi.Sys())
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return 0, false
	}
	f := v.FieldByName("Uid")
	if !f.IsValid() || !f.CanUint() {
		return 0, false
	}
	return f.Uint(), true
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// chownRootOwned hands the service's writable directories to the service
// user. Only entries owned by root change owner: files that already belong to
// someone else (for example www-data content) are left alone. Symlinks are
// not followed.
func chownRootOwned(paths []string, name string) error {
	u, err := user.Lookup(name)
	if err != nil {
		return err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return fmt.Errorf("user %s: unexpected uid/gid %q/%q", name, u.Uid, u.Gid)
	}
	changed := 0
	for _, root := range paths {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			fi, err := os.Lstat(p)
			if err != nil {
				return nil
			}
			owner, ok := fileOwnerUID(fi)
			if !ok || owner != 0 {
				// Never descend into a directory someone else owns: its owner
				// could swap a subdirectory for a symlink (to /etc) between
				// listing and Lchown, and the walk would follow it.
				if d != nil && d.IsDir() && p != root {
					return filepath.SkipDir
				}
				return nil
			}
			if err := os.Lchown(p, uid, gid); err != nil {
				return err
			}
			changed++
			return nil
		})
		if err != nil {
			return fmt.Errorf("chown %s: %w", root, err)
		}
	}
	fmt.Printf("ownership of %d root-owned entries in %s given to %s\n", changed, strings.Join(paths, ", "), name)
	return nil
}

const demoIndexHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Site is live — webhost</title>
<style>
  :root{color-scheme:dark}
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
       font:16px/1.65 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
       background:radial-gradient(1200px 600px at 50% -10%,#1e3a8a33,transparent),#0b1020;color:#e5e7eb}
  .card{max-width:760px;padding:40px;background:#111827cc;border:1px solid #1f2937;border-radius:16px;
        box-shadow:0 20px 60px #0008;backdrop-filter:blur(6px)}
  h1{margin:0 0 8px;font-size:28px}
  .badge{display:inline-block;padding:4px 10px;border-radius:999px;background:#065f46;color:#6ee7b7;font-size:12px;letter-spacing:.04em}
  p{color:#cbd5e1}
  code{background:#1f2937;padding:2px 7px;border-radius:6px;font-size:13px}
  ul{padding-left:18px;color:#cbd5e1}
  li{margin:6px 0}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:24px}
  .tile{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:14px}
  .tile b{display:block;color:#93c5fd;font-size:13px;margin-bottom:4px}
  .tile span{font-size:13px;color:#94a3b8}
</style>
</head>
<body>
  <div class="card">
    <span class="badge">SERVER RUNNING</span>
    <h1>Hosting is ready</h1>
    <p>This page is served by <b>webhost</b> from the release directory. Replace it with your site:</p>
    <ul>
      <li>deploy a directory: <code>webhost deploy default ./dist</code></li>
      <li>roll back a release: <code>webhost rollback default</code></li>
      <li>reload config: <code>webhost reload</code></li>
      <li>status: <code>webhost status</code></li>
    </ul>
    <div class="grid">
      <div class="tile"><b>TLS</b><span>Local CA + Let's Encrypt (ACME http-01)</span></div>
      <div class="tile"><b>Site types</b><span>static · SPA · reverse proxy · PHP-FPM · redirect</span></div>
      <div class="tile"><b>Security</b><span>rate limit · ACL · basic-auth · security headers</span></div>
      <div class="tile"><b>Observability</b><span>Prometheus /metrics · access logs · admin panel</span></div>
    </div>
  </div>
</body>
</html>
`

const demo404HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>404 — page not found</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
font:16px/1.6 system-ui,sans-serif;background:#0b1020;color:#e5e7eb}
h1{font-size:72px;margin:0;color:#60a5fa}p{color:#94a3b8}.c{text-align:center}</style></head>
<body><div class="c"><h1>404</h1><p>This page does not exist</p></div></body></html>
`

// ============================================================================
// Network basics for a bare system: root CAs and DNS
//
// A freshly installed system (minimal image, Alpine without ca-certificates,
// FROM scratch, a fresh BSD) may lack two things without which
// outbound HTTPS is impossible:
//
//   - the root certificate store (/etc/ssl/certs, /etc/pki/...);
//   - /etc/resolv.conf, i.e. DNS server addresses.
//
// Without the first, ACME (Let's Encrypt), proxying to https upstreams
// and sending mail over TLS do not work. Without the second, no name resolves.
// ============================================================================

// bakedRoots is a set of root certificates baked into the binary at build
// time: base64(gzip(PEM)). It is set by the linker; the build subcommand does it
// automatically, taking the bundle from the build machine:
//
//	go build -ldflags "-X main.bakedRoots=<base64>" main.go
//
// The certificates come from a real machine, not from the source code: a list
// hard-coded in the source would go stale, and stale roots mean failed or
// weakened authentication, which is worse than having no bundle at all.
var bakedRoots string

var (
	rootPoolOnce sync.Once
	rootPoolVal  *x509.CertPool
	rootPoolFrom string
	rootPoolErr  error

	rootPoolBaked, rootPoolImported int // certificate counts, for describeRoots
)

// extraRootsPath is where a user can put their own bundle
// (webhost roots -import FILE). Set when the config is loaded.
var extraRootsPath atomic.Value // string

// countPEMCerts counts the certificates in a PEM bundle that x509 can parse.
// (CertPool.Subjects, used for this before, is deprecated since Go 1.18.)
func countPEMCerts(b []byte) int {
	n := 0
	for len(b) > 0 {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 {
			continue
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err == nil {
			n++
		}
	}
	return n
}

// rootPool returns the roots for all outbound TLS. Roots baked in by the
// linker are registered with x509.SetFallbackRoots (Go 1.20+): the standard
// library uses them only when the system has no usable store (an empty
// container, a system without a CA bundle), and the system store otherwise.
// Roots imported with "webhost roots -import" are added in both cases.
func rootPool() (*x509.CertPool, string, error) {
	rootPoolOnce.Do(func() {
		var fallback *x509.CertPool
		if bakedRoots != "" {
			if b, err := decodeBakedRoots(bakedRoots); err == nil {
				fb := x509.NewCertPool()
				if fb.AppendCertsFromPEM(b) {
					fallback = fb
					rootPoolBaked = countPEMCerts(b)
					x509.SetFallbackRoots(fb)
				}
			}
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		var sources []string
		switch {
		case fallback != nil && pool.Equal(fallback):
			sources = append(sources, "baked in at build time")
		case !pool.Equal(x509.NewCertPool()):
			sources = append(sources, "system")
		}
		if extra, _ := extraRootsPath.Load().(string); extra != "" {
			if b, err := os.ReadFile(extra); err == nil && pool.AppendCertsFromPEM(b) {
				rootPoolImported = countPEMCerts(b)
				sources = append(sources, extra)
			}
		}
		if len(sources) == 0 {
			rootPoolErr = errors.New("no trusted root certificates: " +
				"place a bundle with \"webhost roots -import FILE.pem\" " +
				"or build the binary with the \"build\" subcommand on a machine that has certificates")
			return
		}
		rootPoolVal, rootPoolFrom = pool, strings.Join(sources, ", ")
	})
	return rootPoolVal, rootPoolFrom, rootPoolErr
}

// describeRoots is a human-readable summary of rootPool's result. The system
// store is not counted: on Windows and macOS Go verifies through the OS and
// does not hold the certificates itself.
func describeRoots(_ *x509.CertPool, from string) string {
	var parts []string
	if strings.HasPrefix(from, "system") {
		parts = append(parts, "system certificate store")
	}
	if strings.HasPrefix(from, "baked") {
		parts = append(parts, fmt.Sprintf("%d baked in at build time", rootPoolBaked))
	}
	if rootPoolImported > 0 {
		parts = append(parts, fmt.Sprintf("%d imported", rootPoolImported))
	}
	return strings.Join(parts, " + ") + " (" + from + ")"
}

func decodeBakedRoots(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	return io.ReadAll(io.LimitReader(gz, 8<<20))
}

// encodeBakedRoots is the reverse operation, used by the build subcommand.
func encodeBakedRoots(pemBytes []byte) (string, error) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := zw.Write(pemBytes); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// publicResolvers are the servers used to resolve names when the system
// has no /etc/resolv.conf. Cloudflare, Google and Quad9, two addresses each.
var publicResolvers = []string{
	"1.1.1.1:53", "1.0.0.1:53",
	"8.8.8.8:53", "8.8.4.4:53",
	"9.9.9.9:53", "149.112.112.112:53",
}

// systemHasResolvConf reports whether the OS can resolve names by itself.
func systemHasResolvConf() bool {
	if runtime.GOOS == "windows" {
		return true // the resolver is configured through the API; there is no such file
	}
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "nameserver" {
			return true
		}
	}
	return false
}

// fallbackResolver is a resolver that queries public DNS servers.
// Parsing the answers is left to the standard library (PreferGo); only the
// transport is replaced: a DNS parser here would be extra code and extra bugs.
func fallbackResolver(servers []string) *net.Resolver {
	if len(servers) == 0 {
		servers = publicResolvers
	}
	var seq atomic.Uint32
	return &net.Resolver{
		PreferGo:     true,
		StrictErrors: false,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 4 * time.Second}
			// Every attempt starts with a different server, so one provider being
			// down does not turn into a timeout on every lookup.
			start := int(seq.Add(1))
			var lastErr error
			for i := 0; i < len(servers); i++ {
				addr := servers[(start+i)%len(servers)]
				net2 := network
				if net2 == "tcp" || net2 == "tcp4" || net2 == "tcp6" {
					net2 = "tcp"
				} else {
					net2 = "udp"
				}
				c, err := d.DialContext(ctx, net2, addr)
				if err == nil {
					return c, nil
				}
				lastErr = err
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
			}
			return nil, lastErr
		},
	}
}

// installFallbackResolver replaces the default resolver if the system
// has nothing configured. Called once at server start.
func installFallbackResolver(servers []string, lg *Logger) {
	if systemHasResolvConf() {
		return
	}
	net.DefaultResolver = fallbackResolver(servers)
	list := servers
	if len(list) == 0 {
		list = publicResolvers
	}
	if lg != nil {
		lg.Warnf("no /etc/resolv.conf on system — using custom resolver: %s", strings.Join(list, " "))
	}
}

// outboundTLSConfig is the TLS configuration for all outbound connections
// (ACME, https upstreams, SMTP, Go toolchain download).
func outboundTLSConfig(serverName string) (*tls.Config, error) {
	pool, _, err := rootPool()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		RootCAs:    pool,
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	}, nil
}

// newOutboundClient returns an http.Client for outbound requests: with our
// root pool, our resolver and reasonable timeouts.
func newOutboundClient(timeout time.Duration) (*http.Client, error) {
	tlsCfg, err := outboundTLSConfig("")
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if !systemHasResolvConf() {
		dialer.Resolver = fallbackResolver(nil)
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			// Honor HTTPS_PROXY & co. like the default client did (ACME now
			// goes through this client too).
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dialer.DialContext,
			TLSClientConfig:       tlsCfg,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          32,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ExpectContinueTimeout: 2 * time.Second,
		},
	}, nil
}

// ============================================================================
// Scheduler
//
// Cron inside the process: no external daemon is needed, jobs survive reloads and
// are described in the same config.json. The classic five-field syntax
// and shorthands are supported:
//
//	*/5 * * * *     every five minutes
//	0 4 * * *       at 4:00 every day
//	0 3 * * sun     on Sundays at 3:00
//	0 0 1 */3 *     once a quarter
//	@daily @hourly @weekly @monthly @yearly @reboot
//	@every 90s      at a fixed interval
// ============================================================================

// cronSchedule is a parsed schedule. The fields are stored as bitmasks:
// checking for a match is one shift and one AND.
type cronSchedule struct {
	minutes uint64 // bits 0..59
	hours   uint64 // bits 0..23
	dom     uint64 // bits 1..31
	months  uint64 // bits 1..12
	dow     uint64 // bits 0..6, Sunday = 0

	// In cron, day of month and day of week are combined with OR, but only if
	// both are explicit. If one of them is "*", only the other one applies.
	domStar bool
	dowStar bool

	every  time.Duration // for @every; zero for a normal schedule
	reboot bool          // for @reboot: one run at startup
}

func parseCronSpec(expr string) (*cronSchedule, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, errors.New("empty schedule")
	}
	if strings.HasPrefix(expr, "@") {
		return parseCronShorthand(expr)
	}
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return nil, fmt.Errorf("expected 5 fields (minute hour day month weekday), got %d: %q", len(fields), expr)
	}
	s := &cronSchedule{}
	var err error
	if s.minutes, _, err = parseCronField(fields[0], 0, 59, nil); err != nil {
		return nil, fmt.Errorf("minute field: %w", err)
	}
	if s.hours, _, err = parseCronField(fields[1], 0, 23, nil); err != nil {
		return nil, fmt.Errorf("hour field: %w", err)
	}
	if s.dom, s.domStar, err = parseCronField(fields[2], 1, 31, nil); err != nil {
		return nil, fmt.Errorf("day-of-month field: %w", err)
	}
	if s.months, _, err = parseCronField(fields[3], 1, 12, cronMonthNames); err != nil {
		return nil, fmt.Errorf("month field: %w", err)
	}
	if s.dow, s.dowStar, err = parseCronField(fields[4], 0, 7, cronDayNames); err != nil {
		return nil, fmt.Errorf("day-of-week field: %w", err)
	}
	// 7 and 0 are both Sundays.
	if s.dow&(1<<7) != 0 {
		s.dow |= 1
		s.dow &^= 1 << 7
	}
	return s, nil
}

func parseCronShorthand(expr string) (*cronSchedule, error) {
	lower := strings.ToLower(expr)
	if after, ok := strings.CutPrefix(lower, "@every"); ok {
		d, err := time.ParseDuration(strings.TrimSpace(after))
		if err != nil {
			return nil, fmt.Errorf("@every: %w", err)
		}
		if d < time.Second {
			return nil, errors.New("@every: interval shorter than one second")
		}
		return &cronSchedule{every: d}, nil
	}
	switch lower {
	case "@reboot":
		return &cronSchedule{reboot: true}, nil
	case "@yearly", "@annually":
		return parseCronSpec("0 0 1 1 *")
	case "@monthly":
		return parseCronSpec("0 0 1 * *")
	case "@weekly":
		return parseCronSpec("0 0 * * 0")
	case "@daily", "@midnight":
		return parseCronSpec("0 0 * * *")
	case "@hourly":
		return parseCronSpec("0 * * * *")
	}
	return nil, fmt.Errorf("unknown shorthand: %s", expr)
}

var cronMonthNames = map[string]int{
	"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
	"jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

var cronDayNames = map[string]int{
	"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
}

// parseCronField parses a single field. It returns the mask and whether the
// field was "*", which the day-of-month/day-of-week rule needs.
func parseCronField(field string, min, max int, names map[string]int) (uint64, bool, error) {
	var mask uint64
	isStar := field == "*" || strings.HasPrefix(field, "*/")

	for part := range strings.SplitSeq(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, false, errors.New("empty list element")
		}
		step := 1
		if i := strings.Index(part, "/"); i >= 0 {
			var err error
			step, err = strconv.Atoi(part[i+1:])
			if err != nil || step < 1 {
				return 0, false, fmt.Errorf("invalid step in %q", part)
			}
			part = part[:i]
		}
		lo, hi := min, max
		if part != "*" {
			bounds := strings.SplitN(part, "-", 2)
			var err error
			if lo, err = cronValue(bounds[0], min, max, names); err != nil {
				return 0, false, err
			}
			if len(bounds) == 2 {
				if hi, err = cronValue(bounds[1], min, max, names); err != nil {
					return 0, false, err
				}
			} else if step == 1 {
				hi = lo
			}
		}
		if lo > hi {
			return 0, false, fmt.Errorf("reversed bounds: %d-%d", lo, hi)
		}
		for v := lo; v <= hi; v += step {
			mask |= 1 << uint(v)
		}
	}
	if mask == 0 {
		return 0, false, fmt.Errorf("field %q matches no values", field)
	}
	return mask, isStar, nil
}

func cronValue(s string, min, max int, names map[string]int) (int, error) {
	s = strings.TrimSpace(s)
	if names != nil {
		if v, ok := names[strings.ToLower(s)]; ok {
			return v, nil
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("not a number or name: %q", s)
	}
	if v < min || v > max {
		return 0, fmt.Errorf("value %d out of range %d-%d", v, min, max)
	}
	return v, nil
}

// next returns the nearest run time strictly after from.
// It steps through days, and within a day through the hour and minute masks, so
// even "once a year" takes dozens of iterations, not a million.
func (c *cronSchedule) next(from time.Time) time.Time {
	if c.reboot {
		return time.Time{} // @reboot has no schedule
	}
	if c.every > 0 {
		return from.Add(c.every)
	}
	// Start with the next minute, zero seconds.
	t := from.Truncate(time.Minute).Add(time.Minute)

	// Limit of five years: protects against schedules like "30 February".
	limit := from.AddDate(5, 0, 0)
	for t.Before(limit) {
		if c.months&(1<<uint(int(t.Month()))) == 0 {
			// The month does not match: jump to the first day of the next one.
			t = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, t.Location()).AddDate(0, 1, 0)
			continue
		}
		if !c.dayMatches(t) {
			t = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location()).AddDate(0, 0, 1)
			continue
		}
		if c.hours&(1<<uint(t.Hour())) == 0 {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, t.Location()).Add(time.Hour)
			continue
		}
		if c.minutes&(1<<uint(t.Minute())) == 0 {
			t = t.Add(time.Minute)
			continue
		}
		return t
	}
	return time.Time{}
}

// dayMatches implements the cron rule for the day of the month and the day of the week.
func (c *cronSchedule) dayMatches(t time.Time) bool {
	domOK := c.dom&(1<<uint(t.Day())) != 0
	dowOK := c.dow&(1<<uint(int(t.Weekday()))) != 0
	switch {
	case c.domStar && c.dowStar:
		return true
	case c.domStar:
		return dowOK
	case c.dowStar:
		return domOK
	default:
		// Both are set explicitly: either one matches.
		return domOK || dowOK
	}
}

// cronJob is a job together with its run state.
type cronJob struct {
	cfg   CronJobConfig
	sched *cronSchedule

	mu       sync.Mutex
	next     time.Time
	lastRun  time.Time
	lastTook time.Duration
	lastErr  string
	runs     int64
	fails    int64
	running  bool
}

func (j *cronJob) snapshot() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	m := map[string]any{
		"name":    j.cfg.Name,
		"spec":    j.cfg.Spec,
		"runs":    j.runs,
		"fails":   j.fails,
		"running": j.running,
	}
	if j.cfg.Task != "" {
		m["task"] = j.cfg.Task
	} else {
		m["command"] = j.cfg.Command
	}
	if !j.next.IsZero() {
		m["next"] = j.next.Format(time.RFC3339)
	}
	if !j.lastRun.IsZero() {
		m["last_run"] = j.lastRun.Format(time.RFC3339)
		m["last_took_ms"] = j.lastTook.Milliseconds()
	}
	if j.lastErr != "" {
		m["last_error"] = j.lastErr
	}
	return m
}

// scheduler runs the jobs.
type scheduler struct {
	srv  *Server
	lg   *Logger
	mu   sync.RWMutex
	jobs []*cronJob
	// wake interrupts run's sleep after load replaced the jobs: otherwise it
	// slept until the old nearest job, ignoring new and changed schedules.
	wake chan struct{}
}

func newScheduler(srv *Server) *scheduler {
	return &scheduler{srv: srv, lg: srv.log, wake: make(chan struct{}, 1)}
}

// isCurrent reports whether j still belongs to the loaded job list.
func (sc *scheduler) isCurrent(j *cronJob) bool {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return slices.Contains(sc.jobs, j)
}

// load reads the jobs from the config. An invalid schedule is no reason
// to refuse to start the server: it is reported and the job is skipped.
func (sc *scheduler) load(cfg *Config) {
	var jobs []*cronJob
	now := time.Now()
	for i := range cfg.Cron {
		jc := cfg.Cron[i]
		if jc.Enabled != nil && !*jc.Enabled {
			continue
		}
		if jc.Name == "" {
			jc.Name = fmt.Sprintf("job-%d", i+1)
		}
		if jc.Task == "" && jc.Command == "" {
			sc.lg.Errorf("cron %s: neither task nor command set — skipped", jc.Name)
			continue
		}
		if jc.Task != "" && jc.Command != "" {
			sc.lg.Errorf("cron %s: task and command both set — skipped", jc.Name)
			continue
		}
		if jc.Task != "" && sc.builtinTask(jc.Task) == nil {
			sc.lg.Errorf("cron %s: unknown built-in task %q — skipped", jc.Name, jc.Task)
			continue
		}
		sch, err := parseCronSpec(jc.Spec)
		if err != nil {
			sc.lg.Errorf("cron %s: schedule %q: %v — skipped", jc.Name, jc.Spec, err)
			continue
		}
		j := &cronJob{cfg: jc, sched: sch}
		if !sch.reboot {
			j.next = sch.next(now)
		}
		jobs = append(jobs, j)
	}
	// Scheduled backups can be switched on with one flag, without writing the job by hand.
	// If a job with task=backup already exists in the config, it takes precedence.
	if cfg.Backup.Enabled {
		explicit := false
		for _, j := range jobs {
			if j.cfg.Task == "backup" {
				explicit = true
				break
			}
		}
		if !explicit {
			spec := cfg.Backup.Spec
			if spec == "" {
				spec = "@daily"
			}
			if sch, err := parseCronSpec(spec); err != nil {
				sc.lg.Errorf("backup: schedule %q: %v — scheduled backups disabled", spec, err)
			} else {
				j := &cronJob{cfg: CronJobConfig{Name: "backup", Spec: spec, Task: "backup"}, sched: sch}
				if !sch.reboot {
					j.next = sch.next(now)
				}
				jobs = append(jobs, j)
			}
		}
	}

	sc.mu.Lock()
	sc.jobs = jobs
	sc.mu.Unlock()
	select {
	case sc.wake <- struct{}{}:
	default: // a wake-up is already pending
	}
	if len(jobs) > 0 {
		sc.lg.Infof("scheduler: %d job(s)", len(jobs))
	}
}

// run is the main loop. It sleeps until the next job instead of polling,
// so with an empty schedule the process does nothing at all.
func (sc *scheduler) run(ctx context.Context) {
	// @reboot: right after startup.
	sc.mu.RLock()
	boot := make([]*cronJob, 0, 2)
	for _, j := range sc.jobs {
		if j.sched.reboot {
			boot = append(boot, j)
		}
	}
	sc.mu.RUnlock()
	for _, j := range boot {
		go sc.execute(ctx, j)
	}

	for {
		wait, job := sc.nearest()
		if job == nil {
			// No scheduled jobs: just wait for cancellation or a reload.
			select {
			case <-ctx.Done():
				return
			case <-sc.wake:
				continue
			case <-time.After(time.Minute):
				continue
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-sc.wake:
			// Jobs were reloaded: recompute the nearest one.
			timer.Stop()
			continue
		case <-timer.C:
		}
		if !sc.isCurrent(job) {
			continue // replaced by a reload while we slept
		}
		job.mu.Lock()
		job.next = job.sched.next(time.Now())
		job.mu.Unlock()
		go sc.execute(ctx, job)
	}
}

// nearest picks the job with the nearest run time.
func (sc *scheduler) nearest() (time.Duration, *cronJob) {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	var best *cronJob
	var bestAt time.Time
	for _, j := range sc.jobs {
		j.mu.Lock()
		next := j.next
		j.mu.Unlock()
		if next.IsZero() {
			continue
		}
		if best == nil || next.Before(bestAt) {
			best, bestAt = j, next
		}
	}
	if best == nil {
		return 0, nil
	}
	wait := max(time.Until(bestAt), 0)
	return wait, best
}

// execute runs the job without letting runs overlap.
func (sc *scheduler) execute(ctx context.Context, j *cronJob) {
	j.mu.Lock()
	if j.running {
		j.mu.Unlock()
		sc.lg.Warnf("cron %s: previous run still in progress — skipping", j.cfg.Name)
		return
	}
	j.running = true
	j.lastRun = time.Now()
	j.mu.Unlock()

	start := time.Now()
	runCtx := ctx
	var cancel context.CancelFunc
	if j.cfg.TimeoutSec > 0 {
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(j.cfg.TimeoutSec)*time.Second)
		defer cancel()
	}

	var err error
	if j.cfg.Task != "" {
		if fn := sc.builtinTask(j.cfg.Task); fn != nil {
			err = fn(runCtx)
		} else {
			err = fmt.Errorf("unknown task %q", j.cfg.Task)
		}
	} else {
		err = sc.runCommand(runCtx, j.cfg)
	}

	took := time.Since(start)
	j.mu.Lock()
	j.running = false
	j.runs++
	j.lastTook = took
	if err != nil {
		j.fails++
		j.lastErr = err.Error()
	} else {
		j.lastErr = ""
	}
	j.mu.Unlock()

	if err != nil {
		sc.lg.Errorf("cron %s: %v (took %s)", j.cfg.Name, err, took.Round(time.Millisecond))
	} else {
		sc.lg.Infof("cron %s: completed in %s", j.cfg.Name, took.Round(time.Millisecond))
	}
}

func (sc *scheduler) runCommand(ctx context.Context, jc CronJobConfig) error {
	cmd := exec.CommandContext(ctx, jc.Command, jc.Args...)
	if jc.Dir != "" {
		cmd.Dir = jc.Dir
	}
	// A child that inherits stdout (sh -c "worker &") kept Wait blocked long
	// after timeout_sec killed the command itself, and every later run was
	// skipped as "still in progress". WaitDelay closes the pipes instead.
	cmd.WaitDelay = 5 * time.Second
	// Output is only logged (first 8 KiB): do not hold all of it in memory.
	out := &cappedBuffer{limit: 64 << 10}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	if s := strings.TrimSpace(out.String()); s != "" {
		// The job's output matters for troubleshooting: it goes into the log in full,
		// up to a reasonable size.
		if len(s) > 8<<10 {
			s = s[:8<<10] + "… (truncated)"
		}
		sc.lg.Infof("cron %s output: %s", jc.Name, s)
	}
	return err
}

// cappedBuffer keeps the first limit bytes written and discards the rest.
type cappedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.limit - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// builtinTask returns the handler of a built-in task, or nil.
func (sc *scheduler) builtinTask(name string) func(context.Context) error {
	s := sc.srv
	switch name {
	case "backup":
		return func(context.Context) error {
			path, err := s.makeBackup()
			if err != nil {
				return err
			}
			sc.lg.Infof("backup: %s", path)
			return nil
		}
	case "db-compact":
		return func(context.Context) error { return s.db.Compact() }
	case "mail-flush":
		return func(ctx context.Context) error {
			if s.mail == nil {
				return errors.New("mail is not configured")
			}
			return s.mail.flush(ctx)
		}
	case "cert-renew":
		return func(ctx context.Context) error {
			domains := s.acmeDomains()
			if len(domains) == 0 {
				return nil
			}
			for _, d := range domains {
				s.certs.ensureACME(ctx, d)
			}
			return nil
		}
	case "log-rotate":
		return func(context.Context) error {
			for _, c := range s.closers {
				if rw, ok := c.(*rotatingWriter); ok {
					rw.Rotate()
				}
			}
			return nil
		}
	case "prune-releases":
		return func(context.Context) error {
			cfg := s.getConfig()
			for _, site := range cfg.Sites {
				// Only release trees webhost itself manages. An empty root used to
				// resolve to the working directory (filepath.Abs("")), and any
				// "releases" folder next to a plain site root got pruned too.
				if site.Root == "" || !site.Deploy.Enabled {
					continue
				}
				root, err := filepath.Abs(site.Root)
				if err != nil || !releasesManaged(root) {
					continue
				}
				keep := site.Deploy.KeepReleases
				if keep <= 0 {
					keep = 5
				}
				pruneReleases(releasesDir(root), keep)
			}
			return nil
		}
	}
	return nil
}

// jobsSnapshot is the job status for the Admin API.
func (sc *scheduler) jobsSnapshot() []map[string]any {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	out := make([]map[string]any, 0, len(sc.jobs))
	for _, j := range sc.jobs {
		out = append(out, j.snapshot())
	}
	return out
}

// runNow runs a job by name immediately, outside its schedule.
func (sc *scheduler) runNow(ctx context.Context, name string) error {
	sc.mu.RLock()
	var found *cronJob
	for _, j := range sc.jobs {
		if j.cfg.Name == name {
			found = j
			break
		}
	}
	sc.mu.RUnlock()
	if found == nil {
		return fmt.Errorf("job not found: %s", name)
	}
	go sc.execute(ctx, found)
	return nil
}

// ============================================================================
// Outgoing mail
//
// A message is not sent "during the request": it is put into a queue in the
// embedded database and stays there until delivery is confirmed. If the SMTP
// relay is down, the network drops or the server restarts, the message is not lost.
//
// Two routes: through a relay (host:port + login) or directly to the MX of the
// recipient's domain. A DKIM signature (rsa-sha256, relaxed/relaxed) is added if
// a private key is configured; without it, mail almost certainly ends up in spam.
// ============================================================================

const mailColl = "mail_queue"

// outgoingMail is a queued message, stored in the database as a regular document.
type outgoingMail struct {
	ID        string            `json:"id"`
	From      string            `json:"from"`
	To        []string          `json:"to"`
	Subject   string            `json:"subject"`
	Text      string            `json:"text,omitempty"`
	HTML      string            `json:"html,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	NextTry   time.Time         `json:"next_try"`
	Attempts  int               `json:"attempts"`
	LastError string            `json:"last_error,omitempty"`
	// Delivered: domains the message has already been delivered to. Retries
	// skip them, otherwise some recipients would get duplicates.
	Delivered []string `json:"delivered,omitempty"`
	// RawFile: a complete message (web mail, phone); it is only signed and sent.
	RawFile string `json:"raw_file,omitempty"`
	// State: queued | failed.
	State string `json:"state"`
}

// mailer keeps the outgoing queue and delivers it.
type mailer struct {
	srv *Server
	lg  *Logger

	mu    sync.RWMutex
	cfg   MailConfig
	key   *rsa.PrivateKey
	edKey ed25519.PrivateKey

	stsMu    sync.Mutex
	stsCache map[string]mtaSTSPolicy // recipient domain -> cached MTA-STS policy

	busy atomic.Int32 // flush must not run concurrently with itself
}

func newMailer(srv *Server) *mailer {
	m := &mailer{srv: srv, lg: srv.log}
	m.reload(srv.cfg)
	return m
}

// reload applies the settings and fills in defaults.
func (m *mailer) reload(cfg *Config) {
	mc := cfg.Mail
	if mc.StartTLS == "" {
		mc.StartTLS = "auto"
	}
	mc.StartTLS = strings.ToLower(mc.StartTLS)
	if mc.TimeoutSec <= 0 {
		mc.TimeoutSec = 30
	}
	if mc.MaxRetries <= 0 {
		mc.MaxRetries = 8
	}
	if mc.RetrySec <= 0 {
		mc.RetrySec = 60
	}
	if mc.HELO == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			mc.HELO = h
		} else {
			mc.HELO = "localhost"
		}
	}

	var key *rsa.PrivateKey
	if mc.DKIMKeyFile != "" {
		k, err := loadRSAKey(mc.DKIMKeyFile)
		switch {
		case err != nil:
			m.lg.Errorf("dkim: key %s: %v — RSA signing disabled", mc.DKIMKeyFile, err)
		case k.N.BitLen() < 1024:
			// RFC 8301: verifiers must not accept keys below 1024 bits.
			m.lg.Errorf("dkim: key %s is %d bits, below the 1024-bit minimum (RFC 8301) — RSA signing disabled", mc.DKIMKeyFile, k.N.BitLen())
		default:
			if k.N.BitLen() < 2048 {
				m.lg.Warnf("dkim: key %s is %d bits; 2048 bits is the recommended size (RFC 8301)", mc.DKIMKeyFile, k.N.BitLen())
			}
			key = k
		}
	}
	var edKey ed25519.PrivateKey
	if mc.DKIMEd25519KeyFile != "" {
		k, err := loadEd25519Key(mc.DKIMEd25519KeyFile)
		if err != nil {
			m.lg.Errorf("dkim: key %s: %v — Ed25519 signing disabled", mc.DKIMEd25519KeyFile, err)
		} else {
			edKey = k
		}
	}

	m.mu.Lock()
	m.cfg = mc
	m.key = key
	m.edKey = edKey
	m.mu.Unlock()
}

func (m *mailer) config() MailConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *mailer) dkimKey() *rsa.PrivateKey {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.key
}

func (m *mailer) dkimEdKey() ed25519.PrivateKey {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.edKey
}

// start launches background delivery of the queue.
func (m *mailer) start(ctx context.Context, cfg *Config) {
	m.reload(cfg)
	if !cfg.Mail.Enabled {
		go m.loop(ctx) // mail may be switched on later, from the panel
		return
	}
	mc := m.config()
	route := "direct to recipient MX"
	if mc.Relay != "" {
		route = "via relay " + mc.Relay
	}
	var sigs []string
	if m.dkimKey() != nil {
		sigs = append(sigs, fmt.Sprintf("DKIM rsa %s._domainkey.%s", mc.DKIMSelector, mc.DKIMDomain))
	}
	if m.dkimEdKey() != nil {
		sigs = append(sigs, fmt.Sprintf("DKIM ed25519 %s._domainkey.%s", mc.DKIMEd25519Selector, mc.DKIMDomain))
	}
	dkim := "without DKIM"
	if len(sigs) > 0 {
		dkim = strings.Join(sigs, ", ")
	}
	m.lg.Infof("mail: %s, %s", route, dkim)
	if n := m.queueLen(); n > 0 {
		m.lg.Infof("mail: %d message(s) in queue", n)
	}
	go m.loop(ctx)
}

// The loop flushes the queue every 30 seconds. The separate cron task
// mail-flush does the same on a schedule or on demand.
func (m *mailer) loop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.flush(ctx); err != nil {
				m.lg.Debugf("mail: queue flush: %v", err)
			}
		}
	}
}

// Send queues the message and tries to deliver it right away.
// It returns the message's ID in the queue.
func (m *mailer) Send(ctx context.Context, msg outgoingMail) (string, error) {
	mc := m.config()
	if !mc.Enabled {
		return "", errors.New("mail is disabled in configuration")
	}
	if m.srv.db == nil {
		return "", errors.New("DB unavailable — nowhere to store the mail queue")
	}
	if msg.From == "" {
		msg.From = mc.From
	}
	if addrOnly(msg.From) == "" {
		return "", errors.New("sender address not set (mail.from)")
	}
	clean := make([]string, 0, len(msg.To))
	for _, to := range msg.To {
		if a := addrOnly(to); a != "" {
			clean = append(clean, a)
		}
	}
	if len(clean) == 0 {
		return "", errors.New("no valid recipients")
	}
	msg.To = clean
	if msg.Text == "" && msg.HTML == "" && msg.RawFile == "" {
		return "", errors.New("message has no body")
	}
	now := time.Now()
	msg.CreatedAt = now
	msg.NextTry = now
	msg.Attempts = 0
	msg.State = "queued"

	id, err := m.srv.db.Put(mailColl, msg.ID, msg)
	if err != nil {
		return "", err
	}
	go func() {
		// Try at once; the message is already safely queued, so an error
		// only needs to be logged.
		if err := m.flush(context.Background()); err != nil {
			m.lg.Debugf("mail: immediate send: %v", err)
		}
	}()
	return id, nil
}

// flush tries to deliver everything that is due.
func (m *mailer) flush(ctx context.Context) error {
	if !m.busy.CompareAndSwap(0, 1) {
		return nil // already running
	}
	defer m.busy.Store(0)

	db := m.srv.db
	if db == nil {
		return errors.New("DB unavailable")
	}
	mc := m.config()
	now := time.Now()

	var pending []outgoingMail
	for _, res := range db.Find(mailColl, dbQuery{}) {
		var msg outgoingMail
		if err := json.Unmarshal(res.Doc, &msg); err != nil {
			continue
		}
		msg.ID = res.ID
		if msg.State == "failed" || msg.NextTry.After(now) {
			continue
		}
		pending = append(pending, msg)
	}
	if len(pending) == 0 {
		return nil
	}

	sent, failed := 0, 0
	var lastErr error
	for i := range pending {
		// The queue survives a shutdown, so when the context is cancelled
		// stop right away instead of delaying the shutdown for minutes.
		if err := ctx.Err(); err != nil {
			return err
		}
		msg := pending[i]
		err := m.deliver(ctx, &msg)
		if err == nil {
			m.srv.app.dropRaw(msg.RawFile)
			if derr := db.Delete(mailColl, msg.ID); derr != nil {
				m.lg.Errorf("mail: message %s delivered but not removed from queue: %v", msg.ID, derr)
			}
			sent++
			m.lg.Infof("mail: delivered %s → %s", msg.Subject, strings.Join(msg.To, ", "))
			continue
		}

		failed++
		lastErr = err
		msg.Attempts++
		msg.LastError = err.Error()
		// Exponential backoff, capped at six hours: growing further makes no
		// sense, and a message should not be stuck for a day.
		wait := min(time.Duration(mc.RetrySec)*time.Second*(1<<minInt(msg.Attempts-1, 8)), 6*time.Hour)
		msg.NextTry = time.Now().Add(wait)
		if msg.Attempts >= mc.MaxRetries {
			msg.State = "failed"
			m.srv.app.bounce(&msg, err)
			m.lg.Errorf("mail: message %s failed after %d attempts: %v", msg.ID, msg.Attempts, err)
		} else {
			m.lg.Warnf("mail: attempt %d for %s failed: %v — retry in %s",
				msg.Attempts, msg.ID, err, wait)
		}
		if _, perr := db.Put(mailColl, msg.ID, msg); perr != nil {
			m.lg.Errorf("mail: failed to update message %s in queue: %v", msg.ID, perr)
		}
	}
	if failed > 0 {
		return fmt.Errorf("delivered %d, failed %d: %w", sent, failed, lastErr)
	}
	return nil
}

// deliver builds the message and hands it to the relay or to the recipients' MX servers.
func (m *mailer) deliver(ctx context.Context, msg *outgoingMail) error {
	mc := m.config()
	data, err := m.buildMessage(msg)
	if err != nil {
		return fmt.Errorf("building message: %w", err)
	}
	envFrom := addrOnly(msg.From)
	rest, lerr := m.srv.app.deliverLocal(envFrom, msg.To, data)
	msg.To = rest
	if lerr != nil {
		return lerr
	}
	if len(rest) == 0 {
		return nil
	}

	if mc.Relay != "" {
		addr := mc.Relay
		if !strings.Contains(addr, ":") {
			addr = net.JoinHostPort(addr, "587")
		}
		return m.sendVia(ctx, addr, envFrom, msg.To, data, mc.User, mc.Password, smtpMode{})
	}

	// Direct delivery: recipients are grouped by domain, one SMTP session
	// per domain instead of one per address.
	byDomain := map[string][]string{}
	for _, to := range msg.To {
		at := strings.LastIndexByte(to, '@')
		if at < 0 {
			continue
		}
		d := strings.ToLower(to[at+1:])
		byDomain[d] = append(byDomain[d], to)
	}
	done := map[string]bool{}
	for _, d := range msg.Delivered {
		done[d] = true
	}

	var firstErr error
	for domain, rcpts := range byDomain {
		if done[domain] {
			continue
		}
		hosts, err := m.mxHosts(ctx, domain)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		// MTA-STS (RFC 8461): with an enforcing policy, deliver only to the
		// listed MX hosts, over TLS with a valid certificate, never in plain.
		pol := m.mtaSTS(ctx, domain)
		if pol.Mode == "enforce" {
			allowed := hosts[:0:0]
			for _, h := range hosts {
				if pol.matchMX(h) {
					allowed = append(allowed, h)
				}
			}
			if len(allowed) == 0 {
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: no MX host matches its MTA-STS policy", domain)
				}
				continue
			}
			hosts = allowed
		}
		var lastErr error
		ok := false
		for _, h := range hosts {
			if err := m.sendMX(ctx, net.JoinHostPort(h, "25"), envFrom, rcpts, data, pol.Mode == "enforce"); err != nil {
				lastErr = err
				continue
			}
			ok = true
			break
		}
		if ok {
			msg.Delivered = append(msg.Delivered, domain)
		} else if firstErr == nil {
			firstErr = fmt.Errorf("%s: %v", domain, lastErr)
		}
	}
	return firstErr
}

// sendMX delivers to one MX host with opportunistic TLS (RFC 7435): with
// starttls "auto" a server whose TLS is broken still gets the message, over
// a new plain connection, as it would from any other MTA.
func (m *mailer) sendMX(ctx context.Context, addr, from string, to []string, data []byte, stsEnforce bool) error {
	if stsEnforce {
		return m.sendVia(ctx, addr, from, to, data, "", "", smtpMode{mx: true, requireVerifiedTLS: true})
	}
	err := m.sendVia(ctx, addr, from, to, data, "", "", smtpMode{mx: true})
	var tlsErr *starttlsError
	if errors.As(err, &tlsErr) && m.config().StartTLS == "auto" {
		m.lg.Warnf("mail: %v — retrying %s without TLS", err, addr)
		err = m.sendVia(ctx, addr, from, to, data, "", "", smtpMode{mx: true, plain: true})
	}
	return err
}

// smtpMode is how one SMTP session treats TLS.
type smtpMode struct {
	// mx: direct delivery to a recipient's MX (opportunistic TLS with
	// starttls "auto"); otherwise the session goes to the configured relay.
	mx bool
	// plain: no STARTTLS at all (the retry after a broken MX TLS).
	plain bool
	// requireVerifiedTLS: STARTTLS with a certificate valid for the MX host
	// name is mandatory (MTA-STS "enforce").
	requireVerifiedTLS bool
}

// relayImplicitTLS reports whether the relay session starts with TLS
// (RFC 8314 "submissions" on port 465, or starttls "implicit").
func relayImplicitTLS(mc MailConfig, addr string) bool {
	if strings.EqualFold(mc.StartTLS, "implicit") {
		return true
	}
	_, port, _ := net.SplitHostPort(addr)
	return port == "465" && !strings.EqualFold(mc.StartTLS, "never")
}

// starttlsError: the STARTTLS handshake failed; the connection is unusable.
type starttlsError struct {
	addr string
	err  error
}

func (e *starttlsError) Error() string { return fmt.Sprintf("starttls with %s: %v", e.addr, e.err) }
func (e *starttlsError) Unwrap() error { return e.err }

// sendVia conducts one SMTP session. mx: direct delivery to a recipient's
// MX, where starttls "auto" encrypts without verifying the certificate —
// MX certificates rarely match their host names, and verification without
// a way to insist on TLS protects nothing (the relay keeps verifying, as
// the password travels there). plain: do not use STARTTLS at all.
func (m *mailer) sendVia(ctx context.Context, addr, from string, to []string, data []byte, user, pass string, mode smtpMode) error {
	mc := m.config()
	timeout := time.Duration(mc.TimeoutSec) * time.Second
	mx, plain := mode.mx, mode.plain
	host, _, _ := net.SplitHostPort(addr)
	relayTLSConfig := func() *tls.Config {
		tc := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: mc.InsecureSkipVerify}
		if pool, _, perr := rootPool(); perr == nil {
			tc.RootCAs = pool
		}
		return tc
	}

	implicit := !mx && relayImplicitTLS(mc, addr)
	var conn net.Conn
	var err error
	if implicit {
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: relayTLSConfig()}
		conn, err = d.DialContext(ctx, "tcp", addr)
	} else {
		d := net.Dialer{Timeout: timeout}
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("connecting to %s: %w", addr, err)
	}
	// One deadline for the whole session: a hung server must not hold
	// a goroutine forever.
	_ = conn.SetDeadline(time.Now().Add(timeout))

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("greeting %s: %w", addr, err)
	}
	defer c.Close()

	if err := c.Hello(mc.HELO); err != nil {
		return fmt.Errorf("EHLO: %w", err)
	}

	tlsUsed := implicit
	// For a relay "auto" now means "always": a man in the middle could
	// strip STARTTLS from the EHLO answer and get the password and mail
	// in plain text. Only an explicit "never" allows that.
	required := mc.StartTLS == "always" || mode.requireVerifiedTLS || (!mx && mc.StartTLS != "never")
	if !implicit && (mode.requireVerifiedTLS || (mc.StartTLS != "never" && !plain)) {
		if ok, _ := c.Extension("STARTTLS"); ok {
			tc := relayTLSConfig()
			if mx {
				tc.InsecureSkipVerify = !mode.requireVerifiedTLS && (mc.InsecureSkipVerify || mc.StartTLS == "auto")
			}
			if err := c.StartTLS(tc); err != nil {
				// The connection is in an unknown state after a failed
				// STARTTLS and cannot be used any further.
				return &starttlsError{addr: addr, err: err}
			}
			tlsUsed = true
		} else if required {
			why := fmt.Sprintf("starttls %q", mc.StartTLS)
			if mode.requireVerifiedTLS {
				why = "MTA-STS policy enforce"
			}
			return fmt.Errorf("%s does not offer STARTTLS, but TLS is required (%s)", addr, why)
		}
	}

	if user != "" {
		ok, mechs := c.Extension("AUTH")
		switch {
		case !ok:
			return fmt.Errorf("%s does not offer AUTH", addr)
		case tlsUsed && strings.Contains(mechs, "PLAIN"):
			if err := c.Auth(smtp.PlainAuth("", user, pass, host)); err != nil {
				return fmt.Errorf("auth plain: %w", err)
			}
		case !tlsUsed && strings.Contains(mechs, "CRAM-MD5"):
			// Only for a relay configured with starttls "never": over TLS
			// PLAIN is used, and CRAM-MD5's MD5 challenge is obsolete.
			if err := c.Auth(smtp.CRAMMD5Auth(user, pass)); err != nil {
				return fmt.Errorf("auth cram-md5: %w", err)
			}
		default:
			return errors.New("relay only accepts plaintext passwords: enable starttls or CRAM-MD5")
		}
	}

	if err := c.Mail(from); err != nil {
		return fmt.Errorf("MAIL FROM %s: %w", from, err)
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return fmt.Errorf("RCPT TO %s: %w", rcpt, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("DATA: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		w.Close()
		return fmt.Errorf("sending body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("finishing DATA: %w", err)
	}
	return c.Quit()
}

// mtaSTSPolicy is a recipient domain's MTA-STS policy (RFC 8461).
type mtaSTSPolicy struct {
	Mode    string   // enforce | testing | none | "" (no policy)
	MX      []string // patterns: "mail.example.com", "*.example.net"
	ID      string   // the TXT record's id=
	expires time.Time
}

// matchMX reports whether an MX host name matches one of the policy's
// patterns ("*." matches exactly one leftmost label, RFC 8461 §4.1).
func (p mtaSTSPolicy) matchMX(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, pat := range p.MX {
		pat = strings.ToLower(strings.TrimSuffix(pat, "."))
		if rest, ok := strings.CutPrefix(pat, "*."); ok {
			if i := strings.IndexByte(host, '.'); i > 0 && host[i+1:] == rest {
				return true
			}
			continue
		}
		if host == pat {
			return true
		}
	}
	return false
}

// parseMTASTSPolicy parses the policy file body (RFC 8461 §3.2).
func parseMTASTSPolicy(body string) (mtaSTSPolicy, time.Duration, error) {
	var p mtaSTSPolicy
	var maxAge time.Duration
	version := ""
	for line := range strings.SplitSeq(body, "\n") {
		k, v, ok := strings.Cut(strings.TrimRight(line, "\r"), ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "version":
			version = v
		case "mode":
			p.Mode = v
		case "mx":
			p.MX = append(p.MX, v)
		case "max_age":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
				maxAge = time.Duration(min(n, 31557600)) * time.Second
			}
		}
	}
	if version != "STSv1" {
		return p, 0, errors.New("not an STSv1 policy")
	}
	switch p.Mode {
	case "enforce", "testing", "none":
	default:
		return p, 0, fmt.Errorf("unknown mode %q", p.Mode)
	}
	if p.Mode != "none" && len(p.MX) == 0 {
		return p, 0, errors.New("policy lists no mx")
	}
	return p, maxAge, nil
}

// mtaSTS returns the domain's MTA-STS policy: the TXT record
// _mta-sts.<domain> announces one, the HTTPS file
// https://mta-sts.<domain>/.well-known/mta-sts.txt holds it. Policies are
// cached for max_age; a failed refresh keeps a cached enforce policy (the
// whole point is that an attacker cannot switch it off by blocking DNS/HTTPS).
func (m *mailer) mtaSTS(ctx context.Context, domain string) mtaSTSPolicy {
	domain = strings.ToLower(domain)
	m.stsMu.Lock()
	cached, have := m.stsCache[domain]
	m.stsMu.Unlock()
	now := time.Now()
	if have && now.Before(cached.expires) {
		return cached
	}
	txts, err := net.DefaultResolver.LookupTXT(ctx, "_mta-sts."+domain)
	id := ""
	for _, t := range txts {
		if strings.HasPrefix(t, "v=STSv1") {
			for field := range strings.SplitSeq(t, ";") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(field), "id="); ok {
					id = v
				}
			}
		}
	}
	if err != nil || id == "" {
		if have {
			return cached // keep a known policy until it expires
		}
		return mtaSTSPolicy{}
	}
	if have && cached.ID == id {
		cached.expires = now.Add(time.Hour) // unchanged: recheck the TXT later
		m.storeSTS(domain, cached)
		return cached
	}
	p, maxAge, err := m.fetchMTASTS(ctx, domain)
	if err != nil {
		m.lg.Warnf("mail: MTA-STS policy of %s: %v", domain, err)
		if have {
			return cached
		}
		return mtaSTSPolicy{}
	}
	p.ID = id
	p.expires = now.Add(max(maxAge, time.Hour))
	m.storeSTS(domain, p)
	return p
}

func (m *mailer) storeSTS(domain string, p mtaSTSPolicy) {
	m.stsMu.Lock()
	defer m.stsMu.Unlock()
	if m.stsCache == nil {
		m.stsCache = map[string]mtaSTSPolicy{}
	}
	m.stsCache[domain] = p
}

func (m *mailer) fetchMTASTS(ctx context.Context, domain string) (mtaSTSPolicy, time.Duration, error) {
	client, err := newOutboundClient(30 * time.Second)
	if err != nil {
		return mtaSTSPolicy{}, 0, err
	}
	// RFC 8461 §3.3: redirects must not be followed.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
	if err != nil {
		return mtaSTSPolicy{}, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return mtaSTSPolicy{}, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return mtaSTSPolicy{}, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); ct != "text/plain" {
		return mtaSTSPolicy{}, 0, fmt.Errorf("content type %q, want text/plain", ct)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return mtaSTSPolicy{}, 0, err
	}
	return parseMTASTSPolicy(string(body))
}

// mxHosts returns the domain's mail servers in order of preference. Without
// MX records, RFC 5321 says to deliver to the domain's own A/AAAA.
func (m *mailer) mxHosts(ctx context.Context, domain string) ([]string, error) {
	mxs, err := net.DefaultResolver.LookupMX(ctx, domain)
	if err == nil && len(mxs) > 0 {
		slices.SortStableFunc(mxs, func(a, b *net.MX) int { return cmp.Compare(a.Pref, b.Pref) })
		hosts := make([]string, 0, len(mxs))
		for _, mx := range mxs {
			if h := strings.TrimSuffix(mx.Host, "."); h != "" {
				hosts = append(hosts, h)
			}
		}
		if len(hosts) > 0 {
			return hosts, nil
		}
	}
	if _, aerr := net.DefaultResolver.LookupHost(ctx, domain); aerr != nil {
		if err == nil {
			err = aerr
		}
		return nil, fmt.Errorf("no MX or A for %s: %v", domain, err)
	}
	return []string{domain}, nil
}

// buildMessage assembles an RFC 5322 message: headers, MIME parts, DKIM.
func (m *mailer) buildMessage(msg *outgoingMail) ([]byte, error) {
	if msg.RawFile != "" {
		return m.signRaw(msg.RawFile)
	}
	mc := m.config()
	domain := mc.DKIMDomain
	if domain == "" {
		if at := strings.LastIndex(addrOnly(msg.From), "@"); at >= 0 {
			domain = addrOnly(msg.From)[at+1:]
		} else {
			domain = "localhost"
		}
	}

	var body []byte
	contentType := ""
	switch {
	case msg.HTML != "" && msg.Text != "":
		boundary := "wh-" + randomID()
		contentType = `multipart/alternative; boundary="` + boundary + `"`
		var b bytes.Buffer
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
		b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		b.WriteString(base64Lines(msg.Text))
		b.WriteString("\r\n--" + boundary + "\r\n")
		b.WriteString("Content-Type: text/html; charset=utf-8\r\n")
		b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		b.WriteString(base64Lines(msg.HTML))
		b.WriteString("\r\n--" + boundary + "--\r\n")
		body = b.Bytes()
	case msg.HTML != "":
		contentType = "text/html; charset=utf-8"
		body = []byte(base64Lines(msg.HTML))
	default:
		contentType = "text/plain; charset=utf-8"
		body = []byte(base64Lines(msg.Text))
	}

	hdrs := []mailHeader{
		{"From", mimeEncodeAddress(sanitizeHeader(msg.From))},
		{"To", strings.Join(msg.To, ", ")},
		{"Subject", mimeEncodeWord(sanitizeHeader(msg.Subject))},
		{"Date", time.Now().Format(time.RFC1123Z)},
		{"Message-ID", "<" + randomID() + "@" + domain + ">"},
		{"MIME-Version", "1.0"},
		{"Content-Type", contentType},
	}
	if contentType != "" && !strings.HasPrefix(contentType, "multipart/") {
		hdrs = append(hdrs, mailHeader{"Content-Transfer-Encoding", "base64"})
	}
	for k, v := range msg.Headers {
		switch strings.ToLower(k) {
		case "from", "to", "subject", "date", "message-id", "mime-version", "content-type", "content-transfer-encoding", "dkim-signature":
			continue // these headers are built here
		}
		name := sanitizeHeader(k)
		if name == "" || strings.ContainsAny(name, ": \t") {
			continue // a colon or space in a header name is an injection attempt
		}
		hdrs = append(hdrs, mailHeader{name, sanitizeHeader(v)})
	}

	var out bytes.Buffer
	sigs, err := m.dkimSignatures(hdrs, body)
	if err != nil {
		return nil, err
	}
	for _, sig := range sigs {
		out.WriteString(sig + "\r\n")
	}
	for _, h := range hdrs {
		out.WriteString(h.Name + ": " + h.Value + "\r\n")
	}
	out.WriteString("\r\n")
	out.Write(body)
	return out.Bytes(), nil
}

// mailHeader is a message header, kept in the order in which it is sent
// and signed.
type mailHeader struct {
	Name  string
	Value string
}

// dkimSignatures returns the DKIM-Signature header lines: Ed25519 (RFC 8463)
// and RSA, whichever keys are configured. Receivers that do not know
// ed25519-sha256 ignore that signature and check the RSA one.
func (m *mailer) dkimSignatures(hdrs []mailHeader, body []byte) ([]string, error) {
	mc := m.config()
	if mc.DKIMDomain == "" {
		return nil, nil
	}
	var out []string
	if ed := m.dkimEdKey(); ed != nil && mc.DKIMEd25519Selector != "" {
		sig, err := dkimSign(hdrs, body, mc.DKIMDomain, mc.DKIMEd25519Selector, "ed25519-sha256", func(sum []byte) ([]byte, error) {
			return ed25519.Sign(ed, sum), nil // PureEdDSA over the SHA-256 hash (RFC 8463 §3)
		})
		if err != nil {
			return nil, err
		}
		out = append(out, sig)
	}
	if key := m.dkimKey(); key != nil && mc.DKIMSelector != "" {
		sig, err := dkimSign(hdrs, body, mc.DKIMDomain, mc.DKIMSelector, "rsa-sha256", func(sum []byte) ([]byte, error) {
			return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum)
		})
		if err != nil {
			return nil, err
		}
		out = append(out, sig)
	}
	return out, nil
}

// dkimSign builds one DKIM-Signature header line (relaxed/relaxed).
func dkimSign(hdrs []mailHeader, body []byte, domain, selector, algo string, sign func(sum []byte) ([]byte, error)) (string, error) {
	bh := sha256.Sum256(dkimCanonBodyRelaxed(body))

	// Only headers that are actually present are signed.
	want := []string{"from", "to", "subject", "date", "message-id", "mime-version", "content-type"}
	var names []string
	var canon strings.Builder
	for _, want := range want {
		for _, h := range hdrs {
			if strings.EqualFold(h.Name, want) {
				canon.WriteString(dkimCanonHeaderRelaxed(h.Name, h.Value))
				canon.WriteString("\r\n")
				names = append(names, want)
				break
			}
		}
	}

	tag := fmt.Sprintf("v=1; a=%s; c=relaxed/relaxed; d=%s; s=%s; t=%d; h=%s; bh=%s; b=",
		algo, domain, selector, time.Now().Unix(),
		strings.Join(names, ":"), base64.StdEncoding.EncodeToString(bh[:]))

	// DKIM-Signature itself is signed with an empty b= and WITHOUT the final
	// CRLF, as RFC 6376 requires; otherwise the signature does not verify.
	canon.WriteString(dkimCanonHeaderRelaxed("DKIM-Signature", tag))

	sum := sha256.Sum256([]byte(canon.String()))
	sig, err := sign(sum[:])
	if err != nil {
		return "", fmt.Errorf("dkim: signing: %w", err)
	}
	return "DKIM-Signature: " + tag + base64.StdEncoding.EncodeToString(sig), nil
}

// dkimCanonHeaderRelaxed is RFC 6376 relaxed header canonicalization:
// lower-case name, unfolded lines, runs of WSP reduced to one space.
func dkimCanonHeaderRelaxed(name, value string) string {
	v := strings.ReplaceAll(value, "\r\n", " ")
	v = strings.ReplaceAll(v, "\n", " ")
	v = strings.ReplaceAll(v, "\t", " ")
	for strings.Contains(v, "  ") {
		v = strings.ReplaceAll(v, "  ", " ")
	}
	return strings.ToLower(strings.TrimSpace(name)) + ":" + strings.TrimSpace(v)
}

// dkimCanonBodyRelaxed is relaxed body canonicalization: trailing whitespace
// is removed, runs of WSP are reduced, empty lines at the end are dropped.
func dkimCanonBodyRelaxed(body []byte) []byte {
	lines := strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
	for i, ln := range lines {
		ln = strings.ReplaceAll(ln, "\t", " ")
		for strings.Contains(ln, "  ") {
			ln = strings.ReplaceAll(ln, "  ", " ")
		}
		lines[i] = strings.TrimRight(ln, " ")
	}
	end := len(lines)
	for end > 0 && lines[end-1] == "" {
		end--
	}
	if end == 0 {
		return nil
	}
	return []byte(strings.Join(lines[:end], "\r\n") + "\r\n")
}

// loadEd25519Key reads a PKCS#8 PEM Ed25519 private key.
func loadEd25519Key(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, errors.New("file does not look like PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse key: %w", err)
	}
	k, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key type %T, want Ed25519", parsed)
	}
	return k, nil
}

// loadRSAKey reads a PEM private key (PKCS#1 or PKCS#8).
func loadRSAKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, errors.New("file does not look like PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse key: %w", err)
	}
	k, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key type %T, but DKIM signing here requires RSA", parsed)
	}
	return k, nil
}

// queueLen returns how many messages are waiting to be sent.
func (m *mailer) queueLen() int {
	if m.srv.db == nil {
		return 0
	}
	return m.srv.db.Count(mailColl)
}

// queueSnapshot returns the queue for the Admin API (without message bodies).
func (m *mailer) queueSnapshot(limit int) []map[string]any {
	if m.srv.db == nil {
		return nil
	}
	if limit <= 0 {
		limit = 100
	}
	res := m.srv.db.Find(mailColl, dbQuery{SortBy: "next_try", Limit: limit})
	out := make([]map[string]any, 0, len(res))
	for _, r := range res {
		var msg outgoingMail
		if err := json.Unmarshal(r.Doc, &msg); err != nil {
			continue
		}
		item := map[string]any{
			"id":       r.ID,
			"to":       msg.To,
			"subject":  msg.Subject,
			"state":    msg.State,
			"attempts": msg.Attempts,
			"created":  msg.CreatedAt.Format(time.RFC3339),
			"next_try": msg.NextTry.Format(time.RFC3339),
		}
		if msg.LastError != "" {
			item["last_error"] = msg.LastError
		}
		out = append(out, item)
	}
	return out
}

// addrOnly extracts the address from "Name <user@host>".
func addrOnly(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "<"); i >= 0 {
		if j := strings.Index(s[i:], ">"); j > 0 {
			s = s[i+1 : i+j]
		}
	}
	s = strings.TrimSpace(s)
	// A space, line break or separator inside an address is an attempt
	// to add an extra command to the SMTP dialogue (MAIL FROM / RCPT TO).
	if !strings.Contains(s, "@") || strings.ContainsAny(s, " \t\r\n,;<>\"") {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] == 0x7f {
			return ""
		}
	}
	return s
}

// sanitizeHeader removes CR and LF from a header value. Without that, text
// from a feedback form ("Subject\r\nBcc: victim@example.com") could
// add its own headers and recipients.
func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

// mimeEncodeWord encodes a header value if it contains non-ASCII characters.
func mimeEncodeWord(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return mime.BEncoding.Encode("utf-8", s)
		}
	}
	return s
}

// mimeEncodeAddress encodes only the display name; the address itself is
// left unchanged: "User <ivan@example.com>".
func mimeEncodeAddress(s string) string {
	s = strings.TrimSpace(s)
	i := strings.LastIndex(s, "<")
	if i < 0 {
		return s
	}
	return strings.TrimSpace(mimeEncodeWord(strings.TrimSpace(s[:i]))) + " " + s[i:]
}

// base64Lines encodes the body in base64 with 76-character lines,
// as MIME requires.
func base64Lines(s string) string {
	enc := base64.StdEncoding.EncodeToString([]byte(s))
	var b strings.Builder
	for len(enc) > 76 {
		b.WriteString(enc[:76])
		b.WriteString("\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc)
	return b.String()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ============================================================================
// BACKUPS
//
// A backup is a regular tar.gz that any archiver can read; unpacking it does
// not need webhost itself:
//
//	meta.json         manifest: when it was made and what is inside
//	config.json       configuration at the time of the backup
//	certs/...         local CA, certificates and keys
//	db/snapshot.bin   consistent snapshot of the embedded database
//	sites/<name>/...  site content (if include_sites)
//	extra/<name>/...  additional paths from the config
//
// Written to .part and renamed at the end: a backup interrupted halfway
// never looks complete.
// ============================================================================

// backupManifest describes a backup's contents in human-readable form.
type backupManifest struct {
	Version   string    `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	Host      string    `json:"host"`
	OS        string    `json:"os"`
	DataDir   string    `json:"data_dir"`
	Config    string    `json:"config"`
	Sites     []string  `json:"sites,omitempty"`
	WithSites bool      `json:"with_sites"`
	Extra     []string  `json:"extra,omitempty"`
}

// backupDir returns where backups are stored.
func (s *Server) backupDir() string {
	cfg := s.getConfig()
	if cfg.Backup.Dir != "" {
		return cfg.Backup.Dir
	}
	return filepath.Join(cfg.DataDir, "backups")
}

// makeBackup creates a backup archive and returns the path to it.
func (s *Server) makeBackup() (string, error) {
	cfg := s.getConfig()
	dir := s.backupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// Backups hold the CA key and the admin token: an existing directory
	// that others can read is tightened (MkdirAll leaves its mode alone).
	if fi, err := os.Stat(dir); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, fi.Mode().Perm()&0o700); err == nil {
			s.log.Warnf("backup: %s was accessible to other users (%v), mode set to %v", dir, fi.Mode().Perm(), fi.Mode().Perm()&0o700)
		}
	}
	now := time.Now()
	stamp := now.Format("20060102-150405")
	final := filepath.Join(dir, "backup-"+stamp+".tar.gz")
	// "_NN" sorts after ".tar.gz", so the rotation order is kept.
	for i := 2; fileExists(final) && i <= 99; i++ {
		final = filepath.Join(dir, fmt.Sprintf("backup-%s_%02d.tar.gz", stamp, i))
	}
	part := final + ".part"

	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	done := false
	defer func() {
		if !done {
			f.Close()
			os.Remove(part)
		}
	}()

	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	man := backupManifest{
		Version:   version,
		CreatedAt: now,
		OS:        runtime.GOOS + "/" + runtime.GOARCH,
		DataDir:   cfg.DataDir,
		Config:    s.cfgPath,
		WithSites: cfg.Backup.IncludeSites,
		Extra:     cfg.Backup.Extra,
	}
	man.Host, _ = os.Hostname()
	for _, site := range cfg.Sites {
		man.Sites = append(man.Sites, site.Name)
	}
	meta, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return "", err
	}
	if err := tarAddBytes(tw, "meta.json", meta, now); err != nil {
		return "", err
	}
	if fileExists(s.cfgPath) {
		if err := tarAddFile(tw, "config.json", s.cfgPath); err != nil {
			return "", err
		}
	}
	if certDir := filepath.Join(cfg.DataDir, "certs"); dirExists(certDir) {
		if err := tarAddTree(tw, "certs", certDir); err != nil {
			return "", err
		}
	}
	for _, d := range appDataDirs {
		if p := filepath.Join(cfg.DataDir, d); dirExists(p) {
			if err := tarAddTree(tw, "data/"+d, p); err != nil {
				return "", err
			}
		}
	}

	// The DB snapshot goes through a temporary file: tar must know the size in
	// advance, and a second in-memory copy of the whole database is best avoided.
	if s.db != nil {
		snap, err := os.CreateTemp(dir, "snapshot-*.tmp")
		if err != nil {
			return "", err
		}
		tmpName := snap.Name()
		werr := s.db.Snapshot(snap)
		if cerr := snap.Close(); werr == nil {
			werr = cerr
		}
		if werr == nil {
			werr = tarAddFile(tw, "db/snapshot.bin", tmpName)
		}
		os.Remove(tmpName)
		if werr != nil {
			return "", fmt.Errorf("DB snapshot: %w", werr)
		}
	}

	if cfg.Backup.IncludeSites {
		for _, site := range cfg.Sites {
			if site.Root == "" || site.Type == "proxy" || site.Type == "redirect" {
				continue
			}
			root, err := evalRootAbs(site.Root)
			if err != nil || !dirExists(root) {
				continue
			}
			if pathInside(root, dir) {
				s.log.Warnf("backup: site %s skipped: its root %s contains the backup directory", site.Name, root)
				continue
			}
			if err := tarAddTree(tw, "sites/"+site.Name, root); err != nil {
				return "", err
			}
		}
	}
	dirReal, _ := evalRootAbs(dir)
	for _, p := range cfg.Backup.Extra {
		abs, err := evalRootAbs(p)
		if err != nil {
			continue
		}
		if pathInside(abs, dir) || pathInside(abs, dirReal) {
			// Archiving the backups directory re-packs every previous backup
			// (and the growing .part): size doubles with each run.
			s.log.Warnf("backup: extra path %s skipped: it contains the backup directory", abs)
			continue
		}
		switch {
		case dirExists(abs):
			if err := tarAddTree(tw, "extra/"+filepath.Base(abs), abs); err != nil {
				return "", err
			}
		case fileExists(abs):
			if err := tarAddFile(tw, "extra/"+filepath.Base(abs), abs); err != nil {
				return "", err
			}
		}
	}

	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(part, final); err != nil {
		return "", err
	}
	done = true

	keep := cfg.Backup.Keep
	if keep <= 0 {
		keep = 7
	}
	pruneBackups(dir, keep, s.log)
	return final, nil
}

// tarAddBytes archives a file already in memory.
func tarAddBytes(tw *tar.Writer, name string, data []byte, mtime time.Time) error {
	hdr := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     name,
		Mode:     0o600,
		Size:     int64(len(data)),
		ModTime:  mtime,
		Format:   tar.FormatPAX,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// tarAddFile archives a file from disk under the given name.
func tarAddFile(tw *tar.Writer, name, src string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	return tarAddOpened(tw, name, f)
}

// tarAddOpened writes an already opened regular file into the archive.
func tarAddOpened(tw *tar.Writer, name string, f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	hdr, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	hdr.Name = name
	hdr.Format = tar.FormatPAX
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	n, err := io.CopyN(tw, f, hdr.Size)
	if err == io.EOF && n < hdr.Size {
		// The file shrank between Stat and reading. Pad with zeros, otherwise
		// tar.Writer rightly treats the archive as corrupt.
		_, err = tw.Write(make([]byte, hdr.Size-n))
	}
	if err == io.EOF {
		err = nil
	}
	return err
}

// tarAddTree recursively adds the directory to the archive under prefix.
// A single unreadable file does not ruin the whole backup: it is skipped.
//
// The walk goes through os.Root (Go 1.24+): every open and directory read is
// confined to dir, so a directory that the site's owner swaps for a symlink
// to "/" between listing and descending cannot pull outside files (when the
// server runs as root, /etc/shadow) into the backup.
func tarAddTree(tw *tar.Writer, prefix, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil || rel == "." {
			return nil
		}
		name := prefix + "/" + rel
		info, err := d.Info()
		if err != nil {
			return nil
		}
		switch {
		case d.IsDir():
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return nil
			}
			hdr.Name = name + "/"
			hdr.Format = tar.FormatPAX
			return tw.WriteHeader(hdr)
		case info.Mode()&os.ModeSymlink != 0:
			target, lerr := root.Readlink(rel)
			if lerr != nil {
				return nil
			}
			hdr, err := tar.FileInfoHeader(info, target)
			if err != nil {
				return nil
			}
			hdr.Name = name
			hdr.Format = tar.FormatPAX
			return tw.WriteHeader(hdr)
		case info.Mode().IsRegular():
			f, err := root.OpenFile(rel, os.O_RDONLY, 0)
			if err != nil {
				return nil // vanished or now points outside the tree
			}
			defer f.Close()
			if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
				return nil
			}
			if err := tarAddOpened(tw, name, f); err != nil {
				return fmt.Errorf("%s: %w", filepath.Join(dir, rel), err)
			}
		}
		return nil
	})
}

// pruneBackups keeps the most recent backups. Names contain the date, so
// lexicographic order matches chronological order.
func pruneBackups(dir string, keep int, lg *Logger) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasPrefix(n, "backup-") || !strings.HasSuffix(n, ".tar.gz") {
			continue
		}
		names = append(names, n)
	}
	if len(names) <= keep {
		return
	}
	slices.Sort(names)
	for _, n := range names[:len(names)-keep] {
		if err := os.Remove(filepath.Join(dir, n)); err == nil && lg != nil {
			lg.Infof("backup removed by rotation: %s", n)
		}
	}
}

// listBackups lists backups for the Admin API and the CLI.
func listBackups(dir string) []map[string]any {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(ents))
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasPrefix(n, "backup-") || !strings.HasSuffix(n, ".tar.gz") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, map[string]any{
			"name":     n,
			"path":     filepath.Join(dir, n),
			"size":     info.Size(),
			"modified": info.ModTime().Format(time.RFC3339),
		})
	}
	slices.SortFunc(out, func(a, b map[string]any) int {
		return strings.Compare(b["name"].(string), a["name"].(string))
	})
	return out
}

// safeJoin joins base and a relative path from the archive without letting it
// escape base ("./../etc/passwd" and absolute paths are rejected).
func safeJoin(base, rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("suspicious path in archive: %s", rel)
	}
	full := filepath.Join(base, clean)
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	fullAbs, err := filepath.Abs(full)
	if err != nil {
		return "", err
	}
	if fullAbs != baseAbs && !strings.HasPrefix(fullAbs, baseAbs+string(filepath.Separator)) {
		return "", fmt.Errorf("suspicious path in archive: %s", rel)
	}
	return full, nil
}

// restoreBackup restores a backup in place. Config and DB are replaced;
// the previous config is kept next to it with a .bak suffix. Sites only
// with withSites: overwriting live content should be a separate decision.
//
// It returns a report of what was restored where.
func (s *Server) restoreBackup(archive string, withSites bool) (map[string]any, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("not a gzip archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	cfg := s.getConfig()
	siteRoots := map[string]string{}
	for _, site := range cfg.Sites {
		if site.Root == "" {
			continue
		}
		if root, err := filepath.Abs(site.Root); err == nil {
			siteRoots[site.Name] = root
		}
	}
	certDir := filepath.Join(cfg.DataDir, "certs")
	var certRoot *os.Root
	defer func() {
		if certRoot != nil {
			_ = certRoot.Close()
		}
	}()

	report := map[string]any{}
	var skipped []string
	files := 0

	// Site contents are unpacked into a fresh directory per site and switched
	// in only after the whole archive was read: writing over the live root
	// left files created after the backup in place, and a failure half-way
	// left the site mixed.
	staged := map[string]*stagedRestore{}
	committed := false
	defer func() {
		for _, st := range staged {
			st.close()
			if !committed {
				_ = os.RemoveAll(st.dir)
			}
		}
	}()
	// Symlinks from the archive are created only after every file has been
	// written, and then checked on disk: a chain of links that each look
	// harmless on their own ("d/b -> ../..", "a -> d/b/../..") used to let
	// later entries ("a/x") be written outside the site.
	var links []pendingLink

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return report, err
		}
		name := filepath.ToSlash(filepath.Clean("/" + hdr.Name))[1:]
		if name == "" {
			continue
		}
		if hdr.Typeflag == tar.TypeDir && !strings.HasPrefix(name, "sites/") {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir && hdr.Typeflag != tar.TypeSymlink {
			skipped = append(skipped, name)
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink && !strings.HasPrefix(name, "sites/") {
			// A symlink entry has no content: writing it as a file produced an
			// empty file. Outside site contents there is nothing to link.
			skipped = append(skipped, name)
			continue
		}
		switch {
		case name == "meta.json":
			var man backupManifest
			if data, err := io.ReadAll(io.LimitReader(tr, 1<<20)); err == nil {
				_ = json.Unmarshal(data, &man)
				report["created_at"] = man.CreatedAt.Format(time.RFC3339)
				report["from_host"] = man.Host
				report["from_version"] = man.Version
			}

		case name == "config.json":
			if fileExists(s.cfgPath) {
				_ = copyFile(s.cfgPath, s.cfgPath+".bak", 0o600)
			}
			if err := writeStreamAtomic(s.cfgPath, tr, 0o600); err != nil {
				return report, fmt.Errorf("config: %w", err)
			}
			report["config"] = s.cfgPath
			files++

		case name == "db/snapshot.bin":
			if s.db == nil {
				skipped = append(skipped, name)
				continue
			}
			if err := s.db.Restore(tr); err != nil {
				return report, fmt.Errorf("DB: %w", err)
			}
			report["database"] = "restored"
			files++

		case strings.HasPrefix(name, "data/"):
			dst, err := s.app.restorePath(strings.TrimPrefix(name, "data/"))
			if err != nil {
				skipped = append(skipped, name)
				continue
			}
			if err := writeStreamAtomic(dst, tr, 0o600); err != nil {
				return report, err
			}
			files++

		case strings.HasPrefix(name, "certs/"):
			rel := strings.TrimPrefix(name, "certs/")
			if _, err := safeJoin(certDir, rel); err != nil {
				skipped = append(skipped, name)
				continue
			}
			if certRoot == nil {
				if err := os.MkdirAll(certDir, 0o700); err != nil {
					return report, err
				}
				root, err := os.OpenRoot(certDir)
				if err != nil {
					return report, err
				}
				certRoot = root
			}
			relPath := filepath.FromSlash(rel)
			// Writes stay inside certs/: a pre-existing symlink must not
			// redirect a restored file outside the directory (or onto another
			// name inside it).
			if relPath == "." || rootPathHasSymlink(certRoot, relPath) {
				skipped = append(skipped, name)
				continue
			}
			// Certificates and keys stay private whatever the archive says.
			if err := writeStreamInRoot(certRoot, relPath, tr, 0o600); err != nil {
				return report, err
			}
			files++

		case strings.HasPrefix(name, "sites/"):
			if !withSites {
				continue
			}
			rest := strings.TrimPrefix(name, "sites/")
			slash := strings.Index(rest, "/")
			if slash <= 0 {
				continue
			}
			siteName, rel := rest[:slash], rest[slash+1:]
			root, ok := siteRoots[siteName]
			if !ok {
				skipped = append(skipped, name)
				continue
			}
			st := staged[siteName]
			if st == nil {
				if st, err = newStagedRestore(root); err != nil {
					return report, fmt.Errorf("site %s: %w", siteName, err)
				}
				staged[siteName] = st
				if st.rootDir, err = os.OpenRoot(st.dir); err != nil {
					return report, fmt.Errorf("site %s: %w", siteName, err)
				}
			}
			dst, err := safeJoin(st.dir, rel)
			if err != nil {
				skipped = append(skipped, name)
				continue
			}
			relPath, err := filepath.Rel(st.dir, dst)
			if err != nil || relPath == "." {
				skipped = append(skipped, name)
				continue
			}
			// All writes go through os.Root: no path can leave st.dir, even
			// through a symlink that already exists in it.
			switch hdr.Typeflag {
			case tar.TypeDir:
				if err := st.rootDir.MkdirAll(relPath, fs.FileMode(hdr.Mode)&0o777&^0o022|0o700); err != nil {
					return report, err
				}
			case tar.TypeSymlink:
				target := hdr.Linkname
				resolved := filepath.Clean(filepath.Join(filepath.Dir(dst), target))
				if target == "" || filepath.IsAbs(target) || !pathInside(st.dir, resolved) {
					skipped = append(skipped, name)
					continue
				}
				links = append(links, pendingLink{st: st, rel: relPath, target: target, name: name})
			default:
				if err := writeStreamInRoot(st.rootDir, relPath, tr, fs.FileMode(hdr.Mode)&0o777&^0o022); err != nil {
					return report, err
				}
				files++
			}

		default:
			// extra/... and anything unknown: writing to arbitrary paths taken
			// from the archive is a bad idea, so unpacking such files is left
			// to manual work.
			skipped = append(skipped, name)
		}
	}

	made, bad := createRestoredLinks(links)
	files += made
	skipped = append(skipped, bad...)

	report["files"] = files
	if len(skipped) > 0 {
		if len(skipped) > 20 {
			skipped = append(skipped[:20], fmt.Sprintf("… and %d more", len(skipped)-20))
		}
		report["skipped"] = skipped
	}
	if !withSites {
		report["note"] = "site contents were not restored (pass -sites)"
	}

	// The archive was read completely: switch the restored sites in.
	committed = true // from here on each commit cleans up after itself
	if len(staged) > 0 {
		names := make([]string, 0, len(staged))
		for n := range staged {
			names = append(names, n)
		}
		slices.Sort(names)
		restored := []string{}
		var failed []string
		for _, n := range names {
			if err := staged[n].commit(); err != nil {
				failed = append(failed, n+": "+err.Error())
				continue
			}
			restored = append(restored, n)
		}
		report["sites"] = restored
		if len(failed) > 0 {
			return report, fmt.Errorf("switching restored sites: %s", strings.Join(failed, "; "))
		}
	}
	return report, nil
}

// stagedRestore is one site's content being unpacked next to its live root.
type stagedRestore struct {
	root    string   // site root from the config (absolute)
	target  string   // what gets replaced: the resolved root for plain directories
	dir     string   // directory being filled from the archive
	rootDir *os.Root // dir opened as an os.Root; every write goes through it
	managed bool     // root is a release symlink (or copy) managed by webhost
}

func (st *stagedRestore) close() {
	if st.rootDir != nil {
		_ = st.rootDir.Close()
		st.rootDir = nil
	}
}

// pendingLink is a symlink from the archive, created after all files.
type pendingLink struct {
	st          *stagedRestore
	rel, target string
	name        string // archive entry name, for the report
}

// createRestoredLinks creates the archive's symlinks and then removes every
// link that, resolved on disk, does not stay inside its site (or dangles).
// It returns how many links remain and the names of those skipped.
func createRestoredLinks(links []pendingLink) (made int, skipped []string) {
	var created []pendingLink
	for _, l := range links {
		if err := l.st.rootDir.MkdirAll(filepath.Dir(l.rel), 0o755); err != nil {
			skipped = append(skipped, l.name)
			continue
		}
		if err := l.st.rootDir.Symlink(l.target, l.rel); err != nil {
			skipped = append(skipped, l.name) // e.g. a directory of that name exists
			continue
		}
		created = append(created, l)
	}
	// Removing one link can only make others dangle, never escape, but
	// repeat until nothing changes to be sure.
	for changed := true; changed; {
		changed = false
		kept := created[:0]
		for _, l := range created {
			top, err := filepath.EvalSymlinks(l.st.dir)
			real, rerr := filepath.EvalSymlinks(filepath.Join(l.st.dir, l.rel))
			if err != nil || rerr != nil || (real != top && !pathInside(top, real)) {
				_ = l.st.rootDir.Remove(l.rel)
				skipped = append(skipped, l.name)
				changed = true
				continue
			}
			kept = append(kept, l)
		}
		created = kept
	}
	return len(created), skipped
}

// rootPathHasSymlink reports whether any existing component of rel under root
// is a symlink. A missing component is fine: MkdirAll will create a real directory.
func rootPathHasSymlink(root *os.Root, rel string) bool {
	rel = filepath.Clean(rel)
	if rel == "." || rel == "" {
		return false
	}
	cur := ""
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur += string(os.PathSeparator) + part
		}
		fi, err := root.Lstat(cur)
		if err != nil {
			return false
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

// writeStreamInRoot is writeStreamAtomic confined to an os.Root: the file is
// written to a temporary name next to rel and renamed into place.
func writeStreamInRoot(root *os.Root, rel string, r io.Reader, mode fs.FileMode) error {
	if mode == 0 {
		mode = 0o644
	}
	dir := filepath.Dir(rel)
	if err := root.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".restore-"+randomID())
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Chmod(tmp, mode)
	}
	if err == nil {
		if runtime.GOOS == "windows" {
			_ = root.Remove(rel)
		}
		err = root.Rename(tmp, rel)
	}
	if err != nil {
		_ = root.Remove(tmp)
	}
	return err
}

func newStagedRestore(root string) (*stagedRestore, error) {
	st := &stagedRestore{root: root, target: root, managed: releasesManaged(root)}
	var parent, prefix string
	if st.managed {
		// A managed site gets the restored content as a new release.
		parent = releasesDir(root)
		prefix = time.Now().Format("20060102-150405") + "-restore-"
	} else {
		if real, err := filepath.EvalSymlinks(root); err == nil {
			st.target = real
		}
		parent = filepath.Dir(st.target)
		prefix = "." + filepath.Base(st.target) + ".restore-"
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(parent, prefix)
	if err != nil {
		return nil, err
	}
	// MkdirTemp creates 0700; keep the live root's mode (PHP-FPM and other
	// readers often run as a different user).
	mode := fs.FileMode(0o755)
	if fi, err := os.Stat(root); err == nil && fi.IsDir() {
		mode = fi.Mode().Perm() | 0o700
	}
	if err := os.Chmod(dir, mode); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	st.dir = dir
	return st, nil
}

// commit switches the restored content in. On failure the staged copy is
// removed and the live site is left as it was.
func (st *stagedRestore) commit() error {
	if st.managed {
		if err := swapRelease(st.root, st.dir); err != nil {
			_ = os.RemoveAll(st.dir)
			return err
		}
		return nil
	}
	old := ""
	if _, err := os.Lstat(st.target); err == nil {
		old = st.target + ".old-" + randomID()
		if err := os.Rename(st.target, old); err != nil {
			_ = os.RemoveAll(st.dir)
			return err
		}
	}
	if err := os.Rename(st.dir, st.target); err != nil {
		if old != "" {
			_ = os.Rename(old, st.target)
		}
		_ = os.RemoveAll(st.dir)
		return err
	}
	if old != "" {
		_ = os.RemoveAll(old)
	}
	return nil
}

// writeStreamAtomic writes a stream to a file via a temporary file and rename.
func writeStreamAtomic(dst string, r io.Reader, mode fs.FileMode) error {
	if mode == 0 {
		mode = 0o644
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".restore-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, err = io.Copy(tmp, r)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmpName, mode)
	}
	if err == nil {
		// Windows rename does not work on top of an existing file.
		if runtime.GOOS == "windows" {
			os.Remove(dst)
		}
		err = os.Rename(tmpName, dst)
	}
	if err != nil {
		os.Remove(tmpName)
	}
	return err
}

// ============================================================================
// Supervisor of external processes
//
// PHP-FPM, a queue worker, anything else: the server starts the process, sends
// its output to the log, restarts it per policy with a doubling pause and
// stops it gracefully (signal, then kill after a timeout).
//
// The idea is the same as systemd, but without systemd: on Windows, in a
// FROM scratch container and on a BSD machine it behaves the same.
// ============================================================================

const (
	procRunning = "running"
	procBackoff = "backoff"
	procStopped = "stopped"
	procFailed  = "failed"
)

// managedProc is one process under supervision.
type managedProc struct {
	cfg  ProcessConfig
	hash string // config fingerprint: shows whether it changed

	mu        sync.Mutex
	state     string
	pid       int
	starts    int
	fails     int
	lastErr   string
	startedAt time.Time
	nextTry   time.Time
	cmd       *exec.Cmd

	cancel context.CancelFunc
	done   chan struct{} // closed when supervise has returned (process gone)
}

func (p *managedProc) setState(state, errMsg string) {
	p.mu.Lock()
	p.state = state
	if errMsg != "" {
		p.lastErr = errMsg
	}
	p.mu.Unlock()
}

func (p *managedProc) snapshot() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := map[string]any{
		"name":    p.cfg.Name,
		"command": p.cfg.Command,
		"state":   p.state,
		"starts":  p.starts,
		"fails":   p.fails,
	}
	if p.pid > 0 && p.state == procRunning {
		m["pid"] = p.pid
		m["uptime_sec"] = int(time.Since(p.startedAt).Seconds())
	}
	if p.lastErr != "" {
		m["last_error"] = p.lastErr
	}
	if p.state == procBackoff && !p.nextTry.IsZero() {
		m["next_try"] = p.nextTry.Format(time.RFC3339)
	}
	return m
}

// supervisor manages a set of processes and their life cycle.
type supervisor struct {
	srv *Server
	lg  *Logger

	mu    sync.RWMutex
	procs map[string]*managedProc
	wg    sync.WaitGroup
}

func newSupervisor(srv *Server) *supervisor {
	return &supervisor{srv: srv, lg: srv.log, procs: map[string]*managedProc{}}
}

// procHash is a fingerprint of a process's config, used on reload to
// decide whether the process must be restarted.
func procHash(pc ProcessConfig) string {
	data, _ := json.Marshal(pc)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

// start launches all processes from the config.
func (sup *supervisor) start(ctx context.Context, cfg *Config) {
	started := 0
	for i := range cfg.Processes {
		pc := cfg.Processes[i]
		if pc.Enabled != nil && !*pc.Enabled {
			continue
		}
		if pc.Name == "" {
			pc.Name = fmt.Sprintf("proc-%d", i+1)
		}
		if pc.Command == "" {
			sup.lg.Errorf("proc %s: command not set — skipped", pc.Name)
			continue
		}
		if sup.spawn(ctx, pc) {
			started++
		}
	}
	if started > 0 {
		sup.lg.Infof("supervisor: watching %d process(es)", started)
	}
}

// spawn registers the process and starts its supervising goroutine.
func (sup *supervisor) spawn(ctx context.Context, pc ProcessConfig) bool {
	sup.mu.Lock()
	if _, exists := sup.procs[pc.Name]; exists {
		sup.mu.Unlock()
		sup.lg.Errorf("proc %s: name already taken — skipped", pc.Name)
		return false
	}
	pctx, cancel := context.WithCancel(ctx)
	p := &managedProc{cfg: pc, hash: procHash(pc), state: procBackoff, cancel: cancel, done: make(chan struct{})}
	sup.procs[pc.Name] = p
	sup.mu.Unlock()

	sup.wg.Add(1)
	go sup.supervise(pctx, p)
	return true
}

// reload compares the config with what is running: changed and removed
// processes are stopped, new ones started; unchanged ones are left alone.
func (sup *supervisor) reload(ctx context.Context, cfg *Config) {
	want := map[string]ProcessConfig{}
	for i := range cfg.Processes {
		pc := cfg.Processes[i]
		if pc.Enabled != nil && !*pc.Enabled {
			continue
		}
		if pc.Name == "" {
			pc.Name = fmt.Sprintf("proc-%d", i+1)
		}
		if pc.Command == "" {
			continue
		}
		want[pc.Name] = pc
	}

	sup.mu.RLock()
	current := make(map[string]string, len(sup.procs))
	for name, p := range sup.procs {
		current[name] = p.hash
	}
	sup.mu.RUnlock()

	var stopping []*managedProc
	var respawn []ProcessConfig
	for name, h := range current {
		pc, keep := want[name]
		if keep && procHash(pc) == h {
			continue
		}
		if p := sup.stop(name); p != nil {
			stopping = append(stopping, p)
		}
		if keep {
			sup.lg.Infof("proc %s: configuration changed — restarting", name)
			respawn = append(respawn, pc)
		} else {
			sup.lg.Infof("proc %s: removed from configuration — stopped", name)
		}
	}
	// The old instances must be gone before the new ones start: both at once
	// fight over the same socket/port and run the same work twice.
	for _, p := range stopping {
		sup.waitStopped(p)
	}
	for _, pc := range respawn {
		sup.spawn(ctx, pc)
	}
	for name, pc := range want {
		if _, exists := current[name]; !exists {
			sup.spawn(ctx, pc)
		}
	}
}

// supervise runs the life cycle of a single process.
func (sup *supervisor) supervise(ctx context.Context, p *managedProc) {
	defer sup.wg.Done()
	defer close(p.done)

	base := time.Duration(p.cfg.BackoffSec) * time.Second
	if base <= 0 {
		base = time.Second
	}
	maxWait := time.Duration(p.cfg.BackoffMaxSec) * time.Second
	if maxWait < base {
		maxWait = 60 * time.Second
	}
	if maxWait < base {
		maxWait = base
	}
	policy := strings.ToLower(strings.TrimSpace(p.cfg.Restart))
	if policy == "" {
		policy = "always"
	}

	wait := base
	attempt := 0
	for {
		if ctx.Err() != nil {
			p.setState(procStopped, "")
			return
		}
		begin := time.Now()
		err := sup.runOnce(ctx, p)
		lived := time.Since(begin)

		if ctx.Err() != nil {
			p.setState(procStopped, "")
			return
		}
		attempt++
		if err != nil {
			p.mu.Lock()
			p.fails++
			p.lastErr = err.Error()
			p.mu.Unlock()
			sup.lg.Errorf("proc %s: exited with error: %v (ran for %s)", p.cfg.Name, err, lived.Round(time.Millisecond))
		} else {
			sup.lg.Warnf("proc %s: exited (ran for %s)", p.cfg.Name, lived.Round(time.Millisecond))
		}

		switch policy {
		case "never":
			p.setState(procStopped, "")
			return
		case "on-failure":
			if err == nil {
				p.setState(procStopped, "")
				return
			}
		}

		// A process that ran long enough counts as healthy: the pause and the
		// attempt counter are reset, otherwise rare crashes, once a day or so,
		// would eventually stretch the restart delay to hours.
		if lived > 60*time.Second {
			wait = base
			attempt = 0
		}
		if p.cfg.MaxRetries > 0 && attempt >= p.cfg.MaxRetries {
			p.setState(procFailed, fmt.Sprintf("gave up after %d attempts", attempt))
			sup.lg.Errorf("proc %s: %d consecutive failures — will not restart again", p.cfg.Name, attempt)
			return
		}

		p.mu.Lock()
		p.state = procBackoff
		p.nextTry = time.Now().Add(wait)
		p.mu.Unlock()
		sup.lg.Infof("proc %s: restarting in %s", p.cfg.Name, wait)

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			p.setState(procStopped, "")
			return
		case <-timer.C:
		}
		if wait *= 2; wait > maxWait {
			wait = maxWait
		}
	}
}

// runOnce starts the process and waits for it to end or for the context to be cancelled.
func (sup *supervisor) runOnce(ctx context.Context, p *managedProc) error {
	cmd := exec.Command(p.cfg.Command, p.cfg.Args...)
	if p.cfg.Dir != "" {
		cmd.Dir = p.cfg.Dir
	}
	if len(p.cfg.Env) > 0 {
		cmd.Env = append(os.Environ(), p.cfg.Env...)
	}
	// If the process leaves behind children that inherited its stdout,
	// cmd.Wait() would wait for EOF on the pipe forever, and a waiting goroutine
	// would leak with every restart. WaitDelay closes the pipes forcibly
	// five seconds after the process itself has died.
	cmd.WaitDelay = 5 * time.Second

	var logF *os.File
	if p.cfg.LogFile != "" {
		if err := os.MkdirAll(filepath.Dir(p.cfg.LogFile), 0o755); err == nil {
			f, err := os.OpenFile(p.cfg.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
			if err == nil {
				logF = f
				cmd.Stdout, cmd.Stderr = f, f
			} else {
				sup.lg.Errorf("proc %s: log %s: %v — writing to main log", p.cfg.Name, p.cfg.LogFile, err)
			}
		}
	}
	var lw *procLogWriter
	if logF == nil {
		lw = &procLogWriter{lg: sup.lg, name: p.cfg.Name}
		cmd.Stdout, cmd.Stderr = lw, lw
	}
	defer func() {
		if logF != nil {
			logF.Close()
		}
		if lw != nil {
			lw.flush()
		}
	}()

	if err := cmd.Start(); err != nil {
		p.setState(procBackoff, err.Error())
		return fmt.Errorf("start: %w", err)
	}
	p.mu.Lock()
	p.cmd = cmd
	p.pid = cmd.Process.Pid
	p.starts++
	p.startedAt = time.Now()
	p.state = procRunning
	p.mu.Unlock()
	sup.lg.Infof("proc %s: started, pid %d", p.cfg.Name, cmd.Process.Pid)

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		sup.terminate(p, cmd, done)
		return nil
	}
}

// terminate stops the process: first gracefully, then by force.
// Portability over elegance: os.Interrupt is not supported on Windows,
// so Kill is used there.
func (sup *supervisor) terminate(p *managedProc, cmd *exec.Cmd, done chan error) {
	timeout := time.Duration(p.cfg.StopTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if cmd.Process == nil {
		return
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		_ = cmd.Process.Kill()
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		sup.lg.Infof("proc %s: stopped", p.cfg.Name)
	case <-timer.C:
		sup.lg.Warnf("proc %s: did not exit within %s — killing", p.cfg.Name, timeout)
		_ = cmd.Process.Kill()
		// Wait for a limited time: the child process may leave
		// grandchildren holding stdout open, and then Wait never returns.
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			sup.lg.Errorf("proc %s: failed to wait for exit", p.cfg.Name)
		}
	}
	p.setState(procStopped, "")
}

// stop stops one process and removes it from supervision. It only signals: use
// waitStopped before starting a replacement.
func (sup *supervisor) stop(name string) *managedProc {
	sup.mu.Lock()
	p, ok := sup.procs[name]
	if ok {
		delete(sup.procs, name)
	}
	sup.mu.Unlock()
	if !ok {
		return nil
	}
	p.cancel()
	return p
}

// waitStopped waits until p's process has exited, bounded by its stop timeout
// plus the kill grace period of terminate.
func (sup *supervisor) waitStopped(p *managedProc) {
	limit := time.Duration(p.cfg.StopTimeoutSec) * time.Second
	if limit <= 0 {
		limit = 10 * time.Second
	}
	limit += 10 * time.Second
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-p.done:
	case <-t.C:
		sup.lg.Errorf("proc %s: still running after %s — starting the new instance anyway", p.cfg.Name, limit)
	}
}

// stopAll stops everything and waits for the supervising goroutines to finish.
func (sup *supervisor) stopAll() {
	sup.mu.Lock()
	procs := make([]*managedProc, 0, len(sup.procs))
	for _, p := range sup.procs {
		procs = append(procs, p)
	}
	sup.procs = map[string]*managedProc{}
	sup.mu.Unlock()
	for _, p := range procs {
		p.cancel()
	}
	sup.wg.Wait()
}

// restart restarts a process by name (for the Admin API).
func (sup *supervisor) restart(ctx context.Context, name string) error {
	sup.mu.RLock()
	p, ok := sup.procs[name]
	sup.mu.RUnlock()
	if !ok {
		return fmt.Errorf("process not found: %s", name)
	}
	pc := p.cfg
	if old := sup.stop(name); old != nil {
		// Starting the new instance while the old one was still shutting
		// down made them collide ("address already in use").
		sup.waitStopped(old)
	}
	if !sup.spawn(ctx, pc) {
		return fmt.Errorf("failed to restart %s", name)
	}
	return nil
}

// snapshot returns the state of the processes for the Admin API.
func (sup *supervisor) snapshot() []map[string]any {
	sup.mu.RLock()
	defer sup.mu.RUnlock()
	out := make([]map[string]any, 0, len(sup.procs))
	for _, p := range sup.procs {
		out = append(out, p.snapshot())
	}
	slices.SortFunc(out, func(a, b map[string]any) int {
		return strings.Compare(a["name"].(string), b["name"].(string))
	})
	return out
}

// procLogWriter turns the process output stream into log lines.
// An incomplete last line stays in the buffer until the next write.
type procLogWriter struct {
	lg   *Logger
	name string

	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *procLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		line, err := w.buf.ReadString('\n')
		if err != nil {
			// The line is not finished: keep the rest in the buffer.
			w.buf.WriteString(line)
			break
		}
		w.lg.Infof("%s | %s", w.name, strings.TrimRight(line, "\r\n"))
	}
	// A process that never writes a newline must not eat all the memory.
	if w.buf.Len() > 64<<10 {
		w.lg.Infof("%s | %s", w.name, w.buf.String())
		w.buf.Reset()
	}
	return len(p), nil
}

func (w *procLogWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s := strings.TrimRight(w.buf.String(), "\r\n"); s != "" {
		w.lg.Infof("%s | %s", w.name, s)
	}
	w.buf.Reset()
}

// ============================================================================
// Embedded database
//
// A document store on the standard library: data lives in memory, changes are
// written to a journal (WAL) on disk. It works like a typical embedded database:
//
//	write   → frame in the WAL (+CRC32) → fsync per policy → apply in memory
//	start   → read the snapshot → replay the WAL → ready
//	growth  → compaction: snapshot + truncate the journal
//
// Properties:
//   - atomicity: a WAL frame is applied entirely or not at all;
//     a torn tail of the journal (power failure mid-write) is cut off by CRC;
//   - transactions: several operations in one frame;
//   - secondary indexes in memory, including unique ones;
//   - snapshot and restore as a single byte stream.
//
// Deliberately missing: SQL, on-disk range indexes and data sets that
// do not fit into memory. For the sites this server hosts that is
// enough, and the complexity is much lower.
// ============================================================================

const (
	dbWALName      = "wal.log"
	dbSnapshotName = "snapshot.json"
	dbMaxFrame     = 64 << 20 // largest journal frame
)

// dbSyncMode: when to flush the journal to disk.
type dbSyncMode string

const (
	// dbSyncAlways: fsync after every transaction. Nothing is lost even on
	// a power loss, but every write waits for the disk.
	dbSyncAlways dbSyncMode = "always"
	// dbSyncInterval: fsync once per second in the background. The last
	// second of writes may be lost; throughput is several times higher.
	dbSyncInterval dbSyncMode = "interval"
	// dbSyncNever: rely on the OS. Fast, survives a crash of the process,
	// but not of the machine.
	dbSyncNever dbSyncMode = "never"
)

// dbOp is one elementary operation in the journal.
type dbOp struct {
	Op   string          `json:"o"` // put | del
	Coll string          `json:"c"`
	ID   string          `json:"i"`
	Doc  json.RawMessage `json:"d,omitempty"`
	TS   int64           `json:"t"`
}

// dbFrame: a group of operations applied as a whole.
type dbFrame struct {
	Ops []dbOp `json:"ops"`
}

// dbIndex is a secondary index for one field of a document.
type dbIndex struct {
	field  string
	unique bool
	vals   map[string]map[string]bool // value -> set of document ids
}

func newDBIndex(field string, unique bool) *dbIndex {
	return &dbIndex{field: field, unique: unique, vals: map[string]map[string]bool{}}
}

func (ix *dbIndex) add(id string, doc json.RawMessage) error {
	v, ok := docField(doc, ix.field)
	if !ok {
		return nil // documents without this field are not indexed
	}
	set := ix.vals[v]
	if set == nil {
		set = map[string]bool{}
		ix.vals[v] = set
	}
	if ix.unique {
		for other := range set {
			if other != id {
				return fmt.Errorf("unique constraint violated %s=%q (held by document %s)", ix.field, v, other)
			}
		}
	}
	set[id] = true
	return nil
}

func (ix *dbIndex) remove(id string, doc json.RawMessage) {
	v, ok := docField(doc, ix.field)
	if !ok {
		return
	}
	if set := ix.vals[v]; set != nil {
		delete(set, id)
		if len(set) == 0 {
			delete(ix.vals, v)
		}
	}
}

func (ix *dbIndex) lookup(v string) []string {
	set := ix.vals[v]
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// dbCollection is a named set of documents.
type dbCollection struct {
	name string
	docs map[string]json.RawMessage
	idx  map[string]*dbIndex
}

func newDBCollection(name string) *dbCollection {
	return &dbCollection{name: name, docs: map[string]json.RawMessage{}, idx: map[string]*dbIndex{}}
}

// DB is the storage itself.
type DB struct {
	walName    string // current journal; empty: the old name wal.log
	snapWAL    string // journal listed in the last read snapshot
	snapWALOut string // journal named in the snapshot being created
	mu         sync.RWMutex
	dir        string
	wal        *os.File
	lg         *Logger
	sync       dbSyncMode

	colls map[string]*dbCollection

	walBytes  int64
	unsynced  int64
	opsTotal  uint64
	closed    bool
	cancelBg  context.CancelFunc
	compactAt int64 // WAL size that triggers automatic compaction
}

// openDB opens or creates a database in the dir directory.
func openDB(dir string, mode dbSyncMode, lg *Logger) (*DB, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("database directory %s: %w", dir, err)
	}
	switch mode {
	case dbSyncAlways, dbSyncInterval, dbSyncNever:
	default:
		mode = dbSyncInterval
	}
	db := &DB{
		dir:       dir,
		lg:        lg,
		sync:      mode,
		colls:     map[string]*dbCollection{},
		compactAt: 32 << 20,
	}
	if err := db.loadSnapshot(); err != nil {
		return nil, err
	}
	replayed, truncated, err := db.replayWAL()
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, db.walFile()), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("database journal: %w", err)
	}
	db.wal = f
	db.removeStaleWALs()
	if st, err := f.Stat(); err == nil {
		db.walBytes = st.Size()
	}
	if lg != nil {
		lg.Infof("database: %d collections, %d documents, replayed journal ops: %d",
			len(db.colls), db.countDocs(), replayed)
		if truncated > 0 {
			lg.Warnf("database: discarded corrupt journal tail (%d bytes) — "+
				"usually caused by a sudden power loss", truncated)
		}
	}
	if mode == dbSyncInterval {
		ctx, cancel := context.WithCancel(context.Background())
		db.cancelBg = cancel
		go db.syncLoop(ctx)
	}
	return db, nil
}

func (db *DB) countDocs() int {
	n := 0
	for _, c := range db.colls {
		n += len(c.docs)
	}
	return n
}

// syncLoop flushes the journal to disk once a second if there is anything to flush.
func (db *DB) syncLoop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			db.mu.Lock()
			if db.unsynced > 0 && db.wal != nil && !db.closed {
				if err := db.wal.Sync(); err != nil && db.lg != nil {
					db.lg.Errorf("database: journal fsync: %v", err)
				}
				db.unsynced = 0
			}
			db.mu.Unlock()
		}
	}
}

// loadSnapshot reads the last snapshot, if any.
func (db *DB) loadSnapshot() error {
	f, err := os.Open(filepath.Join(db.dir, dbSnapshotName))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	if err := db.readSnapshotStream(bufio.NewReaderSize(f, 1<<16)); err != nil {
		return err
	}
	db.walName = db.snapWAL
	return nil
}

// walFile is the name of the current journal. The snapshot keeps the name of the
// journal that continues it, and every compaction opens a journal with a new name:
// a crash between writing the snapshot and switching the journal no longer leads
// to replaying operations already included in the snapshot.
func (db *DB) walFile() string {
	if db.walName == "" {
		return dbWALName
	}
	return db.walName
}

// removeStaleWALs removes logs that are not related to the current snapshot:
// leftovers of an interrupted compaction and the journal before it.
func (db *DB) removeStaleWALs() {
	entries, err := os.ReadDir(db.dir)
	if err != nil {
		return
	}
	cur := db.walFile()
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || n == cur {
			continue
		}
		if n == dbWALName || (strings.HasPrefix(n, "wal-") && strings.HasSuffix(n, ".log")) {
			_ = os.Remove(filepath.Join(db.dir, n))
		}
	}
}

// syncDir flushes directory entries to disk after a rename or file creation
// (on Windows a directory cannot be opened, so this is skipped).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// snapshotFile is the snapshot format: collections, documents and index definitions.
type snapshotFile struct {
	WAL     string                                `json:"wal,omitempty"` // journal that continues this snapshot
	Version int                                   `json:"version"`
	Created string                                `json:"created"`
	Indexes map[string][]snapshotIndex            `json:"indexes,omitempty"`
	Data    map[string]map[string]json.RawMessage `json:"data"`
}

type snapshotIndex struct {
	Field  string `json:"field"`
	Unique bool   `json:"unique"`
}

func (db *DB) readSnapshotStream(r io.Reader) error {
	var snap snapshotFile
	if err := json.NewDecoder(r).Decode(&snap); err != nil {
		if err == io.EOF {
			return nil
		}
		return fmt.Errorf("database snapshot corrupt: %w", err)
	}
	db.snapWAL = snap.WAL
	db.colls = map[string]*dbCollection{}
	for name, docs := range snap.Data {
		c := newDBCollection(name)
		maps.Copy(c.docs, docs)
		db.colls[name] = c
	}
	for name, idxs := range snap.Indexes {
		c := db.colls[name]
		if c == nil {
			c = newDBCollection(name)
			db.colls[name] = c
		}
		for _, si := range idxs {
			ix := newDBIndex(si.Field, si.Unique)
			for id, doc := range c.docs {
				// A uniqueness violation in the snapshot must not prevent startup:
				// the data is already written, and a person has to fix it.
				if err := ix.add(id, doc); err != nil && db.lg != nil {
					db.lg.Warnf("database: index %s.%s: %v", name, si.Field, err)
				}
			}
			c.idx[si.Field] = ix
		}
	}
	return nil
}

// replayWAL replays the journal over the snapshot.
// It returns the number of operations applied and the size of the discarded tail.
func (db *DB) replayWAL() (int, int64, error) {
	path := filepath.Join(db.dir, db.walFile())
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	defer f.Close()

	r := bufio.NewReaderSize(f, 1<<16)
	var (
		applied  int
		offset   int64
		hdr      [8]byte
		lastGood int64
	)
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			break // EOF or a break inside the header: the tail is cut off
		}
		length := binary.BigEndian.Uint32(hdr[0:4])
		want := binary.BigEndian.Uint32(hdr[4:8])
		if length == 0 || length > dbMaxFrame {
			break
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			break
		}
		if crc32.ChecksumIEEE(payload) != want {
			break // The frame was not written completely: nothing further can be read
		}
		var frame dbFrame
		if err := json.Unmarshal(payload, &frame); err != nil {
			break
		}
		for _, op := range frame.Ops {
			db.applyOp(op)
			applied++
		}
		offset += int64(len(hdr)) + int64(length)
		lastGood = offset
	}

	st, err := f.Stat()
	if err != nil {
		return applied, 0, err
	}
	truncated := st.Size() - lastGood
	if truncated > 0 {
		// Cut off the damaged tail, otherwise the next frame is written after the
		// garbage and the journal becomes unreadable for good.
		if err := os.Truncate(path, lastGood); err != nil {
			return applied, truncated, fmt.Errorf("truncating journal: %w", err)
		}
	}
	return applied, truncated, nil
}

// applyOp applies the operation in memory. Called with the lock held or
// at startup, when nothing runs concurrently.
func (db *DB) applyOp(op dbOp) {
	c := db.colls[op.Coll]
	if c == nil {
		if op.Op == "del" {
			return
		}
		c = newDBCollection(op.Coll)
		db.colls[op.Coll] = c
	}
	switch op.Op {
	case "put":
		if old, ok := c.docs[op.ID]; ok {
			for _, ix := range c.idx {
				ix.remove(op.ID, old)
			}
		}
		c.docs[op.ID] = op.Doc
		for _, ix := range c.idx {
			_ = ix.add(op.ID, op.Doc)
		}
	case "del":
		if old, ok := c.docs[op.ID]; ok {
			for _, ix := range c.idx {
				ix.remove(op.ID, old)
			}
			delete(c.docs, op.ID)
		}
	}
}

// writeFrame serializes the frame, computes the CRC and appends it to the journal.
// Called with the lock held.
func (db *DB) writeFrame(frame dbFrame) error {
	if db.closed {
		return errors.New("database is closed")
	}
	payload, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	if len(payload) > dbMaxFrame {
		return fmt.Errorf("transaction too large: %s", humanBytes(int64(len(payload))))
	}
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(hdr[4:8], crc32.ChecksumIEEE(payload))

	buf := make([]byte, 0, len(hdr)+len(payload))
	buf = append(buf, hdr[:]...)
	buf = append(buf, payload...)
	if _, err := db.wal.Write(buf); err != nil {
		// A torn frame in the middle would hide every frame written after it.
		_ = db.wal.Truncate(db.walBytes)
		return fmt.Errorf("journal write: %w", err)
	}
	db.walBytes += int64(len(buf))
	db.unsynced += int64(len(buf))
	db.opsTotal += uint64(len(frame.Ops))

	if db.sync == dbSyncAlways {
		if err := db.wal.Sync(); err != nil {
			return fmt.Errorf("journal fsync: %w", err)
		}
		db.unsynced = 0
	}
	return nil
}

// dbTx is a transaction: operations are collected and applied in one frame.
type dbTx struct {
	db  *DB
	ops []dbOp
	err error
}

// Tx runs fn in a transaction. If fn returns an error, none of its
// operations reach the journal or memory.
func (db *DB) Tx(fn func(tx *dbTx) error) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	tx := &dbTx{db: db}
	if err := fn(tx); err != nil {
		return err
	}
	if tx.err != nil {
		return tx.err
	}
	if len(tx.ops) == 0 {
		return nil
	}
	// First check the unique indexes against the whole set of operations:
	// a conflict found after writing to the journal could not be undone.
	if err := db.validateOps(tx.ops); err != nil {
		return err
	}
	if err := db.writeFrame(dbFrame{Ops: tx.ops}); err != nil {
		return err
	}
	for _, op := range tx.ops {
		db.applyOp(op)
	}
	db.maybeCompactLocked()
	return nil
}

// validateOps checks uniqueness constraints before writing.
func (db *DB) validateOps(ops []dbOp) error {
	type pending struct {
		coll, field, value, id string
	}
	var checks []pending
	for _, op := range ops {
		if op.Op != "put" {
			continue
		}
		c := db.colls[op.Coll]
		if c == nil {
			continue
		}
		for field, ix := range c.idx {
			if !ix.unique {
				continue
			}
			v, ok := docField(op.Doc, field)
			if !ok {
				continue
			}
			for other := range ix.vals[v] {
				if other != op.ID {
					return fmt.Errorf("%s: unique constraint violated %s=%q (held by %s)",
						op.Coll, field, v, other)
				}
			}
			checks = append(checks, pending{op.Coll, field, v, op.ID})
		}
	}
	// Conflicts within the transaction itself.
	seen := map[string]string{}
	for _, c := range checks {
		key := c.coll + "\x00" + c.field + "\x00" + c.value
		if prev, ok := seen[key]; ok && prev != c.id {
			return fmt.Errorf("%s: two documents with %s=%q in one transaction", c.coll, c.field, c.value)
		}
		seen[key] = c.id
	}
	return nil
}

// Put adds the document to the transaction. An empty id is generated automatically.
func (tx *dbTx) Put(coll, id string, v any) string {
	if tx.err != nil {
		return id
	}
	if id == "" {
		id = randomID()
	}
	raw, err := json.Marshal(v)
	if err != nil {
		tx.err = fmt.Errorf("serializing document %s/%s: %w", coll, id, err)
		return id
	}
	tx.ops = append(tx.ops, dbOp{Op: "put", Coll: coll, ID: id, Doc: raw, TS: time.Now().UnixMilli()})
	return id
}

// Delete deletes the document as part of the transaction.
func (tx *dbTx) Delete(coll, id string) {
	if tx.err != nil {
		return
	}
	tx.ops = append(tx.ops, dbOp{Op: "del", Coll: coll, ID: id, TS: time.Now().UnixMilli()})
}

// Put is shorthand for a transaction with a single insert.
func (db *DB) Put(coll, id string, v any) (string, error) {
	var out string
	err := db.Tx(func(tx *dbTx) error {
		out = tx.Put(coll, id, v)
		return nil
	})
	return out, err
}

// Delete is shorthand for a transaction with a single deletion.
func (db *DB) Delete(coll, id string) error {
	return db.Tx(func(tx *dbTx) error {
		tx.Delete(coll, id)
		return nil
	})
}

var errDBNotFound = errors.New("document not found")

// Get decodes the document into out.
func (db *DB) Get(coll, id string, out any) error {
	raw, err := db.GetRaw(coll, id)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// GetRaw returns the document as is.
func (db *DB) GetRaw(coll, id string) (json.RawMessage, error) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	c := db.colls[coll]
	if c == nil {
		return nil, errDBNotFound
	}
	raw, ok := c.docs[id]
	if !ok {
		return nil, errDBNotFound
	}
	return raw, nil
}

// Exists reports whether the document exists.
func (db *DB) Exists(coll, id string) bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	c := db.colls[coll]
	return c != nil && c.docs[id] != nil
}

// Count returns how many documents the collection holds.
func (db *DB) Count(coll string) int {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if c := db.colls[coll]; c != nil {
		return len(c.docs)
	}
	return 0
}

// EnsureIndex creates an index on the field, if it does not already exist, and fills it.
func (db *DB) EnsureIndex(coll, field string, unique bool) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	c := db.colls[coll]
	if c == nil {
		c = newDBCollection(coll)
		db.colls[coll] = c
	}
	if existing, ok := c.idx[field]; ok && existing.unique == unique {
		return nil
	}
	ix := newDBIndex(field, unique)
	ids := make([]string, 0, len(c.docs))
	for id := range c.docs {
		ids = append(ids, id)
	}
	slices.Sort(ids) // deterministic order – reproducible errors
	for _, id := range ids {
		if err := ix.add(id, c.docs[id]); err != nil {
			return fmt.Errorf("building index %s.%s: %w", coll, field, err)
		}
	}
	c.idx[field] = ix
	return nil
}

// dbQuery describes a query.
type dbQuery struct {
	// Eq: exact matches by field. If the field has an index, it is
	// used; otherwise every document is checked.
	Eq map[string]string
	// Match is an arbitrary predicate over a raw document.
	Match func(id string, doc json.RawMessage) bool
	// SortBy is the field to sort by; empty sorts by id.
	SortBy string
	// Desc reverses the order.
	Desc bool
	// Offset, Limit: paging. Limit 0 means no limit.
	Offset, Limit int
}

// dbResult is one record found.
type dbResult struct {
	ID  string
	Doc json.RawMessage
}

// Find runs the query.
func (db *DB) Find(coll string, q dbQuery) []dbResult {
	// Only collecting candidates happens under the lock. Filtering (including
	// Match, which may be slow) runs outside it, so a long query does not
	// hold up the whole database. A document is replaced as a whole when
	// changed, so the collected slices stay consistent.
	db.mu.RLock()
	c := db.colls[coll]
	if c == nil {
		db.mu.RUnlock()
		return nil
	}

	// Candidates: from the most selective index, otherwise the whole collection.
	var candidates []string
	best := -1
	for field, want := range q.Eq {
		ix := c.idx[field]
		if ix == nil {
			continue
		}
		ids := ix.lookup(want)
		if best < 0 || len(ids) < best {
			best, candidates = len(ids), ids
		}
	}
	if best < 0 {
		candidates = make([]string, 0, len(c.docs))
		for id := range c.docs {
			candidates = append(candidates, id)
		}
	}

	type candidate struct {
		id  string
		doc json.RawMessage
	}
	cands := make([]candidate, 0, len(candidates))
	for _, id := range candidates {
		if doc, ok := c.docs[id]; ok {
			cands = append(cands, candidate{id, doc})
		}
	}
	db.mu.RUnlock()

	out := make([]dbResult, 0, len(cands))
	for _, cd := range cands {
		id, doc := cd.id, cd.doc
		matched := true
		for field, want := range q.Eq {
			if v, ok := docField(doc, field); !ok || v != want {
				matched = false
				break
			}
		}
		if matched && q.Match != nil {
			matched = q.Match(id, doc)
		}
		if matched {
			out = append(out, dbResult{ID: id, Doc: doc})
		}
	}

	sortField := q.SortBy
	slices.SortStableFunc(out, func(x, y dbResult) int {
		var a, b string
		if sortField == "" {
			a, b = x.ID, y.ID
		} else {
			a, _ = docField(x.Doc, sortField)
			b, _ = docField(y.Doc, sortField)
			if a == b {
				a, b = x.ID, y.ID
			}
		}
		if q.Desc {
			return strings.Compare(b, a)
		}
		return strings.Compare(a, b)
	})

	if q.Offset > 0 {
		if q.Offset >= len(out) {
			return nil
		}
		out = out[q.Offset:]
	}
	if q.Limit > 0 && q.Limit < len(out) {
		out = out[:q.Limit]
	}
	return out
}

// FindOne returns the first matching document.
func (db *DB) FindOne(coll string, q dbQuery) (dbResult, bool) {
	q.Limit = 1
	res := db.Find(coll, q)
	if len(res) == 0 {
		return dbResult{}, false
	}
	return res[0], true
}

// docField extracts a document field's value as a string. Nested paths with
// dots are supported: "author.email". Numbers and bools are converted to strings
// so that they can be searched and sorted.
func docField(doc json.RawMessage, path string) (string, bool) {
	if len(doc) == 0 || path == "" {
		return "", false
	}
	var cur any
	if err := json.Unmarshal(doc, &cur); err != nil {
		return "", false
	}
	for part := range strings.SplitSeq(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = m[part]
		if !ok {
			return "", false
		}
	}
	switch v := cur.(type) {
	case string:
		return v, true
	case bool:
		return strconv.FormatBool(v), true
	case float64:
		// Whole numbers are printed without an exponent so that string sorting
		// makes sense for typical values (timestamps, counters).
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10), true
		}
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case nil:
		return "", false
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return "", false
		}
		return string(b), true
	}
}

// maybeCompactLocked starts compaction once the journal exceeds the threshold.
func (db *DB) maybeCompactLocked() {
	if db.compactAt <= 0 || db.walBytes < db.compactAt {
		return
	}
	if err := db.compactLocked(); err != nil && db.lg != nil {
		db.lg.Errorf("database: compaction: %v", err)
	}
}

// Compact shrinks the journal: it writes a snapshot of the current state and starts a new WAL.
func (db *DB) Compact() error {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.compactLocked()
}

func (db *DB) compactLocked() error {
	if db.closed {
		return errors.New("database is closed")
	}
	// The new journal is created first, and the snapshot refers to it by name.
	// The commit point is the rename of the snapshot: from then on the new
	// journal is used and the old one is no longer replayed.
	newWAL := "wal-" + randomID() + ".log"
	nf, err := os.OpenFile(filepath.Join(db.dir, newWAL), os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("new journal: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = nf.Close()
			_ = os.Remove(filepath.Join(db.dir, newWAL))
		}
	}()
	if err := nf.Sync(); err != nil {
		return err
	}
	db.snapWALOut = newWAL
	defer func() { db.snapWALOut = "" }()

	snapPath := filepath.Join(db.dir, dbSnapshotName)
	tmp := snapPath + ".tmp-" + randomID()
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 1<<16)
	if err := db.writeSnapshotLocked(bw); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	// The snapshot must be on disk before the journal is reset, otherwise
	// a crash between the two steps loses data.
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, snapPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	committed = true
	syncDir(db.dir)

	if db.wal != nil {
		_ = db.wal.Close()
	}
	_ = os.Remove(filepath.Join(db.dir, db.walFile()))
	db.wal = nf
	db.walName = newWAL
	db.walBytes = 0
	db.unsynced = 0
	if db.lg != nil {
		db.lg.Infof("database: compaction done, documents: %d", db.countDocs())
	}
	return nil
}

func (db *DB) writeSnapshotLocked(w io.Writer) error {
	walOut := db.snapWALOut
	if walOut == "" {
		// Snapshot for a backup: no existing journal belongs to it.
		walOut = "wal-" + randomID() + ".log"
	}
	snap := snapshotFile{
		WAL:     walOut,
		Version: 1,
		Created: time.Now().UTC().Format(time.RFC3339),
		Indexes: map[string][]snapshotIndex{},
		Data:    map[string]map[string]json.RawMessage{},
	}
	for name, c := range db.colls {
		docs := make(map[string]json.RawMessage, len(c.docs))
		maps.Copy(docs, c.docs)
		snap.Data[name] = docs
		if len(c.idx) > 0 {
			fields := make([]string, 0, len(c.idx))
			for f := range c.idx {
				fields = append(fields, f)
			}
			slices.Sort(fields)
			for _, f := range fields {
				snap.Indexes[name] = append(snap.Indexes[name],
					snapshotIndex{Field: f, Unique: c.idx[f].unique})
			}
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "")
	return enc.Encode(snap)
}

// Snapshot writes the whole database content to a stream, for backups.
func (db *DB) Snapshot(w io.Writer) error {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.writeSnapshotLocked(w)
}

// Restore replaces the database content with data from the stream. The previous
// data is wiped, so it is first saved to a file on disk.
func (db *DB) Restore(r io.Reader) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.closed {
		return errors.New("database is closed")
	}
	backup := filepath.Join(db.dir, fmt.Sprintf("before-restore-%s.json", time.Now().UTC().Format("20060102-150405")))
	if f, err := os.Create(backup); err == nil {
		bw := bufio.NewWriterSize(f, 1<<16)
		_ = db.writeSnapshotLocked(bw)
		_ = bw.Flush()
		_ = f.Close()
		if db.lg != nil {
			db.lg.Infof("database: previous state saved in %s", backup)
		}
	}
	if err := db.readSnapshotStream(r); err != nil {
		return err
	}
	return db.compactLocked()
}

// Stats is a summary for /metrics and the Admin API.
func (db *DB) Stats() map[string]any {
	db.mu.RLock()
	defer db.mu.RUnlock()
	colls := map[string]int{}
	indexes := 0
	for name, c := range db.colls {
		colls[name] = len(c.docs)
		indexes += len(c.idx)
	}
	return map[string]any{
		"collections":     colls,
		"documents_total": db.countDocs(),
		"indexes":         indexes,
		"wal_bytes":       db.walBytes,
		"ops_total":       db.opsTotal,
		"sync_mode":       string(db.sync),
		"dir":             db.dir,
	}
}

// Close flushes the journal and closes the files.
func (db *DB) Close() error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.closed {
		return nil
	}
	db.closed = true
	if db.cancelBg != nil {
		db.cancelBg()
	}
	if db.wal == nil {
		return nil
	}
	if err := db.wal.Sync(); err != nil && db.lg != nil {
		db.lg.Errorf("database: final fsync: %v", err)
	}
	return db.wal.Close()
}

// ============================================================================
// Self-build: the build subcommand
//
// The file can build itself, even on a machine without a Go compiler:
// the toolchain is downloaded into a temporary directory, used and removed.
// Nothing is installed on the system and PATH does not change.
//
//	./main.go build                        build for the current machine
//	./main.go build -all                   build for all platforms into ./dist
//	./main.go build -os linux -arch arm64  build for one platform
// ============================================================================

// buildTarget is one cross-compilation target.
type buildTarget struct {
	GOOS   string
	GOARCH string
	GOARM  string // only for GOARCH=arm
	Note   string // who this binary is for
}

var buildTargets = []buildTarget{
	{GOOS: "linux", GOARCH: "amd64", Note: "Linux on Intel/AMD — typical servers and desktops"},
	{GOOS: "linux", GOARCH: "arm64", Note: "Linux on ARM64 — Raspberry Pi 4/5, Ampere, Graviton"},
	{GOOS: "linux", GOARCH: "arm", GOARM: "6", Note: "Linux on ARMv6 — older Raspberry Pi, Zero"},
	{GOOS: "linux", GOARCH: "386", Note: "Linux 32-bit"},
	{GOOS: "linux", GOARCH: "riscv64", Note: "Linux on RISC-V"},
	{GOOS: "darwin", GOARCH: "amd64", Note: "macOS on Intel"},
	{GOOS: "darwin", GOARCH: "arm64", Note: "macOS on Apple Silicon (M1–M4)"},
	{GOOS: "windows", GOARCH: "amd64", Note: "Windows on Intel/AMD"},
	{GOOS: "windows", GOARCH: "arm64", Note: "Windows on ARM"},
	{GOOS: "freebsd", GOARCH: "amd64", Note: "FreeBSD"},
	{GOOS: "openbsd", GOARCH: "amd64", Note: "OpenBSD"},
	{GOOS: "netbsd", GOARCH: "amd64", Note: "NetBSD"},
}

func (t buildTarget) outName() string {
	name := fmt.Sprintf("%s-%s-%s", appName, t.GOOS, t.GOARCH)
	if t.GOARM != "" {
		name += "v" + t.GOARM
	}
	if t.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// goToolchain is a found or downloaded compiler.
type goToolchain struct {
	bin     string // path to the go binary
	goroot  string // empty if the system is used
	tmpDir  string // non-empty: remove after the build
	version string
}

func (tc *goToolchain) cleanup() {
	if tc != nil && tc.tmpDir != "" {
		_ = os.RemoveAll(tc.tmpDir)
	}
}

// findSystemGo looks for an installed compiler: first in PATH, then in the
// standard places used by distributions and the official installer.
func findSystemGo() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	candidates := []string{
		"/usr/local/go/bin/go",
		"/usr/lib/go/bin/go",
		"/usr/lib/golang/bin/go",
		"/opt/go/bin/go",
		"/usr/local/bin/go",
		"/snap/bin/go",
		"/opt/homebrew/bin/go",
		`C:\Program Files\Go\bin\go.exe`,
		`C:\Go\bin\go.exe`,
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, "go", "bin", "go"+suffix),
			filepath.Join(home, ".local", "go", "bin", "go"+suffix),
			filepath.Join(home, "sdk", "go", "bin", "go"+suffix),
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// goVersionFallback is used when go.dev cannot say which version is current:
// the release this binary was built with (a hard-coded version went out of
// support), or "" for a development build.
func goVersionFallback() string {
	v := runtime.Version()
	if strings.HasPrefix(v, "go1.") && !strings.ContainsAny(v, " +") {
		return v
	}
	return ""
}

// Where official Go releases are listed and downloaded (variables for tests).
var (
	goReleaseIndexURL = "https://go.dev/dl/?mode=json"
	goVersionURL      = "https://go.dev/VERSION?m=text"
	goDownloadBaseURL = "https://dl.google.com/go/"
)

// goArchive is one official Go archive and its published SHA-256.
type goArchive struct {
	Version  string
	Filename string
	SHA256   string
}

// latestGoVersion asks go.dev for the current stable version.
func latestGoVersion(client *http.Client) string {
	b, err := fetchSmall(client, goVersionURL, 256)
	if err != nil {
		return goVersionFallback()
	}
	line := strings.TrimSpace(strings.SplitN(b, "\n", 2)[0])
	if !strings.HasPrefix(line, "go1.") {
		return goVersionFallback()
	}
	return line
}

// goArchiveFor finds the newest stable Go archive for goos/goarch and its
// SHA-256: from go.dev's release list, otherwise from the .sha256 file
// published next to the archive. Without a checksum nothing is downloaded.
func goArchiveFor(client *http.Client, goos, goarch string) (*goArchive, error) {
	a, ierr := goArchiveFromIndex(client, goos, goarch)
	if ierr == nil {
		return a, nil
	}
	ext := "tar.gz"
	if goos == "windows" {
		ext = "zip"
	}
	arch := goarch
	if goos == "linux" && goarch == "arm" {
		arch = "armv6l" // the name go.dev uses for 32-bit ARM
	}
	ver := latestGoVersion(client)
	if ver == "" {
		return nil, fmt.Errorf("cannot tell the current Go version (release list: %v)", ierr)
	}
	name := fmt.Sprintf("%s.%s-%s.%s", ver, goos, arch, ext)
	b, err := fetchSmall(client, goDownloadBaseURL+name+".sha256", 256)
	if err != nil {
		return nil, fmt.Errorf("no checksum for %s (release list: %v; %s.sha256: %v)", name, ierr, name, err)
	}
	sum := ""
	if f := strings.Fields(b); len(f) > 0 {
		sum = strings.ToLower(f[0])
	}
	if !isHexSHA256(sum) {
		return nil, fmt.Errorf("no checksum for %s (release list: %v; %s.sha256 is not a SHA-256)", name, ierr, name)
	}
	return &goArchive{Version: ver, Filename: name, SHA256: sum}, nil
}

// goArchiveFromIndex picks the archive from go.dev/dl/?mode=json (newest first).
func goArchiveFromIndex(client *http.Client, goos, goarch string) (*goArchive, error) {
	b, err := fetchSmall(client, goReleaseIndexURL, 8<<20)
	if err != nil {
		return nil, err
	}
	var releases []struct {
		Version string `json:"version"`
		Stable  bool   `json:"stable"`
		Files   []struct {
			Filename string `json:"filename"`
			OS       string `json:"os"`
			Arch     string `json:"arch"`
			SHA256   string `json:"sha256"`
			Kind     string `json:"kind"`
		} `json:"files"`
	}
	if err := json.Unmarshal([]byte(b), &releases); err != nil {
		return nil, fmt.Errorf("release list: %w", err)
	}
	for _, rel := range releases {
		if !rel.Stable {
			continue
		}
		for _, f := range rel.Files {
			if f.Kind != "archive" || f.OS != goos || !(f.Arch == goarch || goarch == "arm" && f.Arch == "armv6l") {
				continue
			}
			sum := strings.ToLower(f.SHA256)
			if !isHexSHA256(sum) || f.Filename == "" || strings.ContainsAny(f.Filename, `/\`) {
				continue
			}
			return &goArchive{Version: rel.Version, Filename: f.Filename, SHA256: sum}, nil
		}
	}
	return nil, fmt.Errorf("no stable Go archive for %s/%s in the release list", goos, goarch)
}

// fetchSmall returns the body of a 200 response, at most max bytes.
func fetchSmall(client *http.Client, u string, max int64) (string, error) {
	resp, err := client.Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max))
	return string(b), err
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// downloadVerified saves u to dst and checks its SHA-256 before anything
// reads the file; on a mismatch the file is removed.
func downloadVerified(client *http.Client, u, dst, wantSHA256 string, max int64) error {
	resp, err := client.Get(u)
	if err != nil {
		return fmt.Errorf("download %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: response %s", u, resp.Status)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, cerr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, max+1))
	if err := f.Close(); cerr == nil {
		cerr = err
	}
	switch {
	case cerr != nil:
		err = fmt.Errorf("download %s: %w", u, cerr)
	case n > max:
		err = fmt.Errorf("download %s: larger than %d bytes", u, max)
	default:
		if got := hex.EncodeToString(h.Sum(nil)); got != strings.ToLower(wantSHA256) {
			err = fmt.Errorf("download %s: SHA-256 %s, expected %s — file rejected", u, got, wantSHA256)
		}
	}
	if err != nil {
		_ = os.Remove(dst)
	}
	return err
}

// downloadGoToolchain downloads the official Go archive for this machine,
// verifies its SHA-256 and unpacks it into a temporary directory.
func downloadGoToolchain() (*goToolchain, error) {
	client, err := newOutboundClient(20 * time.Minute)
	if err != nil {
		return nil, fmt.Errorf("outbound HTTPS impossible: %w", err)
	}
	arc, err := goArchiveFor(client, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return nil, fmt.Errorf("toolchain for %s/%s: %w", runtime.GOOS, runtime.GOARCH, err)
	}

	tmp, err := os.MkdirTemp("", appName+"-go-")
	if err != nil {
		return nil, err
	}
	tc := &goToolchain{tmpDir: tmp, version: arc.Version}

	const maxToolchain = 1 << 30 // 1 GB - with a large margin
	u := goDownloadBaseURL + arc.Filename
	archPath := filepath.Join(tmp, arc.Filename)
	fmt.Fprintf(os.Stderr, "  downloading %s (once, ~70–160 MB)\n", u)
	if err := downloadVerified(client, u, archPath, arc.SHA256, maxToolchain); err != nil {
		tc.cleanup()
		return nil, err
	}
	if strings.HasSuffix(arc.Filename, ".zip") {
		err = unpackZip(archPath, tmp, maxToolchain)
	} else {
		var f *os.File
		if f, err = os.Open(archPath); err == nil {
			_, err = unpackTarGz(f, tmp, maxToolchain)
			f.Close()
		}
	}
	if err != nil {
		tc.cleanup()
		return nil, fmt.Errorf("unpacking toolchain: %w", err)
	}
	_ = os.Remove(archPath)

	bin := filepath.Join(tmp, "go", "bin", "go")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if st, err := os.Stat(bin); err != nil || st.IsDir() {
		tc.cleanup()
		return nil, fmt.Errorf("unpacked archive has no %s", bin)
	}
	_ = os.Chmod(bin, 0o755)
	tc.bin = bin
	tc.goroot = filepath.Join(tmp, "go")
	return tc, nil
}

// unpackZip unpacks a zip archive without letting entries escape the directory.
func unpackZip(archive, dest string, maxBytes int64) error {
	zr, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer zr.Close()
	destAbs, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	var total int64
	files := 0
	for _, zf := range zr.File {
		clean := filepath.Clean(zf.Name)
		if clean == "." || strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			return fmt.Errorf("unsafe path in archive: %s", zf.Name)
		}
		target := filepath.Join(destAbs, clean)
		if rel, err := filepath.Rel(destAbs, target); err != nil || strings.HasPrefix(rel, "..") {
			return fmt.Errorf("unsafe path in archive: %s", zf.Name)
		}
		fi := zf.FileInfo()
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlinks in archive are forbidden: %s", zf.Name)
		}
		if fi.IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if files >= 100000 {
			return errors.New("archive file count limit exceeded")
		}
		if err := ensureNoSymlinkComponents(destAbs, filepath.Dir(target)); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := ensureNoSymlinkComponents(destAbs, target); err != nil {
			return err
		}
		files++
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		mode := zf.Mode().Perm() &^ 0o022
		if mode == 0 {
			mode = 0o644
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
		if err != nil {
			rc.Close()
			return err
		}
		limit := maxBytes - total
		if limit <= 0 {
			out.Close()
			rc.Close()
			return errors.New("archive size limit exceeded")
		}
		n, err := io.Copy(out, io.LimitReader(rc, limit+1))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		rc.Close()
		if err != nil {
			return err
		}
		if n > limit {
			return errors.New("archive size limit exceeded")
		}
		total += n
	}
	return nil
}

// ensureGoToolchain returns a compiler ready to use.
func ensureGoToolchain(allowDownload bool) (*goToolchain, error) {
	if bin := findSystemGo(); bin != "" {
		tc := &goToolchain{bin: bin, version: goToolVersion(bin)}
		fmt.Fprintf(os.Stderr, "  compiler: %s (%s)\n", bin, tc.version)
		return tc, nil
	}
	if !allowDownload {
		return nil, errors.New("go compiler not found; drop -no-download to fetch a temporary copy")
	}
	fmt.Fprintln(os.Stderr, "  Go compiler not found on system — using a temporary copy")
	return downloadGoToolchain()
}

func goToolVersion(bin string) string {
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		return "version unknown"
	}
	return strings.TrimSpace(string(out))
}

// hostRootsPEM collects the root certificate bundle of the build machine to
// bake it into the binary. It returns an empty slice if nothing is found.
func hostRootsPEM() []byte {
	for _, p := range []string{
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/ssl/cert.pem",
		"/usr/local/etc/ssl/cert.pem",
		"/etc/ssl/ca-bundle.pem",
		"/opt/homebrew/etc/ca-certificates/cert.pem",
	} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		// Check that these are genuine certificates.
		if countPEMCerts(b) > 0 {
			return b
		}
	}
	return nil
}

// sourcePath determines where the source file is: first the path
// recorded by the compiler, then main.go next to the binary or in the
// working directory.
func sourcePath() string {
	if _, file, _, ok := runtime.Caller(0); ok && file != "" {
		if st, err := os.Stat(file); err == nil && !st.IsDir() {
			return file
		}
	}
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd)
	}
	for _, d := range dirs {
		p := filepath.Join(d, "main.go")
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func cmdBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	all := fs.Bool("all", false, "build for all supported platforms")
	outDir := fs.String("out", "dist", "directory for finished binaries")
	srcFlag := fs.String("src", "", "path to source (auto-detected by default)")
	goosFlag := fs.String("os", "", "target OS (linux, darwin, windows, freebsd, openbsd, netbsd)")
	goarchFlag := fs.String("arch", "", "target architecture (amd64, arm64, arm, 386, riscv64)")
	noDownload := fs.Bool("no-download", false, "do not download the compiler if it is missing")
	noRoots := fs.Bool("no-roots", false, "do not bake this machine's root certificates into the binary")
	keepDebug := fs.Bool("debug", false, "keep debug symbols (larger binary)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	src := *srcFlag
	if src == "" {
		src = sourcePath()
	}
	if src == "" {
		return errors.New("main.go source not found: pass it explicitly with -src")
	}
	src, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	if st, err := os.Stat(src); err != nil || st.IsDir() {
		return fmt.Errorf("source unavailable: %s", src)
	}

	targets := []buildTarget{}
	switch {
	case *all:
		targets = buildTargets
	case *goosFlag != "" || *goarchFlag != "":
		t := buildTarget{GOOS: *goosFlag, GOARCH: *goarchFlag, Note: "set manually"}
		if t.GOOS == "" {
			t.GOOS = runtime.GOOS
		}
		if t.GOARCH == "" {
			t.GOARCH = runtime.GOARCH
		}
		targets = append(targets, t)
	default:
		targets = append(targets, buildTarget{
			GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Note: "this machine",
		})
	}

	fmt.Fprintf(os.Stderr, "%s %s — build\n", appName, version)
	fmt.Fprintf(os.Stderr, "  source: %s\n", src)

	tc, err := ensureGoToolchain(!*noDownload)
	if err != nil {
		return err
	}
	defer tc.cleanup()

	ldflags := "-s -w"
	if *keepDebug {
		ldflags = ""
	}
	if !*noRoots {
		if pemBytes := hostRootsPEM(); len(pemBytes) > 0 {
			enc, err := encodeBakedRoots(pemBytes)
			if err == nil {
				fmt.Fprintf(os.Stderr, "  baking this machine's root certificates: %d certs, %s compressed\n",
					countPEMCerts(pemBytes), humanBytes(int64(len(enc))))
				bakedRootsSrc = "package main\n\nfunc init() { bakedRoots = " + strconv.Quote(enc) + " }\n"
			}
		} else {
			fmt.Fprintln(os.Stderr, "  no root certificates found on this machine — "+
				"binary will build without them (outbound HTTPS will need \"webhost roots -import\")")
		}
	}

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	// Cache and GOPATH in a temporary directory: HOME may not be set at all,
	// and the system cache may not be writable.
	work, err := os.MkdirTemp("", appName+"-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	fmt.Fprintf(os.Stderr, "\n  targets (%d):\n", len(targets))
	var failed []string
	for _, t := range targets {
		out := filepath.Join(*outDir, t.outName())
		label := t.GOOS + "/" + t.GOARCH
		if t.GOARM != "" {
			label += "v" + t.GOARM
		}
		fmt.Fprintf(os.Stderr, "    %-22s", label)

		stderr, err := runGoBuild(tc, t, ldflags, out, src, work)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR\n")
			if strings.TrimSpace(stderr) != "" {
				fmt.Fprintf(os.Stderr, "%s\n", indentLines(strings.TrimRight(stderr, "\n"), "      "))
			} else {
				fmt.Fprintf(os.Stderr, "      %v\n", err)
			}
			failed = append(failed, label)
			continue
		}
		size := int64(0)
		if st, err := os.Stat(out); err == nil {
			size = st.Size()
		}
		fmt.Fprintf(os.Stderr, "done  %-9s %s\n", humanBytes(size), t.Note)
	}

	if len(failed) > 0 {
		return fmt.Errorf("failed to build: %s", strings.Join(failed, ", "))
	}

	fmt.Fprintf(os.Stderr, "\n  binaries in %s\n", *outDir)
	if len(targets) == 1 && targets[0].GOOS == runtime.GOOS && targets[0].GOARCH == runtime.GOARCH {
		local := filepath.Join(*outDir, targets[0].outName())
		fmt.Fprintf(os.Stderr, "\nRun:\n  %s\n", local)
	} else {
		fmt.Fprintf(os.Stderr, "\nCopy the binary you need to the target machine and run it — "+
			"neither Go, internet, nor libc are required there.\n")
	}
	return nil
}

// bakedRootsSrc is generated Go source that sets bakedRoots (avoids E2BIG on
// Linux: a single argv element is limited to 128 KiB).
var bakedRootsSrc string

// runGoBuild runs the compiler for one target and returns its stderr:
// compilation errors should be shown as they are.
func runGoBuild(tc *goToolchain, t buildTarget, ldflags, out, src, work string) (string, error) {
	args := []string{"build", "-trimpath"}
	if ldflags != "" {
		args = append(args, "-ldflags", ldflags)
	}
	files := []string{src}
	if bakedRootsSrc != "" {
		// "go build a.go b.go" requires both files in one directory.
		srcDir := filepath.Join(work, "src")
		if err := os.MkdirAll(srcDir, 0o755); err != nil {
			return "", err
		}
		mainCopy := filepath.Join(srcDir, "main.go")
		if err := copyFile(src, mainCopy, 0o644); err != nil {
			return "", err
		}
		gen := filepath.Join(srcDir, "zz_baked_roots.go")
		if err := os.WriteFile(gen, []byte(bakedRootsSrc), 0o644); err != nil {
			return "", err
		}
		files = []string{mainCopy, gen}
	}
	args = append(args, "-o", out)
	args = append(args, files...)

	cmd := exec.Command(tc.bin, args...)
	cmd.Dir = filepath.Dir(src)

	env := []string{
		"CGO_ENABLED=0",
		"GOOS=" + t.GOOS,
		"GOARCH=" + t.GOARCH,
		"GOCACHE=" + filepath.Join(work, "gocache"),
		"GOPATH=" + filepath.Join(work, "gopath"),
		"GOMODCACHE=" + filepath.Join(work, "gomodcache"),
		// Do not let the toolchain go online to fetch another version of itself.
		"GOTOOLCHAIN=local",
		// There are no dependencies outside the stdlib, so the build needs no network.
		"GOFLAGS=",
		"GOPROXY=off",
		"GOWORK=off",
		// The base instruction set is set explicitly, not left to chance.
		// GOAMD64=v1 is plain x86-64 without SSE4/AVX/AVX2: the binary
		// runs on any Intel or AMD CPU, including those from 2005.
		// Built with v3, it would die with SIGILL on a machine without AVX2.
		// The value is set here, not taken from the build machine's environment.
		"GOAMD64=v1",
		"GO386=sse2",
	}
	if t.GOARM != "" {
		env = append(env, "GOARM="+t.GOARM)
	}
	if tc.goroot != "" {
		env = append(env, "GOROOT="+tc.goroot)
	}
	// The toolchain itself needs only PATH and HOME (and their Windows
	// counterparts); nothing else is inherited, so GOFLAGS/GO111MODULE cannot change the result.
	for _, k := range []string{"PATH", "HOME", "USERPROFILE", "SystemRoot", "TMP", "TEMP", "TMPDIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	cmd.Env = env

	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	cmd.Stdout = io.Discard
	err := cmd.Run()
	return errBuf.String(), err
}

func indentLines(s, prefix string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n")
}

// cmdRoots manages the trusted root certificates.
func cmdRoots(args []string) error {
	fs := flag.NewFlagSet("roots", flag.ExitOnError)
	cfgPath := fs.String("config", filepath.Join(defaultDataDir(), "config.json"), "path to config.json")
	importPath := fs.String("import", "", "copy a PEM bundle into the data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dataDir := filepath.Dir(*cfgPath)
	dst := filepath.Join(dataDir, "certs", "roots.pem")

	if *importPath != "" {
		b, err := os.ReadFile(*importPath)
		if err != nil {
			return err
		}
		nCerts := countPEMCerts(b)
		if nCerts == 0 {
			return fmt.Errorf("no parseable PEM certificates in %s", *importPath)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, 0o644); err != nil {
			return err
		}
		fmt.Printf("imported certificates: %d\nfile: %s\n", nCerts, dst)
		return nil
	}

	if b, err := os.ReadFile(dst); err == nil {
		extraRootsPath.Store(dst)
		fmt.Printf("imported bundle: %s (%d certificates)\n", dst, countPEMCerts(b))
	}
	if bakedRoots != "" {
		if pemBytes, err := decodeBakedRoots(bakedRoots); err == nil {
			fmt.Printf("baked in at build time: %d certificates\n", countPEMCerts(pemBytes))
		}
	}
	pool, from, err := rootPool()
	if err != nil {
		fmt.Printf("summary: no trusted roots\n\n%v\n", err)
		return nil
	}
	fmt.Printf("summary: trusted roots: %s\n", describeRoots(pool, from))
	if !systemHasResolvConf() {
		fmt.Printf("DNS: no /etc/resolv.conf on system, custom resolver will be used (%s)\n",
			strings.Join(publicResolvers, " "))
	}
	return nil
}

// ============================================================================
// ГОТОВЫЙ САЙТ: запуск одним щелчком
// ============================================================================

// appDataDirs — папки с файлами сайта в каталоге данных. Они входят в бэкап.
var appDataDirs = []string{"media", "mailstore"}

// oneClickStart: программу запустили без команд, двойным щелчком.
var oneClickStart bool

// defaultDataDir — своя папка, чтобы не задеть данные прежних версий webhost.
func defaultDataDir() string {
	if v := os.Getenv("WEBHOST_DIR"); v != "" {
		return v
	}
	return baseDataDir() + "-site"
}

// oneClick создаёт всё при первом запуске, выбирает свободные порты,
// запускает сервер и открывает браузер.
func oneClick() error {
	err := oneClickRun()
	if err != nil && runtime.GOOS == "windows" {
		// Иначе окно закроется раньше, чем человек прочитает ошибку.
		fmt.Fprintf(os.Stderr, "\nНе удалось запустить сайт: %v\nНажмите Enter, чтобы закрыть окно.\n", err)
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	return err
}

func oneClickRun() error {
	dir, err := filepath.Abs(defaultDataDir())
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(dir, "config.json")
	if !fileExists(cfgPath) {
		fmt.Printf("Первый запуск: создаю папку сайта %s\n", dir)
		if err := appInit(dir, cfgPath); err != nil {
			return err
		}
	} else if u := runningURL(cfgPath, dir); u != "" {
		fmt.Printf("Сайт уже запущен, открываю %s\n", u)
		openBrowser(u)
		return nil
	}
	if err := choosePorts(cfgPath); err != nil {
		return err
	}
	oneClickStart = true
	return cmdRun([]string{"-config", cfgPath})
}

func appInit(dir, cfgPath string) error {
	for _, d := range []string{dir, filepath.Join(dir, "logs"), filepath.Join(dir, "certs")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}
	cfg := defaultConfig(dir)
	appDefaults(cfg)
	cfg.Sites = []*SiteConfig{cmsSite(dir)}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if _, err := parseConfig(raw, cfgPath); err != nil {
		return err
	}
	return saveConfig(cfg, cfgPath)
}

// appDefaults — настройки сервера, с которыми сайт живёт без присмотра.
func appDefaults(cfg *Config) {
	cfg.Backup = BackupConfig{Enabled: true, Spec: "30 3 * * *", Keep: 7, IncludeSites: true}
	cfg.Limits.MaxBodyBytesMB = 256 // загрузка картинок и готовых сайтов
	cfg.Limits.ReadTimeoutSec = 900
	// У домена могут быть поддомены на других серверах и без https.
	cfg.Defaults.Security.HSTSIncludeSubdomains = false
}

func cmsSite(dataDir string) *SiteConfig {
	s := demoSite(dataDir)
	s.Type = "cms"
	s.ErrorPages = nil
	return s
}

// instanceID отличает этот сайт от других программ на том же порту.
func instanceID(dir string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(dir)))
	return hex.EncodeToString(sum[:8])
}

func setupKeyFile(dir string) string { return filepath.Join(dir, "setup.key") }

// takeResetFile убирает из папки сайта файл-просьбу о новом пароле. Windows
// прячет расширения, поэтому файл может называться по-разному.
func (a *siteApp) takeResetFile() bool {
	found := false
	for _, n := range []string{"reset.txt", "reset", "reset.txt.txt"} {
		if p := filepath.Join(a.dir, n); fileExists(p) && os.Remove(p) == nil {
			found = true
		}
	}
	return found
}

// runningURL: адрес панели, если этот же сайт уже запущен.
func runningURL(cfgPath, dir string) string {
	cfg, err := loadConfig(cfgPath)
	if err != nil || cfg.Listen.HTTP == "" {
		return ""
	}
	base := localBase(cfg)
	client := &http.Client{Timeout: 1500 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Get(base + "/_/ping")
	if err != nil {
		return ""
	}
	resp.Body.Close()
	if resp.Header.Get("X-Webhost-App") != instanceID(dir) {
		return ""
	}
	if key, err := os.ReadFile(setupKeyFile(dir)); err == nil {
		return base + "/panel/setup?key=" + url.QueryEscape(strings.TrimSpace(string(key)))
	}
	return base + "/panel/"
}

// localBase — адрес сайта с этого же компьютера.
func localBase(cfg *Config) string {
	_, port, err := net.SplitHostPort(cfg.Listen.HTTP)
	if err != nil || port == "80" || port == "" {
		return "http://localhost"
	}
	return "http://localhost:" + port
}

// choosePorts записывает в config.json свободные порты.
func choosePorts(cfgPath string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	h := pickListen(cfg.Listen.HTTP, "", 80, 8080)
	t := pickListen(cfg.Listen.HTTPS, "", 443, 8443)
	ad := pickListen(cfg.Admin.Listen, "127.0.0.1", 0, 9080)
	if h == cfg.Listen.HTTP && t == cfg.Listen.HTTPS && ad == cfg.Admin.Listen {
		return nil
	}
	return editConfigFile(cfgPath, func(c *Config) error {
		c.Listen.HTTP, c.Listen.HTTPS, c.Admin.Listen = h, t, ad
		return nil
	})
}

// pickListen возвращает первый свободный адрес: обычный порт, затем тот, что
// записан в настройках, затем запасные. Адрес, заданный вручную, не меняется.
func pickListen(cur, host string, std, spare int) string {
	if h, _, err := net.SplitHostPort(cur); err == nil && h != host {
		return cur
	}
	var try []string
	if std > 0 {
		try = append(try, net.JoinHostPort(host, strconv.Itoa(std)))
	}
	if cur != "" {
		try = append(try, cur)
	}
	for p := spare; p < spare+20; p++ {
		try = append(try, net.JoinHostPort(host, strconv.Itoa(p)))
	}
	for _, addr := range try {
		if ln, err := net.Listen("tcp", addr); err == nil {
			_ = ln.Close()
			return addr
		}
	}
	return cur
}

// openBrowser открывает адрес в обычном браузере. На сервере без экрана
// ничего не делает: адрес напечатан в окне.
func openBrowser(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		if (os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "") || !commandExists("xdg-open") {
			return
		}
		cmd = exec.Command("xdg-open", u)
	}
	if err := cmd.Start(); err == nil {
		go func() { _ = cmd.Wait() }()
	}
}

// virtualNet — сети виртуальных машин и контейнеров: снаружи их не видно.
var virtualNet = regexp.MustCompile(`^(docker|podman|br-|bridge|veth|virbr|vmnet|vboxnet|vEthernet|lxc|lxd|cni|flannel)`)

// hostAddrs — адреса IPv4, по которым этот компьютер видят другие.
func hostAddrs() []netip.Addr {
	var out []netip.Addr
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || virtualNet.MatchString(i.Name) {
			continue
		}
		addrs, _ := i.Addrs()
		for _, ad := range addrs {
			if p, err := netip.ParsePrefix(ad.String()); err == nil {
				if ip := p.Addr().Unmap(); ip.Is4() && ip.IsGlobalUnicast() {
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

// consoleLog: при запуске щелчком в окне остаётся только понятное человеку,
// а журнал пишется в файл.
func consoleLog() io.Writer {
	if oneClickStart {
		return io.Discard
	}
	return os.Stdout
}

// ---------------------------------------------------------------------------
// Исправления основы
// ---------------------------------------------------------------------------

// mergeSiteBlocks: блок security, compress, cache или rate_limit у сайта
// дополняет общие настройки. Раньше он заменял их целиком, и строка с одним
// только csp выключала защиту файлов с точкой.
func mergeSiteBlocks(b []byte, cfg *Config) error {
	var raw struct {
		Sites []struct {
			Security  json.RawMessage `json:"security"`
			Compress  json.RawMessage `json:"compress"`
			Cache     json.RawMessage `json:"cache"`
			RateLimit json.RawMessage `json:"rate_limit"`
		} `json:"sites"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	given := func(m json.RawMessage) bool { return len(m) > 0 && string(m) != "null" }
	for i, rs := range raw.Sites {
		if i >= len(cfg.Sites) || cfg.Sites[i] == nil {
			continue
		}
		sc := cfg.Sites[i]
		if given(rs.Security) {
			v := cfg.Defaults.Security
			if err := json.Unmarshal(rs.Security, &v); err != nil {
				return err
			}
			sc.Security = &v
		}
		if given(rs.Compress) {
			v := cfg.Defaults.Compress
			v.Types = slices.Clone(v.Types)
			if err := json.Unmarshal(rs.Compress, &v); err != nil {
				return err
			}
			sc.Compress = &v
		}
		if given(rs.Cache) {
			v := cfg.Defaults.Cache
			v.ByExtension = maps.Clone(v.ByExtension)
			if err := json.Unmarshal(rs.Cache, &v); err != nil {
				return err
			}
			sc.Cache = &v
		}
		if given(rs.RateLimit) {
			v := cfg.Defaults.RateLimit
			v.Exempt = slices.Clone(v.Exempt)
			if err := json.Unmarshal(rs.RateLimit, &v); err != nil {
				return err
			}
			sc.RateLimit = &v
		}
	}
	return nil
}

// indexFoldASCII ищет sub без учёта регистра. strings.ToLower меняет длину
// некоторых букв Юникода, и найденное в её результате место не совпадало с
// исходной строкой.
func indexFoldASCII(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if strings.EqualFold(s[i:i+len(sub)], sub) {
			return i
		}
	}
	return -1
}

// releaseInUse: на эту версию сайта сейчас указывает ссылка рядом с releases.
func releaseInUse(rels, name string) bool {
	parent := filepath.Dir(rels)
	ents, err := os.ReadDir(parent)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if currentRelease(filepath.Join(parent, e.Name())) == name {
			return true
		}
	}
	return false
}

// hasTrusted: для имени есть действующий сертификат, которому верят браузеры.
func (cm *certManager) hasTrusted(host string) bool {
	c := cm.lookup(strings.ToLower(host))
	return c != nil && c.Leaf != nil && time.Now().Before(c.Leaf.NotAfter) &&
		c.Leaf.Issuer.CommonName != appName+" local CA"
}

// editConfigFile меняет config.json в том виде, в каком он записан: значения
// по умолчанию в него не копируются.
func editConfigFile(p string, fn func(*Config) error) error {
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	cfg := defaultConfig(filepath.Dir(p))
	cfg.Sites = nil
	if err := json.Unmarshal(b, cfg); err != nil {
		return err
	}
	if err := fn(cfg); err != nil {
		return err
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if _, err := parseConfig(out, p); err != nil {
		return err
	}
	return writeFileAtomic(p, append(out, '\n'))
}

// ============================================================================
// ГОТОВЫЙ САЙТ: приложение
// ============================================================================

const (
	cookieSite = "wh_session" // панель и посетители сайта
	cookieMail = "wh_mail"    // почта в браузере
	cookieNote = "wh_note"    // сообщение, которое показывается один раз
)

// siteSettings — то, что человек задаёт в панели.
type siteSettings struct {
	Ready    bool       `json:"ready"`
	Name     string     `json:"name"`
	Tagline  string     `json:"tagline"`
	Lang     string     `json:"lang"`
	Mode     string     `json:"mode"` // cms: страницы из панели; files: загруженный готовый сайт
	Home     string     `json:"home"` // страница, которая открывается первой; пусто: лента блога
	Menu     []menuItem `json:"menu"`
	Theme    string     `json:"theme"`
	Accent   string     `json:"accent"`
	Font     string     `json:"font"`
	Logo     string     `json:"logo"`
	Footer   string     `json:"footer"`
	CSS      string     `json:"css"`
	Head     string     `json:"head"`
	Register bool       `json:"register"`
	Notify   string     `json:"notify"` // куда сообщать о заявках
	Domain   string     `json:"domain"`
	Typed    string     `json:"typed"` // домен кириллицей, как его написал человек
	PublicIP string     `json:"public_ip"`
	MailOn   bool       `json:"mail_on"`
}

type menuItem struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

var hexColor = regexp.MustCompile("^#[0-9a-fA-F]{6}$")

func (s *siteSettings) fill() {
	if s.Lang == "" {
		s.Lang = "ru"
	}
	if s.Mode == "" {
		s.Mode = "cms"
	}
	if s.Theme == "" {
		s.Theme = "light"
	}
	if !hexColor.MatchString(s.Accent) {
		s.Accent = "#2563eb"
	}
	if s.Font == "" {
		s.Font = "sans"
	}
	if s.Name == "" {
		s.Name = "Мой сайт"
	}
}

// siteApp — всё, чем готовый сайт дополняет сервер.
type siteApp struct {
	srv *Server
	lg  *Logger
	db  *DB
	dir string

	mu    sync.RWMutex
	set   siteSettings
	pages map[string]*sitePage // указатели не меняются, только заменяются

	secret   []byte
	setupKey string
	setupMu  sync.Mutex // мастер настройки не должен сработать дважды
	tpl      *template.Template
	cross    *http.CrossOriginProtection

	logins  *rateLimiter // вход: против перебора паролей
	actions *rateLimiter // формы, регистрация, сброс пароля

	stats *siteStats
	sql   *sqlEngine
	mbox  *mailStore
	mx    *mailServer
	quit  chan struct{} // просьба остановиться, кнопка в панели
}

func newSiteApp(s *Server) (*siteApp, error) {
	a := &siteApp{
		srv: s, lg: s.log, db: s.db, dir: s.cfg.DataDir,
		pages:    map[string]*sitePage{},
		setupKey: randomToken(18),
		cross:    http.NewCrossOriginProtection(),
		logins:   newRateLimiter(0.1, 10, nil),
		actions:  newRateLimiter(0.1, 12, nil),
		quit:     make(chan struct{}, 1),
	}
	for _, d := range appDataDirs {
		if err := os.MkdirAll(filepath.Join(a.dir, d), 0o750); err != nil {
			return nil, err
		}
	}
	if err := a.db.EnsureIndex("users", "email", true); err != nil {
		return nil, err
	}
	var err error
	if a.tpl, err = template.New("site").Funcs(siteFuncs).Parse(panelTemplates + siteTemplates + mailTemplates); err != nil {
		return nil, fmt.Errorf("шаблоны: %w", err)
	}
	a.stats = newSiteStats(a)
	a.sql = newSQLEngine(a.db)
	a.mbox = newMailStore(a)
	a.mx = newMailServer(a)
	if err := a.load(); err != nil {
		return nil, err
	}
	if a.set.Ready {
		_ = os.Remove(setupKeyFile(a.dir))
	} else if err := os.WriteFile(setupKeyFile(a.dir), []byte(a.setupKey+"\n"), 0o600); err != nil {
		return nil, err
	}
	return a, nil
}

// load читает из базы то, что приложение держит в памяти.
func (a *siteApp) load() error {
	var set siteSettings
	if err := a.db.Get("settings", "site", &set); err != nil && !errors.Is(err, errDBNotFound) {
		return err
	}
	set.fill()

	var sec struct {
		Key []byte `json:"key"`
	}
	if err := a.db.Get("settings", "secret", &sec); err != nil || len(sec.Key) < 32 {
		sec.Key = make([]byte, 32)
		_, _ = rand.Read(sec.Key)
		if _, err := a.db.Put("settings", "secret", sec); err != nil {
			return err
		}
	}
	pages := map[string]*sitePage{}
	for _, res := range a.db.Find("pages", dbQuery{}) {
		p := new(sitePage)
		if err := json.Unmarshal(res.Doc, p); err != nil {
			a.lg.Warnf("страница %s не прочиталась: %v", res.ID, err)
			continue
		}
		p.ID = res.ID
		pages[p.ID] = p
	}
	a.mu.Lock()
	a.set, a.secret, a.pages = set, sec.Key, pages
	a.mu.Unlock()
	a.stats.load()
	a.mbox.load()
	return nil
}

// afterRestore: базу заменили содержимым бэкапа.
func (a *siteApp) afterRestore() {
	if err := a.load(); err != nil {
		a.lg.Errorf("после восстановления: %v", err)
	}
	a.mx.apply()
}

// restorePath — куда положить файл из бэкапа. Разрешены только свои папки.
func (a *siteApp) restorePath(rel string) (string, error) {
	top, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	if !slices.Contains(appDataDirs, top) {
		return "", fmt.Errorf("неизвестная папка: %s", rel)
	}
	return safeJoin(a.dir, rel)
}

func (a *siteApp) start(ctx context.Context) {
	go a.stats.loop(ctx)
	go func() {
		for {
			a.cleanup()
			if sleepCtx(ctx, time.Hour) != nil {
				return
			}
		}
	}()
	a.mx.apply()
}

func (a *siteApp) stop() {
	a.mx.stop()
	a.stats.flush()
}

// cleanup убирает просроченное.
func (a *siteApp) cleanup() {
	now := time.Now()
	for _, coll := range []string{"sessions", "tokens"} {
		for _, res := range a.db.Find(coll, dbQuery{}) {
			var d struct {
				Expires time.Time `json:"expires"`
			}
			if json.Unmarshal(res.Doc, &d) != nil || now.After(d.Expires) {
				_ = a.db.Delete(coll, res.ID)
			}
		}
	}
	// Письма, которые так и не ушли, через месяц убираются из очереди.
	for _, res := range a.db.Find(mailColl, dbQuery{}) {
		var m outgoingMail
		if json.Unmarshal(res.Doc, &m) == nil && m.State == "failed" && now.Sub(m.CreatedAt) > 30*24*time.Hour {
			a.dropRaw(m.RawFile)
			_ = a.db.Delete(mailColl, res.ID)
		}
	}
	a.logins.cleanup(time.Hour)
	a.actions.cleanup(time.Hour)
	a.mbox.emptyOldTrash(30 * 24 * time.Hour)
}

// welcome печатает адреса и при запуске щелчком открывает браузер.
func (a *siteApp) welcome() {
	cfg := a.srv.getConfig()
	if !slices.ContainsFunc(cfg.Sites, func(s *SiteConfig) bool { return s.Type == "cms" && !s.Disabled }) {
		return // сервер используют как обычный хостинг
	}
	base, set := localBase(cfg), a.settings()
	if set.Ready {
		tail := "/panel/"
		fmt.Printf("\n  Сайт запущен.\n  Сайт:   %s/\n  Панель: %s/panel/\n", a.publicURL(), base)
		if link := a.ownerReset(); link != "" {
			tail = link
			fmt.Printf("  Новый пароль владельца: %s\n", base+link)
		}
		if oneClickStart {
			openBrowser(base + tail)
		}
	} else {
		tail := "/panel/setup?key=" + a.setupKey
		fmt.Printf("\n  Сайт запущен. Осталось задать название и пароль, откройте в браузере:\n    %s\n", base+tail)
		_, port, _ := net.SplitHostPort(cfg.Listen.HTTP)
		for i, ip := range hostAddrs() {
			if i == 0 {
				fmt.Print("  или с другого компьютера:\n")
			}
			fmt.Printf("    http://%s%s\n", net.JoinHostPort(ip.String(), port), tail)
		}
		if oneClickStart {
			openBrowser(base + tail)
		}
	}
	fmt.Printf("\n  Папка сайта: %s\n  Журнал: %s\n", a.dir, filepath.Join(cfg.Log.Dir, cfg.Log.ErrorFile))
	if oneClickStart {
		fmt.Print("\n  Не закрывайте это окно: пока оно открыто, сайт работает.\n\n")
	}
}

// ---------------------------------------------------------------------------
// Настройки
// ---------------------------------------------------------------------------

func (a *siteApp) settings() siteSettings {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.set
}

func (a *siteApp) updateSettings(fn func(*siteSettings)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	set := a.set
	set.Menu = slices.Clone(set.Menu)
	fn(&set)
	set.fill()
	if _, err := a.db.Put("settings", "site", set); err != nil {
		return err
	}
	a.set = set
	return nil
}

// editConfig меняет config.json и сразу применяет его.
func (a *siteApp) editConfig(fn func(*Config) error) error {
	a.srv.editMu.Lock()
	err := editConfigFile(a.srv.cfgPath, fn)
	a.srv.editMu.Unlock()
	if err != nil {
		return err
	}
	return a.srv.Reload()
}

// publicURL — адрес сайта для писем и ссылок. Имя из запроса сюда не
// попадает: иначе чужой человек подменил бы адрес в письме о сбросе пароля.
func (a *siteApp) publicURL() string {
	d := a.settings().Domain
	switch {
	case d == "":
		return localBase(a.srv.getConfig())
	case a.srv.certs.hasTrusted(d):
		return "https://" + d
	}
	return "http://" + d
}

func (a *siteApp) mailReady() bool { return a.srv.mail.config().Enabled }

func (a *siteApp) sendMail(to, subject, text string, headers map[string]string) error {
	if !a.mailReady() {
		return errors.New("почта на сайте не включена")
	}
	_, err := a.srv.mail.Send(context.Background(), outgoingMail{
		To: []string{to}, Subject: subject, Text: text, Headers: headers,
	})
	return err
}

// sign — подпись значений ключом этого сайта.
func (a *siteApp) sign(parts ...string) string {
	a.mu.RLock()
	m := hmac.New(sha256.New, a.secret)
	a.mu.RUnlock()
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:18])
}

// ---------------------------------------------------------------------------
// Страницы и записи блога
// ---------------------------------------------------------------------------

type sitePage struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // page | post
	Slug      string    `json:"slug"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	Excerpt   string    `json:"excerpt"`
	Cover     string    `json:"cover"`
	Tags      []string  `json:"tags"`
	Access    string    `json:"access"` // "" для всех | members
	Draft     bool      `json:"draft"`
	Raw       bool      `json:"raw"` // HTML записан владельцем как есть
	SEO       string    `json:"seo"`
	Author    string    `json:"author"`
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`
	Published time.Time `json:"published"`
}

// URL — адрес страницы на сайте.
func (p *sitePage) URL() string {
	if p.Kind == "post" {
		return "/blog/" + p.Slug
	}
	return "/" + p.Slug
}

// Hidden: посетители страницу пока не видят — это черновик или запись с датой
// в будущем.
func (p *sitePage) Hidden() bool { return p.Draft || p.Published.After(time.Now()) }

// reservedSlugs заняты самим сайтом.
var reservedSlugs = map[string]bool{
	"panel": true, "mail": true, "media": true, "blog": true, "tag": true, "search": true, "login": true,
	"logout": true, "register": true, "reset": true, "confirm": true, "account": true, "form": true,
}

func (a *siteApp) page(id string) *sitePage {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.pages[id]
}

func (a *siteApp) findPage(kind, slug string) *sitePage {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, p := range a.pages {
		if p.Kind == kind && p.Slug == slug {
			return p
		}
	}
	return nil
}

// listPages: записи от новых к старым, страницы по названию.
func (a *siteApp) listPages(kind string, drafts bool) []*sitePage {
	a.mu.RLock()
	var out []*sitePage
	for _, p := range a.pages {
		if p.Kind == kind && (drafts || !p.Hidden()) {
			out = append(out, p)
		}
	}
	a.mu.RUnlock()
	slices.SortFunc(out, func(x, y *sitePage) int {
		if kind == "post" {
			tx, ty := x.Published, y.Published
			if tx.IsZero() {
				tx = x.Updated
			}
			if ty.IsZero() {
				ty = y.Updated
			}
			if c := ty.Compare(tx); c != 0 {
				return c
			}
		}
		if c := strings.Compare(x.Title, y.Title); c != 0 {
			return c
		}
		return strings.Compare(x.ID, y.ID)
	})
	return out
}

func (a *siteApp) savePage(p *sitePage) error {
	if p.Title = strings.TrimSpace(p.Title); p.Title == "" {
		return errors.New("Нужен заголовок.")
	}
	if p.Slug = slugify(p.Slug); p.Slug == "" {
		p.Slug = slugify(p.Title)
	}
	if p.Slug == "" {
		p.Slug = "page-" + randomID()[:6]
	}
	if p.Kind == "page" && reservedSlugs[p.Slug] {
		p.Slug += "-1"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	taken := func() bool {
		for _, o := range a.pages {
			if o.Kind == p.Kind && o.Slug == p.Slug && o.ID != p.ID {
				return true
			}
		}
		return false
	}
	for n, base := 2, p.Slug; taken(); n++ {
		p.Slug = fmt.Sprintf("%s-%d", base, n)
	}
	now := time.Now()
	if p.ID == "" {
		p.ID, p.Created = randomID(), now
	}
	p.Updated = now
	if !p.Draft && p.Published.IsZero() {
		p.Published = now
	}
	cp := *p
	if _, err := a.db.Put("pages", p.ID, cp); err != nil {
		return err
	}
	a.pages[p.ID] = &cp
	return nil
}

func (a *siteApp) deletePage(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.db.Delete("pages", id); err != nil {
		return err
	}
	delete(a.pages, id)
	return nil
}

var translit = map[rune]string{
	'а': "a", 'б': "b", 'в': "v", 'г': "g", 'д': "d", 'е': "e", 'ё': "e", 'ж': "zh", 'з': "z", 'и': "i", 'й': "y",
	'к': "k", 'л': "l", 'м': "m", 'н': "n", 'о': "o", 'п': "p", 'р': "r", 'с': "s", 'т': "t", 'у': "u", 'ф': "f",
	'х': "h", 'ц': "ts", 'ч': "ch", 'ш': "sh", 'щ': "sch", 'ъ': "", 'ы': "y", 'ь': "", 'э': "e", 'ю': "yu", 'я': "ya",
	'і': "i", 'ї': "yi", 'є': "ye", 'ґ': "g",
}

// slugify делает из заголовка часть адреса: «О нас» → o-nas.
func slugify(s string) string {
	var b strings.Builder
	dash := false
	for _, c := range strings.ToLower(s) {
		t, ok := translit[c]
		if !ok && (c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			t, ok = string(c), true
		}
		if !ok {
			dash = b.Len() > 0
			continue
		}
		if dash && t != "" {
			b.WriteByte('-')
			dash = false
		}
		b.WriteString(t)
		if b.Len() >= 80 {
			break
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Пользователи и вход
// ---------------------------------------------------------------------------

type siteUser struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	Role      string    `json:"role"` // admin | editor | member
	Hash      string    `json:"hash"`
	Blocked   bool      `json:"blocked"`
	Confirmed bool      `json:"confirmed"`
	Created   time.Time `json:"created"`
	Seen      time.Time `json:"seen"`
}

// Staff: может входить в панель.
func (u *siteUser) Staff() bool { return u != nil && (u.Role == "admin" || u.Role == "editor") }

func (u *siteUser) Title() string {
	if u.Name != "" {
		return u.Name
	}
	return u.Email
}

func normEmail(s string) string { return strings.ToLower(addrOnly(s)) }

func checkPassword(p string) error {
	switch n := len([]rune(p)); {
	case n < 10:
		return errors.New("Пароль должен быть не короче 10 символов.")
	case n > 200:
		return errors.New("Пароль слишком длинный.")
	}
	return nil
}

func (a *siteApp) userByID(id string) *siteUser {
	var u siteUser
	if id == "" || a.db.Get("users", id, &u) != nil {
		return nil
	}
	return &u
}

func (a *siteApp) userByEmail(email string) *siteUser {
	if email = normEmail(email); email == "" {
		return nil
	}
	res, ok := a.db.FindOne("users", dbQuery{Eq: map[string]string{"email": email}})
	var u siteUser
	if !ok || json.Unmarshal(res.Doc, &u) != nil {
		return nil
	}
	return &u
}

func (a *siteApp) users() []siteUser {
	var out []siteUser
	for _, res := range a.db.Find("users", dbQuery{SortBy: "email"}) {
		var u siteUser
		if json.Unmarshal(res.Doc, &u) == nil {
			out = append(out, u)
		}
	}
	return out
}

func (a *siteApp) saveUser(u *siteUser) error {
	if u.Email = normEmail(u.Email); u.Email == "" {
		return errors.New("Укажите правильный e-mail.")
	}
	if o := a.userByEmail(u.Email); o != nil && o.ID != u.ID {
		return errors.New("Такой e-mail уже занят.")
	}
	if u.ID == "" {
		u.ID, u.Created = randomID(), time.Now()
	}
	_, err := a.db.Put("users", u.ID, u)
	return err
}

// otherAdmins: сколько владельцев останется, если не считать этого.
func (a *siteApp) otherAdmins(id string) int {
	n := 0
	for _, u := range a.users() {
		if u.Role == "admin" && !u.Blocked && u.ID != id {
			n++
		}
	}
	return n
}

// login проверяет e-mail и пароль. Ответ и время одинаковы для неверного
// пароля и для неизвестного адреса.
func (a *siteApp) login(r *http.Request, email, pass string) (*siteUser, error) {
	if !a.logins.allow(clientIP(r)) {
		return nil, errors.New("Слишком много попыток входа. Подождите минуту.")
	}
	u := a.userByEmail(email)
	hash := ""
	if u != nil {
		hash = u.Hash
	}
	if hash == "" {
		hash = dummyPasswordHash()
	}
	ok := basicAuthVerifier().verify(r.Context(), normEmail(email), pass, hash)
	if u == nil || !ok || u.Blocked {
		return nil, errors.New("Неверный e-mail или пароль.")
	}
	if !u.Confirmed {
		return nil, errors.New("Сначала подтвердите e-mail: ссылка в письме, которое мы отправили.")
	}
	u.Seen = time.Now()
	return u, a.saveUser(u)
}

// siteSession — вход в панель, на сайт (UID) или в почту (Box).
type siteSession struct {
	UID     string    `json:"uid,omitempty"`
	Box     string    `json:"box,omitempty"`
	CSRF    string    `json:"csrf"`
	Expires time.Time `json:"expires"`
}

// tokenKey: в базе лежит только хеш, по нему нельзя войти.
func tokenKey(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func (a *siteApp) startSession(w http.ResponseWriter, r *http.Request, cookie string, s siteSession, ttl time.Duration) error {
	tok := randomToken(32)
	s.CSRF = randomToken(18)
	s.Expires = time.Now().Add(ttl)
	if _, err := a.db.Put("sessions", tokenKey(tok), s); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookie, Value: tok, Path: "/", Expires: s.Expires, HttpOnly: true,
		Secure: schemeOf(r) == "https", SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (a *siteApp) session(r *http.Request, cookie string) *siteSession {
	c, err := r.Cookie(cookie)
	if err != nil || c.Value == "" {
		return nil
	}
	var s siteSession
	if a.db.Get("sessions", tokenKey(c.Value), &s) != nil || time.Now().After(s.Expires) {
		return nil
	}
	return &s
}

func (a *siteApp) endSession(w http.ResponseWriter, r *http.Request, cookie string) {
	if c, err := r.Cookie(cookie); err == nil && c.Value != "" {
		_ = a.db.Delete("sessions", tokenKey(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: cookie, Path: "/", MaxAge: -1, HttpOnly: true})
}

// dropSessions закрывает все входы человека, кроме текущего.
func (a *siteApp) dropSessions(uid string, keep *siteSession) {
	for _, res := range a.db.Find("sessions", dbQuery{Eq: map[string]string{"uid": uid}}) {
		var s siteSession
		if json.Unmarshal(res.Doc, &s) == nil && keep != nil && s.CSRF == keep.CSRF {
			continue
		}
		_ = a.db.Delete("sessions", res.ID)
	}
}

func (a *siteApp) currentUser(r *http.Request) (*siteUser, *siteSession) {
	s := a.session(r, cookieSite)
	if s == nil {
		return nil, nil
	}
	u := a.userByID(s.UID)
	if u == nil || u.Blocked {
		return nil, nil
	}
	return u, s
}

// siteToken — одноразовая ссылка из письма.
type siteToken struct {
	Kind    string    `json:"kind"` // reset | confirm
	UID     string    `json:"uid"`
	Expires time.Time `json:"expires"`
}

func (a *siteApp) newToken(kind, uid string, ttl time.Duration) (string, error) {
	tok := randomToken(24)
	_, err := a.db.Put("tokens", tokenKey(tok), siteToken{Kind: kind, UID: uid, Expires: time.Now().Add(ttl)})
	return tok, err
}

func (a *siteApp) tokenUser(kind, tok string, use bool) *siteUser {
	var t siteToken
	if tok == "" || a.db.Get("tokens", tokenKey(tok), &t) != nil || t.Kind != kind || time.Now().After(t.Expires) {
		return nil
	}
	if use {
		_ = a.db.Delete("tokens", tokenKey(tok))
	}
	return a.userByID(t.UID)
}

// ---------------------------------------------------------------------------
// Ответы
// ---------------------------------------------------------------------------

var ruMonths = [...]string{"", "января", "февраля", "марта", "апреля", "мая", "июня",
	"июля", "августа", "сентября", "октября", "ноября", "декабря"}

func ruDate(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	t = t.Local()
	return fmt.Sprintf("%d %s %d", t.Day(), ruMonths[t.Month()], t.Year())
}

func ruDateTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return ruDate(t) + ", " + t.Local().Format("15:04")
}

var siteFuncs = template.FuncMap{
	"date":  ruDate,
	"dt":    ruDateTime,
	"bytes": humanBytes,
	// bytes64: то же для размера типа int.
	"bytes64": func(n int) string { return humanBytes(int64(n)) },
	"join":    func(s []string) string { return strings.Join(s, ", ") },
	// pair передаёт вложенному шаблону несколько значений сразу.
	"pair": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			k, _ := kv[i].(string)
			m[k] = kv[i+1]
		}
		return m
	},
	"emptyField": func() formField { return formField{Type: "text"} },
	"emptyMenu":  func() menuItem { return menuItem{} },
	// link пропускает tel: и другие безопасные адреса, которые шаблон отбросил бы.
	"link": func(s string) template.URL {
		if v, ok := safeLink(s, false); ok {
			return template.URL(v)
		}
		return "#"
	},
}

func (a *siteApp) render(w http.ResponseWriter, code int, name string, data any) {
	var b bytes.Buffer
	if err := a.tpl.ExecuteTemplate(&b, name, data); err != nil {
		a.lg.Errorf("шаблон %s: %v", name, err)
		http.Error(w, "Страница не собралась, подробности в журнале сервера.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(b.Bytes())
}

// note оставляет сообщение для следующей страницы. Оно лежит в cookie, а не в
// адресе: ссылкой его не подделать.
func (a *siteApp) note(w http.ResponseWriter, ok bool, text string) {
	kind := "-"
	if ok {
		kind = "+"
	}
	if r := []rune(text); len(r) > 400 {
		text = string(r[:400]) + "…"
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieNote, Value: b64u([]byte(kind + text)), Path: "/", MaxAge: 60,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (a *siteApp) takeNote(w http.ResponseWriter, r *http.Request) (ok, bad string) {
	c, err := r.Cookie(cookieNote)
	if err != nil || c.Value == "" {
		return "", ""
	}
	http.SetCookie(w, &http.Cookie{Name: cookieNote, Path: "/", MaxAge: -1, HttpOnly: true})
	b, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(b) < 2 {
		return "", ""
	}
	if b[0] == '+' {
		return string(b[1:]), ""
	}
	return "", string(b[1:])
}

// localNext пропускает только адреса этого же сайта.
func localNext(s, def string) string {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.ContainsAny(s, "\\\r\n\t") {
		return def
	}
	return s
}

// serve — вход всех запросов к готовому сайту.
func (a *siteApp) serve(rs *runtimeSite, w http.ResponseWriter, r *http.Request) {
	p := path.Clean("/" + r.URL.Path)
	// Большие файлы принимаем только от тех, кто вошёл.
	if r.Method == http.MethodPost && r.Body != nil && p != "/api/sql" && a.session(r, cookieSite) == nil && a.session(r, cookieMail) == nil {
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	}
	switch {
	case p == "/_/ping":
		w.Header().Set("X-Webhost-App", instanceID(a.dir))
		w.WriteHeader(http.StatusNoContent)
		return
	case strings.HasPrefix(p, "/_/"):
		a.serveAsset(w, r, p)
		return
	case p == "/panel" || strings.HasPrefix(p, "/panel/"):
		a.servePanel(w, r, p)
		return
	}
	set := a.settings()
	if !set.Ready {
		w.Header().Set("Retry-After", "600")
		w.Header().Set("Cache-Control", "no-store")
		a.render(w, http.StatusServiceUnavailable, "s-wait", nil)
		return
	}
	switch {
	case p == "/api/sql":
		a.serveAPI(w, r)
	case p == "/mail" || strings.HasPrefix(p, "/mail/"):
		a.serveWebmail(w, r, p)
	case strings.HasPrefix(p, "/media/"):
		a.serveMedia(w, r, p)
	case strings.HasPrefix(p, "/form/"):
		a.submitForm(w, r, strings.TrimPrefix(p, "/form/"))
	case set.Mode == "files":
		if r.Method == http.MethodGet && (strings.HasSuffix(r.URL.Path, "/") || strings.HasSuffix(p, ".html")) {
			a.stats.hit(r, p)
		}
		rs.serveStatic(w, r)
	default:
		a.servePublic(w, r, p, set)
	}
}

// plainText оставляет от HTML только слова: для поиска и описаний.
func plainText(s string, limit int) string {
	var b strings.Builder
	tag, space := false, false
	n := 0
	for _, c := range s {
		switch {
		case c == '<':
			tag, space = true, true
		case c == '>' && tag:
			tag = false
		case tag:
		case unicode.IsSpace(c):
			space = true
		default:
			if space && b.Len() > 0 {
				b.WriteByte(' ')
				n++
			}
			space = false
			b.WriteRune(c)
			if n++; limit > 0 && n >= limit {
				return b.String() + "…"
			}
		}
	}
	return b.String()
}

// ============================================================================
// ОЧИСТКА HTML
//
// Текст из редактора и чужие письма проходят через список разрешённого: теги и
// атрибуты, которых в нём нет, выбрасываются, остальное пишется заново.
// ============================================================================

// htmlTags — разрешённые теги и их собственные атрибуты.
var htmlTags = map[string]string{
	"p": "", "br": "", "hr": "", "div": "", "span": "", "section": "", "h1": "id", "h2": "id", "h3": "id", "h4": "id", "h5": "id", "h6": "id",
	"b": "", "strong": "", "i": "", "em": "", "u": "", "s": "", "strike": "", "del": "", "ins": "", "sub": "", "sup": "", "small": "", "mark": "",
	"a": "href target", "img": "src alt width height", "ul": "", "ol": "start", "li": "", "dl": "", "dt": "", "dd": "",
	"blockquote": "", "pre": "", "code": "", "kbd": "", "figure": "", "figcaption": "", "details": "open", "summary": "",
	"table": "", "caption": "", "thead": "", "tbody": "", "tfoot": "", "tr": "", "th": "colspan rowspan", "td": "colspan rowspan",
	"video": "src poster controls width height", "audio": "src controls", "source": "src type",
}

// mailTags и mailAttrs — старая разметка, без которой письма разваливаются.
var (
	mailTags  = map[string]string{"font": "color size face", "center": "", "big": "", "tt": ""}
	mailAttrs = map[string]bool{"width": true, "height": true, "align": true, "valign": true, "bgcolor": true,
		"border": true, "cellpadding": true, "cellspacing": true, "colspan": true, "rowspan": true}
)

// htmlDrop выбрасываются вместе с содержимым.
var htmlDrop = map[string]bool{
	"script": true, "style": true, "iframe": true, "object": true, "noscript": true, "template": true, "svg": true,
	"math": true, "title": true, "textarea": true, "select": true, "xmp": true, "noembed": true, "noframes": true, "applet": true,
}

var htmlVoid = map[string]bool{"br": true, "hr": true, "img": true, "source": true}

// htmlNoNest: новый такой тег закрывает предыдущий.
var htmlNoNest = map[string]bool{"p": true, "li": true, "tr": true, "td": true, "th": true, "dt": true, "dd": true}

var (
	classOK   = regexp.MustCompile(`^[A-Za-z0-9 _-]{1,100}$`)
	idOK      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,60}$`)
	styleName = regexp.MustCompile(`^[a-z-]{2,40}$`)
	styleBad  = regexp.MustCompile(`(?i)url\s*\(|expression|javascript|[@\\<>{}]|/\*`)
	// siteStyles — оформление, которое ставит редактор.
	siteStyles = map[string]bool{"text-align": true, "color": true, "background-color": true, "font-weight": true,
		"font-style": true, "text-decoration": true, "width": true, "max-width": true, "float": true}
)

type htmlTok struct {
	name  string
	attrs [][2]string
	close bool
}

func isTagSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' }

// readTag разбирает тег в начале s и возвращает его длину. Имя пустое, если
// тег не закончен: браузер такой тоже не показывает.
func readTag(s string) (t htmlTok, n int, ok bool) {
	i := 1
	if i < len(s) && s[i] == '/' {
		t.close = true
		i++
	}
	if i >= len(s) || !(s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z') {
		return t, 0, false
	}
	start := i
	for i < len(s) && !isTagSpace(s[i]) && s[i] != '/' && s[i] != '>' {
		i++
	}
	name := strings.ToLower(s[start:i])
	for {
		for i < len(s) && (isTagSpace(s[i]) || s[i] == '/') {
			i++
		}
		if i >= len(s) {
			return htmlTok{}, len(s), true
		}
		if s[i] == '>' {
			t.name = name
			return t, i + 1, true
		}
		start = i
		i++
		for i < len(s) && !isTagSpace(s[i]) && s[i] != '/' && s[i] != '>' && s[i] != '=' {
			i++
		}
		key, val := strings.ToLower(s[start:i]), ""
		for i < len(s) && isTagSpace(s[i]) {
			i++
		}
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && isTagSpace(s[i]) {
				i++
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				i++
				start = i
				for i < len(s) && s[i] != q {
					i++
				}
				val = s[start:i]
				if i < len(s) {
					i++
				}
			} else {
				start = i
				for i < len(s) && !isTagSpace(s[i]) && s[i] != '>' {
					i++
				}
				val = s[start:i]
			}
		}
		if len(t.attrs) < 40 {
			t.attrs = append(t.attrs, [2]string{key, html.UnescapeString(val)})
		}
	}
}

// sanitizeHTML оставляет от src только безопасную разметку. mail: это письмо.
func sanitizeHTML(src string, mail bool) string {
	src = strings.Map(func(c rune) rune {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' || c == 0x7f {
			return -1
		}
		return c
	}, src)
	var out strings.Builder
	var open []string
	text := func(s string) { out.WriteString(html.EscapeString(html.UnescapeString(s))) }
	closeTo := func(k int) {
		for j := len(open) - 1; j >= k; j-- {
			out.WriteString("</" + open[j] + ">")
		}
		open = open[:k]
	}
	for i := 0; i < len(src); {
		lt := strings.IndexByte(src[i:], '<')
		if lt < 0 {
			text(src[i:])
			break
		}
		text(src[i : i+lt])
		i += lt
		rest := src[i:]
		if strings.HasPrefix(rest, "<!--") {
			end := strings.Index(rest[4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		if strings.HasPrefix(rest, "<!") || strings.HasPrefix(rest, "<?") {
			end := strings.IndexByte(rest, '>')
			if end < 0 {
				break
			}
			i += end + 1
			continue
		}
		t, n, ok := readTag(rest)
		if !ok {
			out.WriteString("&lt;")
			i++
			continue
		}
		i += n
		if htmlDrop[t.name] {
			if !t.close {
				end := indexFoldASCII(src[i:], "</"+t.name)
				if end < 0 {
					break
				}
				i += end
			}
			continue
		}
		own, known := htmlTags[t.name]
		if !known && mail {
			own, known = mailTags[t.name]
		}
		if !known {
			continue
		}
		if t.close {
			for k := len(open) - 1; k >= 0; k-- {
				if open[k] == t.name {
					closeTo(k)
					break
				}
			}
			continue
		}
		if len(open) > 0 && htmlNoNest[t.name] && open[len(open)-1] == t.name {
			closeTo(len(open) - 1)
		}
		out.WriteString("<" + t.name)
		writeAttrs(&out, t, own, mail)
		out.WriteString(">")
		if !htmlVoid[t.name] && len(open) < 300 {
			open = append(open, t.name)
		}
	}
	closeTo(0)
	return out.String()
}

func writeAttrs(out *strings.Builder, t htmlTok, own string, mail bool) {
	allowed := strings.Fields(own)
	seen := map[string]bool{}
	blank := false
	for _, at := range t.attrs {
		k, v := at[0], at[1]
		if seen[k] {
			continue
		}
		seen[k] = true
		switch {
		case k == "title" || k == "dir" || k == "lang":
		case k == "class":
			if mail || !classOK.MatchString(v) {
				continue
			}
		case k == "style":
			if v = cleanStyle(v, mail); v == "" {
				continue
			}
		case mail && mailAttrs[k]:
		case !slices.Contains(allowed, k):
			continue
		case k == "id":
			if !idOK.MatchString(v) {
				continue
			}
		case k == "target":
			blank = true
			continue
		case k == "href" || k == "src" || k == "poster":
			var ok bool
			if v, ok = safeLink(v, k != "href"); !ok {
				continue
			}
		case k == "controls" || k == "open":
			v = k
		}
		out.WriteString(" " + k + `="` + html.EscapeString(v) + `"`)
	}
	if t.name == "a" && (blank || mail) {
		out.WriteString(` target="_blank" rel="noopener noreferrer"`)
	}
}

func cleanStyle(v string, mail bool) string {
	var keep []string
	for decl := range strings.SplitSeq(v, ";") {
		k, val, ok := strings.Cut(decl, ":")
		k, val = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(val)
		if !ok || val == "" || !styleName.MatchString(k) || styleBad.MatchString(val) || (!mail && !siteStyles[k]) {
			continue
		}
		keep = append(keep, k+": "+val)
	}
	return strings.Join(keep, "; ")
}

// safeLink пропускает адреса, которые нельзя превратить в запуск кода.
// img: адрес картинки, для неё годятся ещё вложения письма и data:image.
func safeLink(s string, img bool) (string, bool) {
	s = strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return -1
		}
		return c
	}, strings.TrimSpace(s))
	if s == "" {
		return "", false
	}
	i := strings.IndexAny(s, ":/?#")
	if i < 0 || s[i] != ':' {
		return s, true // адрес внутри сайта или //сервер/путь
	}
	switch strings.ToLower(s[:i]) {
	case "http", "https":
		return s, true
	case "mailto", "tel", "sms", "tg", "whatsapp":
		return s, !img
	case "cid":
		return s, img
	case "data":
		l := strings.ToLower(s[:min(len(s), 32)])
		for _, t := range []string{"png", "jpeg", "gif", "webp"} {
			if strings.HasPrefix(l, "data:image/"+t+";base64,") {
				return s, img
			}
		}
	}
	return "", false
}

// cutText обрезает строку до n букв.
func cutText(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// oneLine убирает переводы строк.
func oneLine(s string, n int) string { return cutText(strings.Join(strings.Fields(s), " "), n) }

// ============================================================================
// САЙТ: то, что видит посетитель
// ============================================================================

type pubLink struct {
	Title, URL string
	On         bool
}

// pubCard — запись в ленте или найденная страница.
type pubCard struct {
	Title, URL, Excerpt, Cover, Date string
	Tags                             []pubLink
	Members                          bool
}

// pubView — данные для шаблонов сайта.
type pubView struct {
	S            siteSettings
	Title        string // заголовок окна
	Heading      string
	Text         string
	Desc         string
	Image        string
	Canonical    string
	CSSVer       string
	Head         template.HTML
	Menu         []pubLink
	User         *siteUser
	CSRF         string
	Page         *sitePage
	Date         string
	Tags         []pubLink
	Home         bool
	Body         template.HTML
	List         []pubCard
	Query        string
	Newer, Older string
	Ok, Err      string
	Form         string // login | register | reset | newpass | account
	Next, Email  string
	NoIndex      bool
	Insecure     bool // пароль пойдёт по сети открытым текстом
	Year         int

	sess *siteSession
}

// baseURL — адрес сайта для ссылок на этой же странице.
func (a *siteApp) baseURL(r *http.Request) string {
	if a.settings().Domain != "" {
		return a.publicURL()
	}
	return schemeOf(r) + "://" + r.Host
}

func (a *siteApp) newView(r *http.Request, set siteSettings) *pubView {
	p := path.Clean("/" + r.URL.Path)
	v := &pubView{
		S: set, Title: set.Name, Desc: set.Tagline, CSSVer: siteCSSVersion(set), Head: template.HTML(set.Head),
		Canonical: a.baseURL(r) + (&url.URL{Path: p}).EscapedPath(), Year: time.Now().Year(),
	}
	if v.User, v.sess = a.currentUser(r); v.sess != nil {
		v.CSRF = v.sess.CSRF
	}
	for _, m := range a.menu(set) {
		v.Menu = append(v.Menu, pubLink{Title: m.Title, URL: m.URL, On: m.URL == p})
	}
	ip := clientIP(r)
	v.Insecure = schemeOf(r) != "https" && ip.IsValid() && !ip.IsLoopback() && !ip.IsPrivate()
	return v
}

// menu: из настроек, а если человек его не собрал, то из готовых страниц.
func (a *siteApp) menu(set siteSettings) []menuItem {
	if len(set.Menu) > 0 {
		return set.Menu
	}
	var out []menuItem
	pages := a.listPages("page", false)
	slices.SortStableFunc(pages, func(x, y *sitePage) int { // главная, потом по порядку создания
		if (x.ID == set.Home) != (y.ID == set.Home) {
			if x.ID == set.Home {
				return -1
			}
			return 1
		}
		return x.Created.Compare(y.Created)
	})
	for _, p := range pages {
		if len(out) == 7 {
			break
		}
		u := p.URL()
		if p.ID == set.Home {
			u = "/"
		}
		out = append(out, menuItem{Title: p.Title, URL: u})
	}
	if set.Home != "" && len(a.listPages("post", false)) > 0 {
		out = append(out, menuItem{Title: "Блог", URL: "/blog"})
	}
	return out
}

func (a *siteApp) renderPublic(w http.ResponseWriter, code int, v *pubView, name string) {
	cc := "no-cache"
	if v.User != nil {
		cc = "private, no-cache"
	}
	w.Header().Set("Cache-Control", cc)
	w.Header().Add("Vary", "Cookie")
	a.render(w, code, name, v)
}

func (a *siteApp) pubMessage(w http.ResponseWriter, r *http.Request, code int, title, text string) {
	v := a.newView(r, a.settings())
	v.Title, v.Heading, v.Text, v.NoIndex = title+" — "+v.S.Name, title, text, true
	a.renderPublic(w, code, v, "s-msg")
}

func (a *siteApp) notFound(w http.ResponseWriter, r *http.Request) {
	a.pubMessage(w, r, http.StatusNotFound, "Страница не найдена", "Возможно, её удалили или в адресе опечатка.")
}

func (a *siteApp) servePublic(w http.ResponseWriter, r *http.Request, p string, set siteSettings) {
	switch p {
	case "/login", "/register", "/logout", "/reset", "/confirm", "/account":
		a.serveVisitor(w, r, p, set)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		a.pubMessage(w, r, http.StatusMethodNotAllowed, "Так не получится", "Эта страница только для чтения.")
		return
	}
	switch p {
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "User-agent: *\nDisallow: /panel/\nDisallow: /mail/\nDisallow: /search\nDisallow: /login\nDisallow: /account\nSitemap: %s/sitemap.xml\n", a.baseURL(r))
		return
	case "/sitemap.xml":
		a.serveSitemap(w, r, set)
		return
	case "/feed.xml":
		a.serveFeed(w, r, set)
		return
	case "/favicon.ico":
		http.Redirect(w, r, "/_/icon.svg", http.StatusFound)
		return
	}

	if set.Domain != "" && strings.EqualFold(hostOnly(r.Host), "www."+set.Domain) {
		http.Redirect(w, r, a.publicURL()+r.URL.RequestURI(), http.StatusMovedPermanently)
		return
	}

	v := a.newView(r, set)
	if p == "/search" {
		a.showSearch(w, r, v)
		return
	}
	if p == "/" {
		if home := a.page(set.Home); home != nil && (!home.Hidden() || v.User.Staff()) {
			a.showPage(w, r, v, home)
			return
		}
		a.showList(w, r, v, a.listPages("post", false), "/")
		return
	}
	if p == "/blog" {
		v.Heading, v.Title = "Блог", "Блог — "+set.Name
		a.showList(w, r, v, a.listPages("post", false), "/blog")
		return
	}
	if tag, ok := strings.CutPrefix(p, "/tag/"); ok {
		var posts []*sitePage
		for _, pg := range a.listPages("post", false) {
			if slices.ContainsFunc(pg.Tags, func(t string) bool { return strings.EqualFold(t, tag) }) {
				posts = append(posts, pg)
			}
		}
		if len(posts) == 0 {
			a.notFound(w, r)
			return
		}
		v.Heading, v.Title, v.NoIndex = "#"+tag, "#"+tag+" — "+set.Name, true
		a.showList(w, r, v, posts, "/tag/"+url.PathEscape(tag))
		return
	}
	var pg *sitePage
	if slug, ok := strings.CutPrefix(p, "/blog/"); ok {
		pg = a.findPage("post", slug)
	} else {
		pg = a.findPage("page", strings.TrimPrefix(p, "/"))
	}
	if pg == nil || (pg.Hidden() && !v.User.Staff()) {
		a.notFound(w, r)
		return
	}
	if pg.ID == set.Home {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	a.showPage(w, r, v, pg)
}

func (a *siteApp) showPage(w http.ResponseWriter, r *http.Request, v *pubView, pg *sitePage) {
	if pg.Access == "members" && v.User == nil {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
		return
	}
	v.Page, v.Heading, v.Title = pg, pg.Title, pg.Title+" — "+v.S.Name
	if v.Home = pg.ID == v.S.Home; v.Home {
		v.Title = v.S.Name
		if v.S.Tagline != "" {
			v.Title += " — " + v.S.Tagline
		}
	}
	if pg.SEO != "" {
		v.Desc = pg.SEO
	} else if d := a.excerpt(pg, 200); d != "" {
		v.Desc = d
	}
	if pg.Cover != "" {
		v.Image = absoluteURL(a.baseURL(r), pg.Cover)
	}
	if pg.Kind == "post" {
		v.Date, v.Tags = ruDate(pg.Published), tagLinks(pg.Tags)
	}
	v.Body = a.renderBody(r, pg.Body)
	v.NoIndex = pg.Hidden() || pg.Access == "members"
	if !pg.Hidden() && !v.User.Staff() && r.Method == http.MethodGet {
		u := pg.URL()
		if v.Home {
			u = "/"
		}
		a.stats.hit(r, u)
	}
	a.renderPublic(w, http.StatusOK, v, "s-page")
}

func absoluteURL(base, u string) string {
	if strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") {
		return base + u
	}
	return u
}

func tagLinks(tags []string) []pubLink {
	var out []pubLink
	for _, t := range tags {
		out = append(out, pubLink{Title: t, URL: "/tag/" + url.PathEscape(t)})
	}
	return out
}

func (a *siteApp) excerpt(pg *sitePage, n int) string {
	if pg.Excerpt != "" {
		return pg.Excerpt
	}
	body := shortcode.ReplaceAllString(pg.Body, " ")
	return html.UnescapeString(plainText(body, n))
}

func (a *siteApp) card(pg *sitePage) pubCard {
	c := pubCard{Title: pg.Title, URL: pg.URL(), Cover: pg.Cover, Members: pg.Access == "members", Tags: tagLinks(pg.Tags)}
	if pg.Kind == "post" {
		c.Date = ruDate(pg.Published)
	}
	if !c.Members || pg.Excerpt != "" {
		c.Excerpt = a.excerpt(pg, 260) // текст закрытой страницы в ленту не попадает
	}
	return c
}

const postsPerPage = 10

func (a *siteApp) showList(w http.ResponseWriter, r *http.Request, v *pubView, posts []*sitePage, base string) {
	n, _ := strconv.Atoi(r.URL.Query().Get("p"))
	n = min(max(n, 1), 1_000_000)
	from := (n - 1) * postsPerPage
	if from >= len(posts) && n > 1 {
		a.notFound(w, r)
		return
	}
	for _, pg := range posts[min(from, len(posts)):min(from+postsPerPage, len(posts))] {
		v.List = append(v.List, a.card(pg))
	}
	switch {
	case n == 2:
		v.Newer = base
	case n > 2:
		v.Newer = fmt.Sprintf("%s?p=%d", base, n-1)
	}
	if len(posts) > from+postsPerPage {
		v.Older = fmt.Sprintf("%s?p=%d", base, n+1)
	}
	v.Home = base == "/"
	if !v.User.Staff() && r.Method == http.MethodGet {
		a.stats.hit(r, path.Clean("/"+r.URL.Path))
	}
	a.renderPublic(w, http.StatusOK, v, "s-list")
}

func (a *siteApp) showSearch(w http.ResponseWriter, r *http.Request, v *pubView) {
	v.Query = oneLine(r.URL.Query().Get("q"), 100)
	v.Heading, v.Title, v.NoIndex, v.Form = "Поиск", "Поиск — "+v.S.Name, true, "search"
	if v.Query != "" {
		for _, pg := range a.search(v.Query, v.User != nil) {
			v.List = append(v.List, a.card(pg))
		}
		if len(v.List) == 0 {
			v.Text = "Ничего не нашлось."
		}
	}
	a.renderPublic(w, http.StatusOK, v, "s-list")
}

// search находит страницы, где есть все слова запроса.
func (a *siteApp) search(q string, members bool) []*sitePage {
	words := strings.Fields(strings.ToLower(q))
	type hit struct {
		p     *sitePage
		score int
	}
	var hits []hit
	for _, kind := range []string{"page", "post"} {
	next:
		for _, p := range a.listPages(kind, false) {
			if p.Access == "members" && !members {
				continue
			}
			title := strings.ToLower(p.Title + " " + strings.Join(p.Tags, " "))
			body := strings.ToLower(html.UnescapeString(plainText(p.Body, 0)))
			score := 0
			for _, w := range words {
				switch {
				case strings.Contains(title, w):
					score += 10
				case strings.Contains(body, w):
					score++
				default:
					continue next
				}
			}
			hits = append(hits, hit{p, score})
		}
	}
	slices.SortStableFunc(hits, func(x, y hit) int { return y.score - x.score })
	var out []*sitePage
	for _, h := range hits[:min(len(hits), 50)] {
		out = append(out, h.p)
	}
	return out
}

func (a *siteApp) serveSitemap(w http.ResponseWriter, r *http.Request, set siteSettings) {
	base := a.baseURL(r)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	add := func(u string, t time.Time) {
		fmt.Fprintf(&b, "<url><loc>%s</loc><lastmod>%s</lastmod></url>\n", html.EscapeString(base+u), t.UTC().Format("2006-01-02"))
	}
	for _, kind := range []string{"page", "post"} {
		for _, p := range a.listPages(kind, false) {
			switch {
			case p.Access == "members":
			case p.ID == set.Home:
				add("/", p.Updated)
			default:
				add(p.URL(), p.Updated)
			}
		}
	}
	b.WriteString("</urlset>\n")
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func (a *siteApp) serveFeed(w http.ResponseWriter, r *http.Request, set siteSettings) {
	base := a.baseURL(r)
	var b strings.Builder
	e := html.EscapeString
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8"?>`+"\n"+`<rss version="2.0"><channel><title>%s</title><link>%s/</link><description>%s</description><language>%s</language>`+"\n",
		e(set.Name), e(base), e(set.Tagline), e(set.Lang))
	for i, p := range a.listPages("post", false) {
		if i == 20 {
			break
		}
		c := a.card(p)
		fmt.Fprintf(&b, "<item><title>%s</title><link>%s</link><guid>%s</guid><pubDate>%s</pubDate><description>%s</description></item>\n",
			e(p.Title), e(base+c.URL), e(base+c.URL), p.Published.Format(time.RFC1123Z), e(c.Excerpt))
	}
	b.WriteString("</channel></rss>\n")
	w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

// shortcode — вставки в тексте страницы: [[form:…]], [[table:…]], [[posts:3]].
var shortcode = regexp.MustCompile(`(?:<p>\s*)?\[\[(form|table|posts):([^\]\[<>]{1,80})\]\](?:\s*</p>)?`)

func (a *siteApp) renderBody(r *http.Request, body string) template.HTML {
	return template.HTML(shortcode.ReplaceAllStringFunc(body, func(m string) string {
		sm := shortcode.FindStringSubmatch(m)
		arg := strings.TrimSpace(html.UnescapeString(sm[2]))
		switch sm[1] {
		case "form":
			return a.formHTML(arg, r.URL.Path)
		case "table":
			return a.tableHTML(arg)
		}
		n, _ := strconv.Atoi(arg)
		var b strings.Builder
		b.WriteString(`<ul class="posts">`)
		posts := a.listPages("post", false)
		for _, p := range posts[:min(max(n, 1), 20, len(posts))] {
			fmt.Fprintf(&b, `<li><a href="%s">%s</a> <small>%s</small></li>`,
				html.EscapeString(p.URL()), html.EscapeString(p.Title), ruDate(p.Published))
		}
		b.WriteString(`</ul>`)
		return b.String()
	}))
}

// tableHTML показывает таблицу базы, если владелец сделал её открытой.
func (a *siteApp) tableHTML(name string) string {
	res, err := a.sql.publicTable(name)
	if err != nil {
		return `<p class="muted">` + html.EscapeString(err.Error()) + `</p>`
	}
	var b strings.Builder
	b.WriteString(`<div class="scroll"><table><thead><tr>`)
	for _, c := range res.Cols {
		b.WriteString("<th>" + html.EscapeString(c) + "</th>")
	}
	b.WriteString("</tr></thead><tbody>")
	for _, row := range res.Rows {
		b.WriteString("<tr>")
		for _, v := range row {
			b.WriteString("<td>" + html.EscapeString(sqlText(v)) + "</td>")
		}
		b.WriteString("</tr>")
	}
	b.WriteString("</tbody></table></div>")
	return b.String()
}

// ---------------------------------------------------------------------------
// Посетители: вход, регистрация, сброс пароля
// ---------------------------------------------------------------------------

const siteSessionTTL = 30 * 24 * time.Hour

func (a *siteApp) serveVisitor(w http.ResponseWriter, r *http.Request, p string, set siteSettings) {
	w.Header().Set("Cache-Control", "no-store")
	post := r.Method == http.MethodPost
	if !post && r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD, POST")
		a.pubMessage(w, r, http.StatusMethodNotAllowed, "Так не получится", "Этот способ запроса не поддерживается.")
		return
	}
	if post {
		if err := a.cross.Check(r); err != nil {
			a.pubMessage(w, r, http.StatusForbidden, "Запрос отклонён", "Форма отправлена с другого сайта.")
			return
		}
	}
	v := a.newView(r, set)
	v.NoIndex = true
	v.Ok, v.Err = a.takeNote(w, r)
	done := func(title string) {
		v.Title, v.Heading = title+" — "+set.Name, title
		a.render(w, http.StatusOK, "s-auth", v)
	}
	slow := func() bool {
		if a.actions.allow(clientIP(r)) {
			return false
		}
		v.Err = "Слишком много попыток. Подождите минуту."
		return true
	}

	switch p {
	case "/login":
		v.Form, v.Next = "login", localNext(r.FormValue("next"), "/account")
		if v.User != nil {
			http.Redirect(w, r, v.Next, http.StatusSeeOther)
			return
		}
		if post {
			u, err := a.login(r, r.FormValue("email"), r.FormValue("password"))
			if err == nil {
				err = a.startSession(w, r, cookieSite, siteSession{UID: u.ID}, siteSessionTTL)
			}
			if err == nil {
				if u.Staff() && v.Next == "/account" {
					v.Next = "/panel/"
				}
				http.Redirect(w, r, v.Next, http.StatusSeeOther)
				return
			}
			v.Err, v.Email = err.Error(), cutText(r.FormValue("email"), 200)
		}
		done("Вход")

	case "/register":
		if !set.Register {
			a.pubMessage(w, r, http.StatusNotFound, "Регистрация закрыта", "Владелец сайта не принимает новых участников.")
			return
		}
		v.Form = "register"
		if post && !slow() {
			u, err := a.register(r)
			switch {
			case err != nil:
				v.Err, v.Email = err.Error(), cutText(r.FormValue("email"), 200)
			case u == nil || !u.Confirmed:
				v.Form, v.Ok = "", "Мы отправили письмо со ссылкой. Откройте её, чтобы закончить регистрацию."
			default:
				if err := a.startSession(w, r, cookieSite, siteSession{UID: u.ID}, siteSessionTTL); err == nil {
					http.Redirect(w, r, "/account", http.StatusSeeOther)
					return
				}
			}
		}
		done("Регистрация")

	case "/confirm":
		// Ссылка не сгорает: почтовые фильтры открывают её раньше человека.
		u := a.tokenUser("confirm", r.FormValue("t"), false)
		if u == nil || u.Blocked {
			a.pubMessage(w, r, http.StatusBadRequest, "Ссылка устарела", "Зарегистрируйтесь ещё раз или сбросьте пароль.")
			return
		}
		u.Confirmed = true
		if err := a.saveUser(u); err != nil {
			a.lg.Errorf("подтверждение e-mail: %v", err)
		}
		a.note(w, true, "E-mail подтверждён. Теперь можно войти.")
		http.Redirect(w, r, "/login", http.StatusSeeOther)

	case "/reset":
		a.visitorReset(w, r, v, post, slow, done)

	case "/logout":
		if post && v.sess != nil && secureTokenEqual(r.FormValue("csrf"), v.CSRF) {
			a.endSession(w, r, cookieSite)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/account", http.StatusSeeOther)

	case "/account":
		if v.User == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		v.Form = "account"
		if post {
			if !secureTokenEqual(r.FormValue("csrf"), v.CSRF) {
				v.Err = "Страница устарела, повторите."
			} else if err := a.changeAccount(r, v.User, v.sess); err != nil {
				v.Err = err.Error()
			} else {
				v.Ok = "Сохранено."
			}
		}
		done("Мой профиль")
	}
}

// register создаёт участника. Без ошибки и без пользователя — если это робот.
func (a *siteApp) register(r *http.Request) (*siteUser, error) {
	if r.FormValue("website") != "" { // поле скрыто от людей
		return nil, nil
	}
	pass := r.FormValue("password")
	if err := checkPassword(pass); err != nil {
		return nil, err
	}
	u := &siteUser{
		Email: r.FormValue("email"), Name: oneLine(r.FormValue("name"), 80),
		Role: "member", Hash: hashPassword(pass), Confirmed: !a.mailReady(),
	}
	if err := a.saveUser(u); err != nil {
		return nil, err
	}
	if u.Confirmed {
		return u, nil
	}
	tok, err := a.newToken("confirm", u.ID, 72*time.Hour)
	if err == nil {
		err = a.sendMail(u.Email, "Подтвердите e-mail: "+a.settings().Name,
			fmt.Sprintf("Здравствуйте!\n\nЧтобы закончить регистрацию на сайте «%s», откройте ссылку:\n%s/confirm?t=%s\n\nЕсли вы не регистрировались, просто удалите это письмо.\n",
				a.settings().Name, a.publicURL(), tok), nil)
	}
	if err != nil {
		a.lg.Errorf("письмо о регистрации: %v", err)
		return nil, errors.New("Не удалось отправить письмо. Попробуйте позже.")
	}
	return u, nil
}

// changeAccount меняет имя и, если задан новый, пароль.
func (a *siteApp) changeAccount(r *http.Request, u *siteUser, sess *siteSession) error {
	u.Name = oneLine(r.FormValue("name"), 80)
	if pass := r.FormValue("password"); pass != "" {
		if err := checkPassword(pass); err != nil {
			return err
		}
		if !a.logins.allow(clientIP(r)) {
			return errors.New("Слишком много попыток. Подождите минуту.")
		}
		if !basicAuthVerifier().verify(r.Context(), u.Email, r.FormValue("old"), u.Hash) {
			return errors.New("Старый пароль не подошёл.")
		}
		u.Hash = hashPassword(pass)
		a.dropSessions(u.ID, sess)
	}
	return a.saveUser(u)
}

func (a *siteApp) visitorReset(w http.ResponseWriter, r *http.Request, v *pubView, post bool, slow func() bool, done func(string)) {
	v.Form = "reset"
	if tok := r.FormValue("t"); tok != "" {
		if a.tokenUser("reset", tok, false) == nil {
			v.Err = "Ссылка устарела. Запросите новую."
			done("Новый пароль")
			return
		}
		v.Form = "newpass"
		if post {
			pass := r.FormValue("password")
			err := checkPassword(pass)
			if err == nil && pass != r.FormValue("password2") {
				err = errors.New("Пароли не совпадают.")
			}
			if err != nil {
				v.Err = err.Error()
			} else if u := a.tokenUser("reset", tok, true); u != nil {
				u.Hash, u.Confirmed = hashPassword(pass), true
				if err := a.saveUser(u); err != nil {
					v.Err = err.Error()
				} else {
					a.dropSessions(u.ID, nil)
					a.note(w, true, "Пароль изменён. Войдите с новым.")
					to := "/login"
					if u.Staff() {
						to = "/panel/login"
					}
					http.Redirect(w, r, to, http.StatusSeeOther)
					return
				}
			}
		}
		done("Новый пароль")
		return
	}
	if post && !slow() {
		if !a.mailReady() {
			v.Err = "Почта на сайте не включена, письмо отправить нельзя. Напишите владельцу сайта."
		} else {
			if u := a.userByEmail(r.FormValue("email")); u != nil && !u.Blocked {
				if err := a.sendReset(u); err != nil {
					a.lg.Errorf("сброс пароля: %v", err)
				}
			}
			// Ответ один и тот же, чтобы по нему нельзя было узнать, чьи адреса есть в базе.
			v.Form, v.Ok = "", "Если такой адрес у нас есть, мы отправили на него письмо со ссылкой."
		}
	}
	done("Забыли пароль?")
}

func (a *siteApp) sendReset(u *siteUser) error {
	link, err := a.resetLink(u, 2*time.Hour)
	if err != nil {
		return err
	}
	name := a.settings().Name
	return a.sendMail(u.Email, "Новый пароль: "+name,
		fmt.Sprintf("Здравствуйте!\n\nЧтобы задать новый пароль на сайте «%s», откройте ссылку (она работает два часа):\n%s\n\nЕсли вы этого не просили, ничего не делайте: старый пароль остаётся в силе.\n",
			name, a.publicURL()+link), nil)
}

// resetLink — адрес страницы нового пароля (без имени сайта).
func (a *siteApp) resetLink(u *siteUser, ttl time.Duration) (string, error) {
	tok, err := a.newToken("reset", u.ID, ttl)
	if err != nil {
		return "", err
	}
	if u.Staff() {
		return "/panel/reset?t=" + tok, nil
	}
	return "/reset?t=" + tok, nil
}

// ownerReset: в папку сайта положили файл reset.txt, значит владелец забыл
// пароль. Писать в эту папку может только хозяин компьютера.
func (a *siteApp) ownerReset() string {
	if !a.takeResetFile() {
		return ""
	}
	for _, u := range a.users() {
		if u.Role != "admin" {
			continue
		}
		u.Blocked = false
		if err := a.saveUser(&u); err != nil {
			a.lg.Errorf("сброс пароля владельца: %v", err)
			return ""
		}
		link, err := a.resetLink(&u, 24*time.Hour)
		if err != nil {
			a.lg.Errorf("сброс пароля владельца: %v", err)
			return ""
		}
		return link
	}
	return ""
}

// ============================================================================
// ФОРМЫ
// ============================================================================

type formField struct {
	Label    string   `json:"label"`
	Type     string   `json:"type"` // text | textarea | email | tel | number | date | select | checkbox
	Required bool     `json:"required"`
	Options  []string `json:"options,omitempty"`
}

type siteForm struct {
	ID      string      `json:"id"`
	Title   string      `json:"title"`
	Fields  []formField `json:"fields"`
	Button  string      `json:"button"`
	Thanks  string      `json:"thanks"`
	Notify  string      `json:"notify"`
	Created time.Time   `json:"created"`
}

type formValue struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// formEntry — одна отправленная заявка.
type formEntry struct {
	ID     string      `json:"id"`
	Form   string      `json:"form"`
	At     time.Time   `json:"at"`
	Page   string      `json:"page"`
	New    bool        `json:"new"`
	Values []formValue `json:"values"`
}

var formTypes = [][2]string{{"text", "Строка"}, {"textarea", "Большой текст"}, {"email", "E-mail"}, {"tel", "Телефон"},
	{"number", "Число"}, {"date", "Дата"}, {"select", "Выбор из списка"}, {"checkbox", "Галочка"}}

func (a *siteApp) form(id string) *siteForm {
	var f siteForm
	if id == "" || a.db.Get("forms", id, &f) != nil {
		return nil
	}
	f.ID = id
	return &f
}

func (a *siteApp) forms() []siteForm {
	var out []siteForm
	for _, res := range a.db.Find("forms", dbQuery{}) {
		var f siteForm
		if json.Unmarshal(res.Doc, &f) == nil {
			f.ID = res.ID
			out = append(out, f)
		}
	}
	slices.SortFunc(out, func(x, y siteForm) int { return strings.Compare(x.Title, y.Title) })
	return out
}

func (a *siteApp) saveForm(f *siteForm) error {
	if f.Title = oneLine(f.Title, 100); f.Title == "" {
		return errors.New("Нужно название формы.")
	}
	var fields []formField
	for _, fl := range f.Fields {
		if fl.Label = oneLine(fl.Label, 100); fl.Label == "" {
			continue
		}
		if !slices.ContainsFunc(formTypes, func(t [2]string) bool { return t[0] == fl.Type }) {
			fl.Type = "text"
		}
		if fl.Type == "select" && len(fl.Options) == 0 {
			return fmt.Errorf("У поля «%s» нет вариантов выбора.", fl.Label)
		}
		fields = append(fields, fl)
	}
	if f.Fields = fields; len(fields) == 0 || len(fields) > 40 {
		return errors.New("В форме должно быть от 1 до 40 полей.")
	}
	if f.ID == "" {
		base := slugify(f.Title)
		if base == "" {
			base = "form"
		}
		f.ID, f.Created = base, time.Now()
		for n := 2; a.db.Exists("forms", f.ID); n++ {
			f.ID = fmt.Sprintf("%s-%d", base, n)
		}
	}
	_, err := a.db.Put("forms", f.ID, f)
	return err
}

// entries — заявки формы, новые сверху. Пустое имя: все заявки.
func (a *siteApp) entries(form string) []formEntry {
	q := dbQuery{}
	if form != "" {
		q.Eq = map[string]string{"form": form}
	}
	var out []formEntry
	for _, res := range a.db.Find("submissions", q) {
		var e formEntry
		if json.Unmarshal(res.Doc, &e) == nil {
			e.ID = res.ID
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(x, y formEntry) int { return y.At.Compare(x.At) })
	return out
}

func (a *siteApp) newEntries() int {
	return len(a.db.Find("submissions", dbQuery{Eq: map[string]string{"new": "true"}}))
}

// formHTML — форма для вставки в страницу.
func (a *siteApp) formHTML(id, page string) string {
	f := a.form(id)
	if f == nil {
		return `<p class="muted">Формы «` + html.EscapeString(id) + `» нет.</p>`
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	var b bytes.Buffer
	err := a.tpl.ExecuteTemplate(&b, "s-form", map[string]any{
		"F": f, "Page": page, "Sig": ts + "." + a.sign("form", f.ID, ts),
	})
	if err != nil {
		a.lg.Errorf("форма %s: %v", id, err)
		return ""
	}
	return b.String()
}

func (a *siteApp) submitForm(w http.ResponseWriter, r *http.Request, id string) {
	f := a.form(id)
	if f == nil {
		a.notFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	say := func(code int, title, text string) {
		v := a.newView(r, a.settings())
		v.Title, v.Heading, v.Text, v.NoIndex = title+" — "+v.S.Name, title, text, true
		v.Next = localNext(r.FormValue("page"), "/")
		a.renderPublic(w, code, v, "s-msg")
	}
	if err := a.cross.Check(r); err != nil {
		say(http.StatusForbidden, "Запрос отклонён", "Форма отправлена с другого сайта.")
		return
	}
	if !a.actions.allow(clientIP(r)) {
		say(http.StatusTooManyRequests, "Слишком часто", "Подождите минуту и отправьте ещё раз.")
		return
	}
	// Поле website скрыто от людей: его заполняют только роботы. Им отвечаем
	// так же, но ничего не сохраняем.
	if r.FormValue("website") == "" {
		if err := a.takeEntry(r, f); err != nil {
			say(http.StatusBadRequest, "Не отправлено", err.Error())
			return
		}
	}
	thanks := f.Thanks
	if thanks == "" {
		thanks = "Мы получили ваше сообщение."
	}
	say(http.StatusOK, "Спасибо!", thanks)
}

func (a *siteApp) takeEntry(r *http.Request, f *siteForm) error {
	set := a.settings()
	if set.Mode != "files" { // на загруженном готовом сайте подписи в форме нет
		ts, sig, _ := strings.Cut(r.FormValue("sig"), ".")
		at, err := strconv.ParseInt(ts, 10, 64)
		age := time.Since(time.Unix(at, 0))
		if err != nil || age > 24*time.Hour || !secureTokenEqual(sig, a.sign("form", f.ID, ts)) {
			return errors.New("Форма открыта слишком давно. Вернитесь, обновите страницу и отправьте ещё раз.")
		}
		if age < 2*time.Second {
			return errors.New("Слишком быстро. Подождите пару секунд и отправьте ещё раз.")
		}
	}
	e := formEntry{Form: f.ID, At: time.Now(), New: true, Page: cutText(localNext(r.FormValue("page"), "/"), 300)}
	reply, filled := "", false
	for i, fl := range f.Fields {
		limit := 300
		if fl.Type == "textarea" {
			limit = 5000
		}
		v := cutText(r.FormValue("f"+strconv.Itoa(i)), limit)
		switch fl.Type {
		case "checkbox":
			if v != "" {
				v = "да"
			}
		case "email":
			if v != "" {
				if v = addrOnly(v); v == "" {
					return fmt.Errorf("В поле «%s» нужен правильный e-mail.", fl.Label)
				}
				reply = v
			}
		case "select":
			if v != "" && !slices.Contains(fl.Options, v) {
				return fmt.Errorf("В поле «%s» выберите вариант из списка.", fl.Label)
			}
		}
		if v == "" && fl.Required {
			return fmt.Errorf("Заполните поле «%s».", fl.Label)
		}
		filled = filled || (v != "" && fl.Type != "checkbox")
		e.Values = append(e.Values, formValue{Label: fl.Label, Value: v})
	}
	if !filled {
		return errors.New("Форма пустая.")
	}
	if _, err := a.db.Put("submissions", "", e); err != nil {
		a.lg.Errorf("заявка не сохранилась: %v", err)
		return errors.New("Не удалось сохранить сообщение. Попробуйте позже.")
	}

	to := f.Notify
	if to == "" {
		to = set.Notify
	}
	if to != "" && a.mailReady() {
		var b strings.Builder
		fmt.Fprintf(&b, "Форма «%s» на сайте «%s»\n%s, страница %s\n\n", f.Title, set.Name, ruDateTime(e.At), e.Page)
		for _, v := range e.Values {
			fmt.Fprintf(&b, "%s: %s\n", v.Label, v.Value)
		}
		var h map[string]string
		if reply != "" {
			h = map[string]string{"Reply-To": reply}
		}
		if err := a.sendMail(to, "Новая заявка: "+f.Title, b.String(), h); err != nil {
			a.lg.Errorf("уведомление о заявке: %v", err)
		}
	}
	return nil
}

// ============================================================================
// СТАТИСТИКА
//
// Без cookie и без адресов: посетитель дня — это хеш адреса и браузера с
// солью, которая живёт только в памяти и меняется каждый день.
// ============================================================================

type statsDay struct {
	Day      string         `json:"day"`
	Views    int            `json:"views"`
	Visitors int            `json:"visitors"`
	Pages    map[string]int `json:"pages,omitempty"`
	Refs     map[string]int `json:"refs,omitempty"`
}

type statRow struct {
	Name string
	N    int
	Pct  int // доля от первого места, для полоски
}

type siteStats struct {
	app   *siteApp
	mu    sync.Mutex
	days  map[string]*statsDay
	dirty map[string]bool
	today string
	salt  []byte
	seen  map[uint64]struct{}
}

func newSiteStats(a *siteApp) *siteStats {
	return &siteStats{app: a, days: map[string]*statsDay{}, dirty: map[string]bool{}}
}

const dayFormat = "2006-01-02"

func (st *siteStats) load() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.days, st.dirty = map[string]*statsDay{}, map[string]bool{}
	old := time.Now().AddDate(-2, 0, 0).Format(dayFormat)
	for _, res := range st.app.db.Find("stats", dbQuery{}) {
		d := new(statsDay)
		if res.ID < old || json.Unmarshal(res.Doc, d) != nil {
			_ = st.app.db.Delete("stats", res.ID)
			continue
		}
		st.days[res.ID] = d
	}
}

var botUA = regexp.MustCompile(`(?i)bot|crawl|spider|slurp|preview|monitor|curl|wget|python|go-http|java/|headless|scan|fetch|http`)

func (st *siteStats) hit(r *http.Request, page string) {
	ua := r.UserAgent()
	if ua == "" || botUA.MatchString(ua) {
		return
	}
	ref := ""
	if u, err := url.Parse(r.Referer()); err == nil && u.Host != "" && !strings.EqualFold(u.Host, r.Host) {
		ref = cutText(strings.TrimPrefix(strings.ToLower(u.Hostname()), "www."), 80)
	}
	day := time.Now().Format(dayFormat)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.today != day {
		st.today, st.salt, st.seen = day, make([]byte, 16), map[uint64]struct{}{}
		_, _ = rand.Read(st.salt)
	}
	d := st.days[day]
	if d == nil {
		d = &statsDay{Day: day}
		st.days[day] = d
	}
	if d.Pages == nil {
		d.Pages = map[string]int{}
	}
	if d.Refs == nil {
		d.Refs = map[string]int{}
	}
	d.Views++
	sum := sha256.Sum256([]byte(string(st.salt) + clientIP(r).String() + "|" + ua))
	if key := binary.BigEndian.Uint64(sum[:8]); len(st.seen) < 500_000 {
		if _, ok := st.seen[key]; !ok {
			st.seen[key] = struct{}{}
			d.Visitors++
		}
	}
	count := func(m map[string]int, k string, limit int) {
		if _, ok := m[k]; !ok && len(m) >= limit {
			k = "(остальные)"
		}
		m[k]++
	}
	count(d.Pages, cutText(page, 200), 2000)
	if ref != "" {
		count(d.Refs, ref, 500)
	}
	st.dirty[day] = true
}

func (st *siteStats) flush() {
	st.mu.Lock()
	defer st.mu.Unlock()
	for day := range st.dirty {
		if _, err := st.app.db.Put("stats", day, st.days[day]); err != nil {
			st.app.lg.Errorf("статистика: %v", err)
			return
		}
		delete(st.dirty, day)
	}
}

func (st *siteStats) loop(ctx context.Context) {
	for sleepCtx(ctx, 30*time.Second) == nil {
		st.flush()
	}
}

// recent — последние n дней по порядку, пустые дни тоже.
func (st *siteStats) recent(n int) []statsDay {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make([]statsDay, 0, n)
	now := time.Now()
	for i := n - 1; i >= 0; i-- {
		day := now.AddDate(0, 0, -i).Format(dayFormat)
		d := statsDay{Day: day}
		if s := st.days[day]; s != nil {
			d.Views, d.Visitors = s.Views, s.Visitors
		}
		out = append(out, d)
	}
	return out
}

// top — самые частые страницы или источники за n дней.
func (st *siteStats) top(n int, refs bool) []statRow {
	st.mu.Lock()
	sum := map[string]int{}
	now := time.Now()
	for i := range n {
		if d := st.days[now.AddDate(0, 0, -i).Format(dayFormat)]; d != nil {
			m := d.Pages
			if refs {
				m = d.Refs
			}
			for k, v := range m {
				sum[k] += v
			}
		}
	}
	st.mu.Unlock()
	out := make([]statRow, 0, len(sum))
	for k, v := range sum {
		out = append(out, statRow{Name: k, N: v})
	}
	slices.SortFunc(out, func(x, y statRow) int {
		if x.N != y.N {
			return y.N - x.N
		}
		return strings.Compare(x.Name, y.Name)
	})
	out = out[:min(len(out), 20)]
	for i := range out {
		out[i].Pct = out[i].N * 100 / out[0].N
	}
	return out
}

// ============================================================================
// ФАЙЛЫ
// ============================================================================

type mediaFile struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	Thumb   string    `json:"thumb,omitempty"`
	Size    int64     `json:"size"`
	Image   bool      `json:"image"`
	Created time.Time `json:"created"`
}

func (m mediaFile) URL() string { return "/media/" + m.Path }

// Preview — уменьшенная картинка; пусто, если это не картинка.
func (m mediaFile) Preview() string {
	switch {
	case m.Thumb != "":
		return "/media/" + m.Thumb
	case m.Image:
		return m.URL()
	}
	return ""
}

var mediaTypes = map[string]string{
	".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif", ".webp": "image/webp",
	".avif": "image/avif", ".svg": "image/svg+xml", ".ico": "image/x-icon",
	".mp4": "video/mp4", ".webm": "video/webm", ".mp3": "audio/mpeg", ".ogg": "audio/ogg", ".wav": "audio/wav", ".m4a": "audio/mp4",
	".pdf": "application/pdf", ".txt": "text/plain; charset=utf-8", ".csv": "text/csv; charset=utf-8",
	".doc": "application/msword", ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".xls": "application/vnd.ms-excel", ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".ppt": "application/vnd.ms-powerpoint", ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	".odt": "application/vnd.oasis.opendocument.text", ".ods": "application/vnd.oasis.opendocument.spreadsheet",
	".zip": "application/zip", ".rar": "application/vnd.rar", ".7z": "application/x-7z-compressed",
}

func (a *siteApp) media() []mediaFile {
	var out []mediaFile
	for _, res := range a.db.Find("media", dbQuery{}) {
		var m mediaFile
		if json.Unmarshal(res.Doc, &m) == nil {
			m.ID = res.ID
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(x, y mediaFile) int { return y.Created.Compare(x.Created) })
	return out
}

func (a *siteApp) mediaPath(rel string) string {
	return filepath.Join(a.dir, "media", filepath.FromSlash(rel))
}

// saveUpload сохраняет загруженный файл. Фотографии уменьшаются до 2400 точек,
// и из них убираются служебные данные вместе с местом съёмки.
func (a *siteApp) saveUpload(fh *multipart.FileHeader) (*mediaFile, error) {
	name := path.Base(strings.ReplaceAll(fh.Filename, `\`, "/"))
	ext := strings.ToLower(path.Ext(name))
	ct, ok := mediaTypes[ext]
	if !ok {
		return nil, fmt.Errorf("«%s»: файлы этого вида загружать нельзя.", cutText(name, 60))
	}
	src, err := fh.Open()
	if err != nil {
		return nil, err
	}
	defer src.Close()

	base := slugify(strings.TrimSuffix(name, path.Ext(name)))
	if base == "" {
		base = "file"
	}
	rel := time.Now().Format("2006/01") + "/" + base + "-" + randomID()[:6]
	m := &mediaFile{ID: randomID(), Name: cutText(name, 150), Path: rel + ext, Image: strings.HasPrefix(ct, "image/"), Created: time.Now()}
	full := a.mediaPath(m.Path)
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		return nil, err
	}

	var data io.Reader = src
	if ct == "image/jpeg" || ct == "image/png" || ct == "image/gif" {
		raw, err := io.ReadAll(io.LimitReader(src, 80<<20))
		if err != nil {
			return nil, err
		}
		photo, thumb, err := prepareImage(raw, ct == "image/jpeg")
		if err != nil {
			return nil, fmt.Errorf("«%s» не открывается как картинка: %v", cutText(name, 60), err)
		}
		if photo != nil {
			raw = photo
		}
		if thumb != nil {
			if err := os.WriteFile(a.mediaPath(rel+".t.jpg"), thumb, 0o640); err != nil {
				return nil, err
			}
			m.Thumb = rel + ".t.jpg"
		}
		data = bytes.NewReader(raw)
	}
	f, err := os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	m.Size, err = io.Copy(f, data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		_, err = a.db.Put("media", m.ID, m)
	}
	if err != nil {
		a.removeMediaFiles(*m)
		return nil, err
	}
	return m, nil
}

func (a *siteApp) removeMediaFiles(m mediaFile) {
	_ = os.Remove(a.mediaPath(m.Path))
	if m.Thumb != "" {
		_ = os.Remove(a.mediaPath(m.Thumb))
	}
}

func (a *siteApp) deleteMedia(id string) error {
	var m mediaFile
	if err := a.db.Get("media", id, &m); err != nil {
		return err
	}
	if err := a.db.Delete("media", id); err != nil {
		return err
	}
	a.removeMediaFiles(m)
	return nil
}

func (a *siteApp) serveMedia(w http.ResponseWriter, r *http.Request, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Только чтение", http.StatusMethodNotAllowed)
		return
	}
	// os.Root не выпускает за пределы папки даже через ссылки.
	root, err := os.OpenRoot(filepath.Join(a.dir, "media"))
	if err != nil {
		a.notFound(w, r)
		return
	}
	defer root.Close()
	f, err := root.Open(filepath.FromSlash(strings.TrimPrefix(p, "/media/")))
	if err != nil {
		a.notFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		a.notFound(w, r)
		return
	}
	h := w.Header()
	ext := strings.ToLower(path.Ext(p))
	ct, ok := mediaTypes[ext]
	if !ok {
		ct = "application/octet-stream"
		h.Set("Content-Disposition", "attachment")
	}
	h.Set("Content-Type", ct)
	if ext == ".svg" { // внутри SVG может быть скрипт
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox")
	}
	h.Set("Cache-Control", "public, max-age=31536000, immutable") // имя файла не повторяется
	http.ServeContent(w, r, "", st.ModTime(), f)
}

// prepareImage проверяет картинку. photo — фотография, перезаписанная без
// служебных данных (только для JPEG), thumb — превью, если картинка большая.
func prepareImage(raw []byte, isJPEG bool) (photo, thumb []byte, err error) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, errors.New("файл повреждён или это не картинка")
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > 80_000_000/cfg.Height {
		return nil, nil, errors.New("слишком большой размер")
	}
	big := max(cfg.Width, cfg.Height) > 480
	if !isJPEG && !big {
		return nil, nil, nil
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, errors.New("файл повреждён")
	}
	encode := func(limit, orient int) []byte {
		var b bytes.Buffer
		if jpeg.Encode(&b, fitImage(img, orient, limit), &jpeg.Options{Quality: 86}) != nil {
			return nil
		}
		return b.Bytes()
	}
	orient := 1
	if isJPEG {
		orient = jpegOrientation(raw)
		photo = encode(2400, orient)
	}
	if big {
		thumb = encode(480, orient)
	}
	return photo, thumb, nil
}

// fitImage поворачивает картинку по метке камеры и уменьшает её так, чтобы
// большая сторона была не длиннее limit. Прозрачное становится белым.
func fitImage(img image.Image, orient, limit int) *image.RGBA {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if orient >= 5 {
		w, h = h, w
	}
	tw, th := w, h
	if m := max(w, h); m > limit {
		tw, th = max(1, w*limit/m), max(1, h*limit/m)
	}
	at := func(x, y int) (uint32, uint32, uint32, uint32) { return img.At(x, y).RGBA() }
	if fast, ok := img.(image.RGBA64Image); ok {
		at = func(x, y int) (uint32, uint32, uint32, uint32) {
			c := fast.RGBA64At(x, y)
			return uint32(c.R), uint32(c.G), uint32(c.B), uint32(c.A)
		}
	}
	steps := min(4, max(1, (w+tw-1)/tw)) // сколько точек усредняется по каждой стороне
	out := image.NewRGBA(image.Rect(0, 0, tw, th))
	for y := range th {
		for x := range tw {
			var sr, sg, sb uint32
			for sy := range steps {
				for sx := range steps {
					px, py := (x*steps+sx)*w/(tw*steps), (y*steps+sy)*h/(th*steps)
					ux, uy := px, py
					switch orient {
					case 2:
						ux = w - 1 - px
					case 3:
						ux, uy = w-1-px, h-1-py
					case 4:
						uy = h - 1 - py
					case 5:
						ux, uy = py, px
					case 6:
						ux, uy = py, w-1-px
					case 7:
						ux, uy = h-1-py, w-1-px
					case 8:
						ux, uy = h-1-py, px
					}
					cr, cg, cb, ca := at(b.Min.X+ux, b.Min.Y+uy)
					white := 0xffff - ca
					sr, sg, sb = sr+(cr+white)>>8, sg+(cg+white)>>8, sb+(cb+white)>>8
				}
			}
			n := uint32(steps * steps)
			i := out.PixOffset(x, y)
			out.Pix[i], out.Pix[i+1], out.Pix[i+2], out.Pix[i+3] = uint8(sr/n), uint8(sg/n), uint8(sb/n), 0xff
		}
	}
	return out
}

// jpegOrientation читает из EXIF, как камера держала кадр (1–8).
func jpegOrientation(b []byte) int {
	for i := 2; i+4 <= len(b) && b[i] == 0xff; {
		marker, size := b[i+1], int(binary.BigEndian.Uint16(b[i+2:]))
		if marker == 0xda || size < 2 || i+2+size > len(b) {
			break
		}
		seg := b[i+4 : i+2+size]
		if marker == 0xe1 && len(seg) > 16 && string(seg[:6]) == "Exif\x00\x00" {
			t := seg[6:]
			var bo binary.ByteOrder = binary.LittleEndian
			if string(t[:2]) == "MM" {
				bo = binary.BigEndian
			}
			off := int(bo.Uint32(t[4:]))
			if off < 0 || off > len(t)-2 {
				return 1
			}
			for k := range int(bo.Uint16(t[off:])) {
				p := off + 2 + k*12
				if p+12 > len(t) {
					break
				}
				if bo.Uint16(t[p:]) == 0x0112 {
					if o := int(bo.Uint16(t[p+8:])); o >= 1 && o <= 8 {
						return o
					}
					break
				}
			}
			return 1
		}
		i += 2 + size
	}
	return 1
}

// ============================================================================
// СТИЛИ, ЗНАЧОК И ЗАПРОСЫ К БАЗЕ ИЗВНЕ
// ============================================================================

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:5])
}

func siteCSSVersion(set siteSettings) string { return shortHash(siteCSS(set)) }

var panelVersion = sync.OnceValue(func() string { return shortHash(panelCSS + panelJS) })

func (a *siteApp) serveAsset(w http.ResponseWriter, r *http.Request, p string) {
	body, ct, ver := "", "text/css; charset=utf-8", ""
	switch p {
	case "/_/site.css":
		set := a.settings()
		body, ver = siteCSS(set), siteCSSVersion(set)
	case "/_/panel.css":
		body, ver = panelCSS, panelVersion()
	case "/_/panel.js":
		body, ct, ver = panelJS, "text/javascript; charset=utf-8", panelVersion()
	case "/_/icon.svg":
		set := a.settings()
		letter := strings.ToUpper(cutText(set.Name, 1))
		body = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="` + set.Accent +
			`"/><text x="32" y="45" font-family="system-ui,sans-serif" font-size="38" font-weight="700" text-anchor="middle" fill="#fff">` +
			html.EscapeString(letter) + `</text></svg>`
		ct = "image/svg+xml"
	default:
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	if ver != "" && r.URL.Query().Get("v") == ver {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
	_, _ = io.WriteString(w, body)
}

// apiKey — доступ к базе для своих программ. В базе лежит только хеш ключа.
type apiKey struct {
	Name    string    `json:"name"`
	Write   bool      `json:"write"`
	Created time.Time `json:"created"`
	Used    time.Time `json:"used"`
}

// serveAPI выполняет SQL из запроса: POST {"sql": "...", "args": [...]},
// Authorization: Bearer <ключ>.
func (a *siteApp) serveAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, text string) { writeJSON(w, code, map[string]string{"error": text}) }
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(http.StatusMethodNotAllowed, "нужен POST")
		return
	}
	key := parseBearerToken(r.Header.Get("Authorization"))
	var k apiKey
	if key == "" || a.db.Get("apikeys", tokenKey(key), &k) != nil {
		if !a.logins.allow(clientIP(r)) {
			fail(http.StatusTooManyRequests, "слишком много попыток")
			return
		}
		fail(http.StatusUnauthorized, "нужен ключ: Authorization: Bearer …")
		return
	}
	var in struct {
		SQL  string `json:"sql"`
		Args []any  `json:"args"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	dec.UseNumber()
	if err := dec.Decode(&in); err != nil {
		fail(http.StatusBadRequest, "не разобрать JSON: "+err.Error())
		return
	}
	res, err := a.sql.Exec(in.SQL, in.Args, !k.Write)
	if err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	if time.Since(k.Used) > time.Hour {
		k.Used = time.Now()
		_, _ = a.db.Put("apikeys", tokenKey(key), k)
	}
	if res.Rows == nil {
		res.Rows = [][]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"columns": res.Cols, "rows": res.Rows, "affected": res.Affected})
}

// ============================================================================
// ПАНЕЛЬ УПРАВЛЕНИЯ
// ============================================================================

// panelCSP: свои скрипты только из файла /_/panel.js. Встроенный в страницу
// скрипт браузер не выполнит, даже если кто-то сумеет его туда подсунуть.
const panelCSP = "default-src 'self'; img-src 'self' data: https: http:; media-src 'self' https: http:; style-src 'self' 'unsafe-inline'; " +
	"script-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

type panelTab struct {
	Title, URL string
	On         bool
	N          int
}

// panelPage — данные шаблонов панели. То, что нужно одной странице, лежит в D.
type panelPage struct {
	S       siteSettings
	Title   string
	Ver     string
	CSRF    string
	Ok, Err string
	User    *siteUser
	Admin   bool
	Tabs    []panelTab
	D       map[string]any
}

// panelCtx — один запрос к панели от вошедшего человека.
type panelCtx struct {
	a    *siteApp
	w    http.ResponseWriter
	r    *http.Request
	u    *siteUser
	sess *siteSession
	set  siteSettings
	path string
	post bool
}

type panelRoute struct {
	path  string
	title string // пункт меню; пустой — в меню не показывается
	tab   string // какой пункт меню подсветить, если свой не показан
	admin bool   // только для владельца
	fn    func(*panelCtx)
}

func panelRoutes() []panelRoute {
	return []panelRoute{
		{"", "Обзор", "", false, (*panelCtx).home},
		{"pages", "Страницы", "", false, (*panelCtx).pages},
		{"posts", "Блог", "", false, (*panelCtx).pages},
		{"edit", "", "pages", false, (*panelCtx).edit},
		{"media", "Файлы", "", false, (*panelCtx).mediaPage},
		{"upload", "", "media", false, (*panelCtx).uploadJSON},
		{"entries", "Заявки", "", false, (*panelCtx).entriesPage},
		{"form", "", "entries", true, (*panelCtx).formPage},
		{"design", "Оформление", "", true, (*panelCtx).design},
		{"data", "База данных", "", true, (*panelCtx).dataPage},
		{"table", "", "data", true, (*panelCtx).tablePage},
		{"sql", "", "data", true, (*panelCtx).sqlPage},
		{"mail", "Почта", "", true, (*panelCtx).mailPage},
		{"users", "Люди", "", true, (*panelCtx).usersPage},
		{"stats", "Статистика", "", false, (*panelCtx).statsPage},
		{"domain", "Домен и HTTPS", "", true, (*panelCtx).domainPage},
		{"backup", "Бэкапы", "", true, (*panelCtx).backupPage},
		{"settings", "Настройки", "", true, (*panelCtx).settingsPage},
	}
}

func (a *siteApp) servePanel(w http.ResponseWriter, r *http.Request, p string) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", panelCSP)
	h.Set("X-Robots-Tag", "noindex")
	sub := strings.Trim(strings.TrimPrefix(p, "/panel"), "/")
	post := r.Method == http.MethodPost
	if !post && r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Так не получится", http.StatusMethodNotAllowed)
		return
	}
	if post {
		if err := a.cross.Check(r); err != nil {
			http.Error(w, "Запрос пришёл с другого сайта", http.StatusForbidden)
			return
		}
	}
	set := a.settings()
	if !set.Ready {
		a.panelSetup(w, r, post)
		return
	}
	switch sub {
	case "login":
		a.panelLogin(w, r, post)
		return
	case "reset":
		a.serveVisitor(w, r, "/reset", set)
		return
	}
	u, sess := a.currentUser(r)
	if !u.Staff() {
		if r.Header.Get("X-Requested-With") != "" { // запрос из редактора
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Войдите в панель ещё раз."})
			return
		}
		to := "/panel/login"
		if sub != "" && !post {
			to += "?next=" + url.QueryEscape(r.URL.RequestURI())
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	c := &panelCtx{a: a, w: w, r: r, u: u, sess: sess, set: set, path: sub, post: post}
	if post {
		if err := r.ParseMultipartForm(32 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
			c.back("/panel/"+sub, errors.New("Не удалось принять данные: файл слишком большой или связь прервалась."), "")
			return
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
		if !secureTokenEqual(r.FormValue("csrf"), sess.CSRF) {
			c.back("/panel/"+sub, errors.New("Страница устарела, повторите."), "")
			return
		}
	}
	if sub == "logout" {
		if post {
			a.endSession(w, r, cookieSite)
		}
		http.Redirect(w, r, "/panel/login", http.StatusSeeOther)
		return
	}
	for _, rt := range panelRoutes() {
		if rt.path != sub {
			continue
		}
		if rt.admin && u.Role != "admin" {
			c.back("/panel/", errors.New("Этот раздел открыт только владельцу сайта."), "")
			return
		}
		rt.fn(c)
		return
	}
	c.back("/panel/", errors.New("Такого раздела нет."), "")
}

func (c *panelCtx) val(k string) string { return strings.TrimSpace(c.r.FormValue(k)) }

// show рисует страницу панели.
func (c *panelCtx) show(tpl, title string, d map[string]any) {
	v := &panelPage{S: c.a.settings(), Title: title, Ver: panelVersion(), CSRF: c.sess.CSRF, User: c.u, Admin: c.u.Role == "admin", D: d}
	v.Ok, v.Err = c.a.takeNote(c.w, c.r)
	if e, _ := d["Err"].(string); e != "" {
		v.Err = e
	}
	tab := c.path
	for _, rt := range panelRoutes() {
		if rt.path == c.path && rt.title == "" {
			tab = rt.tab
		}
	}
	if t, _ := d["Tab"].(string); t != "" {
		tab = t
	}
	for _, rt := range panelRoutes() {
		if rt.title == "" || (rt.admin && !v.Admin) {
			continue
		}
		n := 0
		if rt.path == "entries" {
			n = c.a.newEntries()
		}
		v.Tabs = append(v.Tabs, panelTab{Title: rt.title, URL: "/panel/" + rt.path, On: rt.path == tab, N: n})
	}
	c.a.render(c.w, http.StatusOK, tpl, v)
}

// back возвращает на страницу панели с сообщением.
func (c *panelCtx) back(to string, err error, text string) {
	if err != nil {
		c.a.note(c.w, false, err.Error())
	} else if text != "" {
		c.a.note(c.w, true, text)
	}
	http.Redirect(c.w, c.r, to, http.StatusSeeOther)
}

func (a *siteApp) panelLogin(w http.ResponseWriter, r *http.Request, post bool) {
	v := a.newView(r, a.settings())
	v.Title, v.Heading, v.Form, v.NoIndex = "Вход в панель", "Вход в панель", "panel", true
	v.Next = localNext(r.FormValue("next"), "/panel/")
	if v.User.Staff() {
		http.Redirect(w, r, v.Next, http.StatusSeeOther)
		return
	}
	v.Ok, v.Err = a.takeNote(w, r)
	if post {
		u, err := a.login(r, r.FormValue("email"), r.FormValue("password"))
		if err == nil && !u.Staff() {
			err = errors.New("У этого человека нет доступа к панели.")
		}
		if err == nil {
			err = a.startSession(w, r, cookieSite, siteSession{UID: u.ID}, siteSessionTTL)
		}
		if err == nil {
			http.Redirect(w, r, v.Next, http.StatusSeeOther)
			return
		}
		v.Err, v.Email = err.Error(), cutText(r.FormValue("email"), 200)
	}
	v.Text = a.dir // где лежит папка сайта: подсказка для забывшего пароль
	ip := clientIP(r)
	if !ip.IsLoopback() {
		v.Text = ""
	}
	a.render(w, http.StatusOK, "p-login", v)
}

// ---------------------------------------------------------------------------
// Мастер настройки
// ---------------------------------------------------------------------------

func (a *siteApp) panelSetup(w http.ResponseWriter, r *http.Request, post bool) {
	d := map[string]any{"Ver": panelVersion(), "Key": r.FormValue("key"), "Name": r.FormValue("name"), "Tagline": r.FormValue("tagline"),
		"Email": r.FormValue("email"), "Kind": r.FormValue("kind"), "Err": "", "NeedKey": false}
	// Пока сайт не настроен, открыть мастер может только тот, кто видит окно
	// программы: в нём напечатан адрес с ключом.
	if !secureTokenEqual(r.FormValue("key"), a.setupKey) {
		d["NeedKey"] = true
		if r.FormValue("key") != "" {
			d["Err"] = "Ключ не подошёл. Возьмите адрес из окна программы."
		}
		a.render(w, http.StatusForbidden, "p-setup", d)
		return
	}
	if post {
		u, err := a.finishSetup(r)
		if err == nil {
			err = a.startSession(w, r, cookieSite, siteSession{UID: u.ID}, siteSessionTTL)
		}
		if err == nil {
			a.note(w, true, "Сайт готов. Теперь впишите свой текст в раздел «Страницы».")
			http.Redirect(w, r, "/panel/", http.StatusSeeOther)
			return
		}
		d["Err"] = err.Error()
	}
	a.render(w, http.StatusOK, "p-setup", d)
}

func (a *siteApp) finishSetup(r *http.Request) (*siteUser, error) {
	a.setupMu.Lock()
	defer a.setupMu.Unlock()
	if a.settings().Ready {
		return nil, errors.New("Сайт уже настроен.")
	}
	name, pass := oneLine(r.FormValue("name"), 80), r.FormValue("password")
	switch {
	case name == "":
		return nil, errors.New("Напишите название сайта.")
	case normEmail(r.FormValue("email")) == "":
		return nil, errors.New("Укажите правильный e-mail: по нему вы будете входить.")
	case pass != r.FormValue("password2"):
		return nil, errors.New("Пароли не совпадают.")
	}
	if err := checkPassword(pass); err != nil {
		return nil, err
	}
	u := a.userByEmail(r.FormValue("email")) // если прошлая попытка оборвалась
	if u == nil {
		u = &siteUser{Email: r.FormValue("email")}
	}
	u.Role, u.Hash, u.Confirmed, u.Blocked = "admin", hashPassword(pass), true, false
	if err := a.saveUser(u); err != nil {
		return nil, err
	}
	home, err := a.starterPages(r.FormValue("kind"), name)
	if err != nil {
		return nil, err
	}
	err = a.updateSettings(func(s *siteSettings) {
		s.Ready, s.Name, s.Tagline = true, name, oneLine(r.FormValue("tagline"), 200)
		s.Home, s.Notify = home, u.Email
	})
	if err != nil {
		return nil, err
	}
	_ = os.Remove(setupKeyFile(a.dir))
	return u, nil
}

// starterPages создаёт первые страницы и форму и возвращает главную.
func (a *siteApp) starterPages(kind, name string) (string, error) {
	contact := &siteForm{Title: "Обратная связь", Button: "Отправить", Thanks: "Мы ответим вам в ближайшее время.", Fields: []formField{
		{Label: "Как вас зовут", Type: "text", Required: true},
		{Label: "E-mail или телефон", Type: "text", Required: true},
		{Label: "Сообщение", Type: "textarea", Required: true},
	}}
	if len(a.forms()) == 0 {
		if err := a.saveForm(contact); err != nil {
			return "", err
		}
	} else {
		contact.ID = a.forms()[0].ID
	}
	form := "<p>[[form:" + contact.ID + "]]</p>"
	add := func(p sitePage) (string, error) {
		if old := a.findPage(p.Kind, slugify(p.Slug)); old != nil {
			return old.ID, nil
		}
		err := a.savePage(&p)
		return p.ID, err
	}
	var list []sitePage
	switch kind {
	case "blog":
		list = []sitePage{
			{Kind: "post", Slug: "pervaya-zapis", Title: "Первая запись", Body: "<p>Это первая запись. Измените её или удалите в панели, в разделе «Блог».</p>"},
			{Kind: "page", Slug: "obo-mne", Title: "Обо мне", Body: "<p>Расскажите здесь о себе: кто вы и о чём пишете.</p>"},
		}
	case "empty":
		list = []sitePage{{Kind: "page", Slug: "glavnaya", Title: "Главная", Body: "<p>Здесь пока пусто.</p>"}}
	default:
		list = []sitePage{
			{Kind: "page", Slug: "glavnaya", Title: "Главная", Body: "<h1>" + htmlEscape(name) + "</h1>" +
				"<p>Напишите здесь в двух предложениях, чем вы занимаетесь и кому это полезно.</p>" +
				`<p><a class="btn" href="/kontakty">Связаться с нами</a></p>` +
				"<h2>Что мы делаем</h2><ul><li>Первая услуга: что входит и сколько стоит.</li><li>Вторая услуга.</li><li>Третья услуга.</li></ul>" +
				"<h2>Почему выбирают нас</h2><p>Расскажите об опыте, гарантиях и примерах работ.</p>"},
			{Kind: "page", Slug: "o-nas", Title: "О нас", Body: "<p>Расскажите о себе или о компании: когда начали, кто работает, чем гордитесь.</p>"},
			{Kind: "page", Slug: "kontakty", Title: "Контакты", Body: "<p>Телефон: …<br>Адрес: …<br>Часы работы: …</p><h2>Напишите нам</h2>" + form},
		}
	}
	home := ""
	for _, p := range list {
		id, err := add(p)
		if err != nil {
			return "", err
		}
		if p.Slug == "glavnaya" {
			home = id
		}
	}
	return home, nil
}

// ---------------------------------------------------------------------------
// Обзор
// ---------------------------------------------------------------------------

type statBar struct {
	Title string
	Views int
	H     int // высота столбика в процентах
}

// bars готовит столбики графика посещений.
func statBars(days []statsDay) (out []statBar, views, visitors int) {
	top := 1
	for _, d := range days {
		top = max(top, d.Views)
		views, visitors = views+d.Views, visitors+d.Visitors
	}
	for _, d := range days {
		t, _ := time.Parse(dayFormat, d.Day)
		out = append(out, statBar{H: d.Views * 100 / top, Views: d.Views,
			Title: fmt.Sprintf("%d %s: просмотров %d, посетителей %d", t.Day(), ruMonths[t.Month()], d.Views, d.Visitors)})
	}
	return out, views, visitors
}

type panelTask struct{ Text, URL, Link string }

func (c *panelCtx) home() {
	bars, views, visitors := statBars(c.a.stats.recent(30))
	var todo []panelTask
	if c.u.Role == "admin" {
		switch {
		case c.set.Domain == "":
			todo = append(todo, panelTask{"Сайт открывается только на этом компьютере и в его сети. Подключите домен, чтобы его видели все.", "/panel/domain", "Подключить домен"})
		case !c.a.srv.certs.hasTrusted(c.set.Domain):
			todo = append(todo, panelTask{"Домен подключён, но сайт работает без HTTPS: браузеры называют его небезопасным.", "/panel/domain", "Включить HTTPS"})
		}
		if c.set.Domain != "" && !c.set.MailOn {
			todo = append(todo, panelTask{"Можно завести почту на своём домене, например info@" + c.set.Domain + ".", "/panel/mail", "Включить почту"})
		}
		if c.set.Domain != "" && c.set.MailOn && len(c.a.mbox.list()) == 0 {
			todo = append(todo, panelTask{"Почта включена, но ящиков ещё нет.", "/panel/mail", "Создать ящик"})
		}
	}
	if n := c.a.newEntries(); n > 0 {
		todo = append(todo, panelTask{fmt.Sprintf("Новых заявок: %d.", n), "/panel/entries", "Посмотреть"})
	}
	last := "ещё не было"
	if list := listBackups(c.a.srv.backupDir()); len(list) > 0 {
		if t, err := time.Parse(time.RFC3339, fmt.Sprint(list[0]["modified"])); err == nil {
			last = ruDateTime(t)
		}
	}
	posts := c.a.listPages("post", true)
	c.show("p-home", "Обзор", map[string]any{
		"Bars": bars, "Views": views, "Visitors": visitors, "Todo": todo, "Backup": last, "URL": c.a.publicURL(),
		"Pages": len(c.a.listPages("page", true)), "Posts": len(posts), "Files": c.a.db.Count("media"), "Dir": c.a.dir,
	})
}

// ---------------------------------------------------------------------------
// Страницы и блог
// ---------------------------------------------------------------------------

func (c *panelCtx) pages() {
	kind, title := "page", "Страницы"
	if c.path == "posts" {
		kind, title = "post", "Блог"
	}
	if c.post {
		p := c.a.page(c.val("id"))
		if p == nil {
			c.back("/panel/"+c.path, errors.New("Такой страницы уже нет."), "")
			return
		}
		var err error
		text := ""
		switch c.val("do") {
		case "delete":
			if p.ID == c.set.Home {
				err = errors.New("Это главная страница. Сначала сделайте главной другую.")
			} else {
				err, text = c.a.deletePage(p.ID), "Удалено."
			}
		case "home":
			if c.u.Role != "admin" {
				err = errors.New("Менять главную страницу может только владелец.")
			} else {
				err, text = c.a.updateSettings(func(s *siteSettings) { s.Home = p.ID }), "Теперь это главная страница."
			}
		case "copy":
			cp := *p
			cp.ID, cp.Draft, cp.Title, cp.Published = "", true, p.Title+" (копия)", time.Time{}
			if p.Raw && c.u.Role != "admin" {
				err = errors.New("На этой странице свой HTML, копировать её может только владелец.")
			} else {
				err, text = c.a.savePage(&cp), "Копия создана как черновик."
			}
		}
		c.back("/panel/"+c.path, err, text)
		return
	}
	c.show("p-pages", title, map[string]any{"Kind": kind, "Items": c.a.listPages(kind, true), "Home": c.set.Home, "Now": time.Now()})
}

func (c *panelCtx) edit() {
	pg := &sitePage{Kind: "page", Draft: true}
	if c.val("kind") == "post" {
		pg.Kind = "post"
	}
	list := "/panel/pages"
	if id := c.val("id"); id != "" {
		old := c.a.page(id)
		if old == nil {
			c.back(list, errors.New("Такой страницы уже нет."), "")
			return
		}
		cp := *old
		pg = &cp
	}
	if pg.Kind == "post" {
		list = "/panel/posts"
	}
	if pg.Raw && c.u.Role != "admin" {
		c.back(list, errors.New("На этой странице свой HTML, менять её может только владелец."), "")
		return
	}
	bad := ""
	if c.post {
		pg.Title, pg.Slug = oneLine(c.val("title"), 200), c.val("slug")
		pg.Excerpt, pg.SEO = oneLine(c.val("excerpt"), 500), oneLine(c.val("seo"), 300)
		pg.Cover, _ = safeLink(c.val("cover"), true)
		pg.Access = ""
		if c.val("access") == "members" {
			pg.Access = "members"
		}
		pg.Tags = nil
		for t := range strings.SplitSeq(c.val("tags"), ",") {
			if t = oneLine(strings.Trim(t, " #/"), 40); t != "" && !slices.Contains(pg.Tags, t) && len(pg.Tags) < 20 {
				pg.Tags = append(pg.Tags, t)
			}
		}
		pg.Raw = c.u.Role == "admin" && c.val("raw") == "1"
		pg.Body = c.r.FormValue("body")
		if !pg.Raw {
			pg.Body = sanitizeHTML(pg.Body, false)
		}
		pg.Draft = c.val("save") == "draft"
		if t, err := time.ParseInLocation("2006-01-02T15:04", c.val("published"), time.Local); err == nil {
			pg.Published = t
		} else if c.val("published") == "" && pg.Draft {
			pg.Published = time.Time{}
		}
		if pg.Author == "" {
			pg.Author = c.u.Title()
		}
		if err := c.a.savePage(pg); err != nil {
			bad = err.Error()
		} else {
			text := "Опубликовано."
			switch {
			case pg.Draft:
				text = "Сохранено как черновик, посетители его не видят."
			case pg.Hidden():
				text = "Сохранено. Запись появится на сайте " + ruDateTime(pg.Published) + "."
			}
			c.back("/panel/edit?id="+pg.ID, nil, text)
			return
		}
	}
	title := "Новая страница"
	switch {
	case pg.ID != "" && pg.Kind == "post":
		title = "Запись"
	case pg.ID != "":
		title = "Страница"
	case pg.Kind == "post":
		title = "Новая запись"
	}
	when := ""
	if !pg.Published.IsZero() {
		when = pg.Published.Local().Format("2006-01-02T15:04")
	}
	var tables []string
	for _, t := range c.a.sql.Tables() {
		if t.Public {
			tables = append(tables, t.Name)
		}
	}
	c.show("p-edit", title, map[string]any{"P": pg, "When": when, "List": list, "Err": bad, "Forms": c.a.forms(), "Tables": tables,
		"Tab": strings.TrimPrefix(list, "/panel/"), "IsHome": pg.ID != "" && pg.ID == c.set.Home})
}

// ---------------------------------------------------------------------------
// Файлы
// ---------------------------------------------------------------------------

func (c *panelCtx) mediaPage() {
	if c.post {
		if c.val("do") == "delete" {
			c.back("/panel/media", c.a.deleteMedia(c.val("id")), "Файл удалён.")
			return
		}
		n := 0
		if c.r.MultipartForm != nil {
			for _, fh := range c.r.MultipartForm.File["files"] {
				if _, err := c.a.saveUpload(fh); err != nil {
					c.back("/panel/media", err, "")
					return
				}
				n++
			}
		}
		if n == 0 {
			c.back("/panel/media", errors.New("Сначала выберите файлы."), "")
			return
		}
		c.back("/panel/media", nil, "Загружено файлов: "+strconv.Itoa(n)+".")
		return
	}
	items := c.a.media()
	if c.val("json") != "" { // окно выбора картинки в редакторе
		out := []map[string]any{}
		for _, m := range items[:min(len(items), 300)] {
			out = append(out, map[string]any{"url": m.URL(), "thumb": m.Preview(), "name": m.Name, "image": m.Image})
		}
		writeJSON(c.w, http.StatusOK, out)
		return
	}
	total := int64(0)
	for _, m := range items {
		total += m.Size
	}
	q := strings.ToLower(c.val("q"))
	if q != "" {
		items = slices.DeleteFunc(items, func(m mediaFile) bool { return !strings.Contains(strings.ToLower(m.Name), q) })
	}
	c.show("p-media", "Файлы", map[string]any{"Items": items[:min(len(items), 500)], "Total": humanBytes(total), "Q": c.val("q")})
}

// uploadJSON принимает файл прямо из редактора.
func (c *panelCtx) uploadJSON() {
	if !c.post || c.r.MultipartForm == nil || len(c.r.MultipartForm.File["files"]) == 0 {
		writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": "Файл не пришёл."})
		return
	}
	m, err := c.a.saveUpload(c.r.MultipartForm.File["files"][0])
	if err != nil {
		writeJSON(c.w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"url": m.URL(), "name": m.Name, "image": m.Image})
}

// ---------------------------------------------------------------------------
// Заявки и формы
// ---------------------------------------------------------------------------

func (c *panelCtx) entriesPage() {
	form := c.val("form")
	here := "/panel/entries"
	if form != "" {
		here += "?form=" + url.QueryEscape(form)
	}
	if c.post {
		id := c.val("id")
		var e formEntry
		switch c.val("do") {
		case "read":
			if err := c.a.db.Get("submissions", id, &e); err == nil {
				e.New = !e.New
				_, _ = c.a.db.Put("submissions", id, e)
			}
			c.back(here, nil, "")
		case "readall":
			list := c.a.entries(form) // до записи: внутри неё база занята
			err := c.a.db.Tx(func(tx *dbTx) error {
				for _, e := range list {
					if e.New {
						e.New = false
						tx.Put("submissions", e.ID, e)
					}
				}
				return nil
			})
			c.back(here, err, "Всё отмечено просмотренным.")
		case "delete":
			c.back(here, c.a.db.Delete("submissions", id), "Заявка удалена.")
		case "dropform":
			if c.u.Role != "admin" {
				c.back(here, errors.New("Удалять формы может только владелец."), "")
				return
			}
			c.back("/panel/entries", c.a.db.Delete("forms", id), "Форма удалена. Полученные через неё заявки остались.")
		default:
			c.back(here, nil, "")
		}
		return
	}
	all := c.a.entries(form)
	if c.val("csv") != "" {
		c.entriesCSV(all)
		return
	}
	titles := map[string]string{}
	forms := c.a.forms()
	for _, f := range forms {
		titles[f.ID] = f.Title
	}
	page := min(max(atoi(c.val("p")), 1), len(all)/50+1)
	from := (page - 1) * 50
	shown := all[from:min(from+50, len(all))]
	older := ""
	if from+50 < len(all) {
		older = "/panel/entries?" + url.Values{"form": {form}, "p": {strconv.Itoa(page + 1)}}.Encode()
	}
	c.show("p-entries", "Заявки", map[string]any{"Forms": forms, "Form": form, "Items": shown, "Titles": titles, "Total": len(all), "Older": older})
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n > 1_000_000 {
		return 0
	}
	return n
}

// csvCell не даёт Excel выполнить чужой текст как формулу.
func csvCell(s string) string {
	if s == "" {
		return s
	}
	formula := s[0] == '=' || s[0] == '@' || s[0] == '\t' || s[0] == '\r'
	if (s[0] == '+' || s[0] == '-') && len(s) > 1 && !strings.ContainsRune("0123456789 (", rune(s[1])) {
		formula = true
	}
	if formula {
		return "'" + s
	}
	return s
}

// sendCSV отдаёт таблицу файлом, который Excel откроет сразу по-русски.
func (c *panelCtx) sendCSV(name string, rows [][]string) {
	h := c.w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name + ".csv"}))
	_, _ = io.WriteString(c.w, "\ufeff")
	w := csv.NewWriter(c.w)
	w.Comma, w.UseCRLF = ';', true
	for _, row := range rows {
		for i := range row {
			row[i] = csvCell(row[i])
		}
		if w.Write(row) != nil {
			return
		}
	}
	w.Flush()
}

func (c *panelCtx) entriesCSV(list []formEntry) {
	var labels []string
	for _, e := range list {
		for _, v := range e.Values {
			if !slices.Contains(labels, v.Label) {
				labels = append(labels, v.Label)
			}
		}
	}
	rows := [][]string{append([]string{"Когда", "Форма", "Страница"}, labels...)}
	for _, e := range list {
		row := make([]string, 3+len(labels))
		row[0], row[1], row[2] = e.At.Local().Format("02.01.2006 15:04"), e.Form, e.Page
		for _, v := range e.Values {
			row[3+slices.Index(labels, v.Label)] = v.Value
		}
		rows = append(rows, row)
	}
	c.sendCSV("Заявки", rows)
}

func (c *panelCtx) formPage() {
	f := &siteForm{Button: "Отправить", Fields: []formField{{Label: "Имя", Type: "text", Required: true}, {Label: "E-mail", Type: "email", Required: true}, {Label: "Сообщение", Type: "textarea"}}}
	if id := c.val("id"); id != "" {
		if f = c.a.form(id); f == nil {
			c.back("/panel/entries", errors.New("Такой формы нет."), "")
			return
		}
	}
	bad := ""
	if c.post {
		f.Title, f.Button, f.Thanks = c.val("title"), oneLine(c.val("button"), 40), cutText(c.val("thanks"), 500)
		f.Notify, f.Fields = c.val("notify"), nil
		if f.Button == "" {
			f.Button = "Отправить"
		}
		types, req, opts := c.r.Form["type"], c.r.Form["req"], c.r.Form["options"]
		at := func(list []string, i int) string {
			if i < len(list) {
				return list[i]
			}
			return ""
		}
		for i, label := range c.r.Form["label"] {
			fl := formField{Label: label, Type: at(types, i), Required: at(req, i) == "1"}
			for o := range strings.SplitSeq(at(opts, i), ",") {
				if o = oneLine(o, 100); o != "" && fl.Type == "select" && !slices.Contains(fl.Options, o) {
					fl.Options = append(fl.Options, o)
				}
			}
			f.Fields = append(f.Fields, fl)
		}
		var err error
		if f.Notify != "" {
			if f.Notify = normEmail(f.Notify); f.Notify == "" {
				err = errors.New("Адрес для уведомлений записан неправильно.")
			}
		}
		if err == nil {
			err = c.a.saveForm(f)
		}
		if err == nil {
			c.back("/panel/form?id="+url.QueryEscape(f.ID), nil, "Форма сохранена.")
			return
		}
		bad = err.Error()
	}
	title := "Новая форма"
	if f.ID != "" {
		title = "Форма"
	}
	c.show("p-form", title, map[string]any{"F": f, "Types": formTypes, "Err": bad, "Mode": c.set.Mode, "MailOn": c.a.mailReady()})
}

// ---------------------------------------------------------------------------
// Оформление
// ---------------------------------------------------------------------------

func (c *panelCtx) design() {
	if c.post {
		var menu []menuItem
		urls := c.r.Form["menu_url"]
		for i, t := range c.r.Form["menu_title"] {
			if t = oneLine(t, 60); t == "" || i >= len(urls) {
				continue
			}
			u, ok := safeLink(urls[i], false)
			if !ok {
				c.back("/panel/design", fmt.Errorf("У пункта меню «%s» неправильный адрес.", t), "")
				return
			}
			menu = append(menu, menuItem{Title: t, URL: u})
		}
		logo, _ := safeLink(c.val("logo"), true)
		err := c.a.updateSettings(func(s *siteSettings) {
			s.Menu, s.Logo = menu, logo
			s.Footer, s.CSS, s.Head = cutText(c.val("footer"), 2000), cutText(c.r.FormValue("css"), 50_000), cutText(c.r.FormValue("head"), 50_000)
			if t := c.val("theme"); slices.ContainsFunc(siteThemes, func(x siteTheme) bool { return x.ID == t }) {
				s.Theme = t
			}
			if f := c.val("font"); siteFonts[f] != "" {
				s.Font = f
			}
			if hexColor.MatchString(c.val("accent")) {
				s.Accent = c.val("accent")
			}
		})
		c.back("/panel/design", err, "Оформление сохранено.")
		return
	}
	links := []menuItem{{Title: "Главная", URL: "/"}, {Title: "Блог", URL: "/blog"}, {Title: "Поиск", URL: "/search"}}
	for _, p := range c.a.listPages("page", false) {
		if p.ID != c.set.Home {
			links = append(links, menuItem{Title: p.Title, URL: p.URL()})
		}
	}
	c.show("p-design", "Оформление", map[string]any{"Themes": siteThemes, "Menu": c.a.menu(c.set), "Auto": len(c.set.Menu) == 0, "Links": links})
}

// ---------------------------------------------------------------------------
// Люди
// ---------------------------------------------------------------------------

var roleTitles = map[string]string{"admin": "Владелец", "editor": "Редактор", "member": "Участник"}

func (c *panelCtx) usersPage() {
	const here = "/panel/users"
	if !c.post {
		c.show("p-users", "Люди", map[string]any{"Items": c.a.users(), "Roles": roleTitles, "Me": c.u.ID, "Register": c.set.Register})
		return
	}
	role := c.val("role")
	if c.val("do") == "create" {
		u := &siteUser{Email: c.val("email"), Name: oneLine(c.val("name"), 80), Role: role, Confirmed: true}
		pass := c.r.FormValue("password")
		err := checkPassword(pass)
		switch {
		case roleTitles[role] == "":
			err = errors.New("Выберите роль.")
		case c.a.userByEmail(u.Email) != nil:
			err = errors.New("Такой e-mail уже занят.")
		}
		if err == nil {
			u.Hash = hashPassword(pass)
			err = c.a.saveUser(u)
		}
		c.back(here, err, "Человек добавлен. Передайте ему пароль.")
		return
	}
	u := c.a.userByID(c.val("id"))
	if u == nil {
		c.back(here, errors.New("Такого человека нет."), "")
		return
	}
	last := u.Role == "admin" && c.a.otherAdmins(u.ID) == 0
	lastErr := errors.New("Это единственный владелец. Сначала назначьте другого.")
	switch c.val("do") {
	case "role":
		if roleTitles[role] == "" || (last && role != "admin") {
			c.back(here, lastErr, "")
			return
		}
		u.Role = role
		c.back(here, c.a.saveUser(u), "Роль изменена.")
	case "block":
		if last && !u.Blocked {
			c.back(here, lastErr, "")
			return
		}
		if u.Blocked = !u.Blocked; u.Blocked {
			c.a.dropSessions(u.ID, nil)
		}
		c.back(here, c.a.saveUser(u), "Сохранено.")
	case "delete":
		if last {
			c.back(here, lastErr, "")
			return
		}
		c.a.dropSessions(u.ID, nil)
		c.back(here, c.a.db.Delete("users", u.ID), "Удалено.")
	case "link":
		link, err := c.a.resetLink(u, 24*time.Hour)
		c.back(here, err, "Передайте человеку ссылку, по ней он задаст новый пароль (работает сутки): "+c.a.publicURL()+link)
	default:
		c.back(here, nil, "")
	}
}

// ---------------------------------------------------------------------------
// Статистика
// ---------------------------------------------------------------------------

func (c *panelCtx) statsPage() {
	days := 30
	if n := atoi(c.val("days")); n == 7 || n == 90 || n == 365 {
		days = n
	}
	bars, views, visitors := statBars(c.a.stats.recent(days))
	c.show("p-stats", "Статистика", map[string]any{"Days": days, "Periods": []int{7, 30, 90, 365}, "Bars": bars, "Views": views,
		"Visitors": visitors, "Pages": c.a.stats.top(days, false), "Refs": c.a.stats.top(days, true)})
}

// ---------------------------------------------------------------------------
// Настройки
// ---------------------------------------------------------------------------

func (c *panelCtx) settingsPage() {
	const here = "/panel/settings"
	if !c.post {
		auto, can := autostartState()
		exe, _ := os.Executable()
		c.show("p-settings", "Настройки", map[string]any{"Autostart": auto, "CanAutostart": can, "Root": runtime.GOOS == "linux" && isRootUser(),
			"Command": fmt.Sprintf("%s service -install -config %s", exe, c.a.srv.cfgPath), "Dir": c.a.dir, "Version": version,
			"HasFiles": c.a.hasOwnSite(), "Service": os.Getenv("NOTIFY_SOCKET") != ""})
		return
	}
	switch c.val("do") {
	case "main":
		notify := c.val("notify")
		if notify != "" {
			if notify = normEmail(notify); notify == "" {
				c.back(here, errors.New("Адрес для уведомлений записан неправильно."), "")
				return
			}
		}
		name := oneLine(c.val("name"), 80)
		if name == "" {
			c.back(here, errors.New("Название сайта не может быть пустым."), "")
			return
		}
		err := c.a.updateSettings(func(s *siteSettings) {
			s.Name, s.Tagline, s.Notify = name, oneLine(c.val("tagline"), 200), notify
			s.Register = c.val("register") == "1"
			if l := c.val("lang"); slices.Contains([]string{"ru", "en", "uk", "be", "kk", "de", "fr", "es"}, l) {
				s.Lang = l
			}
		})
		c.back(here, err, "Сохранено.")
	case "password":
		u := c.u
		err := c.a.changeAccount(c.r, u, c.sess)
		if c.r.FormValue("password") == "" {
			err = errors.New("Напишите новый пароль.")
		}
		c.back(here, err, "Пароль изменён. На других устройствах нужно войти заново.")
	case "mode":
		mode := "cms"
		if c.val("mode") == "files" {
			mode = "files"
		}
		if mode == "files" && !c.a.hasOwnSite() {
			c.back(here, errors.New("Сначала загрузите архив с готовым сайтом."), "")
			return
		}
		c.back(here, c.a.updateSettings(func(s *siteSettings) { s.Mode = mode }), "Сохранено.")
	case "zip":
		if c.r.MultipartForm == nil || len(c.r.MultipartForm.File["files"]) == 0 {
			c.back(here, errors.New("Выберите архив zip."), "")
			return
		}
		err := c.a.installZip(c.r.MultipartForm.File["files"][0])
		if err == nil {
			err = c.a.updateSettings(func(s *siteSettings) { s.Mode = "files" })
		}
		c.back(here, err, "Готовый сайт загружен и показан посетителям. Прежние страницы сохранились, к ним можно вернуться.")
	case "autostart":
		c.back(here, setAutostart(c.val("on") == "1", c.a.srv.cfgPath), "Сохранено.")
	case "stop":
		// Сервер сначала дождётся, пока уйдёт этот ответ.
		c.show("p-stopped", "Сайт останавливается", map[string]any{"Service": os.Getenv("NOTIFY_SOCKET") != ""})
		select {
		case c.a.quit <- struct{}{}:
		default:
		}
	default:
		c.back(here, nil, "")
	}
}

// siteRoot — папка загруженного готового сайта.
func (a *siteApp) siteRoot() string {
	for _, s := range a.srv.getConfig().Sites {
		if s.Type == "cms" && s.Root != "" {
			return s.Root
		}
	}
	return filepath.Join(a.dir, "sites", "default", "current")
}

func (a *siteApp) hasOwnSite() bool { return fileExists(filepath.Join(a.siteRoot(), "index.html")) }

// installZip распаковывает готовый сайт рядом с прежним и только потом
// переключает посетителей на него.
func (a *siteApp) installZip(fh *multipart.FileHeader) error {
	src, err := fh.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(a.dir, "upload-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(tmp, src)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	root := a.siteRoot()
	rels := releasesDir(root)
	dest := filepath.Join(rels, time.Now().Format("20060102-150405"))
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	if err := unpackZip(tmp.Name(), dest, 2<<30); err != nil {
		_ = os.RemoveAll(dest)
		return fmt.Errorf("Архив не распаковался: %v", err)
	}
	if !fileExists(filepath.Join(dest, "index.html")) {
		// Часто сайт лежит внутри одной папки: поднимаем его на уровень выше.
		ents, _ := os.ReadDir(dest)
		ents = slices.DeleteFunc(ents, func(e fs.DirEntry) bool { return e.Name() == "__MACOSX" || strings.HasPrefix(e.Name(), ".") })
		inner := ""
		if len(ents) == 1 && ents[0].IsDir() {
			inner = filepath.Join(dest, ents[0].Name())
		}
		if inner == "" || !fileExists(filepath.Join(inner, "index.html")) {
			_ = os.RemoveAll(dest)
			return errors.New("В архиве нет файла index.html — это не похоже на готовый сайт.")
		}
		up := dest + "-site"
		if err := os.Rename(inner, up); err != nil {
			_ = os.RemoveAll(dest)
			return err
		}
		_ = os.RemoveAll(dest)
		dest = up
	}
	if err := swapRelease(root, dest); err != nil {
		_ = os.RemoveAll(dest)
		return err
	}
	pruneReleases(rels, 5)
	return nil
}

// ---------------------------------------------------------------------------
// Запуск вместе с компьютером
// ---------------------------------------------------------------------------

// autostartFile — файл, который система выполняет при входе человека.
func autostartFile() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "windows":
		dir := os.Getenv("APPDATA")
		if dir == "" {
			return "", errors.New("не найдена папка автозагрузки")
		}
		return filepath.Join(dir, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", appName+"-site.cmd"), nil
	case "darwin":
		return filepath.Join(home, "Library", "LaunchAgents", "local."+appName+"-site.plist"), nil
	case "linux":
		dir, err := os.UserConfigDir()
		return filepath.Join(dir, "autostart", appName+"-site.desktop"), err
	}
	return "", errors.New("на этой системе автозапуск настраивается вручную")
}

// autostartState: включён ли автозапуск и можно ли его включить отсюда.
func autostartState() (on, can bool) {
	p, err := autostartFile()
	if err != nil || (runtime.GOOS == "linux" && isRootUser()) {
		return false, false
	}
	return fileExists(p), true
}

func setAutostart(on bool, cfgPath string) error {
	p, err := autostartFile()
	if err != nil {
		return err
	}
	if !on {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if strings.Contains(exe, "go-build") {
		return errors.New("Программа запущена из исходника и лежит во временной папке. Соберите её (webhost build) и запустите готовый файл.")
	}
	if strings.ContainsAny(exe+cfgPath, "\"`$%<>&\n") {
		return errors.New("В пути к программе есть знаки, из-за которых автозапуск не сработает. Переместите её в папку с простым именем.")
	}
	text := ""
	switch runtime.GOOS {
	case "windows":
		text = fmt.Sprintf("@chcp 65001 >nul\r\n@start \"\" /min \"%s\" run -config \"%s\"\r\n", exe, cfgPath)
	case "darwin":
		text = fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>local.%s-site</string>
<key>ProgramArguments</key><array><string>%s</string><string>run</string><string>-config</string><string>%s</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
`, appName, exe, cfgPath)
	default:
		esc := strings.NewReplacer(`\`, `\\`)
		text = fmt.Sprintf("[Desktop Entry]\nType=Application\nName=%s\nExec=\"%s\" run -config \"%s\"\nTerminal=false\n", appName, esc.Replace(exe), esc.Replace(cfgPath))
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(text), 0o644)
}

// ============================================================================
// ПАНЕЛЬ: база данных
// ============================================================================

type keyRow struct {
	ID string
	apiKey
}

func (c *panelCtx) dataPage() {
	const here = "/panel/data"
	if !c.post {
		type row struct {
			sqlTable
			Rows int
		}
		var tables []row
		for _, t := range c.a.sql.Tables() {
			tables = append(tables, row{t, c.a.sql.Count(t.Name)})
		}
		var keys []keyRow
		for _, res := range c.a.db.Find("apikeys", dbQuery{SortBy: "name"}) {
			k := keyRow{ID: res.ID}
			if json.Unmarshal(res.Doc, &k.apiKey) == nil {
				keys = append(keys, k)
			}
		}
		c.show("p-data", "База данных", map[string]any{"Tables": tables, "Types": sqlTypes, "Keys": keys, "URL": c.a.publicURL()})
		return
	}
	switch c.val("do") {
	case "create":
		var cols []string
		types := c.r.Form["type"]
		for i, name := range c.r.Form["col"] {
			if name = strings.TrimSpace(name); name == "" || strings.EqualFold(name, "id") {
				continue
			}
			t := "TEXT"
			if i < len(types) && sqlTypeTitle(types[i]) != types[i] {
				t = types[i]
			}
			cols = append(cols, sqlQuote(name)+" "+t)
		}
		if len(cols) == 0 {
			c.back(here, errors.New("Нужен хотя бы один столбец."), "")
			return
		}
		name := c.val("name")
		_, err := c.a.sql.Exec("CREATE TABLE "+sqlQuote(name)+" ("+strings.Join(cols, ", ")+")", nil, false)
		if err != nil {
			c.back(here, err, "")
			return
		}
		c.back("/panel/table?t="+url.QueryEscape(name), nil, "Таблица создана.")
	case "csv":
		name, n, err := c.importCSV()
		if err != nil {
			c.back(here, err, "")
			return
		}
		c.back("/panel/table?t="+url.QueryEscape(name), nil, fmt.Sprintf("Таблица создана, строк: %d.", n))
	case "key":
		key := randomToken(30)
		_, err := c.a.db.Put("apikeys", tokenKey(key), apiKey{Name: oneLine(c.val("name"), 60), Write: c.val("write") == "1", Created: time.Now()})
		c.back(here, err, "Скопируйте ключ сейчас, второй раз он не показывается: "+key)
	case "dropkey":
		c.back(here, c.a.db.Delete("apikeys", c.val("id")), "Ключ удалён, программы с ним больше не войдут.")
	default:
		c.back(here, nil, "")
	}
}

// importCSV создаёт таблицу из файла CSV. Первая строка — названия столбцов,
// типы определяются по значениям.
func (c *panelCtx) importCSV() (string, int, error) {
	if c.r.MultipartForm == nil || len(c.r.MultipartForm.File["files"]) == 0 {
		return "", 0, errors.New("Выберите файл CSV.")
	}
	fh := c.r.MultipartForm.File["files"][0]
	f, err := fh.Open()
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 40<<20+1))
	if err != nil {
		return "", 0, err
	}
	if len(raw) > 40<<20 {
		return "", 0, errors.New("Файл слишком большой: можно до 40 МБ.")
	}
	text := strings.TrimPrefix(toUTF8(raw, ""), "\ufeff")
	first, _, _ := strings.Cut(text, "\n")
	comma := ','
	for _, d := range []rune{';', '\t'} {
		if strings.Count(first, string(d)) > strings.Count(first, string(comma)) {
			comma = d
		}
	}
	rd := csv.NewReader(strings.NewReader(text))
	rd.Comma, rd.LazyQuotes, rd.FieldsPerRecord = comma, true, -1
	rows, err := rd.ReadAll()
	if err != nil {
		return "", 0, fmt.Errorf("Файл не разобрался: %v", err)
	}
	if len(rows) < 2 {
		return "", 0, errors.New("В файле нет строк с данными.")
	}
	name := c.val("name")
	if name == "" {
		name = strings.TrimSuffix(path.Base(strings.ReplaceAll(fh.Filename, `\`, "/")), path.Ext(fh.Filename))
	}
	var defs, cols []string
	for i, h := range rows[0] {
		h = sqlNameFrom(h, i, cols)
		cols = append(cols, h)
		defs = append(defs, sqlQuote(h)+" "+sqlGuessType(rows[1:], i))
	}
	if _, err := c.a.sql.Exec("CREATE TABLE "+sqlQuote(name)+" ("+strings.Join(defs, ", ")+")", nil, false); err != nil {
		return "", 0, err
	}
	quoted := make([]string, len(cols))
	for i, h := range cols {
		quoted[i] = sqlQuote(h)
	}
	mark := "(" + strings.TrimSuffix(strings.Repeat("?, ", len(cols)), ", ") + ")"
	total := 0
	for part := range slices.Chunk(rows[1:], 2000) {
		var marks []string
		var args []any
		for _, row := range part {
			if len(row) == 1 && strings.TrimSpace(row[0]) == "" {
				continue
			}
			marks = append(marks, mark)
			for i := range cols {
				var v any
				if i < len(row) {
					v = strings.TrimSpace(row[i])
				}
				args = append(args, v)
			}
		}
		if len(marks) == 0 {
			continue
		}
		res, err := c.a.sql.Exec("INSERT INTO "+sqlQuote(name)+" ("+strings.Join(quoted, ", ")+") VALUES "+strings.Join(marks, ", "), args, false)
		if err != nil {
			_, _ = c.a.sql.Exec("DROP TABLE "+sqlQuote(name), nil, false)
			return "", 0, err
		}
		total += res.Affected
	}
	return name, total, nil
}

// sqlNameFrom делает из заголовка столбца годное и новое имя.
func sqlNameFrom(s string, i int, used []string) string {
	s = strings.Map(func(c rune) rune {
		if c == '_' || c == '-' || c == ' ' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c > 0x7f && c != '\ufeff' && c != '№' {
			return c
		}
		return ' '
	}, s)
	s = oneLine(s, 50)
	if s == "" {
		s = "столбец " + strconv.Itoa(i+1)
	}
	if strings.EqualFold(s, "id") {
		s = "id из файла"
	}
	base := s
	for n := 2; slices.ContainsFunc(used, func(u string) bool { return strings.EqualFold(u, s) }); n++ {
		s = base + " " + strconv.Itoa(n)
	}
	return s
}

// sqlGuessType: целые, дробные, даты или текст. Номера вроде 007 и телефоны
// остаются текстом.
func sqlGuessType(rows [][]string, i int) string {
	ints, nums, dates, n := true, true, true, 0
	for _, row := range rows {
		if i >= len(row) {
			continue
		}
		s := strings.TrimSpace(row[i])
		if s == "" {
			continue
		}
		n++
		v, ok := sqlNum(s)
		if len(s) > 15 || s[0] == '+' || (len(s) > 1 && s[0] == '0' && s[1] >= '0' && s[1] <= '9') {
			ok = false
		}
		_, isInt := v.(int64)
		ints, nums = ints && ok && isInt, nums && ok
		_, isDate := sqlTime(s)
		dates = dates && isDate
	}
	switch {
	case n == 0:
		return "TEXT"
	case ints:
		return "INTEGER"
	case nums:
		return "REAL"
	case dates:
		return "DATETIME"
	}
	return "TEXT"
}

type cellView struct {
	Name, Type, Value string
	Long              bool
}

func (c *panelCtx) tablePage() {
	name := c.val("t")
	t := c.a.sql.table(name)
	if t == nil {
		c.back("/panel/data", errors.New("Такой таблицы нет."), "")
		return
	}
	here := "/panel/table?t=" + url.QueryEscape(t.Name)
	q := sqlQuote(t.Name)
	if c.post {
		exec := func(sql string, args ...any) error {
			_, err := c.a.sql.Exec(sql, args, false)
			return err
		}
		switch c.val("do") {
		case "row":
			var cols, marks, sets []string
			var args []any
			for i, col := range t.Columns {
				cols, marks = append(cols, sqlQuote(col.Name)), append(marks, "?")
				sets = append(sets, sqlQuote(col.Name)+" = ?")
				v := c.r.FormValue("c" + strconv.Itoa(i))
				if col.Type == "TEXT" {
					v = strings.ReplaceAll(v, "\r\n", "\n")
				}
				if v == "" {
					args = append(args, nil)
				} else {
					args = append(args, v)
				}
			}
			if len(cols) == 0 {
				c.back(here, errors.New("В таблице нет столбцов."), "")
				return
			}
			if id := atoi64(c.val("id")); id > 0 {
				c.back(here, exec("UPDATE "+q+" SET "+strings.Join(sets, ", ")+" WHERE id = ?", append(args, id)...), "Строка сохранена.")
				return
			}
			c.back(here, exec("INSERT INTO "+q+" ("+strings.Join(cols, ", ")+") VALUES ("+strings.Join(marks, ", ")+")", args...), "Строка добавлена.")
		case "delrow":
			c.back(here, exec("DELETE FROM "+q+" WHERE id = ?", atoi64(c.val("id"))), "Строка удалена.")
		case "addcol":
			typ := c.val("type")
			if sqlTypeTitle(typ) == typ {
				typ = "TEXT"
			}
			c.back(here, exec("ALTER TABLE "+q+" ADD COLUMN "+sqlQuote(c.val("name"))+" "+typ), "Столбец добавлен.")
		case "dropcol":
			c.back(here, exec("ALTER TABLE "+q+" DROP COLUMN "+sqlQuote(c.val("name"))), "Столбец удалён.")
		case "public":
			c.back(here, c.a.sql.SetPublic(t.Name, c.val("on") == "1"), "Сохранено.")
		case "drop":
			c.back("/panel/data", exec("DROP TABLE "+q), "Таблица удалена.")
		default:
			c.back(here, nil, "")
		}
		return
	}

	if c.val("csv") != "" {
		res, err := c.a.sql.Exec("SELECT * FROM "+q, nil, true)
		if err != nil {
			c.back(here, err, "")
			return
		}
		rows := [][]string{res.Cols}
		for _, r := range res.Rows {
			rows = append(rows, sqlTexts(r))
		}
		c.sendCSV(t.Name, rows)
		return
	}

	const perPage = 50
	find := oneLine(c.val("q"), 100)
	where, args := "", []any(nil)
	if find != "" {
		var or []string
		for _, col := range t.Columns {
			or = append(or, sqlQuote(col.Name)+" LIKE ?")
			args = append(args, "%"+find+"%")
		}
		where = " WHERE " + strings.Join(append(or, "id = "+strconv.FormatInt(max(atoi64(find), 0), 10)), " OR ")
	}
	count, err := c.a.sql.Exec("SELECT COUNT(*) FROM "+q+where, args, true)
	if err != nil {
		c.back("/panel/data", err, "")
		return
	}
	total := int(count.Rows[0][0].(int64))
	page := min(max(atoi(c.val("p")), 1), total/perPage+1)
	res, err := c.a.sql.Exec(fmt.Sprintf("SELECT * FROM %s%s ORDER BY id DESC LIMIT %d OFFSET %d", q, where, perPage, (page-1)*perPage), args, true)
	if err != nil {
		c.back("/panel/data", err, "")
		return
	}
	var rows [][]string
	for _, r := range res.Rows {
		rows = append(rows, sqlTexts(r))
	}

	// Строка, которую правят; для новой значения пустые.
	edit := atoi64(c.val("edit"))
	var cells []cellView
	var vals []any
	if edit > 0 {
		one, err := c.a.sql.Exec("SELECT * FROM "+q+" WHERE id = ?", []any{edit}, true)
		if err != nil || len(one.Rows) == 0 {
			c.back(here, errors.New("Такой строки уже нет."), "")
			return
		}
		vals = one.Rows[0][1:]
	}
	for i, col := range t.Columns {
		v := cellView{Name: col.Name, Type: col.Type}
		if vals != nil {
			v.Value = sqlText(vals[i])
		}
		if col.Type == "DATETIME" && len(v.Value) >= 16 {
			v.Value = strings.Replace(v.Value[:16], " ", "T", 1)
		}
		v.Long = len(v.Value) > 100 || strings.Contains(v.Value, "\n")
		cells = append(cells, v)
	}
	link := func(n int) string {
		return "/panel/table?" + url.Values{"t": {t.Name}, "q": {find}, "p": {strconv.Itoa(n)}}.Encode()
	}
	newer, older := "", ""
	if page > 1 {
		newer = link(page - 1)
	}
	if page*perPage < total {
		older = link(page + 1)
	}
	c.show("p-table", t.Name, map[string]any{"T": t, "Cols": res.Cols, "Rows": rows, "Total": total, "Q": find, "Edit": edit,
		"Cells": cells, "Newer": newer, "Older": older, "Types": sqlTypes, "New": c.val("new") != ""})
}

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n
}

func sqlTexts(row []any) []string {
	out := make([]string, len(row))
	for i, v := range row {
		out[i] = sqlText(v)
	}
	return out
}

func (c *panelCtx) sqlPage() {
	d := map[string]any{"SQL": "", "Done": false, "Err": ""}
	if c.post {
		src := c.r.FormValue("sql")
		d["SQL"] = src
		start := time.Now()
		res, err := c.a.sql.Exec(src, nil, false)
		if err != nil {
			d["Err"] = err.Error()
		} else {
			var rows [][]string
			for _, r := range res.Rows[:min(len(res.Rows), 500)] {
				rows = append(rows, sqlTexts(r))
			}
			d["Done"], d["Cols"], d["Rows"], d["Note"] = true, res.Cols, rows, res.Note
			d["Total"], d["Took"] = len(res.Rows), time.Since(start).Round(time.Millisecond).String()
		}
	}
	var tables []sqlTable
	tables = append(tables, c.a.sql.Tables()...)
	d["Tables"] = tables
	c.show("p-sql", "Запросы SQL", d)
}

// ============================================================================
// ДОМЕН, HTTPS И ПОЧТОВЫЕ НАСТРОЙКИ
// ============================================================================

const dkimSelector = "wh"

// cmsDomains — имена, на которые отвечает сайт.
func cmsDomains(d string, www bool) []string {
	out := []string{"localhost", "127.0.0.1", "*"}
	if d == "" {
		return out
	}
	if www {
		out = append([]string{"www." + d}, out...)
	}
	return append([]string{d}, out...)
}

// cleanDomain: «https://www.Пример.рф/» → xn--e1afmkfd.xn--p1ai.
func cleanDomain(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	s, _, _ = strings.Cut(s, "/")
	s = strings.TrimSuffix(strings.TrimPrefix(s, "www."), ".")
	var labels []string
	for l := range strings.SplitSeq(s, ".") {
		if strings.ContainsFunc(l, func(c rune) bool { return c >= 0x80 }) {
			l = "xn--" + punyLabel([]rune(l))
		}
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", errors.New("Домен записан неправильно. Пример: moy-sait.ru")
		}
		labels = append(labels, l)
	}
	d := strings.Join(labels, ".")
	if !validSNIHost(d) || !isPublicDomain(d) || strings.Contains(d, "_") {
		return "", errors.New("Домен записан неправильно. Пример: moy-sait.ru")
	}
	return d, nil
}

// punyLabel кодирует часть имени не латиницей (RFC 3492).
func punyLabel(in []rune) string {
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	digit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + d - 26)
	}
	var out []byte
	for _, c := range in {
		if c < 0x80 {
			out = append(out, byte(c))
		}
	}
	plain := len(out)
	done := plain
	if plain > 0 {
		out = append(out, '-')
	}
	n, delta, bias := rune(0x80), 0, 72
	for done < len(in) {
		next := rune(0x7fffffff)
		for _, c := range in {
			if c >= n && c < next {
				next = c
			}
		}
		delta += int(next-n) * (done + 1)
		n = next
		for _, c := range in {
			if c < n {
				delta++
			}
			if c != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := min(max(k-bias, tmin), tmax)
				if q < t {
					break
				}
				out = append(out, digit(t+(q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			out = append(out, digit(q))
			d := delta / 2
			if done == plain {
				d = delta / damp
			}
			d += d / (done + 1)
			k := 0
			for d > (base-tmin)*tmax/2 {
				d /= base - tmin
				k += base
			}
			bias = k + (base-tmin+1)*d/(d+skew)
			delta = 0
			done++
		}
		delta++
		n++
	}
	return string(out)
}

// dkimKey создаёт ключ для подписи писем, если его ещё нет.
func (a *siteApp) dkimKey() (string, error) {
	p := filepath.Join(a.dir, "certs", "dkim.pem")
	if fileExists(p) {
		return p, nil
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	return p, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
}

// dkimRecord — значение записи DNS с открытым ключом.
func (a *siteApp) dkimRecord() (string, error) {
	p, err := a.dkimKey()
	if err != nil {
		return "", err
	}
	k, err := loadRSAKey(p)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return "", err
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der), nil
}

// applyNet записывает домен и почту в config.json и включает их.
func (a *siteApp) applyNet(domain string, mailOn bool) error {
	key := ""
	if mailOn && domain != "" {
		var err error
		if key, err = a.dkimKey(); err != nil {
			return err
		}
	}
	name := strings.NewReplacer("<", "", ">", "", `"`, "", ",", "").Replace(a.settings().Name)
	err := a.editConfig(func(cfg *Config) error {
		for _, s := range cfg.Sites {
			if s.Type != "cms" {
				continue
			}
			if len(s.Domains) == 0 || s.Domains[0] != domain {
				s.Domains = cmsDomains(domain, false)
				s.TLS.ACME = s.TLS.ACME && domain != ""
			}
		}
		cfg.Mail.Enabled = key != ""
		if key != "" {
			cfg.Mail.From, cfg.Mail.HELO = name+" <postmaster@"+domain+">", domain
			cfg.Mail.DKIMDomain, cfg.Mail.DKIMSelector, cfg.Mail.DKIMKeyFile = domain, dkimSelector, key
		}
		return nil
	})
	if err != nil {
		return err
	}
	err = a.updateSettings(func(s *siteSettings) { s.Domain, s.MailOn = domain, mailOn })
	a.mx.apply()
	return err
}

// externalIP узнаёт, под каким адресом этот компьютер виден из интернета.
func externalIP(ctx context.Context) (string, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "udp", "208.67.222.222:53")
	}}
	ips, err := r.LookupNetIP(ctx, "ip4", "myip.opendns.com.")
	if err != nil || len(ips) == 0 {
		return "", errors.New("Не удалось узнать внешний адрес. Посмотрите его в кабинете хостинга или провайдера и впишите сами.")
	}
	return ips[0].Unmap().String(), nil
}

type dnsRow struct {
	Type, Name, Value, Why string
	State                  string // "" не проверяли | ok | none | diff
	Found                  string
}

// dnsRows — записи, которые нужны в DNS домена. check сверяет их с тем, что
// там есть сейчас.
func (a *siteApp) dnsRows(set siteSettings, check bool) []dnsRow {
	d, ip := set.Domain, set.PublicIP
	if ip == "" {
		ip = "внешний адрес сервера"
	}
	rows := []dnsRow{
		{Type: "A", Name: d, Value: ip, Why: "По этому имени открывается сайт."},
		{Type: "A", Name: "www." + d, Value: ip, Why: "То же имя с www, по желанию."},
	}
	if set.MailOn {
		rec, err := a.dkimRecord()
		if err != nil {
			a.lg.Errorf("ключ DKIM: %v", err)
		}
		rows = append(rows,
			dnsRow{Type: "MX", Name: d, Value: "10 " + d, Why: "Куда приносить почту для домена."},
			dnsRow{Type: "TXT", Name: d, Value: "v=spf1 a mx ~all", Why: "Кто имеет право слать письма от вашего имени."},
			dnsRow{Type: "TXT", Name: dkimSelector + "._domainkey." + d, Value: rec, Why: "Ключ, которым проверяют подпись ваших писем."},
			dnsRow{Type: "TXT", Name: "_dmarc." + d, Value: "v=DMARC1; p=quarantine; rua=mailto:postmaster@" + d, Why: "Что делать с письмами, которые подделали под ваши."},
		)
		if set.PublicIP != "" {
			rows = append(rows, dnsRow{Type: "PTR", Name: set.PublicIP, Value: d, Why: "Обратная запись. Её ставит не регистратор домена, а хостинг или провайдер. Без неё письма попадают в спам."})
		}
	}
	if !check {
		return rows
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := range rows {
		wg.Go(func() { rows[i].check(ctx) })
	}
	wg.Wait()
	return rows
}

func (r *dnsRow) check(ctx context.Context) {
	res := net.DefaultResolver
	var found []string
	var err error
	switch r.Type {
	case "A":
		var ips []netip.Addr
		ips, err = res.LookupNetIP(ctx, "ip4", r.Name+".")
		for _, ip := range ips {
			found = append(found, ip.Unmap().String())
		}
	case "MX":
		var mxs []*net.MX
		mxs, err = res.LookupMX(ctx, r.Name+".")
		for _, m := range mxs {
			found = append(found, fmt.Sprintf("%d %s", m.Pref, strings.TrimSuffix(m.Host, ".")))
		}
	case "TXT":
		var txts []string
		txts, err = res.LookupTXT(ctx, r.Name+".")
		kind, _, _ := strings.Cut(strings.ReplaceAll(r.Value, ";", " "), " ") // v=spf1, v=DKIM1, v=DMARC1
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(t), strings.ToLower(kind)) {
				found = append(found, t)
			}
		}
	case "PTR":
		found, err = res.LookupAddr(ctx, r.Name)
		for i := range found {
			found[i] = strings.TrimSuffix(found[i], ".")
		}
	}
	if len(found) == 0 {
		r.State = "none"
		if err != nil && !dnsMissing(err) {
			r.Found = "DNS не ответил, попробуйте ещё раз"
		}
		return
	}
	r.Found, r.State = cutText(strings.Join(found, ", "), 300), "diff"
	norm := func(s string) string { return strings.TrimSuffix(strings.ReplaceAll(s, " ", ""), ";") }
	for _, f := range found {
		same := norm(f) == norm(r.Value)
		switch {
		case r.Type == "MX":
			_, host, _ := strings.Cut(f, " ")
			_, want, _ := strings.Cut(r.Value, " ")
			same = strings.EqualFold(host, want)
		case r.Type == "A" && !strings.Contains(r.Value, "."): // внешний адрес ещё не указан
			same = true
		case r.Type == "TXT" && strings.HasPrefix(r.Value, "v=spf1"), r.Type == "TXT" && strings.HasPrefix(r.Value, "v=DMARC1"):
			same = true // своя запись владельца может быть и другой
		}
		if same {
			r.State = "ok"
		}
	}
}

func portOf(addr string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		return p
	}
	return ""
}

func (c *panelCtx) domainPage() {
	const here = "/panel/domain"
	cfg := c.a.srv.getConfig()
	certs := c.a.srv.certs
	if !c.post {
		d := c.set.Domain
		data := map[string]any{"Domain": d, "HTTP": portOf(cfg.Listen.HTTP), "HTTPS": portOf(cfg.Listen.HTTPS), "Email": c.u.Email,
			"Checked": c.val("check") != "", "ACME": false, "Secure": false, "Note": "", "Until": "", "NAT": false, "TOS": cfg.ACME.AgreeTOS}
		if d != "" {
			data["Rows"] = c.a.dnsRows(c.set, c.val("check") != "")
			for _, s := range cfg.Sites {
				if s.Type == "cms" && s.TLS.ACME && cfg.ACME.Enabled {
					data["ACME"] = true
				}
			}
			if certs.hasTrusted(d) {
				data["Secure"], data["Until"] = true, ruDate(certs.lookup(d).Leaf.NotAfter)
			} else if note, ok := certs.acmeNote.Load(d); ok {
				data["Note"] = note
			}
			if c.set.PublicIP != "" {
				data["NAT"] = !slices.ContainsFunc(hostAddrs(), func(ip netip.Addr) bool { return ip.String() == c.set.PublicIP })
			}
		}
		c.show("p-domain", "Домен и HTTPS", data)
		return
	}
	switch c.val("do") {
	case "save":
		d, err := cleanDomain(c.val("domain"))
		if err != nil {
			c.back(here, err, "")
			return
		}
		if c.set.PublicIP == "" {
			for _, ip := range hostAddrs() { // на сервере внешний адрес виден сразу
				if !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
					_ = c.a.updateSettings(func(s *siteSettings) { s.PublicIP = ip.String() })
					break
				}
			}
		}
		typed := ""
		if strings.HasPrefix(d, "xn--") || strings.Contains(d, ".xn--") {
			typed = oneLine(strings.ToLower(c.val("domain")), 100)
		}
		err = c.a.applyNet(d, c.set.MailOn)
		if err == nil {
			err = c.a.updateSettings(func(s *siteSettings) { s.Typed = typed })
		}
		c.back(here, err, "Домен записан. Теперь добавьте записи из таблицы в настройках домена.")
	case "remove":
		c.back(here, c.a.applyNet("", false), "Домен отключён. Сайт открывается по адресу этого компьютера.")
	case "ip":
		ip := c.val("ip")
		if ip == "" {
			ctx, cancel := context.WithTimeout(c.r.Context(), 8*time.Second)
			defer cancel()
			var err error
			if ip, err = externalIP(ctx); err != nil {
				c.back(here, err, "")
				return
			}
		}
		addr := parseAddr(ip)
		if !addr.Is4() {
			c.back(here, errors.New("Адрес выглядит так: 203.0.113.10"), "")
			return
		}
		c.back(here, c.a.updateSettings(func(s *siteSettings) { s.PublicIP = addr.String() }), "Внешний адрес: "+addr.String()+".")
	case "https":
		d := c.set.Domain
		email := normEmail(c.val("email"))
		switch {
		case d == "":
			c.back(here, errors.New("Сначала подключите домен."), "")
			return
		case c.val("agree") != "1" && !cfg.ACME.AgreeTOS:
			c.back(here, errors.New("Нужно согласие с условиями Let's Encrypt."), "")
			return
		}
		ctx, cancel := context.WithTimeout(c.r.Context(), 8*time.Second)
		defer cancel()
		_, werr := net.DefaultResolver.LookupNetIP(ctx, "ip", "www."+d+".")
		err := c.a.editConfig(func(cfg *Config) error {
			cfg.ACME.Enabled, cfg.ACME.AgreeTOS = true, true
			if email != "" {
				cfg.ACME.Email = email
			}
			for _, s := range cfg.Sites {
				if s.Type == "cms" {
					s.TLS.Enabled, s.TLS.ACME = true, true
					s.Domains = cmsDomains(d, werr == nil)
				}
			}
			return nil
		})
		c.back(here, err, "Запросили сертификат. Обычно это занимает до минуты, потом обновите страницу.")
	default:
		c.back(here, nil, "")
	}
}

// ---------------------------------------------------------------------------
// Почта
// ---------------------------------------------------------------------------

type boxRow struct {
	*mailBox
	Addr   string
	Count  int
	Size   string
	Unread int
}

func (c *panelCtx) mailPage() {
	const here = "/panel/mail"
	a, st := c.a, c.a.mbox
	if !c.post {
		var boxes []boxRow
		for _, b := range st.list() {
			n, size := st.usage(b.Local)
			boxes = append(boxes, boxRow{b, st.address(b), n, humanBytes(size), st.unread(b.Local, "INBOX")})
		}
		m := a.srv.mail.config()
		edit := st.box(c.val("edit"))
		c.show("p-mail", "Почта", map[string]any{"Domain": c.set.Domain, "On": c.set.MailOn, "Boxes": boxes, "Edit": edit,
			"Ports": a.mx.status(), "Queue": a.srv.mail.queueSnapshot(100), "Relay": m.Relay, "RelayUser": m.User})
		return
	}
	switch c.val("do") {
	case "on":
		if c.set.Domain == "" {
			c.back("/panel/domain", errors.New("Почте нужен домен. Сначала подключите его."), "")
			return
		}
		c.back(here, a.applyNet(c.set.Domain, true), "Почта включена. Создайте ящик и добавьте почтовые записи в DNS: они в разделе «Домен и HTTPS».")
	case "off":
		c.back(here, a.applyNet(c.set.Domain, false), "Почта выключена. Письма сохранились.")
	case "box":
		b := mailBox{Local: c.val("local"), Name: c.val("name"), Forward: c.val("forward"),
			Aliases: strings.FieldsFunc(c.val("aliases"), func(r rune) bool { return r == ',' || r == ' ' || r == ';' })}
		if c.val("new") == "1" && st.box(strings.ToLower(b.Local)) != nil {
			c.back(here, errors.New("Такой ящик уже есть."), "")
			return
		}
		if old := st.box(b.Local); old != nil {
			b.Sign = old.Sign
		}
		c.back(here, st.saveBox(b, c.r.FormValue("password")), "Ящик сохранён.")
	case "dropbox":
		c.back(here, st.deleteBox(c.val("local")), "Ящик и его письма удалены.")
	case "open":
		b := st.box(c.val("local"))
		if b == nil {
			c.back(here, errors.New("Такого ящика нет."), "")
			return
		}
		if err := a.startSession(c.w, c.r, cookieMail, siteSession{Box: b.Local}, 12*time.Hour); err != nil {
			c.back(here, err, "")
			return
		}
		http.Redirect(c.w, c.r, "/mail", http.StatusSeeOther)
	case "relay":
		relay, user, pass := c.val("relay"), c.val("user"), c.r.FormValue("password")
		if strings.ContainsAny(relay, " /<>") {
			c.back(here, errors.New("Сервер записывается так: smtp.example.com:465"), "")
			return
		}
		c.back(here, a.editConfig(func(cfg *Config) error {
			cfg.Mail.Relay, cfg.Mail.User = relay, user
			if pass != "" || relay == "" {
				cfg.Mail.Password = pass
			}
			return nil
		}), "Сохранено.")
	case "flush":
		go func() { _ = a.srv.mail.flush(context.Background()) }()
		c.back(here, nil, "Пробуем отправить ещё раз.")
	case "dropmail":
		var m outgoingMail
		id := c.val("id")
		if a.db.Get(mailColl, id, &m) == nil {
			a.dropRaw(m.RawFile)
		}
		c.back(here, a.db.Delete(mailColl, id), "Письмо убрано из очереди.")
	default:
		c.back(here, nil, "")
	}
}

// ---------------------------------------------------------------------------
// Бэкапы
// ---------------------------------------------------------------------------

func backupNameOK(name string) bool {
	return name != "" && name == filepath.Base(name) && strings.HasPrefix(name, "backup-") && strings.HasSuffix(name, ".tar.gz")
}

func (c *panelCtx) backupPage() {
	const here = "/panel/backup"
	s := c.a.srv
	dir := s.backupDir()
	if !c.post {
		if name := c.val("get"); name != "" {
			if !backupNameOK(name) {
				c.back(here, errors.New("Такого бэкапа нет."), "")
				return
			}
			f, err := os.Open(filepath.Join(dir, name))
			if err != nil {
				c.back(here, errors.New("Такого бэкапа нет."), "")
				return
			}
			defer f.Close()
			h := c.w.Header()
			h.Set("Content-Type", "application/gzip")
			h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
			_, _ = io.Copy(c.w, f)
			return
		}
		type row struct{ Name, Size, When string }
		var rows []row
		for _, b := range listBackups(dir) {
			size, _ := b["size"].(int64)
			t, _ := time.Parse(time.RFC3339, fmt.Sprint(b["modified"]))
			rows = append(rows, row{fmt.Sprint(b["name"]), humanBytes(size), ruDateTime(t)})
		}
		cfg := s.getConfig().Backup
		c.show("p-backup", "Бэкапы", map[string]any{"Rows": rows, "Dir": dir, "Auto": cfg.Enabled, "Keep": max(cfg.Keep, 1)})
		return
	}
	name := c.val("name")
	if do := c.val("do"); (do == "restore" || do == "delete") && (!backupNameOK(name) || !fileExists(filepath.Join(dir, name))) {
		c.back(here, errors.New("Такого бэкапа нет."), "")
		return
	}
	switch c.val("do") {
	case "create":
		_, err := s.makeBackup()
		c.back(here, err, "Бэкап готов.")
	case "delete":
		c.back(here, os.Remove(filepath.Join(dir, name)), "Бэкап удалён.")
	case "restore":
		err := c.a.restoreFrom(name)
		c.back(here, err, "Сайт восстановлен. То, что было до этого, сохранено отдельным бэкапом.")
	case "upload":
		if c.r.MultipartForm == nil || len(c.r.MultipartForm.File["files"]) == 0 {
			c.back(here, errors.New("Выберите файл бэкапа."), "")
			return
		}
		src, err := c.r.MultipartForm.File["files"][0].Open()
		if err != nil {
			c.back(here, err, "")
			return
		}
		defer src.Close()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			c.back(here, err, "")
			return
		}
		to := filepath.Join(dir, "backup-"+time.Now().Format("20060102-150405")+"_upload.tar.gz")
		err = writeStreamAtomic(to, src, 0o600)
		c.back(here, err, "Бэкап загружен. Теперь его можно восстановить.")
	default:
		c.back(here, nil, "")
	}
}

// restoreFrom возвращает сайт к бэкапу. Бэкап может быть с другого компьютера:
// папки и порты в его настройках заменяются здешними.
func (a *siteApp) restoreFrom(name string) error {
	s := a.srv
	archive := filepath.Join(s.backupDir(), name)
	work := archive + ".restoring" // сам архив может попасть под уборку старых
	_ = os.Remove(work)
	if os.Link(archive, work) != nil {
		if err := copyFile(archive, work, 0o600); err != nil {
			return err
		}
	}
	defer os.Remove(work)
	if _, err := s.makeBackup(); err != nil {
		return fmt.Errorf("Не получилось сохранить текущий сайт, поэтому восстановление отменено: %v", err)
	}
	now := s.getConfig()
	report, err := s.restoreBackup(work, true)
	if report["config"] != nil {
		s.editMu.Lock()
		cerr := editConfigFile(s.cfgPath, func(cfg *Config) error {
			moveConfig(cfg, a.dir)
			cfg.Listen, cfg.Admin = now.Listen, now.Admin
			return nil
		})
		s.editMu.Unlock()
		if cerr == nil {
			cerr = s.Reload()
		}
		if err == nil {
			err = cerr
		}
	}
	a.afterRestore()
	return err
}

// moveConfig переписывает пути внутри старой папки данных на новую.
func moveConfig(cfg *Config, dir string) {
	old := strings.TrimRight(cfg.DataDir, `/\`)
	fix := func(p *string) {
		if rest, ok := strings.CutPrefix(*p, old); ok && old != "" && (rest == "" || rest[0] == '/' || rest[0] == '\\') {
			*p = filepath.Join(dir, filepath.FromSlash(strings.ReplaceAll(rest, `\`, "/")))
		}
	}
	fix(&cfg.Log.Dir)
	fix(&cfg.Backup.Dir)
	fix(&cfg.Mail.DKIMKeyFile)
	for _, s := range cfg.Sites {
		fix(&s.Root)
		fix(&s.TLS.CertFile)
		fix(&s.TLS.KeyFile)
	}
	cfg.DataDir = dir
}

// ============================================================================
// БАЗА ДАННЫХ САЙТА
//
// Таблицы и SQL поверх встроенного хранилища: CREATE, ALTER, DROP, INSERT,
// UPDATE, DELETE, SELECT с JOIN, GROUP BY, HAVING, ORDER BY, LIMIT. У каждой
// таблицы есть столбец id, он заполняется сам. Строки лежат в памяти и в
// журнале базы, поэтому это база на десятки тысяч строк, а не на миллионы.
// ============================================================================

const sqlSchemaColl = "sql_tables"

type sqlColumn struct {
	Name       string `json:"name"`
	Type       string `json:"type"` // INTEGER | REAL | TEXT | BOOLEAN | DATE | DATETIME
	NotNull    bool   `json:"not_null,omitempty"`
	Unique     bool   `json:"unique,omitempty"`
	Default    any    `json:"default,omitempty"`
	DefaultNow bool   `json:"default_now,omitempty"`
}

type sqlTable struct {
	Name    string      `json:"name"`
	Columns []sqlColumn `json:"columns"` // без id
	Next    int64       `json:"next"`
	Public  bool        `json:"public,omitempty"` // можно показывать на страницах сайта
}

func (t *sqlTable) key() string  { return strings.ToLower(t.Name) }
func (t *sqlTable) coll() string { return "t:" + t.key() }

// column: номер столбца в строке; 0 — это id, -1 — такого нет.
func (t *sqlTable) column(name string) int {
	if strings.EqualFold(name, "id") {
		return 0
	}
	for i, c := range t.Columns {
		if strings.EqualFold(c.Name, name) {
			return i + 1
		}
	}
	return -1
}

func (t *sqlTable) mustColumn(name string) int {
	i := t.column(name)
	if i < 0 {
		panic(sqlErrorf("в таблице «%s» нет столбца «%s»", t.Name, name))
	}
	return i
}

func (t *sqlTable) doc(row []any) map[string]any {
	m := map[string]any{}
	for i, c := range t.Columns {
		if row[i+1] != nil {
			m[c.Name] = row[i+1]
		}
	}
	return m
}

func (t *sqlTable) check(row []any) {
	for i, c := range t.Columns {
		if c.NotNull && row[i+1] == nil {
			panic(sqlErrorf("столбец «%s» нельзя оставить пустым", c.Name))
		}
	}
}

func sqlRowKey(id int64) string { return fmt.Sprintf("%012d", id) }

var sqlTypes = [][2]string{{"TEXT", "Текст"}, {"INTEGER", "Целое число"}, {"REAL", "Число с дробью"},
	{"BOOLEAN", "Да/нет"}, {"DATE", "Дата"}, {"DATETIME", "Дата и время"}}

func sqlTypeTitle(t string) string {
	for _, x := range sqlTypes {
		if x[0] == t {
			return x[1]
		}
	}
	return t
}

// sqlResult — ответ на запрос.
type sqlResult struct {
	Cols     []string
	Rows     [][]any
	Affected int
	LastID   int64
	Note     string
}

// sqlErr — ошибка в запросе. Разбор и выполнение сообщают о ней через panic,
// Exec превращает её в обычную ошибку.
type sqlErr string

func (e sqlErr) Error() string { return string(e) }

func sqlErrorf(format string, args ...any) sqlErr { return sqlErr(fmt.Sprintf(format, args...)) }

type sqlEngine struct {
	db *DB
	mu sync.RWMutex
}

func newSQLEngine(db *DB) *sqlEngine { return &sqlEngine{db: db} }

// Exec выполняет запросы, разделённые «;», и возвращает ответ последнего.
func (e *sqlEngine) Exec(src string, args []any, readOnly bool) (res *sqlResult, err error) {
	defer func() {
		if x := recover(); x != nil {
			bad, ok := x.(sqlErr)
			if !ok {
				panic(x)
			}
			res, err = nil, bad
		}
	}()
	if len(src) > 4<<20 {
		return nil, sqlErr("запрос слишком длинный")
	}
	p := &sqlParser{e: e, src: src, toks: sqlLex(src)}
	for _, v := range args {
		p.args = append(p.args, sqlArg(v))
	}
	var list []sqlStmt
	for {
		for p.accept(";") {
		}
		if p.peek().kind == 0 {
			break
		}
		list = append(list, p.statement())
		if p.peek().kind != 0 && !p.is(";") {
			panic(p.errorf("лишнее в конце запроса"))
		}
	}
	if len(list) == 0 {
		return nil, sqlErr("запрос пустой")
	}
	if p.used != len(p.args) {
		return nil, sqlErrorf("знаков «?» %d, а значений %d", p.used, len(p.args))
	}
	for _, s := range list {
		if s.write && readOnly {
			return nil, sqlErr("этим ключом можно только читать")
		}
	}
	for _, s := range list {
		res = e.run(s)
	}
	return res, nil
}

type sqlStmt struct {
	write bool
	run   func() *sqlResult
}

func (e *sqlEngine) run(s sqlStmt) *sqlResult {
	if s.write {
		e.mu.Lock()
		defer e.mu.Unlock()
	} else {
		e.mu.RLock()
		defer e.mu.RUnlock()
	}
	return s.run()
}

func (e *sqlEngine) table(name string) *sqlTable {
	var t sqlTable
	if e.db.Get(sqlSchemaColl, strings.ToLower(name), &t) != nil {
		return nil
	}
	return &t
}

func (e *sqlEngine) mustTable(name string) *sqlTable {
	t := e.table(name)
	if t == nil {
		panic(sqlErrorf("таблицы «%s» нет", name))
	}
	return t
}

// Tables — все таблицы по алфавиту.
func (e *sqlEngine) Tables() []sqlTable {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []sqlTable
	for _, res := range e.db.Find(sqlSchemaColl, dbQuery{}) {
		var t sqlTable
		if json.Unmarshal(res.Doc, &t) == nil {
			out = append(out, t)
		}
	}
	return out
}

func (e *sqlEngine) Count(name string) int { return e.db.Count("t:" + strings.ToLower(name)) }

// SetPublic разрешает или запрещает показывать таблицу на сайте.
func (e *sqlEngine) SetPublic(name string, on bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.table(name)
	if t == nil {
		return sqlErrorf("таблицы «%s» нет", name)
	}
	t.Public = on
	_, err := e.db.Put(sqlSchemaColl, t.key(), t)
	return err
}

// publicTable — содержимое открытой таблицы для страницы сайта, без id.
func (e *sqlEngine) publicTable(name string) (*sqlResult, error) {
	e.mu.RLock()
	t := e.table(name)
	e.mu.RUnlock()
	if t == nil || !t.Public {
		return nil, sqlErrorf("Таблицы «%s» нет, или она закрыта для сайта.", name)
	}
	res, err := e.Exec("SELECT * FROM "+sqlQuote(name)+" LIMIT 500", nil, true)
	if err != nil {
		return nil, err
	}
	res.Cols = res.Cols[1:]
	for i := range res.Rows {
		res.Rows[i] = res.Rows[i][1:]
	}
	return res, nil
}

func sqlQuote(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

// load читает все строки таблицы: сначала id, потом столбцы по порядку.
func (e *sqlEngine) load(t *sqlTable) [][]any {
	found := e.db.Find(t.coll(), dbQuery{})
	out := make([][]any, 0, len(found))
	for _, res := range found {
		id, err := strconv.ParseInt(res.ID, 10, 64)
		if err != nil {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(res.Doc))
		dec.UseNumber()
		var m map[string]any
		if dec.Decode(&m) != nil {
			continue
		}
		row := make([]any, len(t.Columns)+1)
		row[0] = id
		for i, c := range t.Columns {
			v := sqlArg(m[c.Name])
			if n, ok := v.(int64); ok && c.Type == "REAL" {
				v = float64(n)
			}
			row[i+1] = v
		}
		out = append(out, row)
	}
	return out
}

// unique проверяет столбцы UNIQUE по всем строкам сразу.
func (t *sqlTable) unique(rows [][]any) {
	for i, c := range t.Columns {
		if !c.Unique {
			continue
		}
		seen := map[string]bool{}
		for _, row := range rows {
			if row[i+1] == nil {
				continue
			}
			k := sqlKey(row[i+1 : i+2])
			if seen[k] {
				panic(sqlErrorf("значение «%s» в столбце «%s» уже есть", cutText(sqlText(row[i+1]), 60), c.Name))
			}
			seen[k] = true
		}
	}
}

func (e *sqlEngine) commit(fn func(tx *dbTx)) {
	err := e.db.Tx(func(tx *dbTx) error {
		fn(tx)
		return nil
	})
	if err != nil {
		panic(sqlErrorf("не записалось: %v", err))
	}
}

// ---------------------------------------------------------------------------
// Значения: nil, bool, int64, float64, string
// ---------------------------------------------------------------------------

// sqlArg приводит значение из JSON или из программы к типам базы.
func sqlArg(v any) any {
	switch x := v.(type) {
	case nil, bool, int64, float64, string:
		return x
	case int:
		return int64(x)
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n
		}
		f, _ := x.Float64()
		return f
	case time.Time:
		return x.Format("2006-01-02 15:04:05")
	}
	return fmt.Sprint(v)
}

// sqlText — значение для показа человеку.
func sqlText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case bool:
		if x {
			return "да"
		}
		return "нет"
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case string:
		return x
	}
	return fmt.Sprint(v)
}

// sqlNum — значение как число: int64 или float64.
func sqlNum(v any) (any, bool) {
	switch x := v.(type) {
	case int64, float64:
		return x, true
	case bool:
		if x {
			return int64(1), true
		}
		return int64(0), true
	case string:
		s := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(x), "\u00a0", ""), " ", "")
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n, true
		}
		if f, err := strconv.ParseFloat(strings.Replace(s, ",", ".", 1), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	}
	return nil, false
}

func sqlFloat(v any) float64 {
	if n, ok := v.(int64); ok {
		return float64(n)
	}
	f, _ := v.(float64)
	return f
}

func sqlTrue(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		n, ok := sqlNum(x)
		return ok && sqlFloat(n) != 0
	}
	return sqlFloat(v) != 0
}

// sqlCompare сравнивает значения. false: одно из них пустое.
func sqlCompare(a, b any) (int, bool) {
	if a == nil || b == nil {
		return 0, false
	}
	sa, ta := a.(string)
	sb, tb := b.(string)
	if ta && tb {
		return strings.Compare(sa, sb), true
	}
	na, oka := sqlNum(a)
	nb, okb := sqlNum(b)
	if !oka || !okb {
		return strings.Compare(sqlText(a), sqlText(b)), true
	}
	ia, inta := na.(int64)
	ib, intb := nb.(int64)
	switch {
	case inta && intb && ia < ib, !(inta && intb) && sqlFloat(na) < sqlFloat(nb):
		return -1, true
	case inta && intb && ia > ib, !(inta && intb) && sqlFloat(na) > sqlFloat(nb):
		return 1, true
	}
	return 0, true
}

// sqlKey — ключ для группировки, DISTINCT и соединения таблиц.
func sqlKey(vals []any) string {
	var b strings.Builder
	for _, v := range vals {
		switch x := v.(type) {
		case nil:
			b.WriteString("_;")
		case string:
			fmt.Fprintf(&b, "s%d:%s;", len(x), x)
		case bool:
			fmt.Fprintf(&b, "b%t;", x)
		default:
			b.WriteString("n" + strconv.FormatFloat(sqlFloat(v), 'g', -1, 64) + ";")
		}
	}
	return b.String()
}

var sqlTimeLayouts = []string{"2006-01-02", "02.01.2006", "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02T15:04",
	"2006-01-02T15:04:05", time.RFC3339, "02.01.2006 15:04", "02.01.2006 15:04:05"}

func sqlTime(s string) (time.Time, bool) {
	for _, l := range sqlTimeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// coerce приводит значение к типу столбца.
func (c sqlColumn) coerce(v any) any {
	s, isText := v.(string)
	if isText && c.Type != "TEXT" {
		if s = strings.TrimSpace(s); s == "" {
			return nil
		}
	}
	if v == nil {
		return nil
	}
	switch c.Type {
	case "INTEGER":
		if n, ok := sqlNum(v); ok {
			if i, ok := n.(int64); ok {
				return i
			}
			if f := sqlFloat(n); f == math.Trunc(f) && math.Abs(f) < 1e15 {
				return int64(f)
			}
		}
	case "REAL":
		if n, ok := sqlNum(v); ok {
			return sqlFloat(n)
		}
	case "BOOLEAN":
		switch strings.ToLower(s) {
		case "да", "true", "yes", "on", "1", "истина":
			return true
		case "нет", "false", "no", "off", "0", "ложь":
			return false
		}
		if !isText {
			return sqlTrue(v)
		}
	case "DATE", "DATETIME":
		if t, ok := sqlTime(s); ok {
			if c.Type == "DATE" {
				return t.Format("2006-01-02")
			}
			return t.Format("2006-01-02 15:04:05")
		}
	default:
		return sqlText(v)
	}
	panic(sqlErrorf("столбец «%s»: «%s» не подходит, тип столбца — %s", c.Name, cutText(sqlText(v), 40), strings.ToLower(sqlTypeTitle(c.Type))))
}

func (c sqlColumn) initial() any {
	if c.DefaultNow {
		return c.coerce(time.Now().Format("2006-01-02 15:04:05"))
	}
	return c.coerce(sqlArg(c.Default))
}

// ---------------------------------------------------------------------------
// Разбор: слова
// ---------------------------------------------------------------------------

type sqlTok struct {
	kind byte // 'i' слово, 'q' имя в кавычках, 'n' число, 's' строка, 'o' знак, 0 конец
	text string
	pos  int
}

func sqlLex(src string) []sqlTok {
	var out []sqlTok
	digit := func(i int) bool { return i < len(src) && src[i] >= '0' && src[i] <= '9' }
	for i := 0; i < len(src); {
		c, size := utf8.DecodeRuneInString(src[i:])
		start := i
		switch {
		case unicode.IsSpace(c) || c == '\ufeff':
			i += size
		case strings.HasPrefix(src[i:], "--"):
			n := strings.IndexByte(src[i:], '\n')
			if n < 0 {
				n = len(src) - i
			}
			i += n
		case strings.HasPrefix(src[i:], "/*"):
			n := strings.Index(src[i+2:], "*/")
			if n < 0 {
				panic(sqlErr("комментарий /* не закрыт"))
			}
			i += n + 4
		case c == '\'' || c == '"' || c == '`':
			var b strings.Builder
			q, closed := byte(c), false
			for i++; i < len(src); i++ {
				if src[i] != q {
					b.WriteByte(src[i])
					continue
				}
				if i+1 < len(src) && src[i+1] == q {
					b.WriteByte(q)
					i++
					continue
				}
				closed = true
				i++
				break
			}
			if !closed {
				panic(sqlErrorf("не закрыта кавычка %c", c))
			}
			kind := byte('q')
			if c == '\'' {
				kind = 's'
			}
			out = append(out, sqlTok{kind, b.String(), start})
		case digit(i) || c == '.' && digit(i+1):
			for digit(i) || i < len(src) && src[i] == '.' {
				i++
			}
			if i < len(src) && (src[i] == 'e' || src[i] == 'E') {
				j := i + 1
				if j < len(src) && (src[j] == '+' || src[j] == '-') {
					j++
				}
				if digit(j) {
					for digit(j) {
						j++
					}
					i = j
				}
			}
			out = append(out, sqlTok{'n', src[start:i], start})
		case c == '_' || unicode.IsLetter(c):
			for i < len(src) {
				c, n := utf8.DecodeRuneInString(src[i:])
				if c != '_' && !unicode.IsLetter(c) && !unicode.IsDigit(c) {
					break
				}
				i += n
			}
			out = append(out, sqlTok{'i', src[start:i], start})
		default:
			op := string(c)
			for _, two := range []string{"<>", "<=", ">=", "!=", "==", "||"} {
				if strings.HasPrefix(src[i:], two) {
					op = two
				}
			}
			if len(op) == 1 && !strings.Contains("=<>+-*/%(),;.?", op) || c >= utf8.RuneSelf {
				panic(sqlErrorf("непонятный знак «%c»", c))
			}
			out = append(out, sqlTok{'o', op, start})
			i += len(op)
		}
	}
	return append(out, sqlTok{pos: len(src)})
}

// ---------------------------------------------------------------------------
// Разбор: выражения
// ---------------------------------------------------------------------------

type sqlExpr any

type (
	sqlLit struct{ v any }
	sqlCol struct {
		table, name string
		idx         int // номер в строке плюс один; 0 — ещё не найден
	}
	sqlBin struct {
		op   string
		l, r sqlExpr
	}
	sqlNot    struct{ x sqlExpr }
	sqlNeg    struct{ x sqlExpr }
	sqlIsNull struct {
		x   sqlExpr
		not bool
	}
	sqlIn struct {
		x    sqlExpr
		list []sqlExpr
		sub  *sqlSelect
	}
	sqlCall struct {
		name           string
		args           []sqlExpr
		star, distinct bool
	}
	sqlCase struct {
		x    sqlExpr // может отсутствовать
		when [][2]sqlExpr
		els  sqlExpr
	}
)

var sqlAggregates = map[string]bool{"count": true, "sum": true, "avg": true, "min": true, "max": true, "group_concat": true}

var sqlReserved = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("SELECT DISTINCT FROM WHERE GROUP BY HAVING ORDER LIMIT OFFSET JOIN INNER LEFT OUTER CROSS ON AS " +
		"UNION AND OR NOT SET VALUES ASC DESC BETWEEN LIKE IN IS CASE WHEN THEN ELSE END INTO") {
		m[w] = true
	}
	return m
}()

type sqlParser struct {
	e     *sqlEngine
	src   string
	toks  []sqlTok
	i     int
	args  []any
	used  int
	depth int
}

func (p *sqlParser) peek() sqlTok { return p.toks[p.i] }

func (p *sqlParser) next() sqlTok {
	t := p.toks[p.i]
	if t.kind != 0 {
		p.i++
	}
	return t
}

func (p *sqlParser) errorf(format string, args ...any) sqlErr {
	msg := fmt.Sprintf(format, args...)
	if t := p.peek(); t.kind == 0 {
		msg += ": запрос оборвался"
	} else {
		msg += ": рядом с «" + cutText(p.src[t.pos:], 30) + "»"
	}
	return sqlErr(msg)
}

// is: дальше стоят именно эти слова или знаки.
func (p *sqlParser) is(words ...string) bool {
	for k, w := range words {
		if p.i+k >= len(p.toks) {
			return false
		}
		t := p.toks[p.i+k]
		if !(t.kind == 'i' && strings.EqualFold(t.text, w) || t.kind == 'o' && t.text == w) {
			return false
		}
	}
	return true
}

func (p *sqlParser) accept(words ...string) bool {
	if !p.is(words...) {
		return false
	}
	p.i += len(words)
	return true
}

func (p *sqlParser) expect(words ...string) {
	if !p.accept(words...) {
		panic(p.errorf("нужно %s", strings.Join(words, " ")))
	}
}

// name читает имя таблицы или столбца.
func (p *sqlParser) name(what string) string {
	t := p.peek()
	if t.kind != 'q' && (t.kind != 'i' || sqlReserved[strings.ToUpper(t.text)]) {
		panic(p.errorf("нужно %s", what))
	}
	p.i++
	name := strings.TrimSpace(t.text)
	ok := name != "" && utf8.RuneCountInString(name) <= 63
	for _, c := range name {
		ok = ok && (c == '_' || c == ' ' || c == '-' || unicode.IsLetter(c) || unicode.IsDigit(c))
	}
	if !ok {
		panic(sqlErrorf("имя «%s» не подходит: нужны буквы, цифры, пробел или _, не длиннее 63", cutText(name, 70)))
	}
	return name
}

func (p *sqlParser) expr() sqlExpr {
	x := p.and()
	for p.accept("OR") {
		x = &sqlBin{"or", x, p.and()}
	}
	return x
}

func (p *sqlParser) and() sqlExpr {
	x := p.not()
	for p.accept("AND") {
		x = &sqlBin{"and", x, p.not()}
	}
	return x
}

func (p *sqlParser) not() sqlExpr {
	n := 0
	for p.accept("NOT") {
		n++
	}
	x := p.compare()
	if n%2 == 1 {
		return &sqlNot{x}
	}
	return x
}

func (p *sqlParser) compare() sqlExpr {
	x := p.add()
	for {
		not := false
		if p.is("NOT", "LIKE") || p.is("NOT", "IN") || p.is("NOT", "BETWEEN") {
			p.i++
			not = true
		}
		var y sqlExpr
		switch {
		case p.accept("IS"):
			n := p.accept("NOT")
			p.expect("NULL")
			y = &sqlIsNull{x, n}
		case p.accept("LIKE"):
			y = &sqlBin{"like", x, p.add()}
		case p.accept("IN"):
			p.expect("(")
			in := &sqlIn{x: x}
			if p.accept("SELECT") {
				in.sub = p.selectStmt()
			} else {
				in.list = p.list()
			}
			p.expect(")")
			y = in
		case p.accept("BETWEEN"):
			lo := p.add()
			p.expect("AND")
			y = &sqlBin{"and", &sqlBin{">=", x, lo}, &sqlBin{"<=", x, p.add()}}
		default:
			t := p.peek()
			if t.kind != 'o' {
				return x
			}
			switch t.text {
			case "=", "<>", "<", "<=", ">", ">=":
				p.i++
				y = &sqlBin{t.text, x, p.add()}
			case "==":
				p.i++
				y = &sqlBin{"=", x, p.add()}
			case "!=":
				p.i++
				y = &sqlBin{"<>", x, p.add()}
			default:
				return x
			}
		}
		if x = y; not {
			x = &sqlNot{y}
		}
	}
}

func (p *sqlParser) add() sqlExpr {
	x := p.mul()
	for {
		switch {
		case p.accept("+"):
			x = &sqlBin{"+", x, p.mul()}
		case p.accept("-"):
			x = &sqlBin{"-", x, p.mul()}
		case p.accept("||"):
			x = &sqlBin{"||", x, p.mul()}
		default:
			return x
		}
	}
}

func (p *sqlParser) mul() sqlExpr {
	x := p.primary()
	for {
		switch {
		case p.accept("*"):
			x = &sqlBin{"*", x, p.primary()}
		case p.accept("/"):
			x = &sqlBin{"/", x, p.primary()}
		case p.accept("%"):
			x = &sqlBin{"%", x, p.primary()}
		default:
			return x
		}
	}
}

func (p *sqlParser) list() []sqlExpr {
	out := []sqlExpr{p.expr()}
	for p.accept(",") {
		out = append(out, p.expr())
	}
	return out
}

func (p *sqlParser) primary() sqlExpr {
	if p.depth++; p.depth > 200 {
		panic(sqlErr("слишком много вложенных скобок"))
	}
	defer func() { p.depth-- }()
	t := p.peek()
	switch t.kind {
	case 'n':
		p.i++
		n, ok := sqlNum(t.text)
		if !ok {
			panic(sqlErrorf("число «%s» записано неправильно", cutText(t.text, 40)))
		}
		return sqlLit{n}
	case 's':
		p.i++
		return sqlLit{t.text}
	case 'q':
		return p.columnRef()
	case 'o':
		switch t.text {
		case "(":
			p.i++
			x := p.expr()
			p.expect(")")
			return x
		case "-":
			p.i++
			return &sqlNeg{p.primary()}
		case "+":
			p.i++
			return p.primary()
		case "?":
			p.i++
			if p.used >= len(p.args) {
				panic(sqlErr("для знака «?» не хватает значения"))
			}
			p.used++
			return sqlLit{p.args[p.used-1]}
		}
	case 'i':
		switch strings.ToUpper(t.text) {
		case "NULL":
			p.i++
			return sqlLit{nil}
		case "TRUE", "FALSE":
			p.i++
			return sqlLit{strings.EqualFold(t.text, "true")}
		case "CURRENT_TIMESTAMP":
			p.i++
			return &sqlCall{name: "now"}
		case "CURRENT_DATE":
			p.i++
			return &sqlCall{name: "days_ago", args: []sqlExpr{sqlLit{int64(0)}}}
		case "CASE":
			p.i++
			return p.caseExpr()
		}
		if p.toks[p.i+1].kind == 'o' && p.toks[p.i+1].text == "(" && !sqlReserved[strings.ToUpper(t.text)] {
			p.i += 2
			c := &sqlCall{name: strings.ToLower(t.text)}
			switch {
			case p.accept(")"):
				return c
			case p.accept("*"):
				c.star = true
			default:
				c.distinct = p.accept("DISTINCT")
				c.args = p.list()
			}
			p.expect(")")
			return c
		}
		return p.columnRef()
	}
	panic(p.errorf("не понимаю выражение"))
}

func (p *sqlParser) columnRef() sqlExpr {
	c := &sqlCol{name: p.name("имя столбца")}
	if p.accept(".") {
		c.table, c.name = c.name, p.name("имя столбца")
	}
	return c
}

func (p *sqlParser) caseExpr() sqlExpr {
	c := &sqlCase{}
	if !p.is("WHEN") {
		c.x = p.expr()
	}
	for p.accept("WHEN") {
		w := p.expr()
		p.expect("THEN")
		c.when = append(c.when, [2]sqlExpr{w, p.expr()})
	}
	if p.accept("ELSE") {
		c.els = p.expr()
	}
	p.expect("END")
	return c
}

// sqlWalk обходит выражение.
func sqlWalk(x sqlExpr, fn func(sqlExpr)) {
	if x == nil {
		return
	}
	fn(x)
	switch x := x.(type) {
	case *sqlBin:
		sqlWalk(x.l, fn)
		sqlWalk(x.r, fn)
	case *sqlNot:
		sqlWalk(x.x, fn)
	case *sqlNeg:
		sqlWalk(x.x, fn)
	case *sqlIsNull:
		sqlWalk(x.x, fn)
	case *sqlIn:
		sqlWalk(x.x, fn)
		for _, y := range x.list {
			sqlWalk(y, fn)
		}
	case *sqlCall:
		for _, y := range x.args {
			sqlWalk(y, fn)
		}
	case *sqlCase:
		sqlWalk(x.x, fn)
		for _, w := range x.when {
			sqlWalk(w[0], fn)
			sqlWalk(w[1], fn)
		}
		sqlWalk(x.els, fn)
	}
}

// ---------------------------------------------------------------------------
// Вычисление
// ---------------------------------------------------------------------------

type sqlBound struct{ table, name string }

type sqlEnv struct {
	e       *sqlEngine
	cols    []sqlBound
	row     []any
	grouped bool
	group   [][]any
	alias   map[string]sqlExpr // новые имена из SELECT: видны в HAVING и ORDER BY
}

// aliased — выражение, которому SELECT дал это имя. Настоящий столбец важнее.
func (v *sqlEnv) aliased(c *sqlCol) sqlExpr {
	if v.alias == nil || c.idx > 0 || c.table != "" ||
		slices.ContainsFunc(v.cols, func(b sqlBound) bool { return strings.EqualFold(b.name, c.name) }) {
		return nil
	}
	return v.alias[strings.ToLower(c.name)]
}

// find — номер столбца в строке.
func (v *sqlEnv) find(c *sqlCol) int {
	if c.idx > 0 {
		return c.idx - 1
	}
	at := -1
	for i, b := range v.cols {
		if strings.EqualFold(b.name, c.name) && (c.table == "" || strings.EqualFold(b.table, c.table)) {
			if at >= 0 {
				panic(sqlErrorf("столбец «%s» есть в нескольких таблицах, укажите: таблица.столбец", c.name))
			}
			at = i
		}
	}
	if at < 0 {
		name := c.name
		if c.table != "" {
			name = c.table + "." + name
		}
		panic(sqlErrorf("нет столбца «%s»", name))
	}
	c.idx = at + 1
	return at
}

func (v *sqlEnv) eval(x sqlExpr) any {
	switch x := x.(type) {
	case sqlLit:
		return x.v
	case *sqlCol:
		if y := v.aliased(x); y != nil {
			names := v.alias
			v.alias = nil // имя не может ссылаться само на себя
			defer func() { v.alias = names }()
			return v.eval(y)
		}
		i := v.find(x)
		if v.row == nil {
			return nil // группа без строк
		}
		return v.row[i]
	case *sqlBin:
		return v.binary(x)
	case *sqlNot:
		if y := v.eval(x.x); y != nil {
			return !sqlTrue(y)
		}
		return nil
	case *sqlNeg:
		switch n := v.number(v.eval(x.x)).(type) {
		case int64:
			return -n
		case float64:
			return -n
		}
		return nil
	case *sqlIsNull:
		return (v.eval(x.x) == nil) != x.not
	case *sqlIn:
		if x.sub != nil {
			_, rows := v.e.query(x.sub)
			for _, row := range rows {
				x.list = append(x.list, sqlLit{row[0]})
			}
			x.sub = nil
		}
		y := v.eval(x.x)
		if y == nil {
			return nil
		}
		for _, z := range x.list {
			if c, ok := sqlCompare(y, v.eval(z)); ok && c == 0 {
				return true
			}
		}
		return false
	case *sqlCase:
		for _, w := range x.when {
			cond := v.eval(w[0])
			if x.x != nil {
				c, ok := sqlCompare(v.eval(x.x), cond)
				cond = ok && c == 0
			}
			if sqlTrue(cond) {
				return v.eval(w[1])
			}
		}
		if x.els == nil {
			return nil
		}
		return v.eval(x.els)
	case *sqlCall:
		if sqlAggregates[x.name] {
			return v.aggregate(x)
		}
		return v.call(x)
	}
	panic(sqlErrorf("неизвестное выражение %T", x))
}

func (v *sqlEnv) number(x any) any {
	if x == nil {
		return nil
	}
	n, ok := sqlNum(x)
	if !ok {
		panic(sqlErrorf("«%s» — не число", cutText(sqlText(x), 40)))
	}
	return n
}

func (v *sqlEnv) binary(x *sqlBin) any {
	l := v.eval(x.l)
	switch x.op {
	case "and":
		if l != nil && !sqlTrue(l) {
			return false
		}
		r := v.eval(x.r)
		if r != nil && !sqlTrue(r) {
			return false
		}
		if l == nil || r == nil {
			return nil
		}
		return true
	case "or":
		if sqlTrue(l) {
			return true
		}
		r := v.eval(x.r)
		if sqlTrue(r) {
			return true
		}
		if l == nil || r == nil {
			return nil
		}
		return false
	}
	r := v.eval(x.r)
	if l == nil || r == nil {
		return nil
	}
	switch x.op {
	case "||":
		return sqlText(l) + sqlText(r)
	case "like":
		return sqlLikeMatch([]rune(strings.ToLower(sqlText(l))), []rune(strings.ToLower(sqlText(r))))
	case "=", "<>", "<", "<=", ">", ">=":
		c, _ := sqlCompare(l, r)
		switch x.op {
		case "=":
			return c == 0
		case "<>":
			return c != 0
		case "<":
			return c < 0
		case "<=":
			return c <= 0
		case ">":
			return c > 0
		}
		return c >= 0
	}
	l, r = v.number(l), v.number(r)
	li, lok := l.(int64)
	ri, rok := r.(int64)
	if lok && rok {
		switch x.op {
		case "+":
			return li + ri
		case "-":
			return li - ri
		case "*":
			return li * ri
		case "%":
			if ri == 0 {
				return nil
			}
			return li % ri
		case "/":
			if ri != 0 && li%ri == 0 {
				return li / ri
			}
		}
	}
	lf, rf := sqlFloat(l), sqlFloat(r)
	switch x.op {
	case "+":
		return lf + rf
	case "-":
		return lf - rf
	case "*":
		return lf * rf
	}
	if rf == 0 {
		return nil
	}
	if x.op == "%" {
		return math.Mod(lf, rf)
	}
	return lf / rf
}

// sqlLikeMatch: % — любые буквы, _ — одна.
func sqlLikeMatch(s, pat []rune) bool {
	i, j, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case j < len(pat) && pat[j] == '%':
			star, mark = j, i
			j++
		case j < len(pat) && (pat[j] == '_' || pat[j] == s[i]):
			i++
			j++
		case star >= 0:
			mark++
			i, j = mark, star+1
		default:
			return false
		}
	}
	for j < len(pat) && pat[j] == '%' {
		j++
	}
	return j == len(pat)
}

func (v *sqlEnv) aggregate(c *sqlCall) any {
	if !v.grouped {
		panic(sqlErrorf("%s здесь не работает: она считает по нескольким строкам", strings.ToUpper(c.name)))
	}
	if !c.star && len(c.args) != 1 {
		panic(sqlErrorf("у %s должно быть одно значение", strings.ToUpper(c.name)))
	}
	row, group := v.row, v.group
	v.grouped, v.group = false, nil // внутри ещё одна такая функция не нужна
	defer func() { v.row, v.group, v.grouped = row, group, true }()
	var vals []any
	seen := map[string]bool{}
	for _, r := range group {
		if c.star {
			vals = append(vals, true)
			continue
		}
		v.row = r
		x := v.eval(c.args[0])
		if x == nil {
			continue
		}
		if c.distinct {
			k := sqlKey([]any{x})
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		vals = append(vals, x)
	}
	if c.name == "count" {
		return int64(len(vals))
	}
	if len(vals) == 0 || c.star {
		return nil
	}
	switch c.name {
	case "min", "max":
		best := vals[0]
		for _, x := range vals[1:] {
			if d, _ := sqlCompare(x, best); d < 0 == (c.name == "min") && d != 0 {
				best = x
			}
		}
		return best
	case "group_concat":
		parts := make([]string, len(vals))
		for i, x := range vals {
			parts[i] = sqlText(x)
		}
		return strings.Join(parts, ", ")
	}
	var sumInt int64
	var sum float64
	ints := true
	for _, x := range vals {
		n := v.number(x)
		if i, ok := n.(int64); ok {
			sumInt += i
		} else {
			ints = false
		}
		sum += sqlFloat(n)
	}
	if c.name == "avg" {
		return sum / float64(len(vals))
	}
	if ints {
		return sumInt
	}
	return sum
}

func (v *sqlEnv) call(c *sqlCall) any {
	args := make([]any, len(c.args))
	for i, x := range c.args {
		args[i] = v.eval(x)
	}
	need := func(lo, hi int) {
		if c.star || len(args) < lo || len(args) > hi {
			panic(sqlErrorf("у функции %s неправильное число значений", strings.ToUpper(c.name)))
		}
	}
	text := func(i int) string { return sqlText(args[i]) }
	switch c.name {
	case "now":
		return time.Now().Format("2006-01-02 15:04:05")
	case "days_ago": // DAYS_AGO(7) — дата неделю назад
		need(1, 1)
		n, _ := v.number(args[0]).(int64)
		return time.Now().AddDate(0, 0, -int(min(max(n, -1_000_000), 1_000_000))).Format("2006-01-02")
	case "coalesce", "ifnull":
		for _, x := range args {
			if x != nil {
				return x
			}
		}
		return nil
	case "concat":
		var b strings.Builder
		for i := range args {
			b.WriteString(text(i))
		}
		return b.String()
	}
	need(1, 3)
	if args[0] == nil {
		return nil
	}
	switch c.name {
	case "upper":
		return strings.ToUpper(text(0))
	case "lower":
		return strings.ToLower(text(0))
	case "length":
		return int64(utf8.RuneCountInString(text(0)))
	case "trim":
		return strings.TrimSpace(text(0))
	case "replace":
		need(3, 3)
		if text(1) == "" {
			return text(0)
		}
		return strings.ReplaceAll(text(0), text(1), text(2))
	case "substr", "substring":
		need(2, 3)
		r := []rune(text(0))
		from, _ := v.number(args[1]).(int64)
		from = min(max(from-1, 0), int64(len(r)))
		to := int64(len(r))
		if len(args) == 3 {
			n, _ := v.number(args[2]).(int64)
			to = min(from+min(max(n, 0), to), to)
		}
		return string(r[from:to])
	case "abs":
		switch n := v.number(args[0]).(type) {
		case int64:
			return max(n, -n)
		case float64:
			return math.Abs(n)
		}
	case "round":
		digits := int64(0)
		if len(args) > 1 {
			digits, _ = v.number(args[1]).(int64)
		}
		pow := math.Pow(10, float64(min(max(digits, 0), 12)))
		f := math.Round(sqlFloat(v.number(args[0]))*pow) / pow
		if digits <= 0 && math.Abs(f) < 1e15 {
			return int64(f)
		}
		return f
	case "nullif":
		need(2, 2)
		if d, ok := sqlCompare(args[0], args[1]); ok && d == 0 {
			return nil
		}
		return args[0]
	case "date", "year", "month", "day":
		t, ok := sqlTime(text(0))
		if !ok {
			return nil
		}
		switch c.name {
		case "year":
			return int64(t.Year())
		case "month":
			return int64(t.Month())
		case "day":
			return int64(t.Day())
		}
		return t.Format("2006-01-02")
	}
	panic(sqlErrorf("функции %s нет", strings.ToUpper(c.name)))
}

// ---------------------------------------------------------------------------
// SELECT
// ---------------------------------------------------------------------------

type (
	sqlItem struct {
		x           sqlExpr
		name, table string
		star        bool
	}
	sqlSource struct {
		table, alias string
		left         bool
		on           sqlExpr
	}
	sqlOrder struct {
		x    sqlExpr
		desc bool
	}
	sqlSelect struct {
		distinct      bool
		items         []sqlItem
		from          []sqlSource
		where, having sqlExpr
		group         []sqlExpr
		order         []sqlOrder
		limit, offset sqlExpr
	}
)

// selectStmt разбирает запрос после слова SELECT.
func (p *sqlParser) selectStmt() *sqlSelect {
	if p.depth++; p.depth > 200 {
		panic(sqlErr("слишком много вложенных запросов"))
	}
	defer func() { p.depth-- }()
	s := &sqlSelect{distinct: p.accept("DISTINCT")}
	for {
		var it sqlItem
		t := p.peek()
		switch {
		case p.accept("*"):
			it.star = true
		case (t.kind == 'i' || t.kind == 'q') && p.i+2 < len(p.toks) && p.toks[p.i+1].text == "." && p.toks[p.i+2].text == "*" && p.toks[p.i+2].kind == 'o':
			it.star, it.table = true, t.text
			p.i += 3
		default:
			it.x = p.expr()
			it.name = cutText(p.src[t.pos:p.peek().pos], 60)
			if c, ok := it.x.(*sqlCol); ok {
				it.name = c.name
			}
			if p.accept("AS") {
				it.name = p.name("название столбца")
			} else if a := p.peek(); a.kind == 'q' || a.kind == 'i' && !sqlReserved[strings.ToUpper(a.text)] {
				it.name = p.name("название столбца")
			}
		}
		s.items = append(s.items, it)
		if !p.accept(",") {
			break
		}
	}
	if p.accept("FROM") {
		s.from = append(s.from, p.source())
		for more := true; more; {
			var src sqlSource
			switch {
			case p.accept(","), p.accept("CROSS", "JOIN"):
				src = p.source()
			case p.accept("JOIN"), p.accept("INNER", "JOIN"):
				src = p.source()
				p.expect("ON")
				src.on = p.expr()
			case p.accept("LEFT", "JOIN"), p.accept("LEFT", "OUTER", "JOIN"):
				src = p.source()
				src.left = true
				p.expect("ON")
				src.on = p.expr()
			default:
				more = false
				continue
			}
			s.from = append(s.from, src)
		}
	}
	if p.accept("WHERE") {
		s.where = p.expr()
	}
	if p.accept("GROUP", "BY") {
		s.group = p.list()
	}
	if p.accept("HAVING") {
		s.having = p.expr()
	}
	if p.accept("ORDER", "BY") {
		for {
			o := sqlOrder{x: p.expr()}
			if p.accept("DESC") {
				o.desc = true
			} else {
				p.accept("ASC")
			}
			s.order = append(s.order, o)
			if !p.accept(",") {
				break
			}
		}
	}
	if p.accept("LIMIT") {
		s.limit = p.expr()
		if p.accept(",") { // LIMIT сколько пропустить, сколько взять
			s.offset, s.limit = s.limit, p.expr()
		}
	}
	if p.accept("OFFSET") {
		s.offset = p.expr()
	}
	return s
}

func (p *sqlParser) source() sqlSource {
	s := sqlSource{table: p.name("имя таблицы")}
	s.alias = s.table
	if p.accept("AS") {
		s.alias = p.name("короткое имя таблицы")
	} else if t := p.peek(); t.kind == 'q' || t.kind == 'i' && !sqlReserved[strings.ToUpper(t.text)] {
		s.alias = p.name("короткое имя таблицы")
	}
	return s
}

const sqlMaxWork = 20_000_000 // сколько пар строк можно перебрать при соединении

// join собирает строки всех таблиц запроса.
func (v *sqlEnv) join(from []sqlSource) [][]any {
	var rows [][]any
	work := 0
	for n, src := range from {
		t := v.e.mustTable(src.table)
		right := v.e.load(t)
		width := len(v.cols)
		v.cols = append(v.cols, sqlBound{src.alias, "id"})
		for _, c := range t.Columns {
			v.cols = append(v.cols, sqlBound{src.alias, c.Name})
		}
		if n == 0 {
			rows = right
			continue
		}
		// Условие «столбец = столбец» проверяется по словарю, а не перебором.
		index, li, ri := map[string][]int(nil), 0, 0
		if b, ok := src.on.(*sqlBin); ok && b.op == "=" {
			lc, ok1 := b.l.(*sqlCol)
			rc, ok2 := b.r.(*sqlCol)
			if ok1 && ok2 {
				li, ri = v.find(lc), v.find(rc)
				if li > ri {
					li, ri = ri, li
				}
				if li < width && ri >= width {
					index = map[string][]int{}
					for i, r := range right {
						if x := r[ri-width]; x != nil {
							k := sqlKey([]any{sqlJoinValue(x)})
							index[k] = append(index[k], i)
						}
					}
				}
			}
		}
		var out [][]any
		buf := make([]any, len(v.cols))
		for _, l := range rows {
			copy(buf, l)
			matched := false
			emit := func(r []any) {
				copy(buf[width:], r)
				if index == nil && src.on != nil {
					v.row = buf
					if !sqlTrue(v.eval(src.on)) {
						return
					}
				}
				matched = true
				out = append(out, slices.Clone(buf))
			}
			if index != nil {
				if l[li] != nil {
					for _, i := range index[sqlKey([]any{sqlJoinValue(l[li])})] {
						emit(right[i])
					}
				}
				work += 1
			} else {
				for _, r := range right {
					emit(r)
				}
				work += len(right)
			}
			if !matched && src.left {
				clear(buf[width:])
				out = append(out, slices.Clone(buf))
			}
			if work > sqlMaxWork || len(out) > sqlMaxWork/10 {
				panic(sqlErr("запрос слишком тяжёлый: соедините таблицы по столбцу или добавьте условие"))
			}
		}
		rows = out
	}
	return rows
}

// sqlJoinValue: число, записанное текстом, соединяется с числом.
func sqlJoinValue(v any) any {
	if n, ok := sqlNum(v); ok {
		return n
	}
	return v
}

// query выполняет SELECT. Блокировка уже взята.
func (e *sqlEngine) query(s *sqlSelect) ([]string, [][]any) {
	v := &sqlEnv{e: e}
	rows := [][]any{{}}
	if len(s.from) > 0 {
		rows = v.join(s.from)
	}
	if s.where != nil {
		keep := rows[:0:0]
		for _, r := range rows {
			v.row = r
			if sqlTrue(v.eval(s.where)) {
				keep = append(keep, r)
			}
		}
		rows = keep
	}

	// Что показывать: «*» раскрывается в столбцы.
	var cols []string
	var out []sqlExpr
	for _, it := range s.items {
		if !it.star {
			cols, out = append(cols, it.name), append(out, it.x)
			continue
		}
		n := len(cols)
		for i, b := range v.cols {
			if it.table == "" || strings.EqualFold(b.table, it.table) {
				cols, out = append(cols, b.name), append(out, &sqlCol{table: b.table, name: b.name, idx: i + 1})
			}
		}
		if len(cols) == n {
			panic(sqlErr("для * нужна таблица после FROM"))
		}
	}
	// ORDER BY понимает номер столбца и его новое имя.
	order := make([]sqlExpr, len(s.order))
	for i, o := range s.order {
		order[i] = o.x
		if lit, ok := o.x.(sqlLit); ok {
			n, isInt := lit.v.(int64)
			if !isInt || n < 1 || int(n) > len(out) {
				panic(sqlErr("ORDER BY: столбца с таким номером нет"))
			}
			order[i] = out[n-1]
		} else if c, ok := o.x.(*sqlCol); ok && c.table == "" {
			for _, it := range s.items {
				if !it.star && strings.EqualFold(it.name, c.name) {
					order[i] = it.x
					break
				}
			}
		}
	}

	agg := len(s.group) > 0 || s.having != nil
	for _, x := range append(slices.Clone(out), order...) {
		sqlWalk(x, func(y sqlExpr) {
			if c, ok := y.(*sqlCall); ok && sqlAggregates[c.name] {
				agg = true
			}
		})
	}
	type result struct{ vals, keys []any }
	var res []result
	seen := map[string]bool{}
	names := map[string]sqlExpr{}
	for _, it := range s.items {
		if k := strings.ToLower(it.name); !it.star && names[k] == nil {
			names[k] = it.x
		}
	}
	emit := func() {
		v.alias = names
		pass := s.having == nil || sqlTrue(v.eval(s.having))
		v.alias = nil
		if !pass {
			return
		}
		r := result{vals: make([]any, len(out)), keys: make([]any, len(order))}
		for i, x := range out {
			r.vals[i] = v.eval(x)
		}
		if s.distinct {
			k := sqlKey(r.vals)
			if seen[k] {
				return
			}
			seen[k] = true
		}
		v.alias = names
		for i, x := range order {
			r.keys[i] = v.eval(x)
		}
		v.alias = nil
		res = append(res, r)
	}
	if !agg {
		for _, r := range rows {
			v.row = r
			emit()
		}
	} else {
		groups := map[string][][]any{}
		var keys []string
		for _, r := range rows {
			v.row = r
			k := make([]any, len(s.group))
			for i, x := range s.group {
				k[i] = v.eval(x)
			}
			id := sqlKey(k)
			if _, ok := groups[id]; !ok {
				keys = append(keys, id)
			}
			groups[id] = append(groups[id], r)
		}
		if len(s.group) == 0 && len(keys) == 0 {
			keys = []string{""} // COUNT(*) пустой таблицы — это 0, а не пустой ответ
		}
		for _, id := range keys {
			v.group, v.grouped, v.row = groups[id], true, nil
			if len(v.group) > 0 {
				v.row = v.group[0]
			}
			emit()
		}
		v.group, v.grouped = nil, false
	}

	if len(order) > 0 {
		slices.SortStableFunc(res, func(x, y result) int {
			for i := range order {
				c, ok := sqlCompare(x.keys[i], y.keys[i])
				if !ok { // пустые значения идут первыми
					switch {
					case x.keys[i] == nil && y.keys[i] == nil:
						c = 0
					case x.keys[i] == nil:
						c = -1
					default:
						c = 1
					}
				}
				if s.order[i].desc {
					c = -c
				}
				if c != 0 {
					return c
				}
			}
			return 0
		})
	}
	v.row = nil
	bound := func(x sqlExpr, def int) int {
		if x == nil {
			return def
		}
		n, ok := v.number(v.eval(x)).(int64)
		if !ok || n < 0 {
			panic(sqlErr("LIMIT и OFFSET — целые числа не меньше нуля"))
		}
		return int(min(n, int64(len(res))))
	}
	from := bound(s.offset, 0)
	to := min(from+bound(s.limit, len(res)), len(res))
	final := make([][]any, 0, to-from)
	for _, r := range res[from:to] {
		final = append(final, r.vals)
	}
	return cols, final
}

// ---------------------------------------------------------------------------
// Остальные запросы
// ---------------------------------------------------------------------------

func (p *sqlParser) statement() sqlStmt {
	e := p.e
	switch {
	case p.accept("SELECT"):
		s := p.selectStmt()
		return sqlStmt{run: func() *sqlResult {
			cols, rows := e.query(s)
			return &sqlResult{Cols: cols, Rows: rows}
		}}
	case p.accept("SHOW", "TABLES"):
		return sqlStmt{run: func() *sqlResult {
			r := &sqlResult{Cols: []string{"таблица", "строк"}}
			for _, res := range e.db.Find(sqlSchemaColl, dbQuery{}) {
				var t sqlTable
				if json.Unmarshal(res.Doc, &t) == nil {
					r.Rows = append(r.Rows, []any{t.Name, int64(e.db.Count(t.coll()))})
				}
			}
			return r
		}}
	case p.accept("DESCRIBE"), p.accept("DESC"):
		name := p.name("имя таблицы")
		return sqlStmt{run: func() *sqlResult {
			r := &sqlResult{Cols: []string{"столбец", "тип", "обязательный", "без повторов"}}
			r.Rows = append(r.Rows, []any{"id", "INTEGER", true, true})
			for _, c := range e.mustTable(name).Columns {
				r.Rows = append(r.Rows, []any{c.Name, c.Type, c.NotNull, c.Unique})
			}
			return r
		}}
	case p.accept("CREATE", "TABLE"):
		return p.createTable()
	case p.accept("DROP", "TABLE"):
		maybe := p.accept("IF", "EXISTS")
		name := p.name("имя таблицы")
		return sqlStmt{write: true, run: func() *sqlResult {
			t := e.table(name)
			if t == nil {
				if maybe {
					return &sqlResult{Note: "Таблицы и не было."}
				}
				panic(sqlErrorf("таблицы «%s» нет", name))
			}
			rows := e.load(t) // до записи: внутри неё база занята
			e.commit(func(tx *dbTx) {
				for _, row := range rows {
					tx.Delete(t.coll(), sqlRowKey(row[0].(int64)))
				}
				tx.Delete(sqlSchemaColl, t.key())
			})
			return &sqlResult{Note: "Таблица удалена."}
		}}
	case p.accept("ALTER", "TABLE"):
		return p.alterTable()
	case p.accept("INSERT", "INTO"):
		return p.insert()
	case p.accept("UPDATE"):
		return p.update()
	case p.accept("DELETE", "FROM"):
		name := p.name("имя таблицы")
		var where sqlExpr
		if p.accept("WHERE") {
			where = p.expr()
		}
		return sqlStmt{write: true, run: func() *sqlResult {
			t := e.mustTable(name)
			v := tableEnv(e, t)
			var ids []int64
			for _, row := range e.load(t) {
				v.row = row
				if where == nil || sqlTrue(v.eval(where)) {
					ids = append(ids, row[0].(int64))
				}
			}
			e.commit(func(tx *dbTx) {
				for _, id := range ids {
					tx.Delete(t.coll(), sqlRowKey(id))
				}
			})
			return &sqlResult{Affected: len(ids), Note: fmt.Sprintf("Удалено строк: %d.", len(ids))}
		}}
	}
	panic(p.errorf("запрос должен начинаться с SELECT, INSERT, UPDATE, DELETE, CREATE TABLE, ALTER TABLE, DROP TABLE или SHOW TABLES"))
}

func tableEnv(e *sqlEngine, t *sqlTable) *sqlEnv {
	v := &sqlEnv{e: e, cols: []sqlBound{{t.Name, "id"}}}
	for _, c := range t.Columns {
		v.cols = append(v.cols, sqlBound{t.Name, c.Name})
	}
	return v
}

// columnDef: имя, тип, NOT NULL, UNIQUE, DEFAULT.
func (p *sqlParser) columnDef() (c sqlColumn, primary bool) {
	c.Name = p.name("имя столбца")
	t := ""
	if x := p.peek(); x.kind == 'i' && !p.is("NOT") && !p.is("UNIQUE") && !p.is("DEFAULT") && !p.is("PRIMARY") {
		t = strings.ToUpper(p.next().text)
		p.accept("PRECISION") // DOUBLE PRECISION
	}
	switch {
	case strings.Contains(t, "INT") || strings.Contains(t, "SERIAL"):
		c.Type = "INTEGER"
	case t == "REAL" || t == "FLOAT" || t == "DOUBLE" || t == "DECIMAL" || t == "NUMERIC" || t == "MONEY" || t == "NUMBER":
		c.Type = "REAL"
	case strings.HasPrefix(t, "BOOL"):
		c.Type = "BOOLEAN"
	case t == "DATE":
		c.Type = "DATE"
	case t == "DATETIME" || t == "TIMESTAMP":
		c.Type = "DATETIME"
	case t == "" || strings.Contains(t, "TEXT") || strings.Contains(t, "CHAR") || t == "STRING" || t == "CLOB" || t == "JSON" || t == "UUID" || t == "TIME":
		c.Type = "TEXT"
	default:
		panic(sqlErrorf("тип %s не поддерживается", t))
	}
	if p.accept("(") { // VARCHAR(100), DECIMAL(10, 2)
		p.list()
		p.expect(")")
	}
	for {
		switch {
		case p.accept("NOT", "NULL"):
			c.NotNull = true
		case p.accept("NULL"):
		case p.accept("UNIQUE"):
			c.Unique = true
		case p.accept("PRIMARY", "KEY"):
			primary = true
		case p.accept("AUTOINCREMENT"), p.accept("AUTO_INCREMENT"):
		case p.accept("DEFAULT"):
			x := p.primary()
			if f, ok := x.(*sqlCall); ok && f.name == "now" {
				c.DefaultNow = true
				break
			}
			env := &sqlEnv{e: p.e}
			c.Default = c.coerce(env.eval(x))
		default:
			return c, primary
		}
	}
}

func (p *sqlParser) createTable() sqlStmt {
	maybe := p.accept("IF", "NOT", "EXISTS")
	t := &sqlTable{Name: p.name("имя таблицы"), Next: 1}
	p.expect("(")
	for {
		unique := p.accept("UNIQUE", "(")
		if unique || p.accept("PRIMARY", "KEY", "(") {
			name := p.name("имя столбца")
			p.expect(")")
			if i := t.mustColumn(name); i > 0 {
				t.Columns[i-1].Unique = true
				t.Columns[i-1].NotNull = t.Columns[i-1].NotNull || !unique
			}
		} else {
			c, primary := p.columnDef()
			switch {
			case strings.EqualFold(c.Name, "id"): // он есть всегда
			case t.column(c.Name) >= 0:
				panic(sqlErrorf("столбец «%s» указан дважды", c.Name))
			default:
				c.Unique, c.NotNull = c.Unique || primary, c.NotNull || primary
				t.Columns = append(t.Columns, c)
			}
		}
		if !p.accept(",") {
			break
		}
	}
	p.expect(")")
	if len(t.Columns) > 200 {
		panic(sqlErr("слишком много столбцов: можно до 200"))
	}
	return sqlStmt{write: true, run: func() *sqlResult {
		if p.e.table(t.Name) != nil {
			if maybe {
				return &sqlResult{Note: "Такая таблица уже есть."}
			}
			panic(sqlErrorf("таблица «%s» уже есть", t.Name))
		}
		p.e.commit(func(tx *dbTx) { tx.Put(sqlSchemaColl, t.key(), t) })
		return &sqlResult{Note: "Таблица создана."}
	}}
}

func (p *sqlParser) alterTable() sqlStmt {
	e, name := p.e, p.name("имя таблицы")
	// change получает таблицу и строки в старом виде, возвращает в новом.
	change := func(note string, fn func(t *sqlTable, rows [][]any) (*sqlTable, [][]any)) sqlStmt {
		return sqlStmt{write: true, run: func() *sqlResult {
			old := e.mustTable(name)
			cp := *old
			cp.Columns = slices.Clone(old.Columns)
			t, rows := fn(&cp, e.load(old))
			e.commit(func(tx *dbTx) {
				if t.key() != old.key() {
					for _, row := range rows {
						tx.Delete(old.coll(), sqlRowKey(row[0].(int64)))
					}
					tx.Delete(sqlSchemaColl, old.key())
				}
				for _, row := range rows {
					tx.Put(t.coll(), sqlRowKey(row[0].(int64)), t.doc(row))
				}
				tx.Put(sqlSchemaColl, t.key(), t)
			})
			return &sqlResult{Note: note}
		}}
	}
	switch {
	case p.accept("DROP"):
		p.accept("COLUMN")
		col := p.name("имя столбца")
		return change("Столбец удалён.", func(t *sqlTable, rows [][]any) (*sqlTable, [][]any) {
			i := t.mustColumn(col)
			if i == 0 {
				panic(sqlErr("столбец id удалить нельзя"))
			}
			t.Columns = slices.Delete(t.Columns, i-1, i)
			for k := range rows {
				rows[k] = slices.Delete(rows[k], i, i+1)
			}
			return t, rows
		})
	case p.accept("RENAME", "TO"):
		to := p.name("новое имя таблицы")
		return change("Таблица переименована.", func(t *sqlTable, rows [][]any) (*sqlTable, [][]any) {
			if !strings.EqualFold(to, t.Name) && e.table(to) != nil {
				panic(sqlErrorf("таблица «%s» уже есть", to))
			}
			t.Name = to
			return t, rows
		})
	case p.accept("RENAME"):
		p.accept("COLUMN")
		from := p.name("имя столбца")
		p.expect("TO")
		to := p.name("новое имя столбца")
		return change("Столбец переименован.", func(t *sqlTable, rows [][]any) (*sqlTable, [][]any) {
			i := t.mustColumn(from)
			if i == 0 || (!strings.EqualFold(from, to) && t.column(to) >= 0) {
				panic(sqlErrorf("столбец нельзя назвать «%s»", to))
			}
			t.Columns[i-1].Name = to
			return t, rows
		})
	}
	p.expect("ADD")
	p.accept("COLUMN")
	c, primary := p.columnDef()
	if primary {
		panic(sqlErr("ключ таблицы — столбец id, другой добавить нельзя"))
	}
	return change("Столбец добавлен.", func(t *sqlTable, rows [][]any) (*sqlTable, [][]any) {
		if t.column(c.Name) >= 0 {
			panic(sqlErrorf("столбец «%s» уже есть", c.Name))
		}
		t.Columns = append(t.Columns, c)
		for k := range rows {
			rows[k] = append(rows[k], c.initial())
			t.check(rows[k])
		}
		t.unique(rows)
		return t, rows
	})
}

func (p *sqlParser) insert() sqlStmt {
	e, name := p.e, p.name("имя таблицы")
	var names []string
	if p.accept("(") {
		for {
			names = append(names, p.name("имя столбца"))
			if !p.accept(",") {
				break
			}
		}
		p.expect(")")
	}
	var values [][]sqlExpr
	var sub *sqlSelect
	if p.accept("SELECT") {
		sub = p.selectStmt()
	} else {
		p.expect("VALUES")
		for {
			p.expect("(")
			values = append(values, p.list())
			p.expect(")")
			if !p.accept(",") {
				break
			}
		}
	}
	return sqlStmt{write: true, run: func() *sqlResult {
		t := e.mustTable(name)
		var at []int
		for _, n := range names {
			i := t.mustColumn(n)
			if slices.Contains(at, i) {
				panic(sqlErrorf("столбец «%s» указан дважды", n))
			}
			at = append(at, i)
		}
		if names == nil {
			for i := range t.Columns {
				at = append(at, i+1)
			}
		}
		var given [][]any
		if sub != nil {
			_, given = e.query(sub)
		} else {
			v := &sqlEnv{e: e}
			for _, list := range values {
				row := make([]any, len(list))
				for i, x := range list {
					row[i] = v.eval(x)
				}
				given = append(given, row)
			}
		}
		rows := e.load(t)
		ids := map[int64]bool{}
		for _, r := range rows {
			ids[r[0].(int64)] = true
		}
		old := len(rows)
		for _, g := range given {
			row := make([]any, len(t.Columns)+1)
			for i, c := range t.Columns {
				row[i+1] = c.initial()
			}
			to := at
			if names == nil && len(g) == len(at)+1 { // первым значением дали и id
				to = append([]int{0}, at...)
			}
			if len(g) != len(to) {
				panic(sqlErrorf("столбцов %d, а значений %d", len(to), len(g)))
			}
			for k, i := range to {
				if i > 0 {
					row[i] = t.Columns[i-1].coerce(g[k])
				} else if g[k] != nil {
					row[0] = sqlColumn{Name: "id", Type: "INTEGER"}.coerce(g[k])
				}
			}
			id, ok := row[0].(int64)
			if !ok {
				id = max(t.Next, 1)
			}
			if id < 1 || id >= 1e12 || ids[id] {
				panic(sqlErrorf("номер id %d уже занят или не подходит", id))
			}
			row[0], ids[id] = id, true
			t.Next = max(t.Next, id+1)
			t.check(row)
			rows = append(rows, row)
		}
		t.unique(rows)
		added := rows[old:]
		e.commit(func(tx *dbTx) {
			for _, row := range added {
				tx.Put(t.coll(), sqlRowKey(row[0].(int64)), t.doc(row))
			}
			tx.Put(sqlSchemaColl, t.key(), t)
		})
		res := &sqlResult{Affected: len(added), Note: fmt.Sprintf("Добавлено строк: %d.", len(added))}
		if len(added) > 0 {
			res.LastID = added[len(added)-1][0].(int64)
		}
		return res
	}}
}

func (p *sqlParser) update() sqlStmt {
	e, name := p.e, p.name("имя таблицы")
	p.expect("SET")
	var names []string
	var vals []sqlExpr
	for {
		names = append(names, p.name("имя столбца"))
		p.expect("=")
		vals = append(vals, p.expr())
		if !p.accept(",") {
			break
		}
	}
	var where sqlExpr
	if p.accept("WHERE") {
		where = p.expr()
	}
	return sqlStmt{write: true, run: func() *sqlResult {
		t := e.mustTable(name)
		at := make([]int, len(names))
		for i, n := range names {
			if at[i] = t.mustColumn(n); at[i] == 0 {
				panic(sqlErr("столбец id менять нельзя"))
			}
		}
		v := tableEnv(e, t)
		rows := e.load(t)
		var changed [][]any
		for k, row := range rows {
			v.row = row
			if where != nil && !sqlTrue(v.eval(where)) {
				continue
			}
			upd := slices.Clone(row)
			for i, x := range vals {
				upd[at[i]] = t.Columns[at[i]-1].coerce(v.eval(x))
			}
			t.check(upd)
			rows[k] = upd
			changed = append(changed, upd)
		}
		t.unique(rows)
		e.commit(func(tx *dbTx) {
			for _, row := range changed {
				tx.Put(t.coll(), sqlRowKey(row[0].(int64)), t.doc(row))
			}
		})
		return &sqlResult{Affected: len(changed), Note: fmt.Sprintf("Изменено строк: %d.", len(changed))}
	}}
}

// ============================================================================
// ПОЧТА: разбор письма
//
// Части письма — это куски исходных байтов без копирования: IMAP отдаёт их
// ровно такими, какими они пришли.
// ============================================================================

type mimePart struct {
	Raw     []byte // заголовок и тело
	HeadLen int
	Head    []mailHeader // значения развёрнуты в одну строку, но не расшифрованы
	Type    string       // text/plain
	Params  map[string]string
	Parts   []*mimePart // у multipart — части, у message/rfc822 — вложенное письмо
}

func (p *mimePart) head() []byte { return p.Raw[:p.HeadLen] }
func (p *mimePart) body() []byte { return p.Raw[p.HeadLen:] }

func (p *mimePart) multipart() bool {
	return strings.HasPrefix(p.Type, "multipart/") && len(p.Parts) > 0
}

func (p *mimePart) get(name string) string {
	for _, h := range p.Head {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// splitHeaders делит заголовок на поля вместе с их переносами строк и
// возвращает место, где начинается тело.
func splitHeaders(raw []byte) ([]string, int) {
	var out []string
	for i := 0; i < len(raw); {
		end := len(raw)
		if n := bytes.IndexByte(raw[i:], '\n'); n >= 0 {
			end = i + n + 1
		}
		line := string(raw[i:end])
		i = end
		if line == "\r\n" || line == "\n" {
			return out, i
		}
		if (line[0] == ' ' || line[0] == '\t') && len(out) > 0 {
			out[len(out)-1] += line
		} else {
			out = append(out, line)
		}
	}
	return out, len(raw)
}

var unfold = strings.NewReplacer("\r", "", "\n", "", "\t", " ")

func parseMIME(raw []byte) *mimePart { return parseMIMEPart(raw, 0) }

func parseMIMEPart(raw []byte, depth int) *mimePart {
	p := &mimePart{Raw: raw, Type: "text/plain", Params: map[string]string{}}
	fields, n := splitHeaders(raw)
	p.HeadLen = n
	for _, f := range fields {
		if k, v, ok := strings.Cut(f, ":"); ok {
			p.Head = append(p.Head, mailHeader{Name: strings.TrimSpace(k), Value: strings.TrimSpace(unfold.Replace(v))})
		}
	}
	if ct := p.get("Content-Type"); ct != "" {
		p.Type, p.Params = mediaType(ct)
	}
	if depth > 15 {
		return p
	}
	switch {
	case strings.HasPrefix(p.Type, "multipart/") && p.Params["boundary"] != "":
		for _, b := range splitMultipart(p.body(), p.Params["boundary"]) {
			if len(p.Parts) == 200 {
				break
			}
			p.Parts = append(p.Parts, parseMIMEPart(b, depth+1))
		}
	case p.Type == "message/rfc822":
		p.Parts = []*mimePart{parseMIMEPart(p.body(), depth+1)}
	}
	return p
}

// mediaType терпит ошибки, с которыми mime.ParseMediaType отказывается
// работать: такие письма приходят.
func mediaType(s string) (string, map[string]string) {
	if t, params, err := mime.ParseMediaType(s); err == nil && strings.Contains(t, "/") {
		return t, params
	}
	params := map[string]string{}
	first, rest, _ := strings.Cut(s, ";")
	for f := range strings.SplitSeq(rest, ";") {
		if k, v, ok := strings.Cut(f, "="); ok {
			params[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	t := strings.ToLower(strings.TrimSpace(first))
	if strings.Count(t, "/") != 1 || strings.ContainsAny(t, " \"()<>@,\\") {
		t = "text/plain"
	}
	return t, params
}

func splitMultipart(body []byte, boundary string) [][]byte {
	delim := []byte("--" + boundary)
	var out [][]byte
	start := -1
	for i := 0; i < len(body); {
		end := len(body)
		if n := bytes.IndexByte(body[i:], '\n'); n >= 0 {
			end = i + n + 1
		}
		if line := body[i:end]; bytes.HasPrefix(line, delim) {
			rest := string(bytes.TrimRight(line[len(delim):], " \t\r\n"))
			if rest == "" || rest == "--" {
				if start >= 0 {
					stop := max(i, start) // перевод строки перед границей — часть границы
					if stop > start && body[stop-1] == '\n' {
						stop--
					}
					if stop > start && body[stop-1] == '\r' {
						stop--
					}
					out = append(out, body[start:stop])
				}
				if rest == "--" {
					return out
				}
				start = end
			}
		}
		i = end
	}
	if start >= 0 && start < len(body) {
		out = append(out, body[start:]) // письмо оборвалось без закрывающей границы
	}
	return out
}

// decoded — тело части без base64 и quoted-printable.
func (p *mimePart) decoded() []byte {
	body := p.body()
	switch strings.ToLower(p.get("Content-Transfer-Encoding")) {
	case "base64":
		clean := make([]byte, 0, len(body))
		for _, c := range body {
			if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' {
				clean = append(clean, c)
			}
		}
		out := make([]byte, base64.RawStdEncoding.DecodedLen(len(clean)))
		n, _ := base64.RawStdEncoding.Decode(out, clean)
		return out[:n]
	case "quoted-printable":
		out, _ := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		return out
	}
	return body
}

func (p *mimePart) text() string { return toUTF8(p.decoded(), p.Params["charset"]) }

func (p *mimePart) filename() string {
	disp := p.get("Content-Disposition")
	_, params, err := mime.ParseMediaType(disp)
	if err != nil {
		_, rest, _ := strings.Cut(disp, ";")
		_, params = mediaType("x/x;" + rest)
	}
	name := params["filename"]
	if name == "" {
		name = p.Params["name"]
	}
	name = oneLine(decodeHeader(name), 150)
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	return name
}

func (p *mimePart) attachment() bool {
	return strings.HasPrefix(strings.ToLower(p.get("Content-Disposition")), "attachment")
}

// leaves — части, у которых нет вложенных, по порядку.
func (p *mimePart) leaves() []*mimePart {
	if !p.multipart() {
		return []*mimePart{p}
	}
	var out []*mimePart
	for _, c := range p.Parts {
		out = append(out, c.leaves()...)
	}
	return out
}

// mailFile — вложение. N — его номер среди leaves.
type mailFile struct {
	N    int
	Name string
	Type string
	Size int
	CID  string
}

// mailView — письмо для показа.
type mailView struct {
	Text  string
	HTML  string // ещё не очищен
	Files []mailFile
}

func (p *mimePart) view() mailView {
	var v mailView
	rich := false
	n := -1
	var walk func(p *mimePart, alt bool)
	walk = func(p *mimePart, alt bool) {
		if p.multipart() {
			for _, c := range p.Parts {
				walk(c, alt || p.Type == "multipart/alternative")
			}
			return
		}
		n++
		plain, web := p.Type == "text/plain", p.Type == "text/html"
		if (plain || web) && !p.attachment() && p.filename() == "" {
			t := p.text()
			if web {
				rich = true
				v.HTML += t
				return
			}
			v.Text += t + "\n"
			if !alt { // обычный текст рядом с HTML, например подпись рассылки
				v.HTML += "<pre>" + html.EscapeString(t) + "</pre>"
			}
			return
		}
		f := mailFile{N: n, Name: p.filename(), Type: p.Type, Size: len(p.decoded()), CID: strings.Trim(p.get("Content-Id"), "<> ")}
		if f.Name == "" {
			switch ext, _ := mime.ExtensionsByType(p.Type); {
			case p.Type == "message/rfc822":
				f.Name = "Письмо.eml"
			case len(ext) > 0:
				f.Name = "Файл" + ext[0]
			default:
				f.Name = "Файл"
			}
		}
		v.Files = append(v.Files, f)
	}
	walk(p, false)
	if !rich {
		v.HTML = ""
	}
	v.Text = strings.TrimSpace(strings.ReplaceAll(v.Text, "\r\n", "\n"))
	return v
}

// ---------------------------------------------------------------------------
// Кодировки
// ---------------------------------------------------------------------------

var (
	cp1251 = []rune("ЂЃ‚ѓ„…†‡€‰Љ‹ЊЌЋЏђ‘’“”•–—\uFFFD™љ›њќћџ\u00A0ЎўЈ¤Ґ¦§Ё©Є«¬\u00AD®Ї°±Ііґµ¶·ё№є»јЅѕї" +
		"АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюя")
	koi8r = []rune("─│┌┐└┘├┤┬┴┼▀▄█▌▐░▒▓⌠■∙√≈≤≥\u00A0⌡°²·÷═║╒ё╓╔╕╖╗╘╙╚╛╜╝╞╟╠╡Ё╢╣╤╥╦╧╨╩╪╫╬©" +
		"юабцдефгхийклмнопярстужвьызшэщчъЮАБЦДЕФГХИЙКЛМНОПЯРСТУЖВЬЫЗШЭЩЧЪ")
	cp1252 = []rune("€\uFFFD‚ƒ„…†‡ˆ‰Š‹Œ\uFFFDŽ\uFFFD\uFFFD‘’“”•–—˜™š›œ\uFFFDžŸ")
)

// toUTF8 переводит текст письма в UTF-8. Если кодировка не указана или
// указана неверно, русский текст считается windows-1251.
func toUTF8(b []byte, charset string) string {
	table := []rune(nil)
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "windows-1251", "cp1251", "cp-1251", "win-1251", "x-cp1251":
		table = cp1251
	case "koi8-r", "koi8-u", "koi8", "cskoi8r":
		table = koi8r
	case "iso-8859-1", "latin1", "windows-1252", "cp1252", "iso-8859-15":
		table = cp1252
	case "", "utf-8", "utf8", "us-ascii", "ascii", "unicode-1-1-utf-8":
		if utf8.Valid(b) {
			return string(b)
		}
		table = cp1251
	default:
		return strings.ToValidUTF8(string(b), "\uFFFD")
	}
	var out strings.Builder
	out.Grow(len(b) * 2)
	for _, c := range b {
		switch i := int(c) - 0x80; {
		case i < 0:
			out.WriteByte(c)
		case i < len(table):
			out.WriteRune(table[i])
		default:
			out.WriteRune(rune(c)) // вторая половина latin-1 совпадает с Юникодом
		}
	}
	return out.String()
}

var headerDecoder = mime.WordDecoder{CharsetReader: func(charset string, in io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(in)
	return strings.NewReader(toUTF8(b, charset)), err
}}

// decodeHeader: =?utf-8?B?…?= → обычный текст.
func decodeHeader(s string) string {
	if !utf8.ValidString(s) {
		s = toUTF8([]byte(s), "")
	}
	if d, err := headerDecoder.DecodeHeader(s); err == nil {
		return d
	}
	return s
}

// ---------------------------------------------------------------------------
// Адреса
// ---------------------------------------------------------------------------

// mailAddrs разбирает список адресов на пары: имя (как записано) и адрес.
func mailAddrs(s string) [][2]string {
	var out [][2]string
	var cur strings.Builder
	quote, angle, comment := false, false, 0
	flush := func() {
		t := strings.TrimSpace(cur.String())
		cur.Reset()
		if t == "" {
			return
		}
		name, addr := "", t
		if i := strings.LastIndexByte(t, '<'); i >= 0 {
			name, addr = strings.TrimSpace(t[:i]), strings.TrimSuffix(t[i+1:], ">")
		}
		if len(name) >= 2 && name[0] == '"' && name[len(name)-1] == '"' {
			name = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(name[1 : len(name)-1])
		}
		out = append(out, [2]string{name, strings.TrimSpace(addr)})
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case comment > 0:
			if c == '(' {
				comment++
			} else if c == ')' {
				comment--
			}
			continue
		case quote:
			if c == '\\' && i+1 < len(s) {
				cur.WriteByte(c)
				i++
				c = s[i]
			} else if c == '"' {
				quote = false
			}
		case c == '"':
			quote = true
		case c == '(':
			comment++
			continue
		case c == '<':
			angle = true
		case c == '>':
			angle = false
		case (c == ',' || c == ';') && !angle:
			flush()
			continue
		case c == ':' && !angle: // «Друзья: a@b, c@d;» — название группы не нужно
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return out
}

// showAddrs — адреса для показа человеку.
func showAddrs(s string) string {
	var out []string
	for _, a := range mailAddrs(s) {
		name := oneLine(decodeHeader(a[0]), 100)
		switch {
		case name == "" || name == a[1]:
			out = append(out, oneLine(decodeHeader(a[1]), 200))
		default:
			out = append(out, name+" <"+oneLine(a[1], 200)+">")
		}
	}
	return strings.Join(out, ", ")
}

// domainOf — часть адреса после @, в нижнем регистре.
func domainOf(addr string) string {
	return strings.ToLower(strings.TrimSuffix(addr[strings.LastIndexByte(addr, '@')+1:], "."))
}

// ============================================================================
// ПОЧТА: ящики и письма
//
// Письмо целиком лежит в файле mailstore/box_<ящик>/<номер>.eml, а то, что
// нужно для списков (от кого, тема, отметки), — в базе и в памяти. Записи в
// памяти не меняются: вместо старой ставится новая, поэтому читать их можно
// без блокировки.
// ============================================================================

const (
	mailQuota   int64 = 5 << 30  // место на один ящик
	mailMaxSize       = 35 << 20 // одно письмо
	mailPerHour       = 500      // сколько адресатов в час у одного ящика
)

type mailBox struct {
	Local   string    `json:"local"` // до @; домен — из настроек сайта
	Name    string    `json:"name"`
	Hash    string    `json:"hash"`
	Aliases []string  `json:"aliases"` // другие имена ящика; "*" — все остальные письма домена
	Forward string    `json:"forward"`
	Sign    string    `json:"sign"`
	Created time.Time `json:"created"`
}

// mailItem — письмо в ящике.
type mailItem struct {
	ID       string    `json:"id"`
	Box      string    `json:"box"`
	Folder   string    `json:"folder"`
	UID      uint32    `json:"uid"`
	From     string    `json:"from"`
	To       string    `json:"to"`
	Subject  string    `json:"subject"`
	Snippet  string    `json:"snippet"`
	MsgID    string    `json:"msgid"`
	Note     string    `json:"note,omitempty"` // почему письму не доверяем
	Date     time.Time `json:"date"`
	Received time.Time `json:"received"`
	Moved    time.Time `json:"moved"`
	Size     int64     `json:"size"`
	Files    int       `json:"files"`
	Seen     bool      `json:"seen"`
	Answered bool      `json:"answered"`
	Flagged  bool      `json:"flagged"`
	Deleted  bool      `json:"deleted"`
	Draft    bool      `json:"draft"`
}

type mailDir struct {
	Box   string `json:"box"`
	Name  string `json:"name"`
	Valid uint32 `json:"valid"`
	Next  uint32 `json:"next"`

	items []*mailItem // по возрастанию UID
}

func (d *mailDir) key() string { return d.Box + "/" + d.Name }

var mailFolders = [][2]string{{"INBOX", "Входящие"}, {"Sent", "Отправленные"}, {"Drafts", "Черновики"},
	{"Junk", "Спам"}, {"Trash", "Корзина"}}

func folderTitle(name string) string {
	for _, f := range mailFolders {
		if f[0] == name {
			return f[1]
		}
	}
	return name
}

func systemFolder(name string) bool { return folderTitle(name) != name }

type mailStore struct {
	app   *siteApp
	guard failGuard

	mu    sync.RWMutex
	boxes map[string]*mailBox // имя до @ -> ящик
	dirs  map[string]*mailDir // ящик/папка
	byID  map[string]*mailItem
	subs  map[chan struct{}]string // кто ждёт новых писем (IMAP IDLE)
	sent  map[string]hourCount
}

type hourCount struct {
	hour int64
	n    int
}

func newMailStore(a *siteApp) *mailStore {
	return &mailStore{app: a, boxes: map[string]*mailBox{}, dirs: map[string]*mailDir{}, byID: map[string]*mailItem{},
		subs: map[chan struct{}]string{}, sent: map[string]hourCount{}}
}

func (s *mailStore) load() {
	boxes, dirs, byID := map[string]*mailBox{}, map[string]*mailDir{}, map[string]*mailItem{}
	for _, res := range s.app.db.Find("mailboxes", dbQuery{}) {
		b := new(mailBox)
		if json.Unmarshal(res.Doc, b) == nil {
			boxes[b.Local] = b
		}
	}
	for _, res := range s.app.db.Find("mailfolders", dbQuery{}) {
		d := new(mailDir)
		if json.Unmarshal(res.Doc, d) == nil && boxes[d.Box] != nil {
			dirs[d.key()] = d
		}
	}
	for _, res := range s.app.db.Find("mailmsgs", dbQuery{}) {
		it := new(mailItem)
		if json.Unmarshal(res.Doc, it) != nil {
			continue
		}
		if d := dirs[it.Box+"/"+it.Folder]; d != nil {
			it.ID = res.ID
			d.items = append(d.items, it)
			byID[it.ID] = it
		}
	}
	for _, d := range dirs {
		slices.SortFunc(d.items, func(x, y *mailItem) int { return int(int64(x.UID) - int64(y.UID)) })
	}
	s.mu.Lock()
	s.boxes, s.dirs, s.byID = boxes, dirs, byID
	s.mu.Unlock()
}

// ---------------------------------------------------------------------------
// Ящики
// ---------------------------------------------------------------------------

func (s *mailStore) address(b *mailBox) string { return b.Local + "@" + s.app.settings().Domain }

func (s *mailStore) box(local string) *mailBox {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.boxes[local]
}

func (s *mailStore) list() []*mailBox {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*mailBox
	for _, k := range slices.Sorted(maps.Keys(s.boxes)) {
		out = append(out, s.boxes[k])
	}
	return out
}

func (s *mailStore) ours(domain string) bool {
	d := s.app.settings().Domain
	return d != "" && strings.EqualFold(domain, d)
}

// resolve находит ящик для адреса: по имени, по другим именам, по «*».
func (s *mailStore) resolve(addr string) *mailBox {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || !s.ours(domainOf(addr)) {
		return nil
	}
	local := strings.ToLower(addr[:at])
	if i := strings.IndexByte(local, '+'); i > 0 { // info+shop@… приходит на info@…
		local = local[:i]
	}
	var rest, first *mailBox
	for _, b := range s.list() {
		if b.Local == local || slices.Contains(b.Aliases, local) {
			return b
		}
		if slices.Contains(b.Aliases, "*") {
			rest = b
		}
		if first == nil || b.Created.Before(first.Created) {
			first = b
		}
	}
	if rest == nil && (local == "postmaster" || local == "abuse") {
		return first // эти адреса обязан принимать любой почтовый сервер
	}
	return rest
}

// owns: может ли ящик писать от этого адреса.
func (s *mailStore) owns(b *mailBox, addr string) bool {
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || !s.ours(domainOf(addr)) {
		return false
	}
	local := strings.ToLower(addr[:at])
	return local == b.Local || slices.Contains(b.Aliases, local)
}

var mailLocal = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// saveBox создаёт или меняет ящик. Пустой пароль не меняет прежний.
func (s *mailStore) saveBox(b mailBox, pass string) error {
	b.Local = strings.ToLower(strings.TrimSpace(b.Local))
	if !mailLocal.MatchString(b.Local) || strings.Contains(b.Local, "..") || strings.HasSuffix(b.Local, ".") {
		return errors.New("Имя ящика — латинские буквы, цифры, точка, дефис, например info.")
	}
	if b.Forward = strings.TrimSpace(b.Forward); b.Forward != "" {
		if b.Forward = addrOnly(b.Forward); b.Forward == "" {
			return errors.New("Адрес для пересылки записан неправильно.")
		}
	}
	if pass != "" {
		if err := checkPassword(pass); err != nil {
			return err
		}
		b.Hash = hashPassword(pass)
	}
	b.Name, b.Sign = oneLine(b.Name, 80), cutText(b.Sign, 2000)

	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.boxes[b.Local]
	if old != nil {
		b.Created = old.Created
		if b.Hash == "" {
			b.Hash = old.Hash
		}
	} else if b.Created = time.Now(); b.Hash == "" {
		return errors.New("Задайте пароль ящика.")
	}
	var aliases []string
	for _, a := range b.Aliases {
		if a = strings.ToLower(strings.TrimSpace(a)); a == "" || a == b.Local || slices.Contains(aliases, a) {
			continue
		}
		if a != "*" && !mailLocal.MatchString(a) {
			return fmt.Errorf("Имя «%s» не подходит: латинские буквы, цифры, точка, дефис или *.", cutText(a, 40))
		}
		for _, o := range s.boxes {
			if o.Local != b.Local && (o.Local == a || slices.Contains(o.Aliases, a)) {
				return fmt.Errorf("Имя «%s» уже занято ящиком %s.", a, o.Local)
			}
		}
		aliases = append(aliases, a)
	}
	b.Aliases = aliases
	if old == nil {
		for _, o := range s.boxes {
			if slices.Contains(o.Aliases, b.Local) {
				return fmt.Errorf("Имя «%s» уже занято ящиком %s.", b.Local, o.Local)
			}
		}
	}
	if err := os.MkdirAll(s.dir(b.Local), 0o700); err != nil {
		return err
	}
	if _, err := s.app.db.Put("mailboxes", b.Local, b); err != nil {
		return err
	}
	s.boxes[b.Local] = &b
	for _, f := range mailFolders {
		if _, err := s.dirLocked(b.Local, f[0], true); err != nil {
			return err
		}
	}
	return nil
}

func (s *mailStore) deleteBox(local string) error {
	s.mu.Lock()
	if s.boxes[local] == nil {
		s.mu.Unlock()
		return errors.New("Такого ящика нет.")
	}
	err := s.app.db.Tx(func(tx *dbTx) error {
		for id, it := range s.byID {
			if it.Box == local {
				tx.Delete("mailmsgs", id)
			}
		}
		for k, d := range s.dirs {
			if d.Box == local {
				tx.Delete("mailfolders", k)
			}
		}
		tx.Delete("mailboxes", local)
		return nil
	})
	if err == nil {
		maps.DeleteFunc(s.byID, func(_ string, it *mailItem) bool { return it.Box == local })
		maps.DeleteFunc(s.dirs, func(_ string, d *mailDir) bool { return d.Box == local })
		delete(s.boxes, local)
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	for _, res := range s.app.db.Find("sessions", dbQuery{Eq: map[string]string{"box": local}}) {
		_ = s.app.db.Delete("sessions", res.ID)
	}
	return os.RemoveAll(s.dir(local)) // имя проверено при создании ящика
}

var (
	errMailLogin   = errors.New("Неверный адрес или пароль.")
	errMailBlocked = errors.New("Слишком много неверных паролей. Подождите 15 минут.")
)

// login проверяет адрес (или имя до @) и пароль ящика.
func (s *mailStore) login(ctx context.Context, ip netip.Addr, user, pass string) (*mailBox, error) {
	if s.guard.blocked(ip) {
		return nil, errMailBlocked
	}
	user = strings.ToLower(strings.TrimSpace(user))
	local, domain, full := strings.Cut(user, "@")
	var b *mailBox
	if !full || s.ours(domain) {
		b = s.box(local)
	}
	hash := ""
	if b != nil {
		hash = b.Hash
	}
	if hash == "" {
		hash = dummyPasswordHash()
	}
	ok := basicAuthVerifier().verify(ctx, "mail:"+local, pass, hash) && b != nil && b.Hash != ""
	s.guard.result(ip, ok)
	if !ok {
		return nil, errMailLogin
	}
	return b, nil
}

// failGuard: после десяти неверных паролей подряд адрес ждёт 15 минут.
// Верный пароль обнуляет счёт, поэтому телефон, который часто входит, не страдает.
type failGuard struct {
	mu sync.Mutex
	m  map[netip.Prefix]failState
}

type failState struct {
	n     int
	until time.Time
}

func (g *failGuard) blocked(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.m[rateLimitKey(ip)]
	return st.n >= 10 && time.Now().Before(st.until)
}

func (g *failGuard) result(ip netip.Addr, ok bool) {
	if !ip.IsValid() {
		return
	}
	k := rateLimitKey(ip)
	g.mu.Lock()
	defer g.mu.Unlock()
	if ok {
		delete(g.m, k)
		return
	}
	if g.m == nil || len(g.m) > 50_000 {
		g.m = map[netip.Prefix]failState{}
	}
	st := g.m[k]
	if time.Now().After(st.until) {
		st.n = 0
	}
	g.m[k] = failState{n: st.n + 1, until: time.Now().Add(15 * time.Minute)}
}

// ---------------------------------------------------------------------------
// Письма
// ---------------------------------------------------------------------------

func (s *mailStore) dir(local string) string {
	return filepath.Join(s.app.dir, "mailstore", "box_"+local)
}

func (s *mailStore) file(it *mailItem) string { return filepath.Join(s.dir(it.Box), it.ID+".eml") }

func (s *mailStore) raw(it *mailItem) ([]byte, error) { return os.ReadFile(s.file(it)) }

// dirLocked находит папку, а с create ещё и создаёт её.
func (s *mailStore) dirLocked(box, name string, create bool) (*mailDir, error) {
	if d := s.dirs[box+"/"+name]; d != nil {
		return d, nil
	}
	if !create || s.boxes[box] == nil {
		return nil, errors.New("Такой папки нет.")
	}
	d := &mailDir{Box: box, Name: name, Valid: uint32(time.Now().Unix()), Next: 1}
	if _, err := s.app.db.Put("mailfolders", d.key(), d); err != nil {
		return nil, err
	}
	s.dirs[d.key()] = d
	return d, nil
}

// folder — письма папки по порядку и её номера для IMAP.
func (s *mailStore) folder(box, name string) (items []*mailItem, valid, next uint32, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d := s.dirs[box+"/"+name]
	if d == nil {
		return nil, 0, 0, false
	}
	return slices.Clone(d.items), d.Valid, d.Next, true
}

// folders — имена папок: сначала обычные, потом свои по алфавиту.
func (s *mailStore) folders(box string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var own []string
	for _, d := range s.dirs {
		if d.Box == box && !systemFolder(d.Name) {
			own = append(own, d.Name)
		}
	}
	slices.Sort(own)
	var out []string
	for _, f := range mailFolders {
		out = append(out, f[0])
	}
	return append(out, own...)
}

func (s *mailStore) get(box, id string) *mailItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if it := s.byID[id]; it != nil && it.Box == box {
		return it
	}
	return nil
}

func (s *mailStore) unread(box, folder string) int {
	items, _, _, _ := s.folder(box, folder)
	n := 0
	for _, it := range items {
		if !it.Seen {
			n++
		}
	}
	return n
}

func (s *mailStore) usage(box string) (count int, size int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, it := range s.byID {
		if it.Box == box {
			count, size = count+1, size+it.Size
		}
	}
	return count, size
}

// describe заполняет поля письма по его содержимому.
func (it *mailItem) describe(raw []byte) {
	p := parseMIME(raw)
	v := p.view()
	to := p.get("To")
	if cc := p.get("Cc"); cc != "" {
		to += ", " + cc
	}
	it.From, it.To = cutText(showAddrs(p.get("From")), 300), cutText(showAddrs(to), 500)
	it.Subject = oneLine(decodeHeader(p.get("Subject")), 300)
	it.MsgID = cutText(strings.Trim(p.get("Message-Id"), "<> "), 300)
	it.Size, it.Files = int64(len(raw)), len(v.Files)
	if it.Date, _ = netmail.ParseDate(p.get("Date")); it.Date.IsZero() {
		it.Date = it.Received
	}
	text := v.Text
	if text == "" {
		text = html.UnescapeString(plainText(sanitizeHTML(v.HTML, true), 400))
	}
	it.Snippet = oneLine(text, 160)
}

// writeSynced: когда мы ответили «принято», письмо уже на диске.
func writeSynced(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}

// add кладёт письмо в папку. В it можно передать отметки и время.
func (s *mailStore) add(box, folder string, raw []byte, it mailItem) (*mailItem, error) {
	if _, used := s.usage(box); used+int64(len(raw)) > mailQuota {
		return nil, errors.New("В ящике кончилось место.")
	}
	it.ID, it.Box, it.Folder = randomID()+randomID(), box, folder
	if it.Received.IsZero() {
		it.Received = time.Now()
	}
	it.describe(raw)
	if err := writeSynced(s.file(&it), raw); err != nil {
		return nil, err
	}
	s.mu.Lock()
	d, err := s.dirLocked(box, folder, true)
	if err == nil {
		it.UID = d.Next
		d.Next++
		err = s.app.db.Tx(func(tx *dbTx) error {
			tx.Put("mailmsgs", it.ID, it)
			tx.Put("mailfolders", d.key(), d)
			return nil
		})
		if err != nil {
			d.Next--
		} else {
			d.items = append(d.items, &it)
			s.byID[it.ID] = &it
		}
	}
	s.mu.Unlock()
	if err != nil {
		_ = os.Remove(s.file(&it))
		return nil, err
	}
	s.notify(box)
	return &it, nil
}

// update меняет отметки писем.
func (s *mailStore) update(box string, ids []string, fn func(*mailItem)) error {
	s.mu.Lock()
	var changed []*mailItem
	for _, id := range ids {
		old := s.byID[id]
		if old == nil || old.Box != box {
			continue
		}
		it := *old
		fn(&it)
		if it != *old {
			changed = append(changed, &it)
		}
	}
	var err error
	if len(changed) > 0 {
		err = s.app.db.Tx(func(tx *dbTx) error {
			for _, it := range changed {
				tx.Put("mailmsgs", it.ID, it)
			}
			return nil
		})
	}
	if err == nil {
		for _, it := range changed {
			s.byID[it.ID] = it
			if d := s.dirs[it.Box+"/"+it.Folder]; d != nil {
				if i := slices.IndexFunc(d.items, func(x *mailItem) bool { return x.ID == it.ID }); i >= 0 {
					d.items[i] = it
				}
			}
		}
	}
	s.mu.Unlock()
	if len(changed) > 0 {
		s.notify(box)
	}
	return err
}

// move переносит письма в другую папку и возвращает новые номера: старый -> новый.
func (s *mailStore) move(box string, ids []string, folder string) (map[uint32]uint32, error) {
	uids := map[uint32]uint32{}
	s.mu.Lock()
	dst, err := s.dirLocked(box, folder, true)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	first := dst.Next
	var moved []*mailItem
	for _, id := range ids {
		old := s.byID[id]
		if old == nil || old.Box != box || old.Folder == folder {
			continue
		}
		it := *old
		it.Folder, it.UID, it.Moved, it.Deleted = folder, dst.Next, time.Now(), false
		dst.Next++
		uids[old.UID] = it.UID
		moved = append(moved, &it)
	}
	if len(moved) > 0 {
		err = s.app.db.Tx(func(tx *dbTx) error {
			for _, it := range moved {
				tx.Put("mailmsgs", it.ID, it)
			}
			tx.Put("mailfolders", dst.key(), dst)
			return nil
		})
	}
	if err != nil {
		dst.Next = first
	} else {
		s.forgetLocked(box, moved)
		for _, it := range moved {
			s.byID[it.ID] = it
			dst.items = append(dst.items, it)
		}
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	s.notify(box)
	return uids, nil
}

// forgetLocked убирает письма из списков папок.
func (s *mailStore) forgetLocked(box string, items []*mailItem) {
	gone := map[string]bool{}
	for _, it := range items {
		gone[it.ID] = true
		delete(s.byID, it.ID)
	}
	for _, d := range s.dirs {
		if d.Box == box {
			// Новый срез: старый могли отдать читателю.
			keep := make([]*mailItem, 0, len(d.items))
			for _, it := range d.items {
				if !gone[it.ID] {
					keep = append(keep, it)
				}
			}
			d.items = keep
		}
	}
}

// copyTo кладёт копии писем в папку.
func (s *mailStore) copyTo(box string, ids []string, folder string) (map[uint32]uint32, error) {
	uids := map[uint32]uint32{}
	for _, id := range ids {
		old := s.get(box, id)
		if old == nil {
			continue
		}
		raw, err := s.raw(old)
		if err != nil {
			return uids, err
		}
		it, err := s.add(box, folder, raw, mailItem{Received: old.Received, Note: old.Note, Seen: old.Seen,
			Answered: old.Answered, Flagged: old.Flagged, Draft: old.Draft, Moved: time.Now()})
		if err != nil {
			return uids, err
		}
		uids[old.UID] = it.UID
	}
	return uids, nil
}

// remove удаляет письма совсем.
func (s *mailStore) remove(box string, ids []string) error {
	s.mu.Lock()
	var gone []*mailItem
	for _, id := range ids {
		if it := s.byID[id]; it != nil && it.Box == box {
			gone = append(gone, it)
		}
	}
	var err error
	if len(gone) > 0 {
		err = s.app.db.Tx(func(tx *dbTx) error {
			for _, it := range gone {
				tx.Delete("mailmsgs", it.ID)
			}
			return nil
		})
	}
	if err == nil {
		s.forgetLocked(box, gone)
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	for _, it := range gone {
		_ = os.Remove(s.file(it))
	}
	s.notify(box)
	return nil
}

func (s *mailStore) createFolder(box, name string) error {
	name = strings.Trim(strings.TrimSpace(name), "/")
	if name == "" || len([]rune(name)) > 60 || strings.ContainsAny(name, "\r\n\x00%*\"\\") {
		return errors.New("Такое имя папки не подходит.")
	}
	for seg := range strings.SplitSeq(name, "/") {
		if seg = strings.TrimSpace(seg); seg == "" || seg == "." || seg == ".." {
			return errors.New("Такое имя папки не подходит.")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, d := range s.dirs {
		if d.Box == box {
			if strings.EqualFold(d.Name, name) {
				return errors.New("Такая папка уже есть.")
			}
			n++
		}
	}
	if n >= 200 {
		return errors.New("Слишком много папок.")
	}
	_, err := s.dirLocked(box, name, true)
	return err
}

func (s *mailStore) deleteFolder(box, name string) error {
	if systemFolder(name) {
		return errors.New("Эту папку удалить нельзя.")
	}
	items, _, _, ok := s.folder(box, name)
	if !ok {
		return errors.New("Такой папки нет.")
	}
	var ids []string
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	if len(ids) > 0 {
		if _, err := s.move(box, ids, "Trash"); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.app.db.Delete("mailfolders", box+"/"+name); err != nil {
		return err
	}
	delete(s.dirs, box+"/"+name)
	return nil
}

func (s *mailStore) renameFolder(box, from, to string) error {
	if systemFolder(from) {
		return errors.New("Эту папку переименовать нельзя.")
	}
	items, _, _, ok := s.folder(box, from)
	if !ok {
		return errors.New("Такой папки нет.")
	}
	if err := s.createFolder(box, to); err != nil {
		return err
	}
	var ids []string
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	if len(ids) > 0 {
		if _, err := s.move(box, ids, strings.Trim(strings.TrimSpace(to), "/")); err != nil {
			return err
		}
	}
	return s.deleteFolder(box, from)
}

// emptyOldTrash удаляет из корзины и спама то, что лежит дольше age.
func (s *mailStore) emptyOldTrash(age time.Duration) {
	old := map[string][]string{}
	s.mu.RLock()
	for _, it := range s.byID {
		since := it.Moved
		if since.IsZero() {
			since = it.Received
		}
		if (it.Folder == "Trash" || it.Folder == "Junk") && time.Since(since) > age {
			old[it.Box] = append(old[it.Box], it.ID)
		}
	}
	s.mu.RUnlock()
	for box, ids := range old {
		if err := s.remove(box, ids); err != nil {
			s.app.lg.Errorf("почта: уборка корзины %s: %v", box, err)
		}
	}
}

func (s *mailStore) subscribe(box string) chan struct{} {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.subs[ch] = box
	s.mu.Unlock()
	return ch
}

func (s *mailStore) unsubscribe(ch chan struct{}) {
	s.mu.Lock()
	delete(s.subs, ch)
	s.mu.Unlock()
}

func (s *mailStore) notify(box string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch, b := range s.subs {
		if b == box {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}

// allowSend ограничивает рассылку, если пароль ящика украли.
func (s *mailStore) allowSend(box string, n int) bool {
	hour := time.Now().Unix() / 3600
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.sent[box]
	if c.hour != hour {
		c = hourCount{hour: hour}
	}
	if c.n+n > mailPerHour {
		return false
	}
	c.n += n
	s.sent[box] = c
	return true
}

// deliver кладёт пришедшее письмо в ящик и, если нужно, пересылает дальше.
func (s *mailStore) deliver(b *mailBox, from string, raw []byte, junk bool, note string) error {
	addr := s.address(b)
	mark := "Delivered-To: " + addr + "\r\n"
	loop := false // письмо уже проходило через этот ящик
	fields, _ := splitHeaders(raw)
	for _, f := range fields {
		loop = loop || strings.EqualFold(strings.TrimSpace(f), strings.TrimSpace(mark))
	}
	folder := "INBOX"
	if junk {
		folder = "Junk"
	}
	full := append([]byte("Return-Path: <"+from+">\r\n"+mark), raw...)
	if _, err := s.add(b.Local, folder, full, mailItem{Note: note}); err != nil {
		return err
	}
	if b.Forward != "" && !loop && !junk {
		if err := s.app.sendRaw(b.Local, addr, []string{b.Forward}, append([]byte(mark), raw...)); err != nil {
			s.app.lg.Errorf("почта: пересылка с %s: %v", addr, err)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Связь с очередью исходящей почты
// ---------------------------------------------------------------------------

func (a *siteApp) outboxFile(name string) string {
	return filepath.Join(a.dir, "mailstore", "outbox", filepath.Base(name))
}

// crlf приводит переводы строк к виду, которого требует почта.
func crlf(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	b = bytes.ReplaceAll(b, []byte("\r"), []byte("\n"))
	return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
}

// sendRaw ставит готовое письмо в очередь на отправку.
func (a *siteApp) sendRaw(box, from string, to []string, raw []byte) error {
	if !a.mailReady() {
		return errors.New("Почта на сайте не включена.")
	}
	if !a.mbox.allowSend(box, len(to)) {
		return errors.New("Слишком много писем за час. Продолжите позже.")
	}
	name := randomID() + randomID() + ".eml"
	if err := os.MkdirAll(filepath.Dir(a.outboxFile(name)), 0o700); err != nil {
		return err
	}
	raw = crlf(raw)
	if err := writeSynced(a.outboxFile(name), raw); err != nil {
		return err
	}
	subject := oneLine(decodeHeader(parseMIMEHead(raw).get("Subject")), 200)
	_, err := a.srv.mail.Send(context.Background(), outgoingMail{From: from, To: to, Subject: subject, RawFile: name})
	if err != nil {
		a.dropRaw(name)
	}
	return err
}

// parseMIMEHead разбирает только заголовок.
func parseMIMEHead(raw []byte) *mimePart {
	_, n := splitHeaders(raw)
	return parseMIME(raw[:n])
}

// dropRaw удаляет письмо из очереди: оно ушло или больше не нужно.
func (a *siteApp) dropRaw(name string) {
	if name != "" {
		_ = os.Remove(a.outboxFile(name))
	}
}

// signRaw подписывает готовое письмо. Чужое письмо, которое мы только
// пересылаем, своей подписью не заверяем.
func (m *mailer) signRaw(name string) ([]byte, error) {
	raw, err := os.ReadFile(m.srv.app.outboxFile(name))
	if err != nil {
		return nil, err
	}
	fields, n := splitHeaders(raw)
	var hdrs []mailHeader
	own := false
	for _, f := range fields {
		k, v, ok := strings.Cut(f, ":")
		if !ok {
			continue
		}
		h := mailHeader{Name: strings.TrimSpace(k), Value: strings.TrimRight(v, "\r\n")}
		hdrs = append(hdrs, h)
		if strings.EqualFold(h.Name, "From") {
			for _, a := range mailAddrs(unfold.Replace(v)) {
				own = strings.EqualFold(domainOf(a[1]), m.config().DKIMDomain)
			}
		}
	}
	var out bytes.Buffer
	if own {
		sigs, err := m.dkimSignatures(hdrs, raw[n:])
		if err != nil {
			return nil, err
		}
		for _, s := range sigs {
			out.WriteString(s + "\r\n")
		}
	}
	out.Write(raw)
	return out.Bytes(), nil
}

// deliverLocal раскладывает письмо по своим ящикам и возвращает тех, кому его
// надо отправить по сети.
func (a *siteApp) deliverLocal(from string, to []string, data []byte) ([]string, error) {
	var rest []string
	for i, addr := range to {
		if !a.mbox.ours(domainOf(addr)) {
			rest = append(rest, addr)
			continue
		}
		b := a.mbox.resolve(addr)
		if b == nil {
			a.mailNotice(from, "Не доставлено: ящика "+addr+" нет",
				fmt.Sprintf("Письмо для %s не доставлено: такого ящика на сайте нет.\n", addr))
			continue
		}
		if err := a.mbox.deliver(b, from, data, false, ""); err != nil {
			return append(rest, to[i:]...), err
		}
	}
	return rest, nil
}

// bounce сообщает отправителю, что письмо так и не дошло.
func (a *siteApp) bounce(msg *outgoingMail, cause error) {
	a.mailNotice(addrOnly(msg.From), "Не доставлено: "+oneLine(msg.Subject, 150), fmt.Sprintf(
		"Письмо «%s» не удалось доставить.\n\nПолучатели: %s\nПопыток: %d\nОтвет: %v\n\nПроверьте адрес. Если он верный, попробуйте позже.\n",
		msg.Subject, strings.Join(msg.To, ", "), msg.Attempts, cause))
}

// mailNotice кладёт служебное письмо в свой ящик. Наружу такие не уходят.
func (a *siteApp) mailNotice(to, subject, text string) {
	b := a.mbox.resolve(to)
	if b == nil {
		return
	}
	raw := buildMail(mailDraft{From: "postmaster@" + a.settings().Domain, FromName: "Почта сайта", To: []string{a.mbox.address(b)}, Subject: subject, Text: text})
	if _, err := a.mbox.add(b.Local, "INBOX", raw, mailItem{}); err != nil {
		a.lg.Errorf("почта: уведомление для %s: %v", b.Local, err)
	}
}

// ============================================================================
// ПОЧТА: приём писем и отправка с телефона (SMTP)
//
// Порт 25 принимает письма только для своих ящиков. Порты 465 и 587 — для
// владельцев ящиков: без шифрования и пароля они ничего не принимают.
// ============================================================================

type mailPort struct {
	Title    string
	Std, Alt int // обычный порт и запасной, если обычный занят или запрещён
	IMAP     bool
	Submit   bool
	TLS      bool
	Port     int    // что открылось; 0 — ничего
	Err      string // почему не открылся обычный
}

type mailServer struct {
	app   *siteApp
	mu    sync.Mutex
	on    bool
	ports []mailPort
	lns   []net.Listener
	conns map[net.Conn]bool
	perIP map[netip.Prefix]int
	wg    sync.WaitGroup
}

func newMailServer(a *siteApp) *mailServer {
	return &mailServer{app: a, conns: map[net.Conn]bool{}, perIP: map[netip.Prefix]int{}, ports: []mailPort{
		{Title: "Приём писем", Std: 25, Alt: 2525},
		{Title: "Отправка с телефона (SSL)", Std: 465, Alt: 2465, Submit: true, TLS: true},
		{Title: "Отправка с телефона (STARTTLS)", Std: 587, Alt: 2587, Submit: true},
		{Title: "Чтение на телефоне (IMAP, SSL)", Std: 993, Alt: 2993, IMAP: true, TLS: true},
		{Title: "Чтение на телефоне (IMAP, STARTTLS)", Std: 143, Alt: 2143, IMAP: true},
	}}
}

func (s *mailServer) status() []mailPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ports)
}

// apply включает или выключает почтовые порты по настройкам сайта.
func (s *mailServer) apply() {
	set := s.app.settings()
	want := set.Ready && set.MailOn && set.Domain != ""
	s.mu.Lock()
	if want == s.on {
		s.mu.Unlock()
		return
	}
	if !want {
		s.mu.Unlock()
		s.stop()
		return
	}
	defer s.mu.Unlock()
	s.on = true
	for i := range s.ports {
		p := &s.ports[i]
		p.Port, p.Err = 0, ""
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(p.Std))
		if err != nil {
			switch {
			case errors.Is(err, os.ErrPermission):
				p.Err = "система открывает этот порт только программам с правами администратора"
			case errors.Is(err, syscall.EADDRINUSE):
				p.Err = "порт занят другой программой"
			default:
				p.Err = err.Error()
			}
			ln, err = net.Listen("tcp", ":"+strconv.Itoa(p.Alt))
		}
		if err != nil {
			s.app.lg.Errorf("почта: %s: %v", p.Title, err)
			continue
		}
		if ad, ok := ln.Addr().(*net.TCPAddr); ok {
			p.Port = ad.Port
		}
		s.app.lg.Infof("почта: %s: порт %d", p.Title, p.Port)
		s.lns = append(s.lns, ln)
		go s.accept(ln, *p)
	}
}

func (s *mailServer) stop() {
	s.mu.Lock()
	s.on = false
	for _, ln := range s.lns {
		_ = ln.Close()
	}
	s.lns = nil
	for c := range s.conns {
		_ = c.Close()
	}
	for i := range s.ports {
		s.ports[i].Port, s.ports[i].Err = 0, ""
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

func (s *mailServer) accept(ln net.Listener, p mailPort) {
	for {
		c, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		ip := peerIPFromRemoteAddr(c.RemoteAddr().String())
		if !s.enter(c, ip) {
			_ = c.Close()
			continue
		}
		go func() {
			defer s.leave(c, ip)
			defer func() {
				if x := recover(); x != nil { // чужое кривое письмо не должно уронить сайт
					s.app.lg.Errorf("почта: сбой на порту %d: %v\n%s", p.Port, x, debug.Stack())
				}
			}()
			s.handle(c, ip, p)
		}()
	}
}

func (s *mailServer) enter(c net.Conn, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	k := rateLimitKey(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.on || len(s.conns) >= 500 || s.perIP[k] >= 50 {
		return false
	}
	s.conns[c] = true
	s.perIP[k]++
	s.wg.Add(1)
	return true
}

func (s *mailServer) leave(c net.Conn, ip netip.Addr) {
	_ = c.Close()
	k := rateLimitKey(ip)
	s.mu.Lock()
	delete(s.conns, c)
	if s.perIP[k]--; s.perIP[k] <= 0 {
		delete(s.perIP, k)
	}
	s.mu.Unlock()
	s.wg.Done()
}

// tlsConfig: имя в запросе у почтовых программ бывает любым или пустым,
// поэтому по умолчанию отдаём сертификат домена сайта.
func (s *mailServer) tlsConfig() *tls.Config {
	certs := s.app.srv.certs
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if d := s.app.settings().Domain; !strings.EqualFold(h.ServerName, d) && certs.lookup(strings.ToLower(h.ServerName)) == nil {
			if c := certs.lookup(d); c != nil {
				return c, nil
			}
		}
		return certs.GetCertificate(h)
	}}
}

func (s *mailServer) handle(c net.Conn, ip netip.Addr, p mailPort) {
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	if p.TLS {
		tc := tls.Server(c, s.tlsConfig())
		if tc.Handshake() != nil {
			return
		}
		c = tc
	}
	if p.IMAP {
		newIMAPConn(s, c, ip, p.TLS).serve()
		return
	}
	x := &smtpConn{s: s, c: c, r: bufio.NewReaderSize(c, 16<<10), ip: ip, submit: p.Submit, secure: p.TLS}
	x.serve()
}

type smtpConn struct {
	s      *mailServer
	c      net.Conn
	r      *bufio.Reader
	ip     netip.Addr
	submit bool
	secure bool
	helo   string
	box    *mailBox // вошедший владелец ящика
	mail   bool     // MAIL FROM уже был
	from   string
	rcpt   []string
	bad    int
}

func (x *smtpConn) say(code int, text string) { _, _ = fmt.Fprintf(x.c, "%d %s\r\n", code, text) }

// fail отвечает отказом; после десяти отказов соединение закрывается.
func (x *smtpConn) fail(code int, text string) {
	x.bad++
	x.say(code, text)
}

func (x *smtpConn) line() (string, error) {
	b, err := x.r.ReadSlice('\n')
	return strings.TrimRight(string(b), "\r\n"), err
}

func (x *smtpConn) serve() {
	app := x.s.app
	domain := app.settings().Domain
	x.say(220, domain+" ESMTP")
	for x.bad <= 10 {
		_ = x.c.SetDeadline(time.Now().Add(5 * time.Minute))
		line, err := x.line()
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "HELO", "EHLO":
			if arg = oneLine(arg, 200); arg == "" {
				x.fail(501, "5.5.4 host name required")
				continue
			}
			x.helo, x.mail = arg, false
			if strings.EqualFold(verb, "HELO") {
				x.say(250, domain)
				continue
			}
			ext := []string{domain, "PIPELINING", "8BITMIME", "ENHANCEDSTATUSCODES", "SIZE " + strconv.Itoa(mailMaxSize)}
			if !x.secure {
				ext = append(ext, "STARTTLS")
			} else if x.submit {
				ext = append(ext, "AUTH PLAIN LOGIN")
			}
			var b strings.Builder
			for i, e := range ext {
				sep := "-"
				if i == len(ext)-1 {
					sep = " "
				}
				b.WriteString("250" + sep + e + "\r\n")
			}
			_, _ = x.c.Write([]byte(b.String()))
		case "STARTTLS":
			if x.secure {
				x.fail(503, "5.5.1 already encrypted")
				continue
			}
			if x.r.Buffered() > 0 { // команды, подсунутые до шифрования
				return
			}
			x.say(220, "2.0.0 go ahead")
			tc := tls.Server(x.c, x.s.tlsConfig())
			if tc.Handshake() != nil {
				return
			}
			x.c, x.r, x.secure, x.helo, x.mail = tc, bufio.NewReaderSize(tc, 16<<10), true, "", false
		case "AUTH":
			if !x.auth(arg) {
				return
			}
		case "MAIL":
			x.cmdMail(arg)
		case "RCPT":
			x.cmdRcpt(arg, domain)
		case "DATA":
			if !x.mail || len(x.rcpt) == 0 {
				x.fail(503, "5.5.1 MAIL and RCPT first")
				continue
			}
			if !x.data() {
				return
			}
			x.mail = false
		case "RSET":
			x.mail = false
			x.say(250, "2.0.0 ok")
		case "NOOP":
			x.say(250, "2.0.0 ok")
		case "VRFY":
			x.say(252, "2.1.5 send the message and see")
		case "QUIT":
			x.say(221, "2.0.0 bye")
			return
		case "GET", "POST", "HEAD", "OPTIONS": // браузер, которого заманили на почтовый порт
			return
		default:
			x.fail(500, "5.5.2 unknown command")
		}
	}
	x.say(421, "4.7.0 too many errors")
}

// auth возвращает false, если соединение надо закрыть.
func (x *smtpConn) auth(arg string) bool {
	if !x.submit || !x.secure || x.box != nil {
		x.fail(503, "5.5.1 authentication is not available here")
		return true
	}
	mech, first, _ := strings.Cut(strings.TrimSpace(arg), " ")
	var readErr error
	ask := func(prompt, given string) string {
		if given == "" {
			x.say(334, base64.StdEncoding.EncodeToString([]byte(prompt)))
			if given, readErr = x.line(); readErr != nil {
				return ""
			}
		}
		b, _ := base64.StdEncoding.DecodeString(given)
		return string(b)
	}
	user, pass := "", ""
	switch strings.ToUpper(mech) {
	case "PLAIN":
		if f := strings.Split(ask("", first), "\x00"); len(f) == 3 {
			user, pass = f[1], f[2]
		}
	case "LOGIN":
		if user = ask("Username:", first); readErr == nil {
			pass = ask("Password:", "")
		}
	default:
		x.fail(504, "5.5.4 unknown mechanism")
		return true
	}
	if readErr != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	box, err := x.s.app.mbox.login(ctx, x.ip, user, pass)
	switch {
	case errors.Is(err, errMailBlocked):
		x.say(421, "4.7.0 too many wrong passwords, try again in 15 minutes")
		return false
	case err != nil:
		time.Sleep(time.Second)
		x.fail(535, "5.7.8 wrong address or password")
		return true
	}
	x.box = box
	x.say(235, "2.7.0 welcome")
	return true
}

// smtpPath разбирает «FROM:<адрес> SIZE=…».
func smtpPath(arg, prefix string) (addr string, params map[string]string, ok bool) {
	if len(arg) < len(prefix) || !strings.EqualFold(arg[:len(prefix)], prefix) {
		return "", nil, false
	}
	arg = strings.TrimSpace(arg[len(prefix):])
	end := strings.IndexByte(arg, '>')
	if !strings.HasPrefix(arg, "<") || end < 0 {
		return "", nil, false
	}
	addr = arg[1:end]
	if strings.HasPrefix(addr, "@") { // старая запись с маршрутом: <@a,@b:user@c>
		addr = addr[strings.LastIndexByte(addr, ':')+1:]
	}
	params = map[string]string{}
	for _, f := range strings.Fields(arg[end+1:]) {
		k, v, _ := strings.Cut(f, "=")
		params[strings.ToUpper(k)] = v
	}
	return addr, params, true
}

func (x *smtpConn) cmdMail(arg string) {
	addr, params, ok := smtpPath(arg, "FROM:")
	size, _ := strconv.ParseInt(params["SIZE"], 10, 64)
	switch {
	case x.helo == "":
		x.fail(503, "5.5.1 say EHLO first")
	case x.submit && x.box == nil:
		x.fail(530, "5.7.0 authentication required")
	case !ok || (addr != "" && addrOnly(addr) == ""):
		x.fail(501, "5.5.4 syntax: MAIL FROM:<address>")
	case size > mailMaxSize:
		x.fail(552, "5.3.4 message is too big")
	case x.submit && !x.s.app.mbox.owns(x.box, addr):
		x.fail(553, "5.7.1 this is not your address")
	default:
		x.mail, x.from, x.rcpt = true, addr, nil
		x.say(250, "2.1.0 ok")
	}
}

func (x *smtpConn) cmdRcpt(arg, domain string) {
	addr, _, ok := smtpPath(arg, "TO:")
	if strings.EqualFold(addr, "postmaster") {
		addr += "@" + domain
	}
	box := x.s.app.mbox
	switch {
	case !x.mail:
		x.fail(503, "5.5.1 MAIL first")
	case !ok || addrOnly(addr) == "":
		x.fail(501, "5.5.4 syntax: RCPT TO:<address>")
	case len(x.rcpt) >= 100:
		x.say(452, "4.5.3 too many recipients")
	case !x.submit && !box.ours(domainOf(addr)):
		x.fail(554, "5.7.1 relay access denied")
	case !x.submit && box.resolve(addr) == nil:
		x.fail(550, "5.1.1 no such mailbox")
	default:
		x.rcpt = append(x.rcpt, addr)
		x.say(250, "2.1.5 ok")
	}
}

// data принимает письмо. Конец — только точка между полными переводами строк:
// иначе в одно письмо можно было бы спрятать второе.
func (x *smtpConn) data() bool {
	x.say(354, "go ahead")
	_ = x.c.SetDeadline(time.Now().Add(15 * time.Minute))
	var b bytes.Buffer
	whole := true   // предыдущая строка закончилась полным \r\n
	carry := false  // предыдущий кусок закончился на \r
	inLine := false // строка длиннее буфера, читаем её продолжение
	tooBig := false
	seen := 0
	for {
		part, err := x.r.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return false
		}
		if seen += len(part); seen > 2*mailMaxSize { // дочитывать без конца незачем
			x.say(552, "5.3.4 message is too big")
			return false
		}
		if !inLine && whole && len(part) > 0 && part[0] == '.' {
			if string(part) == ".\r\n" {
				break
			}
			part = part[1:]
		}
		if err != nil { // строка не поместилась
			inLine, carry = true, len(part) > 0 && part[len(part)-1] == '\r'
		} else {
			whole = bytes.HasSuffix(part, []byte("\r\n")) || (carry && len(part) == 1)
			inLine, carry = false, false
		}
		if tooBig = tooBig || b.Len()+len(part) > mailMaxSize; !tooBig {
			b.Write(part)
		}
	}
	if tooBig {
		x.fail(552, "5.3.4 message is too big")
		return true
	}
	raw := crlf(b.Bytes())
	code, text := 0, ""
	if x.submit {
		code, text = x.send(raw)
	} else {
		code, text = x.receive(raw)
	}
	x.say(code, text)
	return true
}

// receive раскладывает письмо из интернета по ящикам.
func (x *smtpConn) receive(raw []byte) (int, string) {
	app := x.s.app
	fields, _ := splitHeaders(raw)
	hops := 0
	for _, f := range fields {
		if k, _, _ := strings.Cut(f, ":"); strings.EqualFold(strings.TrimSpace(k), "Received") {
			hops++
		}
	}
	if hops > 50 {
		return 554, "5.4.6 the message goes in circles"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	v := app.checkMail(ctx, x.ip, x.helo, x.from, raw)
	proto := "ESMTP"
	if x.secure {
		proto = "ESMTPS"
	}
	domain := app.settings().Domain
	head := fmt.Sprintf("Authentication-Results: %s; %s\r\nReceived: from %s ([%s])\r\n\tby %s with %s id %s;\r\n\t%s\r\n",
		domain, v.Auth, safeToken(x.helo), x.ip, domain, proto, randomID(), time.Now().Format(time.RFC1123Z))
	full := append([]byte(head), raw...)
	done := map[string]bool{}
	for _, addr := range x.rcpt {
		b := app.mbox.resolve(addr)
		if b == nil || done[b.Local] {
			continue
		}
		done[b.Local] = true
		if err := app.mbox.deliver(b, x.from, full, v.Junk, v.Note); err != nil {
			app.lg.Errorf("почта: письмо для %s не сохранилось: %v", addr, err)
			return 451, "4.3.0 cannot store the message now, try again later"
		}
	}
	app.lg.Infof("почта: принято от <%s> для %s (%s)", x.from, strings.Join(x.rcpt, ", "), v.Auth)
	return 250, "2.0.0 accepted"
}

// safeToken оставляет в чужом имени только то, что бывает в именах серверов.
func safeToken(s string) string {
	s = strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(".-_:[]", c) {
			return c
		}
		return -1
	}, s)
	if s == "" {
		return "unknown"
	}
	return s
}

// send отправляет письмо владельца ящика.
func (x *smtpConn) send(raw []byte) (int, string) {
	app := x.s.app
	raw, err := app.finishMail(x.box, raw)
	if err != nil {
		return 553, "5.7.1 the From address must be your own"
	}
	if err := app.sendRaw(x.box.Local, x.from, x.rcpt, raw); err != nil {
		app.lg.Errorf("почта: отправка от %s: %v", x.from, err)
		return 451, "4.3.0 cannot queue the message, try again later"
	}
	return 250, "2.0.0 queued"
}

// finishMail приводит заголовок готового письма в порядок: убирает скрытых
// получателей, добавляет дату и номер, если программа их не поставила.
func (a *siteApp) finishMail(b *mailBox, raw []byte) ([]byte, error) {
	fields, n := splitHeaders(raw)
	p := parseMIMEHead(raw)
	authors := 0
	for _, h := range p.Head {
		if strings.EqualFold(h.Name, "From") {
			authors++
		}
	}
	if authors > 1 { // второй From мог бы быть чужим, а подпись стояла бы наша
		return nil, errors.New("В письме указано два отправителя.")
	}
	from := mailAddrs(p.get("From"))
	for _, f := range from {
		if !a.mbox.owns(b, f[1]) {
			return nil, errors.New("Письмо подписано чужим адресом.")
		}
	}
	var out bytes.Buffer
	if len(from) == 0 {
		out.WriteString("From: " + a.mbox.address(b) + "\r\n")
	}
	if p.get("Date") == "" {
		out.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	}
	if p.get("Message-Id") == "" {
		out.WriteString("Message-ID: <" + randomID() + randomID() + "@" + a.settings().Domain + ">\r\n")
	}
	for _, f := range fields {
		k, _, _ := strings.Cut(f, ":")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "bcc", "return-path", "delivered-to":
			continue
		case "from":
			if len(from) == 0 {
				continue
			}
		}
		out.WriteString(strings.TrimRight(f, "\r\n") + "\r\n")
	}
	out.WriteString("\r\n")
	out.Write(raw[n:])
	return out.Bytes(), nil
}

// ============================================================================
// ПОЧТА: настоящий ли отправитель
//
// SPF (RFC 7208) — разрешил ли домен этому серверу слать почту, DKIM
// (RFC 6376) — цела ли подпись домена, DMARC (RFC 7489) — что домен просит
// делать с письмами, которые не прошли ни то, ни другое.
// ============================================================================

type mailVerdict struct {
	Junk bool
	Note string // для владельца ящика
	Auth string // для заголовка Authentication-Results
}

func (a *siteApp) checkMail(ctx context.Context, ip netip.Addr, helo, from string, raw []byte) mailVerdict {
	fields, n := splitHeaders(raw)
	author := ""
	for _, f := range fields {
		if k, v, ok := strings.Cut(f, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "From") {
			list := mailAddrs(unfold.Replace(v))
			if author != "" || len(list) != 1 || addrOnly(list[0][1]) == "" {
				return mailVerdict{Junk: true, Note: "У письма не разобрать, кто отправитель.", Auth: "none"}
			}
			author = domainOf(list[0][1])
		}
	}
	if author == "" {
		return mailVerdict{Junk: true, Note: "В письме не указан отправитель.", Auth: "none"}
	}

	envelope := domainOf(from)
	if from == "" {
		envelope = strings.ToLower(helo)
	}
	run := &spfRun{ctx: ctx, ip: ip, sender: from, helo: helo}
	spf := run.check(envelope, 0)

	sigs := checkDKIM(ctx, fields, raw[n:])
	dkim, pass := "none", spf == "pass" && sameOrg(envelope, author)
	for _, s := range sigs {
		if s.status == "pass" {
			dkim = "pass"
			pass = pass || sameOrg(s.domain, author)
		} else if dkim != "pass" {
			dkim = s.status
		}
	}
	policy := dmarcPolicy(ctx, author)
	dmarc := "none"
	if policy != "" {
		if dmarc = "fail"; pass {
			dmarc = "pass"
		}
	}
	v := mailVerdict{Auth: fmt.Sprintf("spf=%s smtp.mailfrom=%s; dkim=%s; dmarc=%s header.from=%s",
		spf, safeToken(envelope), dkim, dmarc, safeToken(author))}
	switch {
	case pass:
	case a.mbox.ours(author):
		v.Junk, v.Note = true, "Письмо притворяется отправленным с вашего сайта."
	case policy == "reject" || policy == "quarantine":
		v.Junk, v.Note = true, "Отправитель не подтверждён: "+author+" просит не доверять таким письмам."
	case spf == "fail" && dkim != "pass":
		v.Junk, v.Note = true, "Отправитель не подтверждён: "+safeToken(envelope)+" не разрешал этому серверу слать почту."
	case dkim != "pass" && spf != "pass":
		v.Note = "Подлинность отправителя не проверить: его домен не настроил защиту."
	}
	return v
}

// orgDomain: mail.example.com → example.com, shop.example.co.uk → example.co.uk.
func orgDomain(d string) string {
	p := strings.Split(d, ".")
	n := 2
	if len(p) >= 3 && len(p[len(p)-1]) == 2 && slices.Contains([]string{"co", "com", "org", "net", "gov", "edu", "ac", "msk", "spb"}, p[len(p)-2]) {
		n = 3
	}
	if len(p) <= n {
		return d
	}
	return strings.Join(p[len(p)-n:], ".")
}

func sameOrg(a, b string) bool { return a != "" && strings.EqualFold(orgDomain(a), orgDomain(b)) }

func dmarcPolicy(ctx context.Context, domain string) string {
	if !validSNIHost(domain) {
		return ""
	}
	for i, d := range []string{domain, orgDomain(domain)} {
		if i == 1 && d == domain {
			break
		}
		txts, err := net.DefaultResolver.LookupTXT(ctx, "_dmarc."+d+".")
		if err != nil {
			continue
		}
		for _, t := range txts {
			tags := dkimTags(t)
			if !strings.EqualFold(tags["v"], "DMARC1") {
				continue
			}
			p := strings.ToLower(tags["p"])
			if sp := strings.ToLower(tags["sp"]); i == 1 && sp != "" {
				p = sp
			}
			return p
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// SPF
// ---------------------------------------------------------------------------

type spfRun struct {
	ctx          context.Context
	ip           netip.Addr
	sender, helo string
	lookups      int
}

func dnsMissing(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func (s *spfRun) check(domain string, depth int) string {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if depth > 10 {
		return "permerror"
	}
	if !validSNIHost(domain) || !strings.Contains(domain, ".") {
		return "none"
	}
	txts, err := net.DefaultResolver.LookupTXT(s.ctx, domain+".")
	if err != nil && !dnsMissing(err) {
		return "temperror"
	}
	rec := ""
	for _, t := range txts {
		if l := strings.ToLower(t); l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ") {
			if rec != "" {
				return "permerror"
			}
			rec = l
		}
	}
	if rec == "" {
		return "none"
	}
	redirect := ""
	for _, term := range strings.Fields(rec)[1:] {
		if i := strings.IndexAny(term, "=:/"); i > 0 && term[i] == '=' {
			if term[:i] == "redirect" {
				redirect = term[i+1:]
			}
			continue
		}
		result := "pass"
		switch term[0] {
		case '+':
			term = term[1:]
		case '-':
			result, term = "fail", term[1:]
		case '~':
			result, term = "softfail", term[1:]
		case '?':
			result, term = "neutral", term[1:]
		}
		name, arg := term, ""
		if i := strings.IndexAny(term, ":/"); i >= 0 {
			name, arg = term[:i], term[i:]
		}
		match := false
		switch name {
		case "all":
			match = true
		case "ip4", "ip6":
			nets := parseCIDRs([]string{strings.TrimPrefix(arg, ":")})
			if len(nets) != 1 {
				return "permerror"
			}
			match = ipInAny(s.ip, nets)
		case "include", "a", "mx", "exists", "ptr":
			if s.lookups++; s.lookups > 10 {
				return "permerror"
			}
			target, b4, b6, ok := spfTarget(arg)
			if !ok {
				return "permerror"
			}
			if target = s.expand(target, domain); target == "" {
				target = domain
			}
			switch name {
			case "include":
				switch s.check(target, depth+1) {
				case "pass":
					match = true
				case "temperror":
					return "temperror"
				case "none", "permerror":
					return "permerror"
				}
			case "a":
				match = s.hostMatches(target, b4, b6)
			case "mx":
				mxs, _ := net.DefaultResolver.LookupMX(s.ctx, target)
				for _, mx := range mxs[:min(len(mxs), 10)] {
					match = match || s.hostMatches(strings.TrimSuffix(mx.Host, "."), b4, b6)
				}
			case "exists":
				ips, err := net.DefaultResolver.LookupNetIP(s.ctx, "ip4", target)
				match = err == nil && len(ips) > 0
			}
		default:
			return "permerror"
		}
		if match {
			return result
		}
	}
	if redirect != "" {
		if s.lookups++; s.lookups > 10 {
			return "permerror"
		}
		if r := s.check(s.expand(redirect, domain), depth+1); r != "none" {
			return r
		}
		return "permerror"
	}
	return "neutral"
}

// spfTarget: ":домен/24//64" → домен и длины масок.
func spfTarget(arg string) (target string, b4, b6 int, ok bool) {
	b4, b6 = 32, 128
	target, bits := strings.TrimPrefix(arg, ":"), ""
	if i := strings.IndexByte(target, '/'); i >= 0 && !strings.Contains(target[i:], "}") {
		target, bits = target[:i], target[i:]
	}
	four, six, _ := strings.Cut(bits, "//")
	num := func(s string, def, hi int) int {
		if s = strings.TrimPrefix(s, "/"); s == "" {
			return def
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > hi {
			return -1
		}
		return n
	}
	b4, b6 = num(four, 32, 32), num(six, 128, 128)
	return target, b4, b6, b4 >= 0 && b6 >= 0
}

func (s *spfRun) hostMatches(host string, b4, b6 int) bool {
	ips, _ := net.DefaultResolver.LookupNetIP(s.ctx, "ip", host)
	for _, ip := range ips {
		ip = ip.Unmap()
		bits := b4
		if ip.Is6() {
			bits = b6
		}
		if p, err := ip.Prefix(bits); err == nil && p.Contains(s.ip) {
			return true
		}
	}
	return false
}

var spfMacro = regexp.MustCompile(`%\{([slodihvp])([0-9]*)(r?)([-.+,/_=]*)\}|%%|%_|%-`)

// expand подставляет макросы: %{i}, %{d}, %{l} и другие.
func (s *spfRun) expand(t, domain string) string {
	if !strings.Contains(t, "%") {
		return t
	}
	return spfMacro.ReplaceAllStringFunc(t, func(m string) string {
		switch m {
		case "%%":
			return "%"
		case "%_":
			return " "
		case "%-":
			return "%20"
		}
		sm := spfMacro.FindStringSubmatch(m)
		local, _, ok := strings.Cut(s.sender, "@")
		if !ok || local == "" {
			local = "postmaster"
		}
		sender := domainOf(s.sender)
		if sender == "" {
			sender = strings.ToLower(s.helo)
		}
		v := ""
		switch sm[1] {
		case "s":
			v = local + "@" + sender
		case "l":
			v = local
		case "o":
			v = sender
		case "d":
			v = domain
		case "h":
			v = strings.ToLower(s.helo)
		case "p":
			v = "unknown"
		case "v":
			if v = "in-addr"; s.ip.Is6() {
				v = "ip6"
			}
		case "i":
			v = s.ip.String()
			if s.ip.Is6() {
				var nib []string
				for _, c := range fmt.Sprintf("%x", s.ip.As16()) {
					nib = append(nib, string(c))
				}
				v = strings.Join(nib, ".")
			}
		}
		delim := sm[4]
		if delim == "" {
			delim = "."
		}
		parts := strings.FieldsFunc(v, func(c rune) bool { return strings.ContainsRune(delim, c) })
		if sm[3] == "r" {
			slices.Reverse(parts)
		}
		if n, err := strconv.Atoi(sm[2]); err == nil && n > 0 && n < len(parts) {
			parts = parts[len(parts)-n:]
		}
		return strings.Join(parts, ".")
	})
}

// ---------------------------------------------------------------------------
// DKIM
// ---------------------------------------------------------------------------

type dkimResult struct{ domain, status string }

// dkimTags разбирает «a=1; b=2». Пробелы и переносы внутри значений не важны.
func dkimTags(s string) map[string]string {
	out := map[string]string{}
	for f := range strings.SplitSeq(s, ";") {
		if k, v, ok := strings.Cut(f, "="); ok {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.Join(strings.Fields(v), "")
		}
	}
	return out
}

func checkDKIM(ctx context.Context, fields []string, body []byte) []dkimResult {
	var out []dkimResult
	for _, f := range fields {
		k, _, ok := strings.Cut(f, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), "DKIM-Signature") && len(out) < 5 {
			out = append(out, verifyDKIM(ctx, fields, body, f))
		}
	}
	return out
}

var dkimSigValue = regexp.MustCompile(`(^|;)(\s*[bB]\s*=)[^;]*`)

func verifyDKIM(ctx context.Context, fields []string, body []byte, sig string) dkimResult {
	name, value, _ := strings.Cut(sig, ":")
	tags := dkimTags(value)
	res := dkimResult{domain: strings.ToLower(tags["d"]), status: "fail"}
	var signed []string
	for h := range strings.SplitSeq(strings.ToLower(tags["h"]), ":") {
		signed = append(signed, strings.TrimSpace(h))
	}
	b, err := base64.StdEncoding.DecodeString(tags["b"])
	if err != nil || len(b) == 0 || tags["v"] != "1" || !validSNIHost(res.domain) || !validSNIHost(strings.ToLower(tags["s"])) || !slices.Contains(signed, "from") {
		res.status = "permerror"
		return res
	}
	if exp, err := strconv.ParseInt(tags["x"], 10, 64); err == nil && time.Now().Unix() > exp {
		return res
	}
	headMode, bodyMode, _ := strings.Cut(strings.ToLower(tags["c"]), "/")

	var canon []byte
	if bodyMode == "relaxed" {
		canon = dkimCanonBodyRelaxed(body)
	} else {
		canon = append([]byte(strings.TrimRight(string(body), "\r\n")), '\r', '\n')
	}
	if l, ok := tags["l"]; ok && l != strconv.Itoa(len(canon)) {
		return res // подписана только часть тела: остальное мог дописать кто угодно
	}
	sum := sha256.Sum256(canon)
	if base64.StdEncoding.EncodeToString(sum[:]) != tags["bh"] {
		return res
	}

	var h strings.Builder
	used := map[string]int{}
	for _, want := range signed {
		skip := used[want] // одинаковые поля подписаны снизу вверх
		used[want]++
		for _, f := range slices.Backward(fields) {
			k, v, ok := strings.Cut(f, ":")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), want) {
				continue
			}
			if skip > 0 {
				skip--
				continue
			}
			if headMode == "relaxed" {
				h.WriteString(dkimCanonHeaderRelaxed(k, v) + "\r\n")
			} else {
				h.WriteString(f)
			}
			break
		}
	}
	blank := dkimSigValue.ReplaceAllString(value, "${1}${2}")
	if headMode == "relaxed" {
		h.WriteString(dkimCanonHeaderRelaxed(name, blank))
	} else {
		h.WriteString(name + ":" + strings.TrimSuffix(blank, "\r\n"))
	}
	digest := sha256.Sum256([]byte(h.String()))

	txts, err := net.DefaultResolver.LookupTXT(ctx, tags["s"]+"._domainkey."+res.domain+".")
	if err != nil {
		if res.status = "temperror"; dnsMissing(err) {
			res.status = "permerror"
		}
		return res
	}
	for _, t := range txts {
		k := dkimTags(t)
		der, err := base64.StdEncoding.DecodeString(k["p"])
		if err != nil || len(der) == 0 || (k["v"] != "" && k["v"] != "DKIM1") {
			continue
		}
		if dkimVerifyKey(strings.ToLower(tags["a"]), der, digest[:], b) {
			res.status = "pass"
			return res
		}
	}
	return res
}

func dkimVerifyKey(alg string, key, digest, sig []byte) bool {
	switch alg {
	case "rsa-sha256":
		pub, err := x509.ParsePKIXPublicKey(key)
		if err != nil {
			if pub, err = x509.ParsePKCS1PublicKey(key); err != nil {
				return false
			}
		}
		k, ok := pub.(*rsa.PublicKey)
		return ok && k.N.BitLen() >= 1024 && rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sig) == nil
	case "ed25519-sha256":
		return len(key) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(key), digest, sig)
	}
	return false
}

// ============================================================================
// ПОЧТА: чтение с телефона и из почтовых программ (IMAP4rev1, RFC 3501)
// ============================================================================

// imapMsg — письмо в открытой папке, как его знает клиент. Его место в списке
// плюс один — это порядковый номер.
type imapMsg struct {
	id    string
	uid   uint32
	flags string
}

type imapConn struct {
	s      *mailServer
	st     *mailStore
	c      net.Conn
	r      *bufio.Reader
	w      *bufio.Writer
	ip     netip.Addr
	secure bool
	box    string // ящик после входа
	dir    string // открытая папка
	ro     bool
	view   []imapMsg
	bad    int
}

func newIMAPConn(s *mailServer, c net.Conn, ip netip.Addr, secure bool) *imapConn {
	return &imapConn{s: s, st: s.app.mbox, c: c, ip: ip, secure: secure,
		r: bufio.NewReaderSize(c, 16<<10), w: bufio.NewWriterSize(c, 32<<10)}
}

// send пишет одну строку ответа.
func (x *imapConn) send(format string, args ...any) {
	_, _ = fmt.Fprintf(x.w, format+"\r\n", args...)
}

func (x *imapConn) caps() string {
	if !x.secure {
		return "IMAP4rev1 LITERAL+ ID STARTTLS LOGINDISABLED"
	}
	return "IMAP4rev1 LITERAL+ ID SASL-IR AUTH=PLAIN IDLE NAMESPACE UIDPLUS MOVE UNSELECT SPECIAL-USE CHILDREN"
}

var errIMAP = errors.New("syntax error")

func (x *imapConn) serve() {
	x.send("* OK [CAPABILITY %s] ready", x.caps())
	for x.w.Flush() == nil && x.bad < 20 {
		wait := 31 * time.Minute
		if x.box == "" {
			wait = time.Minute
		}
		_ = x.c.SetDeadline(time.Now().Add(wait))
		line, lits, err := x.read()
		if err != nil {
			return
		}
		tag, rest, _ := strings.Cut(line, " ")
		p := &imapParser{s: rest, lits: lits}
		args, err := p.args(0)
		if tag == "" || strings.ContainsAny(tag, "\"(){%*+\x00") || err != nil || len(args) == 0 || args[0].kind != 'a' {
			x.bad++
			x.send("* BAD syntax error")
			continue
		}
		if !x.run(tag, strings.ToUpper(args[0].text), args[1:]) {
			_ = x.w.Flush()
			return
		}
	}
}

func (x *imapConn) readLine() (string, error) {
	var b []byte
	for {
		part, err := x.r.ReadSlice('\n')
		b = append(b, part...)
		if err == nil {
			return strings.ReplaceAll(strings.TrimRight(string(b), "\r\n"), "\x00", ""), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) || len(b) > 256<<10 {
			return "", errors.Join(err, errIMAP)
		}
	}
}

// read читает команду. Куски вида {123} (литералы) заменяются в строке на
// "\x00номер\x00", а сами возвращаются отдельно.
func (x *imapConn) read() (string, [][]byte, error) {
	var b strings.Builder
	var lits [][]byte
	total := 0
	for {
		line, err := x.readLine()
		if err != nil {
			return "", nil, err
		}
		at := strings.LastIndexByte(line, '{')
		if at < 0 || !strings.HasSuffix(line, "}") {
			b.WriteString(line)
			return b.String(), lits, nil
		}
		size, plus := strings.CutSuffix(line[at+1:len(line)-1], "+")
		n, err := strconv.Atoi(size)
		if err != nil || n < 0 {
			b.WriteString(line)
			return b.String(), lits, nil
		}
		limit := mailMaxSize
		if x.box == "" {
			limit = 4096
		}
		if total += n; total > limit || len(lits) >= 50 {
			x.send("* BYE the message is too big")
			_ = x.w.Flush()
			return "", nil, errIMAP
		}
		if !plus {
			x.send("+ go ahead")
			if err := x.w.Flush(); err != nil {
				return "", nil, err
			}
		}
		_ = x.c.SetDeadline(time.Now().Add(15 * time.Minute))
		buf := make([]byte, n)
		if _, err := io.ReadFull(x.r, buf); err != nil {
			return "", nil, err
		}
		b.WriteString(line[:at] + "\x00" + strconv.Itoa(len(lits)) + "\x00")
		lits = append(lits, buf)
	}
}

type imapArg struct {
	kind byte // 'a' слово, 's' строка, 'l' список в скобках
	text string
	list []imapArg
}

type imapParser struct {
	s     string
	i     int
	lits  [][]byte
	depth int
}

func (p *imapParser) args(end byte) ([]imapArg, error) {
	if p.depth++; p.depth > 50 {
		return nil, errIMAP
	}
	defer func() { p.depth-- }()
	var out []imapArg
	for {
		for p.i < len(p.s) && p.s[p.i] == ' ' {
			p.i++
		}
		if p.i >= len(p.s) {
			if end != 0 {
				return nil, errIMAP
			}
			return out, nil
		}
		switch c := p.s[p.i]; c {
		case ')':
			if end != ')' {
				return nil, errIMAP
			}
			p.i++
			return out, nil
		case '(':
			p.i++
			l, err := p.args(')')
			if err != nil {
				return nil, err
			}
			out = append(out, imapArg{kind: 'l', list: l})
		case '"':
			var b strings.Builder
			closed := false
			for p.i++; p.i < len(p.s); p.i++ {
				if p.s[p.i] == '"' {
					closed = true
					p.i++
					break
				}
				if p.s[p.i] == '\\' && p.i+1 < len(p.s) {
					p.i++
				}
				b.WriteByte(p.s[p.i])
			}
			if !closed {
				return nil, errIMAP
			}
			out = append(out, imapArg{kind: 's', text: b.String()})
		case 0:
			stop := strings.IndexByte(p.s[p.i+1:], 0)
			if stop < 0 {
				return nil, errIMAP
			}
			n, err := strconv.Atoi(p.s[p.i+1 : p.i+1+stop])
			if err != nil || n >= len(p.lits) {
				return nil, errIMAP
			}
			p.i += stop + 2
			out = append(out, imapArg{kind: 's', text: string(p.lits[n])})
		default:
			start := p.i
			for p.i < len(p.s) && p.s[p.i] != ' ' && p.s[p.i] != '(' && p.s[p.i] != ')' && p.s[p.i] != 0 {
				if p.s[p.i] == '[' { // BODY[HEADER.FIELDS (FROM TO)] — одно слово
					n := strings.IndexByte(p.s[p.i:], ']')
					if n < 0 {
						return nil, errIMAP
					}
					p.i += n
				}
				p.i++
			}
			out = append(out, imapArg{kind: 'a', text: p.s[start:p.i]})
		}
	}
}

// ---------------------------------------------------------------------------
// Команды
// ---------------------------------------------------------------------------

// run выполняет команду; false — соединение надо закрыть.
func (x *imapConn) run(tag, name string, args []imapArg) bool {
	ok := func(text string) bool { x.send("%s OK %s", tag, text); return true }
	no := func(text string) bool { x.send("%s NO %s", tag, text); return true }
	wrong := func() bool { x.bad++; x.send("%s BAD wrong command or arguments", tag); return true }

	switch name {
	case "CAPABILITY":
		x.send("* CAPABILITY %s", x.caps())
		return ok("done")
	case "LOGOUT":
		x.send("* BYE see you")
		ok("done")
		return false
	case "ID":
		x.send(`* ID ("name" "webhost")`)
		return ok("done")
	case "NOOP", "CHECK":
		x.sync(true)
		return ok("done")
	case "STARTTLS":
		if x.secure {
			return wrong()
		}
		if x.r.Buffered() > 0 { // команды, подсунутые до шифрования
			return false
		}
		ok("begin TLS now")
		if x.w.Flush() != nil {
			return false
		}
		tc := tls.Server(x.c, x.s.tlsConfig())
		if tc.Handshake() != nil {
			return false
		}
		x.c, x.secure = tc, true
		x.r, x.w = bufio.NewReaderSize(tc, 16<<10), bufio.NewWriterSize(tc, 32<<10)
		return true
	case "LOGIN":
		if len(args) != 2 {
			return wrong()
		}
		return x.login(tag, args[0].text, args[1].text)
	case "AUTHENTICATE":
		if len(args) == 0 || !strings.EqualFold(args[0].text, "PLAIN") {
			return no("only PLAIN is supported")
		}
		data := ""
		if len(args) > 1 {
			data = args[1].text
		} else {
			x.send("+ ")
			if x.w.Flush() != nil {
				return false
			}
			var err error
			if data, err = x.readLine(); err != nil {
				return false
			}
		}
		b, _ := base64.StdEncoding.DecodeString(data)
		f := strings.Split(string(b), "\x00")
		if len(f) != 3 {
			return wrong()
		}
		return x.login(tag, f[1], f[2])
	}
	if x.box == "" {
		x.bad++
		return no("log in first")
	}
	if x.st.box(x.box) == nil {
		x.send("* BYE the mailbox was deleted")
		return false
	}

	uid := name == "UID"
	if uid {
		if len(args) == 0 {
			return wrong()
		}
		name, args = strings.ToUpper(args[0].text), args[1:]
		if !slices.Contains([]string{"FETCH", "STORE", "COPY", "MOVE", "SEARCH", "EXPUNGE"}, name) {
			return wrong()
		}
	}
	arg := func(i int) string {
		if i < len(args) {
			return args[i].text
		}
		return ""
	}
	folder := func(i int) string {
		n := imapDecodeName(arg(i))
		if strings.EqualFold(n, "INBOX") {
			return "INBOX"
		}
		return n
	}
	result := func(err error) bool {
		if err != nil {
			return no("[CANNOT] not possible")
		}
		return ok("done")
	}

	switch name {
	case "NAMESPACE":
		x.send(`* NAMESPACE (("" "/")) NIL NIL`)
		return ok("done")
	case "LIST", "LSUB":
		return x.list(name, args) && ok("done")
	case "SUBSCRIBE", "UNSUBSCRIBE":
		return ok("done")
	case "CREATE":
		return result(x.st.createFolder(x.box, folder(0)))
	case "DELETE":
		return result(x.st.deleteFolder(x.box, folder(0)))
	case "RENAME":
		return result(x.st.renameFolder(x.box, folder(0), folder(1)))
	case "STATUS":
		items, valid, next, found := x.st.folder(x.box, folder(0))
		if !found {
			return no("[NONEXISTENT] no such folder")
		}
		if len(args) < 2 {
			return wrong()
		}
		var out []string
		for _, a := range args[1].list {
			n := uint32(0)
			switch strings.ToUpper(a.text) {
			case "MESSAGES":
				n = uint32(len(items))
			case "UIDNEXT":
				n = next
			case "UIDVALIDITY":
				n = valid
			case "UNSEEN":
				n = uint32(x.st.unread(x.box, folder(0)))
			case "RECENT":
			default:
				continue
			}
			out = append(out, fmt.Sprintf("%s %d", strings.ToUpper(a.text), n))
		}
		x.send("* STATUS %s (%s)", imapQuote(imapEncodeName(folder(0))), strings.Join(out, " "))
		return ok("done")
	case "SELECT", "EXAMINE":
		items, valid, next, found := x.st.folder(x.box, folder(0))
		x.dir, x.view = "", nil
		if !found {
			return no("[NONEXISTENT] no such folder")
		}
		x.dir, x.ro = folder(0), name == "EXAMINE"
		unseen := 0
		for i, it := range items {
			x.view = append(x.view, imapMsg{it.ID, it.UID, imapFlags(it)})
			if unseen == 0 && !it.Seen {
				unseen = i + 1
			}
		}
		x.send(`* FLAGS (\Answered \Flagged \Deleted \Seen \Draft)`)
		x.send(`* OK [PERMANENTFLAGS (\Answered \Flagged \Deleted \Seen \Draft)] ok`)
		x.send("* %d EXISTS", len(items))
		x.send("* 0 RECENT")
		if unseen > 0 {
			x.send("* OK [UNSEEN %d] first unseen", unseen)
		}
		x.send("* OK [UIDVALIDITY %d] ok", valid)
		x.send("* OK [UIDNEXT %d] ok", next)
		if x.ro {
			return ok("[READ-ONLY] done")
		}
		return ok("[READ-WRITE] done")
	case "APPEND":
		if len(args) < 2 {
			return wrong()
		}
		_, valid, _, found := x.st.folder(x.box, folder(0))
		if !found {
			return no("[TRYCREATE] no such folder")
		}
		var it mailItem
		for _, a := range args[1 : len(args)-1] {
			if a.kind == 'l' {
				imapSetFlags(&it, '+', a.list)
			} else if t, err := time.Parse("_2-Jan-2006 15:04:05 -0700", a.text); err == nil {
				it.Received = t
			}
		}
		added, err := x.st.add(x.box, folder(0), crlf([]byte(args[len(args)-1].text)), it)
		if err != nil {
			return no("[OVERQUOTA] cannot store the message")
		}
		x.sync(true)
		return ok(fmt.Sprintf("[APPENDUID %d %d] done", valid, added.UID))
	case "IDLE":
		return x.idle() && ok("done")
	}

	if x.dir == "" {
		return no("open a folder first")
	}
	switch name {
	case "CLOSE", "UNSELECT":
		if name == "CLOSE" && !x.ro {
			_ = x.st.remove(x.box, x.deleted(nil))
		}
		x.dir, x.view = "", nil
		return ok("done")
	case "EXPUNGE":
		if x.ro {
			return no("[READ-ONLY] the folder is read-only")
		}
		only := map[string]bool(nil)
		if uid {
			only = map[string]bool{}
			for _, i := range x.pick(arg(0), true) {
				only[x.view[i].id] = true
			}
		}
		if err := x.st.remove(x.box, x.deleted(only)); err != nil {
			return no("cannot delete")
		}
		x.sync(true)
		return ok("done")
	case "SEARCH":
		res, err := x.search(args, uid)
		if err != nil {
			return wrong()
		}
		x.send("* SEARCH%s", res)
		x.sync(uid)
		return ok("done")
	case "FETCH":
		if len(args) < 2 {
			return wrong()
		}
		if !x.fetch(x.pick(arg(0), uid), args[1:], uid) {
			return wrong()
		}
		x.sync(uid)
		return ok("done")
	case "STORE":
		if len(args) < 3 {
			return wrong()
		}
		if x.ro {
			return no("[READ-ONLY] the folder is read-only")
		}
		return x.store(x.pick(arg(0), uid), strings.ToUpper(arg(1)), args[2:], uid) && ok("done")
	case "COPY", "MOVE":
		if len(args) != 2 {
			return wrong()
		}
		_, valid, _, found := x.st.folder(x.box, folder(1))
		if !found {
			return no("[TRYCREATE] no such folder")
		}
		if name == "MOVE" && x.ro {
			return no("[READ-ONLY] the folder is read-only")
		}
		var ids []string
		for _, i := range x.pick(arg(0), uid) {
			ids = append(ids, x.view[i].id)
		}
		do := x.st.copyTo
		if name == "MOVE" {
			do = x.st.move
		}
		uids, err := do(x.box, ids, folder(1))
		if err != nil {
			return no("cannot copy")
		}
		code := ""
		if len(uids) > 0 {
			var from, to []string
			for _, u := range slices.Sorted(maps.Keys(uids)) {
				from, to = append(from, strconv.Itoa(int(u))), append(to, strconv.Itoa(int(uids[u])))
			}
			code = fmt.Sprintf("[COPYUID %d %s %s] ", valid, strings.Join(from, ","), strings.Join(to, ","))
		}
		if name == "MOVE" && code != "" {
			x.send("* OK %smoved", code)
			code = ""
		}
		x.sync(true)
		return ok(code + "done")
	}
	return wrong()
}

func (x *imapConn) login(tag, user, pass string) bool {
	if !x.secure || x.box != "" {
		x.bad++
		x.send("%s NO [PRIVACYREQUIRED] not now", tag)
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b, err := x.st.login(ctx, x.ip, user, pass)
	switch {
	case errors.Is(err, errMailBlocked):
		x.send("* BYE too many wrong passwords, try again in 15 minutes")
		return false
	case err != nil:
		x.bad += 4
		time.Sleep(time.Second)
		x.send("%s NO [AUTHENTICATIONFAILED] wrong address or password", tag)
		return true
	}
	x.box = b.Local
	x.send("%s OK [CAPABILITY %s] welcome", tag, x.caps())
	return true
}

func (x *imapConn) list(kind string, args []imapArg) bool {
	if len(args) > 0 && args[0].kind == 'l' { // LIST (SPECIAL-USE) "" "*"
		args = args[1:]
	}
	if len(args) < 2 {
		return true
	}
	patterns := []string{args[1].text}
	if args[1].kind == 'l' {
		patterns = nil
		for _, a := range args[1].list {
			patterns = append(patterns, a.text)
		}
	}
	for _, pat := range patterns {
		if pat == "" {
			x.send(`* %s (\Noselect) "/" ""`, kind)
			continue
		}
		pat = imapDecodeName(args[0].text + pat)
		names := x.st.folders(x.box)
		for _, n := range names {
			if !imapMatch(pat, n) {
				continue
			}
			flags := `\HasNoChildren`
			if slices.ContainsFunc(names, func(o string) bool { return strings.HasPrefix(o, n+"/") }) {
				flags = `\HasChildren`
			}
			switch n {
			case "Sent", "Drafts", "Junk", "Trash":
				flags += ` \` + n
			}
			x.send(`* %s (%s) "/" %s`, kind, flags, imapQuote(imapEncodeName(n)))
		}
	}
	return true
}

// imapMatch: * — что угодно, % — что угодно, кроме /.
func imapMatch(pat, name string) bool {
	if strings.EqualFold(pat, name) {
		return true
	}
	if pat == "" {
		return name == ""
	}
	if pat[0] == '*' || pat[0] == '%' {
		for i := 0; i <= len(name); i++ {
			if imapMatch(pat[1:], name[i:]) {
				return true
			}
			if i < len(name) && pat[0] == '%' && name[i] == '/' {
				return false
			}
		}
		return false
	}
	return name != "" && strings.EqualFold(pat[:1], name[:1]) && imapMatch(pat[1:], name[1:])
}

// idle держит соединение открытым и сразу сообщает о новых письмах.
func (x *imapConn) idle() bool {
	ch := x.st.subscribe(x.box)
	defer x.st.unsubscribe(ch)
	x.send("+ idling")
	x.sync(true)
	if x.w.Flush() != nil {
		return false
	}
	done := make(chan error, 1)
	go func() {
		_, err := x.readLine()
		done <- err
	}()
	tick := time.NewTicker(4 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return err == nil
		case <-ch:
			x.sync(true)
		case <-tick.C:
			x.send("* OK still here")
		}
		if x.w.Flush() != nil {
			return false
		}
	}
}

// sync сообщает клиенту, что изменилось в открытой папке. Об удалённых письмах
// можно говорить не после каждой команды: номера остальных сдвигаются.
func (x *imapConn) sync(expunge bool) {
	if x.dir == "" {
		return
	}
	items, _, _, _ := x.st.folder(x.box, x.dir)
	now := make(map[uint32]*mailItem, len(items))
	for _, it := range items {
		now[it.UID] = it
	}
	last := uint32(0)
	if n := len(x.view); n > 0 {
		last = x.view[n-1].uid
	}
	if expunge {
		for i := len(x.view) - 1; i >= 0; i-- {
			if now[x.view[i].uid] == nil {
				x.send("* %d EXPUNGE", i+1)
				x.view = slices.Delete(x.view, i, i+1)
			}
		}
	}
	for i := range x.view {
		if it := now[x.view[i].uid]; it != nil {
			if f := imapFlags(it); f != x.view[i].flags {
				x.view[i].flags = f
				x.send("* %d FETCH (UID %d FLAGS (%s))", i+1, it.UID, f)
			}
		}
	}
	added := false
	for _, it := range items {
		if it.UID > last {
			x.view = append(x.view, imapMsg{it.ID, it.UID, imapFlags(it)})
			added = true
		}
	}
	if added {
		x.send("* %d EXISTS", len(x.view))
		x.send("* 0 RECENT")
	}
}

// deleted — письма открытой папки с отметкой «удалить».
func (x *imapConn) deleted(only map[string]bool) []string {
	var ids []string
	for _, m := range x.view {
		if it := x.st.get(x.box, m.id); it != nil && it.UID == m.uid && it.Deleted && (only == nil || only[m.id]) {
			ids = append(ids, m.id)
		}
	}
	return ids
}

// imapSet разбирает «1:5,7,*» и говорит, входит ли номер.
func imapSet(set string, last uint32) (func(uint32) bool, bool) {
	var ranges [][2]uint32
	num := func(s string) (uint32, bool) {
		if s == "*" {
			return last, true
		}
		n, err := strconv.ParseUint(s, 10, 32)
		return uint32(n), err == nil && n > 0
	}
	for part := range strings.SplitSeq(set, ",") {
		a, b, two := strings.Cut(part, ":")
		lo, ok := num(a)
		hi := lo
		if two && ok {
			hi, ok = num(b)
		}
		if !ok || len(ranges) > 10_000 {
			return nil, false
		}
		ranges = append(ranges, [2]uint32{min(lo, hi), max(lo, hi)})
	}
	return func(n uint32) bool {
		return slices.ContainsFunc(ranges, func(r [2]uint32) bool { return n >= r[0] && n <= r[1] })
	}, true
}

// pick — места писем из набора в списке view.
func (x *imapConn) pick(set string, uid bool) []int {
	if len(x.view) == 0 {
		return nil
	}
	last := uint32(len(x.view))
	if uid {
		last = x.view[len(x.view)-1].uid
	}
	in, ok := imapSet(set, last)
	if !ok {
		return nil
	}
	var out []int
	for i, m := range x.view {
		n := uint32(i + 1)
		if uid {
			n = m.uid
		}
		if in(n) {
			out = append(out, i)
		}
	}
	return out
}

func imapFlags(it *mailItem) string {
	var f []string
	for _, x := range []struct {
		on   bool
		name string
	}{{it.Answered, `\Answered`}, {it.Flagged, `\Flagged`}, {it.Deleted, `\Deleted`}, {it.Seen, `\Seen`}, {it.Draft, `\Draft`}} {
		if x.on {
			f = append(f, x.name)
		}
	}
	return strings.Join(f, " ")
}

// imapSetFlags: '+' добавить, '-' снять, иначе заменить.
func imapSetFlags(it *mailItem, mode byte, flags []imapArg) {
	if mode != '+' && mode != '-' {
		it.Answered, it.Flagged, it.Deleted, it.Seen, it.Draft = false, false, false, false, false
	}
	on := mode != '-'
	for _, f := range flags {
		switch strings.ToLower(f.text) {
		case `\answered`:
			it.Answered = on
		case `\flagged`:
			it.Flagged = on
		case `\deleted`:
			it.Deleted = on
		case `\seen`:
			it.Seen = on
		case `\draft`:
			it.Draft = on
		}
	}
}

func (x *imapConn) store(idx []int, mode string, rest []imapArg, uid bool) bool {
	mode, silent := strings.CutSuffix(mode, ".SILENT")
	flags := rest
	if rest[0].kind == 'l' {
		flags = rest[0].list
	}
	var ids []string
	for _, i := range idx {
		ids = append(ids, x.view[i].id)
	}
	if err := x.st.update(x.box, ids, func(it *mailItem) { imapSetFlags(it, mode[0], flags) }); err != nil {
		x.s.app.lg.Errorf("почта: отметки: %v", err)
	}
	for _, i := range idx {
		it := x.st.get(x.box, x.view[i].id)
		if it == nil {
			continue
		}
		f := imapFlags(it)
		x.view[i].flags = f
		switch {
		case silent:
		case uid:
			x.send("* %d FETCH (UID %d FLAGS (%s))", i+1, it.UID, f)
		default:
			x.send("* %d FETCH (FLAGS (%s))", i+1, f)
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// SEARCH
// ---------------------------------------------------------------------------

type imapTest func(i int, it *mailItem) bool

func (x *imapConn) search(args []imapArg, uid bool) (string, error) {
	if len(args) >= 2 && strings.EqualFold(args[0].text, "CHARSET") {
		args = args[2:]
	}
	test, err := x.searchAll(args)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for i, m := range x.view {
		if it := x.st.get(x.box, m.id); it != nil && it.UID == m.uid && test(i, it) {
			n := i + 1
			if uid {
				n = int(m.uid)
			}
			b.WriteString(" " + strconv.Itoa(n))
		}
	}
	return b.String(), nil
}

func (x *imapConn) searchAll(args []imapArg) (imapTest, error) {
	var tests []imapTest
	for len(args) > 0 {
		t, rest, err := x.searchOne(args, 0)
		if err != nil {
			return nil, err
		}
		tests, args = append(tests, t), rest
	}
	return func(i int, it *mailItem) bool {
		for _, t := range tests {
			if !t(i, it) {
				return false
			}
		}
		return true
	}, nil
}

func (x *imapConn) searchOne(args []imapArg, depth int) (imapTest, []imapArg, error) {
	if len(args) == 0 || depth > 100 {
		return nil, nil, errIMAP
	}
	a, rest := args[0], args[1:]
	if a.kind == 'l' {
		t, err := x.searchAll(a.list)
		return t, rest, err
	}
	flag := func(fn func(*mailItem) bool) (imapTest, []imapArg, error) {
		return func(_ int, it *mailItem) bool { return fn(it) }, rest, nil
	}
	key := strings.ToUpper(a.text)
	switch key {
	case "ALL", "OLD":
		return flag(func(*mailItem) bool { return true })
	case "NEW", "RECENT":
		return flag(func(*mailItem) bool { return false })
	case "ANSWERED":
		return flag(func(it *mailItem) bool { return it.Answered })
	case "UNANSWERED":
		return flag(func(it *mailItem) bool { return !it.Answered })
	case "DELETED":
		return flag(func(it *mailItem) bool { return it.Deleted })
	case "UNDELETED":
		return flag(func(it *mailItem) bool { return !it.Deleted })
	case "DRAFT":
		return flag(func(it *mailItem) bool { return it.Draft })
	case "UNDRAFT":
		return flag(func(it *mailItem) bool { return !it.Draft })
	case "FLAGGED":
		return flag(func(it *mailItem) bool { return it.Flagged })
	case "UNFLAGGED":
		return flag(func(it *mailItem) bool { return !it.Flagged })
	case "SEEN":
		return flag(func(it *mailItem) bool { return it.Seen })
	case "UNSEEN":
		return flag(func(it *mailItem) bool { return !it.Seen })
	case "NOT":
		t, rest, err := x.searchOne(rest, depth+1)
		if err != nil {
			return nil, nil, err
		}
		return func(i int, it *mailItem) bool { return !t(i, it) }, rest, nil
	case "OR":
		t1, rest, err := x.searchOne(rest, depth+1)
		if err != nil {
			return nil, nil, err
		}
		t2, rest, err := x.searchOne(rest, depth+1)
		if err != nil {
			return nil, nil, err
		}
		return func(i int, it *mailItem) bool { return t1(i, it) || t2(i, it) }, rest, nil
	}
	if key != "" && (key[0] >= '0' && key[0] <= '9' || key[0] == '*') { // набор порядковых номеров
		in, ok := imapSet(key, uint32(len(x.view)))
		if !ok {
			return nil, nil, errIMAP
		}
		return func(i int, _ *mailItem) bool { return in(uint32(i + 1)) }, rest, nil
	}

	// Дальше — условия со значением.
	if len(rest) == 0 {
		return nil, nil, errIMAP
	}
	val := rest[0].text
	rest = rest[1:]
	low := strings.ToLower(val)
	has := func(s string) bool { return strings.Contains(strings.ToLower(s), low) }
	head := func(it *mailItem, name string) string {
		raw, err := x.st.raw(it)
		if err != nil {
			return ""
		}
		var all []string
		for _, h := range parseMIMEHead(raw).Head {
			if name == "" || strings.EqualFold(h.Name, name) {
				all = append(all, decodeHeader(h.Value))
			}
		}
		return strings.Join(all, "\n")
	}
	switch key {
	case "KEYWORD":
		return flag(func(*mailItem) bool { return false })
	case "UNKEYWORD":
		return flag(func(*mailItem) bool { return true })
	case "UID":
		last := uint32(0)
		if n := len(x.view); n > 0 {
			last = x.view[n-1].uid
		}
		in, ok := imapSet(val, last)
		if !ok {
			return nil, nil, errIMAP
		}
		return flag(func(it *mailItem) bool { return in(it.UID) })
	case "FROM":
		return flag(func(it *mailItem) bool { return has(it.From) })
	case "SUBJECT":
		return flag(func(it *mailItem) bool { return has(it.Subject) })
	case "TO", "CC", "BCC":
		return flag(func(it *mailItem) bool { return has(head(it, key)) })
	case "HEADER":
		if len(rest) == 0 {
			return nil, nil, errIMAP
		}
		low = strings.ToLower(rest[0].text)
		rest = rest[1:]
		return flag(func(it *mailItem) bool { h := head(it, val); return h != "" && has(h) })
	case "BODY", "TEXT":
		return flag(func(it *mailItem) bool {
			if key == "TEXT" && (has(it.Subject) || has(it.From) || has(head(it, ""))) {
				return true
			}
			raw, err := x.st.raw(it)
			if err != nil {
				return false
			}
			v := parseMIME(raw).view()
			return has(v.Text) || has(plainText(v.HTML, 0))
		})
	case "LARGER", "SMALLER":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return nil, nil, errIMAP
		}
		return flag(func(it *mailItem) bool { return key == "LARGER" && it.Size > n || key == "SMALLER" && it.Size < n })
	case "BEFORE", "ON", "SINCE", "SENTBEFORE", "SENTON", "SENTSINCE":
		day, err := time.Parse("2-Jan-2006", val)
		if err != nil {
			return nil, nil, errIMAP
		}
		kind, sent := strings.CutPrefix(key, "SENT")
		return flag(func(it *mailItem) bool {
			t := it.Received
			if sent {
				t = it.Date
			}
			y, m, d := t.Date()
			c := time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Compare(day)
			return kind == "BEFORE" && c < 0 || kind == "ON" && c == 0 || kind == "SINCE" && c >= 0
		})
	}
	return nil, nil, errIMAP
}

// ---------------------------------------------------------------------------
// FETCH
// ---------------------------------------------------------------------------

func (x *imapConn) fetch(idx []int, want []imapArg, uid bool) bool {
	if want[0].kind == 'l' {
		want = want[0].list
	}
	var items []string
	for _, w := range want {
		switch u := strings.ToUpper(w.text); u {
		case "ALL":
			items = append(items, "FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE")
		case "FAST":
			items = append(items, "FLAGS", "INTERNALDATE", "RFC822.SIZE")
		case "FULL":
			items = append(items, "FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY")
		default:
			items = append(items, u)
		}
	}
	if uid && !slices.Contains(items, "UID") {
		items = append([]string{"UID"}, items...)
	}
	mark := false // чтение тела без PEEK отмечает письмо прочитанным
	for _, u := range items {
		mark = mark || strings.HasPrefix(u, "BODY[") || u == "RFC822" || u == "RFC822.TEXT"
	}
	for _, i := range idx {
		m := &x.view[i]
		it := x.st.get(x.box, m.id)
		if it == nil || it.UID != m.uid {
			continue // письмо уже удалили или перенесли, скоро клиент узнает об этом
		}
		list := items
		if mark && !it.Seen && !x.ro {
			if x.st.update(x.box, []string{it.ID}, func(it *mailItem) { it.Seen = true }) == nil {
				if it = x.st.get(x.box, m.id); it == nil {
					continue
				}
				if m.flags = imapFlags(it); !slices.Contains(list, "FLAGS") {
					list = append(slices.Clone(list), "FLAGS")
				}
			}
		}
		var root *mimePart
		load := func() *mimePart {
			if root == nil {
				raw, err := x.st.raw(it)
				if err != nil {
					x.s.app.lg.Errorf("почта: письмо %s не читается: %v", it.ID, err)
				}
				root = parseMIME(raw)
			}
			return root
		}
		var b bytes.Buffer
		for k, u := range list {
			if k > 0 {
				b.WriteByte(' ')
			}
			switch u {
			case "UID":
				fmt.Fprintf(&b, "UID %d", it.UID)
			case "FLAGS":
				fmt.Fprintf(&b, "FLAGS (%s)", imapFlags(it))
			case "INTERNALDATE":
				fmt.Fprintf(&b, `INTERNALDATE "%s"`, it.Received.Format("_2-Jan-2006 15:04:05 -0700"))
			case "RFC822.SIZE":
				fmt.Fprintf(&b, "RFC822.SIZE %d", it.Size)
			case "ENVELOPE":
				b.WriteString("ENVELOPE " + imapEnvelope(load()))
			case "BODYSTRUCTURE":
				b.WriteString("BODYSTRUCTURE " + imapStructure(load(), true))
			case "BODY":
				b.WriteString("BODY " + imapStructure(load(), false))
			case "RFC822":
				imapLiteral(&b, "RFC822", load().Raw)
			case "RFC822.HEADER":
				imapLiteral(&b, "RFC822.HEADER", load().head())
			case "RFC822.TEXT":
				imapLiteral(&b, "RFC822.TEXT", load().body())
			default:
				rest, ok := strings.CutPrefix(u, "BODY.PEEK[")
				if !ok {
					rest, ok = strings.CutPrefix(u, "BODY[")
				}
				spec, tail, closed := strings.Cut(rest, "]")
				if !ok || !closed {
					return false
				}
				data, found := imapSection(load(), spec)
				label := "BODY[" + spec + "]"
				if tail != "" { // <начало.сколько>
					from, count, _ := strings.Cut(strings.Trim(tail, "<>"), ".")
					f, err1 := strconv.Atoi(from)
					n, err2 := strconv.Atoi(count)
					if err1 != nil || err2 != nil || f < 0 || n < 0 {
						return false
					}
					label += "<" + from + ">"
					f = min(f, len(data))
					data = data[f : f+min(n, len(data)-f)]
				}
				if !found {
					b.WriteString(label + " NIL")
				} else {
					imapLiteral(&b, label, data)
				}
			}
		}
		_, _ = fmt.Fprintf(x.w, "* %d FETCH (", i+1)
		_, _ = x.w.Write(b.Bytes())
		_, _ = x.w.WriteString(")\r\n")
		_ = x.c.SetDeadline(time.Now().Add(15 * time.Minute))
	}
	return true
}

func imapLiteral(b *bytes.Buffer, label string, data []byte) {
	fmt.Fprintf(b, "%s {%d}\r\n", label, len(data))
	b.Write(data)
}

// imapSection находит часть письма: "", "1.2", "HEADER", "1.MIME", "TEXT",
// "HEADER.FIELDS (FROM TO)".
func imapSection(p *mimePart, spec string) ([]byte, bool) {
	top := true
	for spec != "" {
		num, rest, _ := strings.Cut(spec, ".")
		n, err := strconv.Atoi(num)
		if err != nil {
			break
		}
		if !top && p.Type == "message/rfc822" && len(p.Parts) == 1 {
			p, top = p.Parts[0], true
		}
		switch {
		case p.multipart() && n >= 1 && n <= len(p.Parts):
			p = p.Parts[n-1]
		case !p.multipart() && top && n == 1:
		default:
			return nil, false
		}
		top, spec = false, rest
	}
	msg := p
	if !top && spec != "" && spec != "MIME" {
		if p.Type != "message/rfc822" || len(p.Parts) != 1 {
			return nil, false
		}
		msg = p.Parts[0]
	}
	switch {
	case spec == "" && top:
		return p.Raw, true
	case spec == "":
		return p.body(), true
	case spec == "MIME":
		return p.head(), true
	case spec == "HEADER":
		return msg.head(), true
	case spec == "TEXT":
		return msg.body(), true
	case strings.HasPrefix(spec, "HEADER.FIELDS"):
		kind, names, _ := strings.Cut(spec, "(")
		except := strings.TrimSpace(kind) == "HEADER.FIELDS.NOT"
		want := map[string]bool{}
		for _, n := range strings.Fields(strings.TrimSuffix(names, ")")) {
			want[strings.Trim(n, `"`)] = true
		}
		var b bytes.Buffer
		fields, _ := splitHeaders(msg.head())
		for _, f := range fields {
			k, _, _ := strings.Cut(f, ":")
			if want[strings.ToUpper(strings.TrimSpace(k))] != except {
				b.WriteString(f)
			}
		}
		b.WriteString("\r\n")
		return b.Bytes(), true
	}
	return nil, false
}

// imapQuote — строка ответа; пустая превращается в "".
func imapQuote(s string) string {
	plain := len(s) < 900
	for i := 0; i < len(s); i++ {
		plain = plain && s[i] >= 0x20 && s[i] < 0x7f
	}
	if !plain {
		return fmt.Sprintf("{%d}\r\n%s", len(s), s)
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func imapOrNil(s string) string {
	if s == "" {
		return "NIL"
	}
	return imapQuote(s)
}

func imapEnvelope(p *mimePart) string {
	addrs := func(names ...string) string {
		for _, n := range names {
			var b strings.Builder
			for _, a := range mailAddrs(p.get(n)) {
				local, host := a[1], ""
				if i := strings.LastIndexByte(local, '@'); i >= 0 {
					local, host = local[:i], local[i+1:]
				}
				b.WriteString("(" + imapOrNil(a[0]) + " NIL " + imapOrNil(local) + " " + imapOrNil(host) + ")")
			}
			if b.Len() > 0 {
				return "(" + b.String() + ")"
			}
		}
		return "NIL"
	}
	return "(" + strings.Join([]string{
		imapOrNil(p.get("Date")), imapOrNil(p.get("Subject")), addrs("From"), addrs("Sender", "From"), addrs("Reply-To", "From"),
		addrs("To"), addrs("Cc"), addrs("Bcc"), imapOrNil(p.get("In-Reply-To")), imapOrNil(p.get("Message-Id")),
	}, " ") + ")"
}

func imapParams(m map[string]string) string {
	if len(m) == 0 {
		return "NIL"
	}
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, imapQuote(strings.ToUpper(k)), imapQuote(mime.BEncoding.Encode("utf-8", m[k])))
	}
	return "(" + strings.Join(out, " ") + ")"
}

func imapStructure(p *mimePart, ext bool) string {
	typ, sub, _ := strings.Cut(strings.ToUpper(p.Type), "/")
	disp := "NIL"
	if d := p.get("Content-Disposition"); d != "" {
		kind, rest, _ := strings.Cut(d, ";")
		_, m := mediaType("x/x;" + rest)
		disp = "(" + imapQuote(strings.ToUpper(strings.TrimSpace(kind))) + " " + imapParams(m) + ")"
	}
	if p.multipart() {
		var b strings.Builder
		for _, c := range p.Parts {
			b.WriteString(imapStructure(c, ext))
		}
		s := "(" + b.String() + " " + imapQuote(sub)
		if ext {
			s += " " + imapParams(p.Params) + " " + disp + " NIL NIL"
		}
		return s + ")"
	}
	params := p.Params
	if typ == "MULTIPART" || sub == "" { // границы потерялись, показываем как текст
		typ, sub, params = "TEXT", "PLAIN", nil
	}
	if typ == "TEXT" && params["charset"] == "" {
		params = maps.Clone(params)
		if params == nil {
			params = map[string]string{}
		}
		params["charset"] = "us-ascii"
	}
	enc := strings.ToUpper(p.get("Content-Transfer-Encoding"))
	if enc == "" {
		enc = "7BIT"
	}
	body := p.body()
	s := fmt.Sprintf("(%s %s %s %s %s %s %d", imapQuote(typ), imapQuote(sub), imapParams(params),
		imapOrNil(p.get("Content-Id")), imapOrNil(p.get("Content-Description")), imapQuote(enc), len(body))
	lines := bytes.Count(body, []byte("\n"))
	if typ == "MESSAGE" && sub == "RFC822" && len(p.Parts) == 1 {
		s += fmt.Sprintf(" %s %s %d", imapEnvelope(p.Parts[0]), imapStructure(p.Parts[0], ext), lines)
	} else if typ == "TEXT" {
		s += fmt.Sprintf(" %d", lines)
	}
	if ext {
		s += " NIL " + disp + " NIL NIL"
	}
	return s + ")"
}

// ---------------------------------------------------------------------------
// Имена папок не латиницей: UTF-7 в варианте IMAP
// ---------------------------------------------------------------------------

var imapB64 = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,").WithPadding(base64.NoPadding)

func imapEncodeName(s string) string {
	var b strings.Builder
	var wide []uint16
	flush := func() {
		if len(wide) == 0 {
			return
		}
		raw := make([]byte, 0, len(wide)*2)
		for _, u := range wide {
			raw = append(raw, byte(u>>8), byte(u))
		}
		b.WriteString("&" + imapB64.EncodeToString(raw) + "-")
		wide = nil
	}
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			wide = utf16.AppendRune(wide, c)
			continue
		}
		flush()
		if b.WriteRune(c); c == '&' {
			b.WriteByte('-')
		}
	}
	flush()
	return b.String()
}

func imapDecodeName(s string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '&')
		if i < 0 {
			break
		}
		end := strings.IndexByte(s[i:], '-')
		if end < 0 {
			break
		}
		b.WriteString(s[:i])
		if code := s[i+1 : i+end]; code == "" {
			b.WriteByte('&')
		} else if raw, err := imapB64.DecodeString(code); err == nil {
			wide := make([]uint16, 0, len(raw)/2)
			for k := 0; k+1 < len(raw); k += 2 {
				wide = append(wide, uint16(raw[k])<<8|uint16(raw[k+1]))
			}
			b.WriteString(string(utf16.Decode(wide)))
		}
		s = s[i+end+1:]
	}
	b.WriteString(s)
	return b.String()
}

// ============================================================================
// ПОЧТА: чтение и отправка в браузере
// ============================================================================

const mailFilesMax = 24 << 20 // вложения одного письма: в base64 они вырастут на треть

// mailDraft — письмо, которое пишут в браузере или составляет сам сайт.
type mailDraft struct {
	From, FromName    string
	To, Cc, Bcc       []string // готовые к записи адреса; Bcc попадает только в черновик
	Subject, Text     string
	InReplyTo, Thread string
	Files             []draftFile
}

type draftFile struct {
	Name, Type string
	Data       []byte
}

// mailName — адрес с именем для заголовка письма.
func mailName(name, addr string) string {
	if name = oneLine(name, 100); name == "" {
		return addr
	}
	if enc := mime.BEncoding.Encode("utf-8", name); enc != name {
		name = strings.ReplaceAll(enc, "?= =?", "?=\r\n =?")
	} else {
		name = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name) + `"`
	}
	return name + " <" + addr + ">"
}

func buildMail(d mailDraft) []byte {
	var b bytes.Buffer
	line := func(k, v string) {
		if v != "" {
			b.WriteString(k + ": " + v + "\r\n")
		}
	}
	line("From", mailName(d.FromName, d.From))
	line("To", strings.Join(d.To, ",\r\n "))
	line("Cc", strings.Join(d.Cc, ",\r\n "))
	line("Bcc", strings.Join(d.Bcc, ",\r\n "))
	line("Subject", strings.ReplaceAll(mime.BEncoding.Encode("utf-8", oneLine(d.Subject, 300)), "?= =?", "?=\r\n =?"))
	line("Date", time.Now().Format(time.RFC1123Z))
	line("Message-ID", "<"+randomID()+randomID()+"@"+domainOf(d.From)+">")
	line("In-Reply-To", d.InReplyTo)
	line("References", d.Thread)
	line("MIME-Version", "1.0")
	text := "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64Lines(string(crlf([]byte(d.Text)))) + "\r\n"
	if len(d.Files) == 0 {
		b.WriteString(text)
		return b.Bytes()
	}
	edge := "wh-" + randomID() + randomID()
	line("Content-Type", `multipart/mixed; boundary="`+edge+`"`)
	b.WriteString("\r\n--" + edge + "\r\n" + text)
	for _, f := range d.Files {
		t, _, err := mime.ParseMediaType(f.Type)
		if err != nil || !strings.Contains(t, "/") || strings.HasPrefix(t, "multipart/") || strings.HasPrefix(t, "message/") {
			t = "application/octet-stream"
		}
		b.WriteString("--" + edge + "\r\n")
		line("Content-Type", t)
		line("Content-Transfer-Encoding", "base64")
		line("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": oneLine(f.Name, 150)}))
		b.WriteString("\r\n" + base64Lines(string(f.Data)) + "\r\n")
	}
	b.WriteString("--" + edge + "--\r\n")
	return b.Bytes()
}

// mailRcpts разбирает поле «Кому»: вид для заголовка и сами адреса.
func mailRcpts(s string) (shown, addrs []string, err error) {
	for _, a := range mailAddrs(oneLine(s, 10_000)) {
		addr := addrOnly(a[1])
		if addr == "" {
			return nil, nil, fmt.Errorf("Адрес «%s» записан неправильно.", cutText(a[1], 60))
		}
		shown, addrs = append(shown, mailName(a[0], addr)), append(addrs, addr)
	}
	return shown, addrs, nil
}

type mailTab struct {
	Name, Title string
	N           int
	On          bool
}

type mailPage struct {
	S       siteSettings
	Title   string
	Ver     string
	Addr    string
	CSRF    string
	Ok, Err string
	Folder  string
	Tabs    []mailTab
	D       map[string]any
}

// mailCtx — один запрос владельца ящика.
type mailCtx struct {
	a    *siteApp
	w    http.ResponseWriter
	r    *http.Request
	b    *mailBox
	sess *siteSession
}

func (c *mailCtx) page(tpl, title, folder string, d map[string]any) {
	v := &mailPage{S: c.a.settings(), Title: title, Ver: panelVersion(), Addr: c.a.mbox.address(c.b), CSRF: c.sess.CSRF, Folder: folder, D: d}
	v.Ok, v.Err = c.a.takeNote(c.w, c.r)
	if e, _ := d["Err"].(string); e != "" {
		v.Err = e
	}
	for _, f := range c.a.mbox.folders(c.b.Local) {
		n := 0
		if f != "Sent" && f != "Trash" && f != "Drafts" {
			n = c.a.mbox.unread(c.b.Local, f)
		}
		v.Tabs = append(v.Tabs, mailTab{Name: f, Title: folderTitle(f), N: n, On: f == folder})
	}
	c.a.render(c.w, http.StatusOK, tpl, v)
}

// done возвращает к списку писем с сообщением.
func (c *mailCtx) done(folder string, err error, text string) {
	if err != nil {
		c.a.note(c.w, false, err.Error())
	} else if text != "" {
		c.a.note(c.w, true, text)
	}
	http.Redirect(c.w, c.r, "/mail?f="+url.QueryEscape(folder), http.StatusSeeOther)
}

func (a *siteApp) serveWebmail(w http.ResponseWriter, r *http.Request, p string) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", panelCSP)
	h.Set("X-Robots-Tag", "noindex")
	set := a.settings()
	if !set.MailOn || set.Domain == "" {
		a.pubMessage(w, r, http.StatusNotFound, "Почта не включена", "Владелец сайта может включить её в панели, в разделе «Почта».")
		return
	}
	post := r.Method == http.MethodPost
	if !post && r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Так не получится", http.StatusMethodNotAllowed)
		return
	}
	if post {
		if err := a.cross.Check(r); err != nil {
			http.Error(w, "Запрос пришёл с другого сайта", http.StatusForbidden)
			return
		}
	}
	sess := a.session(r, cookieMail)
	c := &mailCtx{a: a, w: w, r: r, sess: sess}
	if sess != nil {
		c.b = a.mbox.box(sess.Box)
	}
	sub := strings.Trim(strings.TrimPrefix(p, "/mail"), "/")
	if c.b == nil {
		v := &mailPage{S: set, Title: "Вход в почту", Ver: panelVersion()}
		if post && sub == "login" {
			b, err := a.mbox.login(r.Context(), clientIP(r), r.FormValue("user"), r.FormValue("password"))
			if err == nil {
				err = a.startSession(w, r, cookieMail, siteSession{Box: b.Local}, 14*24*time.Hour)
			}
			if err == nil {
				http.Redirect(w, r, "/mail", http.StatusSeeOther)
				return
			}
			v.Err = err.Error()
		}
		a.render(w, http.StatusOK, "m-login", v)
		return
	}
	if post && !secureTokenEqual(r.FormValue("csrf"), sess.CSRF) {
		c.done("INBOX", errors.New("Страница устарела, повторите."), "")
		return
	}
	switch {
	case sub == "read" && !post:
		c.read()
	case sub == "body" && !post:
		c.body()
	case sub == "file" && !post:
		c.file()
	case sub == "new" && !post:
		c.compose()
	case sub == "send" && post:
		c.send()
	case sub == "act" && post:
		c.act()
	case sub == "folder" && post:
		c.folder()
	case sub == "settings":
		c.settings(post)
	case sub == "logout" && post:
		a.endSession(w, r, cookieMail)
		http.Redirect(w, r, "/mail", http.StatusSeeOther)
	case sub == "" && !post:
		c.list()
	default:
		http.Redirect(w, r, "/mail", http.StatusSeeOther)
	}
}

const mailsPerPage = 50

func (c *mailCtx) list() {
	folder := c.r.FormValue("f")
	items, _, _, ok := c.a.mbox.folder(c.b.Local, folder)
	if !ok {
		folder = "INBOX"
		items, _, _, _ = c.a.mbox.folder(c.b.Local, folder)
	}
	slices.Reverse(items) // новые сверху
	q := oneLine(c.r.FormValue("q"), 100)
	if q != "" {
		words := strings.Fields(strings.ToLower(q))
		items = slices.DeleteFunc(items, func(it *mailItem) bool {
			text := strings.ToLower(it.From + " " + it.To + " " + it.Subject + " " + it.Snippet)
			return slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(text, w) })
		})
	}
	page, _ := strconv.Atoi(c.r.FormValue("p"))
	page = min(max(page, 1), len(items)/mailsPerPage+1)
	from := (page - 1) * mailsPerPage
	shown := items[from:min(from+mailsPerPage, len(items))]
	link := func(n int) string {
		return "/mail?" + url.Values{"f": {folder}, "q": {q}, "p": {strconv.Itoa(n)}}.Encode()
	}
	d := map[string]any{"Items": shown, "Q": q, "Out": folder == "Sent" || folder == "Drafts", "Total": len(items),
		"Own": !systemFolder(folder), "Bin": folder == "Trash" || folder == "Junk", "Newer": "", "Older": ""}
	if page > 1 {
		d["Newer"] = link(page - 1)
	}
	if from+mailsPerPage < len(items) {
		d["Older"] = link(page + 1)
	}
	c.page("m-list", folderTitle(folder), folder, d)
}

// load находит письмо из запроса.
func (c *mailCtx) load(id string) (*mailItem, *mimePart, error) {
	it := c.a.mbox.get(c.b.Local, id)
	if it == nil {
		return nil, nil, errors.New("Такого письма нет.")
	}
	raw, err := c.a.mbox.raw(it)
	if err != nil {
		c.a.lg.Errorf("почта: письмо %s не читается: %v", it.ID, err)
		return nil, nil, errors.New("Письмо не читается с диска.")
	}
	return it, parseMIME(raw), nil
}

func (c *mailCtx) read() {
	it, p, err := c.load(c.r.FormValue("id"))
	if err != nil {
		c.done("INBOX", err, "")
		return
	}
	if !it.Seen {
		_ = c.a.mbox.update(c.b.Local, []string{it.ID}, func(it *mailItem) { it.Seen = true })
	}
	v := p.view()
	title := it.Subject
	if title == "" {
		title = "(без темы)"
	}
	c.page("m-read", title, it.Folder, map[string]any{
		"It": it, "Text": linkText(v.Text), "HTML": v.HTML != "", "Files": v.Files,
		"Pictures": c.r.FormValue("img") == "1", "Cc": showAddrs(p.get("Cc")), "To": showAddrs(p.get("To")),
		"Remote": remoteImage.MatchString(v.HTML),
	})
}

var (
	remoteImage = regexp.MustCompile(`(?i)<img[^>]+src\s*=\s*["']?\s*https?:`)
	plainURL    = regexp.MustCompile(`https?://[^\s<>"']+[^\s<>"'.,;:!?)\]]`)
)

// linkText превращает адреса в тексте письма в ссылки.
func linkText(s string) template.HTML {
	var b strings.Builder
	for {
		m := plainURL.FindStringIndex(s)
		if m == nil {
			break
		}
		u := html.EscapeString(s[m[0]:m[1]])
		b.WriteString(html.EscapeString(s[:m[0]]) + `<a href="` + u + `" target="_blank" rel="noopener noreferrer">` + u + `</a>`)
		s = s[m[1]:]
	}
	b.WriteString(html.EscapeString(s))
	return template.HTML(b.String())
}

// body — письмо в HTML внутри отдельного окна без прав: без скриптов, без
// доступа к сайту и, пока человек не разрешил, без картинок из сети.
func (c *mailCtx) body() {
	_, p, err := c.load(c.r.FormValue("id"))
	if err != nil {
		http.Error(c.w, err.Error(), http.StatusNotFound)
		return
	}
	v := p.view()
	text := sanitizeHTML(v.HTML, true)
	leaves := p.leaves()
	for _, f := range v.Files {
		if f.CID != "" && strings.HasPrefix(f.Type, "image/") && f.Type != "image/svg+xml" && f.Size < 5<<20 {
			data := "data:" + f.Type + ";base64," + base64.StdEncoding.EncodeToString(leaves[f.N].decoded())
			text = strings.ReplaceAll(text, `src="cid:`+html.EscapeString(f.CID)+`"`, `src="`+data+`"`)
		}
	}
	img := "data:"
	if c.r.FormValue("img") == "1" {
		img = "data: https: http:"
	}
	h := c.w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src "+img+
		"; frame-ancestors 'self'; sandbox allow-popups allow-popups-to-escape-sandbox")
	_, _ = io.WriteString(c.w, `<!doctype html><meta charset="utf-8"><style>body{font:15px/1.5 system-ui,sans-serif;margin:8px;overflow-wrap:anywhere;background:#fff;color:#111}img{max-width:100%;height:auto}</style>`+text)
}

func (c *mailCtx) file() {
	_, p, err := c.load(c.r.FormValue("id"))
	n, nerr := strconv.Atoi(c.r.FormValue("n"))
	if err != nil || nerr != nil {
		http.Error(c.w, "Файл не найден", http.StatusNotFound)
		return
	}
	for _, f := range p.view().Files {
		if f.N != n {
			continue
		}
		part := p.leaves()[n]
		data := part.decoded()
		if part.Type == "message/rfc822" {
			data = part.body()
		}
		h := c.w.Header()
		h.Set("Content-Type", "application/octet-stream") // чужой файл только скачивается
		h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.Name}))
		h.Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = c.w.Write(data)
		return
	}
	http.Error(c.w, "Файл не найден", http.StatusNotFound)
}

// compose открывает новое письмо, ответ, пересылку или черновик.
func (c *mailCtx) compose() {
	d := map[string]any{"To": oneLine(c.r.FormValue("to"), 500), "Cc": "", "Bcc": "", "Subject": "", "Text": "",
		"Re": "", "Fw": "", "Draft": "", "Files": []mailFile(nil), "Max": humanBytes(mailFilesMax)}
	sign := ""
	if c.b.Sign != "" {
		sign = "\n\n--\n" + c.b.Sign
	}
	d["Text"] = sign
	title := "Новое письмо"
	for _, kind := range []string{"re", "all", "fw", "d"} {
		id := c.r.FormValue(kind)
		if id == "" {
			continue
		}
		it, p, err := c.load(id)
		if err != nil {
			c.done("INBOX", err, "")
			return
		}
		v := p.view()
		text := v.Text
		if text == "" {
			text = htmlToText(v.HTML)
		}
		if kind == "d" {
			title = "Черновик"
			d["To"], d["Cc"], d["Bcc"] = showAddrs(p.get("To")), showAddrs(p.get("Cc")), showAddrs(p.get("Bcc"))
			d["Subject"], d["Text"], d["Draft"], d["Files"] = it.Subject, text, it.ID, v.Files
			break
		}
		if kind == "fw" {
			title = "Переслать"
			d["Subject"], d["Fw"], d["Files"] = withPrefix("Fwd: ", it.Subject), it.ID, v.Files
			d["Text"] = fmt.Sprintf("%s\n\n---------- Пересланное письмо ----------\nОт: %s\nКому: %s\nДата: %s\nТема: %s\n\n%s",
				sign, it.From, it.To, ruDateTime(it.Date), it.Subject, text)
			break
		}
		title = "Ответ"
		to := p.get("Reply-To")
		if to == "" {
			to = p.get("From")
		}
		if it.Folder == "Sent" {
			to = p.get("To")
		}
		d["To"], d["Subject"], d["Re"] = showAddrs(to), withPrefix("Re: ", it.Subject), it.ID
		if kind == "all" {
			var cc []string
			for _, a := range append(mailAddrs(p.get("To")), mailAddrs(p.get("Cc"))...) {
				if !c.a.mbox.owns(c.b, a[1]) && !strings.Contains(strings.ToLower(to), strings.ToLower(a[1])) {
					cc = append(cc, a[1])
				}
			}
			d["Cc"] = strings.Join(cc, ", ")
		}
		d["Text"] = fmt.Sprintf("\n%s\n\n%s, %s:\n> %s", sign, ruDateTime(it.Date), it.From, strings.ReplaceAll(text, "\n", "\n> "))
		break
	}
	c.page("m-new", title, "new", d)
}

func withPrefix(prefix, s string) string {
	if strings.HasPrefix(strings.ToLower(s), strings.ToLower(strings.TrimSpace(prefix))) {
		return s
	}
	return prefix + s
}

var htmlBreaks = regexp.MustCompile(`(?i)<(?:br|/p|/div|/li|/tr|/h[1-6])[^>]*>`)

// htmlToText делает из письма в HTML текст для ответа.
func htmlToText(s string) string {
	var out []string
	for line := range strings.SplitSeq(htmlBreaks.ReplaceAllString(sanitizeHTML(s, true), "\x00"), "\x00") {
		out = append(out, html.UnescapeString(plainText(line, 0)))
	}
	return strings.TrimSpace(cutText(strings.Join(out, "\n"), 50_000))
}

func (c *mailCtx) send() {
	get := func(k string) string { return c.r.FormValue(k) }
	save := get("save") != "" // кнопка «В черновики»
	dr := mailDraft{From: c.a.mbox.address(c.b), FromName: c.b.Name, Subject: get("subject"), Text: get("text")}
	var rcpt []string
	fail := func(err error) { // вернуть человеку всё, что он написал
		c.page("m-new", "Новое письмо", "new", map[string]any{"To": get("to"), "Cc": get("cc"), "Bcc": get("bcc"),
			"Subject": get("subject"), "Text": get("text"), "Re": get("re"), "Fw": get("fw"), "Draft": get("draft"),
			"Files": []mailFile(nil), "Max": humanBytes(mailFilesMax), "Err": err.Error()})
	}
	for _, f := range []struct {
		name string
		dst  *[]string
	}{{"to", &dr.To}, {"cc", &dr.Cc}, {"bcc", &dr.Bcc}} {
		shown, addrs, err := mailRcpts(get(f.name))
		if err != nil && !save {
			fail(err)
			return
		}
		*f.dst, rcpt = shown, append(rcpt, addrs...)
	}
	if !save && (len(rcpt) == 0 || len(rcpt) > 100) {
		fail(errors.New("Укажите от одного до ста получателей."))
		return
	}
	// Вложения пересылаемого письма и черновика остаются, если их не убрали.
	total := 0
	for _, kind := range []string{"fw", "draft"} {
		if get(kind) == "" {
			continue
		}
		_, p, err := c.load(get(kind))
		if err != nil {
			continue
		}
		leaves := p.leaves()
		for _, f := range p.view().Files {
			if slices.Contains(c.r.Form["keep"], strconv.Itoa(f.N)) {
				data := leaves[f.N].decoded()
				if f.Type == "message/rfc822" {
					data = leaves[f.N].body()
				}
				total += len(data)
				dr.Files = append(dr.Files, draftFile{Name: f.Name, Type: f.Type, Data: data})
			}
		}
	}
	if c.r.MultipartForm != nil {
		for _, fh := range c.r.MultipartForm.File["files"] {
			if total += int(min(fh.Size, 1<<30)); total > mailFilesMax {
				break
			}
			f, err := fh.Open()
			if err != nil {
				fail(err)
				return
			}
			data, err := io.ReadAll(f)
			f.Close()
			if err != nil {
				fail(err)
				return
			}
			dr.Files = append(dr.Files, draftFile{Name: fh.Filename, Type: mime.TypeByExtension(extOf(fh.Filename)), Data: data})
		}
	}
	if total > mailFilesMax {
		fail(fmt.Errorf("Вложения слишком большие: вместе до %s.", humanBytes(mailFilesMax)))
		return
	}
	if re := c.a.mbox.get(c.b.Local, get("re")); re != nil && re.MsgID != "" {
		dr.InReplyTo, dr.Thread = "<"+re.MsgID+">", "<"+re.MsgID+">"
	}

	if save {
		if _, err := c.a.mbox.add(c.b.Local, "Drafts", buildMail(dr), mailItem{Seen: true, Draft: true}); err != nil {
			fail(err)
			return
		}
		c.dropDraft()
		c.done("Drafts", nil, "Черновик сохранён.")
		return
	}
	dr.Bcc = nil
	raw := buildMail(dr)
	if err := c.a.sendRaw(c.b.Local, dr.From, rcpt, raw); err != nil {
		fail(err)
		return
	}
	if _, err := c.a.mbox.add(c.b.Local, "Sent", raw, mailItem{Seen: true}); err != nil {
		c.a.lg.Errorf("почта: копия отправленного: %v", err)
	}
	if id := get("re"); id != "" {
		_ = c.a.mbox.update(c.b.Local, []string{id}, func(it *mailItem) { it.Answered = true })
	}
	c.dropDraft()
	c.done("INBOX", nil, "Письмо отправлено. Если оно не дойдёт, сюда придёт сообщение.")
}

func (c *mailCtx) dropDraft() {
	if it := c.a.mbox.get(c.b.Local, c.r.FormValue("draft")); it != nil && it.Folder == "Drafts" {
		_ = c.a.mbox.remove(c.b.Local, []string{it.ID})
	}
}

func extOf(name string) string {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return strings.ToLower(name[i:])
	}
	return ""
}

// act — кнопки над списком писем и внутри письма.
func (c *mailCtx) act() {
	box, st := c.b.Local, c.a.mbox
	folder, do := c.r.FormValue("f"), c.r.FormValue("do")
	ids := c.r.Form["id"]
	if do == "empty" && (folder == "Trash" || folder == "Junk") {
		items, _, _, _ := st.folder(box, folder)
		ids = nil
		for _, it := range items {
			ids = append(ids, it.ID)
		}
		c.done(folder, st.remove(box, ids), "Папка очищена.")
		return
	}
	if len(ids) == 0 {
		c.done(folder, errors.New("Сначала отметьте письма."), "")
		return
	}
	mark := func(fn func(*mailItem)) { c.done(folder, st.update(box, ids, fn), "") }
	move := func(to, text string) {
		_, err := st.move(box, ids, to)
		c.done(folder, err, text)
	}
	switch do {
	case "seen":
		mark(func(it *mailItem) { it.Seen = true })
	case "unseen":
		mark(func(it *mailItem) { it.Seen = false })
	case "flag":
		mark(func(it *mailItem) { it.Flagged = !it.Flagged })
	case "spam":
		move("Junk", "Перенесено в спам.")
	case "inbox":
		move("INBOX", "Перенесено во входящие.")
	case "delete":
		if folder == "Trash" || folder == "Junk" {
			c.done(folder, st.remove(box, ids), "Удалено.")
			return
		}
		move("Trash", "Перенесено в корзину.")
	case "move":
		to := c.r.FormValue("to")
		if _, _, _, ok := st.folder(box, to); !ok {
			c.done(folder, errors.New("Выберите папку."), "")
			return
		}
		move(to, "Перенесено: "+folderTitle(to)+".")
	default:
		c.done(folder, nil, "")
	}
}

func (c *mailCtx) folder() {
	name := strings.TrimSpace(c.r.FormValue("name"))
	if c.r.FormValue("do") == "delete" {
		c.done("INBOX", c.a.mbox.deleteFolder(c.b.Local, name), "Папка удалена, её письма в корзине.")
		return
	}
	if err := c.a.mbox.createFolder(c.b.Local, name); err != nil {
		c.done("INBOX", err, "")
		return
	}
	c.done(strings.Trim(name, "/"), nil, "Папка создана.")
}

func (c *mailCtx) settings(post bool) {
	if post {
		b := *c.b
		b.Name, b.Sign, b.Forward = c.r.FormValue("name"), c.r.FormValue("sign"), c.r.FormValue("forward")
		pass := c.r.FormValue("password")
		var err error
		if pass != "" {
			if _, e := c.a.mbox.login(c.r.Context(), clientIP(c.r), b.Local, c.r.FormValue("old")); e != nil {
				err = errors.New("Старый пароль не подошёл.")
			}
		}
		if err == nil {
			err = c.a.mbox.saveBox(b, pass)
		}
		if err != nil {
			c.a.note(c.w, false, err.Error())
		} else {
			c.a.note(c.w, true, "Сохранено.")
		}
		http.Redirect(c.w, c.r, "/mail/settings", http.StatusSeeOther)
		return
	}
	n, size := c.a.mbox.usage(c.b.Local)
	c.page("m-settings", "Настройки ящика", "settings", map[string]any{
		"Box": c.b, "Count": n, "Size": humanBytes(size), "Quota": humanBytes(mailQuota), "Ports": c.a.mx.status(),
	})
}

// ============================================================================
// ВНЕШНИЙ ВИД САЙТА
// ============================================================================

type siteTheme struct{ ID, Title, BG, Card, Text, Muted, Line string }

var siteThemes = []siteTheme{
	{"light", "Светлая", "#ffffff", "#ffffff", "#1b1f24", "#5d6672", "#e3e6ea"},
	{"warm", "Тёплая", "#fbf7f0", "#fffdf9", "#2b241c", "#75695b", "#e8dfd1"},
	{"mint", "Мятная", "#f3f9f7", "#ffffff", "#17302b", "#54716a", "#d5e6e1"},
	{"night", "Тёмная", "#12151a", "#191d24", "#e8eaed", "#9aa3af", "#2b313b"},
	{"ink", "Чёрно-белая", "#ffffff", "#f5f5f5", "#000000", "#555555", "#d0d0d0"},
}

// siteFonts — шрифты, которые уже есть на устройствах: ничего не загружается.
var siteFonts = map[string]string{
	"sans":  `system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif`,
	"serif": `Georgia,"Noto Serif","Times New Roman",serif`,
	"soft":  `"Trebuchet MS","Segoe UI",Verdana,sans-serif`,
	"mono":  `ui-monospace,"Cascadia Mono","Segoe UI Mono",Menlo,Consolas,monospace`,
}

// inkOn — цвет надписи на кнопке: чёрный или белый, что лучше видно.
func inkOn(hex string) string {
	if !hexColor.MatchString(hex) {
		return "#ffffff"
	}
	n, _ := strconv.ParseUint(hex[1:], 16, 32)
	r, g, b := n>>16, n>>8&0xff, n&0xff
	if r*299+g*587+b*114 > 150_000 {
		return "#111111"
	}
	return "#ffffff"
}

func siteCSS(set siteSettings) string {
	t := siteThemes[0]
	for _, x := range siteThemes {
		if x.ID == set.Theme {
			t = x
		}
	}
	font := siteFonts[set.Font]
	if font == "" {
		font = siteFonts["sans"]
	}
	return ":root{--bg:" + t.BG + ";--card:" + t.Card + ";--text:" + t.Text + ";--muted:" + t.Muted + ";--line:" + t.Line +
		";--accent:" + set.Accent + ";--ink:" + inkOn(set.Accent) + ";--font:" + font + "}\n" + siteBaseCSS + "\n" + set.CSS
}

const siteBaseCSS = `*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;background:var(--bg);color:var(--text);font:17px/1.65 var(--font);overflow-wrap:break-word}
.wrap{width:100%;max-width:1080px;margin:0 auto;padding-left:20px;padding-right:20px}
main{flex:1;padding-top:40px;padding-bottom:64px}
article,.narrow{max-width:760px}
a{color:var(--accent);text-underline-offset:.15em}
a:focus-visible,button:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
h1,h2,h3{line-height:1.2;margin:1.6em 0 .5em;text-wrap:balance}
h1{font-size:clamp(28px,4.5vw,42px);margin-top:0}
h2{font-size:clamp(22px,3vw,28px)}
h3{font-size:20px}
img,video{max-width:100%;height:auto;border-radius:10px}
audio{width:100%}
.cover{width:100%;max-height:420px;object-fit:cover;margin-bottom:24px}
hr{border:0;border-top:1px solid var(--line);margin:32px 0}
blockquote{margin:24px 0;padding:4px 0 4px 20px;border-left:4px solid var(--accent);color:var(--muted)}
pre{overflow-x:auto;padding:14px 16px;background:var(--card);border:1px solid var(--line);border-radius:10px;font-size:15px}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.92em}
table{border-collapse:collapse;width:100%}
th,td{padding:9px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
.scroll{overflow-x:auto;margin:20px 0}
small,.muted{color:var(--muted)}
.top{background:var(--card);border-bottom:1px solid var(--line)}
.bar{display:flex;flex-wrap:wrap;align-items:center;gap:8px 28px;padding-top:14px;padding-bottom:14px}
.brand{margin-right:auto;font-size:20px;font-weight:700;color:var(--text);text-decoration:none}
.brand img{display:block;max-height:46px;border-radius:0}
.bar nav{display:flex;flex-wrap:wrap;gap:4px 20px}
.bar nav a{padding:4px 0;color:var(--text);text-decoration:none;border-bottom:2px solid transparent}
.bar nav a:hover,.bar nav a.on{border-color:var(--accent)}
.btn,button{display:inline-block;padding:11px 20px;border:0;border-radius:9px;background:var(--accent);color:var(--ink);font:inherit;font-weight:600;text-decoration:none;cursor:pointer}
.btn:hover,button:hover{filter:brightness(1.08)}
button.link{padding:0;background:none;color:var(--accent);font-weight:400;text-decoration:underline}
form.f{margin:24px 0;max-width:560px}
form.f label{display:block;margin:14px 0}
input,textarea,select{display:block;width:100%;margin-top:5px;padding:11px 12px;border:1px solid var(--line);border-radius:9px;background:var(--bg);color:inherit;font:inherit}
form.f label.check{display:flex;gap:10px;align-items:baseline}
.check input{width:auto;margin:0}
.req{color:#c62828}
.hp{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}
.ok,.bad,.note{padding:12px 16px;border-radius:9px;border:1px solid var(--line);background:var(--card)}
.ok{border-color:#2e7d32}
.bad{border-color:#c62828}
.cards{display:grid;gap:36px;max-width:760px}
.cards h2{margin:0 0 6px}
.cards h2 a{color:var(--text);text-decoration:none}
.cards h2 a:hover{color:var(--accent)}
.cards p{margin:8px 0}
.cards img{width:100%;max-height:320px;object-fit:cover}
.pager{display:flex;gap:20px;margin-top:40px}
.find{display:flex;gap:10px;max-width:560px;margin-bottom:32px}
.find input{margin:0}
ul.posts{padding-left:20px}
footer{border-top:1px solid var(--line);color:var(--muted);font-size:15px}
footer .wrap{display:flex;flex-wrap:wrap;gap:6px 24px;padding-top:22px;padding-bottom:26px;white-space:pre-line}
footer span{margin-right:auto}
footer a{color:inherit}`

const siteTemplates = `
{{define "s-top"}}<!doctype html>
<html lang="{{.S.Lang}}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}}</title>
{{if .Desc}}<meta name="description" content="{{.Desc}}">{{end}}
{{if .NoIndex}}<meta name="robots" content="noindex">{{else}}<link rel="canonical" href="{{.Canonical}}">{{end}}
<meta property="og:site_name" content="{{.S.Name}}"><meta property="og:title" content="{{.Title}}">
{{if .Desc}}<meta property="og:description" content="{{.Desc}}">{{end}}{{if .Image}}<meta property="og:image" content="{{.Image}}">{{end}}
<link rel="icon" href="/_/icon.svg" type="image/svg+xml">
<link rel="alternate" type="application/rss+xml" title="{{.S.Name}}" href="/feed.xml">
<link rel="stylesheet" href="/_/site.css?v={{.CSSVer}}">
{{.Head}}
</head><body>
<header class="top"><div class="wrap bar">
<a class="brand" href="/">{{if .S.Logo}}<img src="{{.S.Logo}}" alt="{{.S.Name}}">{{else}}{{.S.Name}}{{end}}</a>
<nav>{{range .Menu}}<a href="{{link .URL}}"{{if .On}} class="on"{{end}}>{{.Title}}</a>{{end}}
{{if .User}}<a href="/account">{{.User.Title}}</a>{{else if .S.Register}}<a href="/login">Войти</a>{{end}}</nav>
</div></header>
<main class="wrap">
{{end}}

{{define "s-bottom"}}</main>
<footer><div class="wrap"><span>{{if .S.Footer}}{{.S.Footer}}{{else}}© {{.Year}} {{.S.Name}}{{end}}</span><a href="/search">Поиск</a>{{if .User}}{{if .User.Staff}}<a href="/panel/">Панель</a>{{end}}{{end}}</div></footer>
</body></html>
{{end}}

{{define "s-page"}}{{template "s-top" .}}
<article>
{{if .Page.Hidden}}<p class="note">{{if .Page.Draft}}Это черновик.{{else}}Эта запись выйдет позже.{{end}} Посетители её пока не видят.</p>{{end}}
{{if .Page.Cover}}<img class="cover" src="{{.Page.Cover}}" alt="">{{end}}
{{if not .Home}}<h1>{{.Heading}}</h1>{{end}}
{{if .Date}}<p class="muted">{{.Date}}{{range .Tags}} · <a href="{{.URL}}">#{{.Title}}</a>{{end}}</p>{{end}}
{{.Body}}
{{if .User}}{{if .User.Staff}}<p class="muted"><a href="/panel/edit?id={{.Page.ID}}">Изменить страницу</a></p>{{end}}{{end}}
</article>
{{template "s-bottom" .}}{{end}}

{{define "s-list"}}{{template "s-top" .}}
{{if .Heading}}<h1>{{.Heading}}</h1>{{end}}
{{if eq .Form "search"}}<form class="find" action="/search"><input type="search" name="q" value="{{.Query}}" aria-label="Что искать" autofocus><button>Найти</button></form>{{end}}
{{if .Text}}<p>{{.Text}}</p>{{end}}
<div class="cards">{{range .List}}<section>
{{if .Cover}}<a href="{{.URL}}"><img src="{{.Cover}}" alt="" loading="lazy"></a>{{end}}
<h2><a href="{{.URL}}">{{.Title}}</a></h2>
{{if .Date}}<small>{{.Date}}{{range .Tags}} · <a href="{{.URL}}">#{{.Title}}</a>{{end}}</small>{{end}}
{{if .Excerpt}}<p>{{.Excerpt}}</p>{{end}}{{if .Members}}<small>Только для участников</small>{{end}}
</section>{{else}}{{if and (not .Text) (ne .Form "search")}}<p class="muted">Здесь пока ничего нет.</p>{{end}}{{end}}</div>
{{if or .Newer .Older}}<p class="pager">{{if .Newer}}<a href="{{.Newer}}">← Новее</a>{{end}}{{if .Older}}<a href="{{.Older}}">Раньше →</a>{{end}}</p>{{end}}
{{template "s-bottom" .}}{{end}}

{{define "s-msg"}}{{template "s-top" .}}
<div class="narrow"><h1>{{.Heading}}</h1>{{if .Text}}<p>{{.Text}}</p>{{end}}
<p>{{if .Next}}<a href="{{.Next}}">Вернуться</a>{{else}}<a href="/">На главную</a>{{end}}</p></div>
{{template "s-bottom" .}}{{end}}

{{define "s-auth"}}{{template "s-top" .}}
<div class="narrow"><h1>{{.Heading}}</h1>
{{if .Ok}}<p class="ok">{{.Ok}}</p>{{end}}{{if .Err}}<p class="bad">{{.Err}}</p>{{end}}
{{if and .Insecure .Form}}<p class="note">Соединение без шифрования: пароль пройдёт по сети открытым текстом.</p>{{end}}
{{if eq .Form "login"}}<form class="f" method="post">
<input type="hidden" name="next" value="{{.Next}}">
<label>E-mail<input type="email" name="email" value="{{.Email}}" autocomplete="username" required autofocus></label>
<label>Пароль<input type="password" name="password" autocomplete="current-password" required></label>
<button>Войти</button></form>
<p><a href="/reset">Забыли пароль?</a>{{if .S.Register}} · <a href="/register">Регистрация</a>{{end}}</p>
{{else if eq .Form "register"}}<form class="f" method="post">
<p class="hp" aria-hidden="true"><label>Не заполняйте это поле<input name="website" tabindex="-1" autocomplete="off"></label></p>
<label>Как вас зовут<input name="name" maxlength="80" autocomplete="name"></label>
<label>E-mail<input type="email" name="email" value="{{.Email}}" autocomplete="username" required></label>
<label>Пароль, от 10 символов<input type="password" name="password" minlength="10" autocomplete="new-password" required></label>
<button>Зарегистрироваться</button></form>
<p>Уже есть пароль? <a href="/login">Войти</a></p>
{{else if eq .Form "reset"}}<form class="f" method="post">
<label>E-mail, на который вы регистрировались<input type="email" name="email" autocomplete="username" required autofocus></label>
<button>Прислать ссылку</button></form>
{{else if eq .Form "newpass"}}<form class="f" method="post">
<label>Новый пароль, от 10 символов<input type="password" name="password" minlength="10" autocomplete="new-password" required autofocus></label>
<label>Ещё раз<input type="password" name="password2" minlength="10" autocomplete="new-password" required></label>
<button>Сохранить</button></form>
{{else if eq .Form "account"}}<p>{{.User.Email}}</p>
<form class="f" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Имя<input name="name" value="{{.User.Name}}" maxlength="80" autocomplete="name"></label>
<label>Новый пароль, если хотите сменить<input type="password" name="password" minlength="10" autocomplete="new-password"></label>
<label>Старый пароль, чтобы подтвердить смену<input type="password" name="old" autocomplete="current-password"></label>
<button>Сохранить</button></form>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="link">Выйти</button></form>
{{end}}</div>
{{template "s-bottom" .}}{{end}}

{{define "s-form"}}<form class="f" method="post" action="/form/{{.F.ID}}">
<input type="hidden" name="page" value="{{.Page}}"><input type="hidden" name="sig" value="{{.Sig}}">
<p class="hp" aria-hidden="true"><label>Не заполняйте это поле<input name="website" tabindex="-1" autocomplete="off"></label></p>
{{range $i, $f := .F.Fields}}{{if eq $f.Type "checkbox"}}<label class="check"><input type="checkbox" name="f{{$i}}" value="1"{{if $f.Required}} required{{end}}> {{$f.Label}}</label>
{{else}}<label>{{$f.Label}}{{if $f.Required}} <span class="req" title="обязательное поле">*</span>{{end}}
{{if eq $f.Type "textarea"}}<textarea name="f{{$i}}" rows="5" maxlength="5000"{{if $f.Required}} required{{end}}></textarea>
{{else if eq $f.Type "select"}}<select name="f{{$i}}"{{if $f.Required}} required{{end}}><option value="">Выберите…</option>{{range $f.Options}}<option>{{.}}</option>{{end}}</select>
{{else}}<input type="{{$f.Type}}" name="f{{$i}}" maxlength="300"{{if $f.Required}} required{{end}}>{{end}}</label>
{{end}}{{end}}<button>{{.F.Button}}</button></form>{{end}}

{{define "s-wait"}}<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Сайт скоро откроется</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;font:18px/1.6 system-ui,sans-serif;background:#f4f5f7;color:#1b1f24;padding:24px}div{max-width:520px}h1{margin:0 0 12px}</style></head>
<body><div><h1>Сайт скоро откроется</h1><p>Он уже запущен, но ещё не настроен. Если это ваш сайт, откройте адрес из окна программы: там нужно задать название и пароль.</p></div></body></html>
{{end}}
`

// ============================================================================
// ВНЕШНИЙ ВИД ПАНЕЛИ
// ============================================================================

const panelCSS = `:root{--bg:#f4f5f7;--card:#fff;--text:#1b1f24;--muted:#5c6570;--line:#dde1e6;--accent:#1d5fd1;--soft:#e8effb;--red:#b3261e;--green:#1f7a3d}
@media(prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1b1f26;--text:#e7e9ec;--muted:#9aa3ae;--line:#2d333d;--accent:#7aa7f7;--soft:#222c3d;--red:#ff8a80;--green:#7ed79b}}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;display:grid;grid-template-columns:232px minmax(0,1fr);min-height:100vh;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif}
body.solo{display:grid;grid-template-columns:minmax(0,480px);place-content:center;padding:24px}
a{color:var(--accent)}
aside{display:flex;flex-direction:column;gap:14px;padding:20px 14px;background:var(--card);border-right:1px solid var(--line)}
aside .logo{padding:0 10px;font-size:18px;font-weight:700;color:var(--text);text-decoration:none;overflow-wrap:anywhere}
aside nav{display:flex;flex-direction:column;gap:2px}
aside nav a{display:flex;justify-content:space-between;padding:8px 10px;border-radius:8px;color:var(--text);text-decoration:none}
aside nav a:hover{background:var(--bg)}
aside nav a.on{background:var(--soft);color:var(--accent);font-weight:600}
aside nav b{min-width:22px;padding:0 7px;border-radius:11px;background:var(--accent);color:var(--card);font-size:13px;line-height:22px;text-align:center}
aside .me{margin-top:auto;display:grid;gap:8px;padding:0 10px;font-size:15px}
main{padding:28px 32px 64px;max-width:1180px;width:100%}
h1{margin:0 0 20px;font-size:26px;line-height:1.25;overflow-wrap:anywhere}
h2{margin:0 0 12px;font-size:19px}
p{margin:0 0 12px}
.card{margin:0 0 20px;padding:20px 22px;background:var(--card);border:1px solid var(--line);border-radius:12px}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:20px;align-items:start}
.nums{display:flex;flex-wrap:wrap;gap:8px 36px;margin-bottom:14px}
.nums b{display:block;font-size:26px;font-variant-numeric:tabular-nums}
.hint,small{color:var(--muted);font-size:14.5px}
.ok,.bad{padding:11px 15px;border-radius:9px;background:var(--card);border:1px solid var(--green);overflow-wrap:anywhere}
.bad{border-color:var(--red)}
.good{color:var(--green)}.err{color:var(--red)}
.bar{display:flex;flex-wrap:wrap;gap:8px 12px;align-items:center;margin-bottom:16px}
.bar.end{margin:16px 0 0}
.push{margin-left:auto}
button,.btn{display:inline-block;padding:9px 16px;border:1px solid var(--accent);border-radius:8px;background:var(--accent);color:var(--card);font:inherit;font-weight:600;line-height:1.4;text-decoration:none;cursor:pointer}
button:hover,.btn:hover{filter:brightness(1.1)}
button.plain,.btn.plain{background:none;color:var(--text);border-color:var(--line);font-weight:400}
button.red{background:none;color:var(--red);border-color:var(--line);font-weight:400}
button.small,.btn.small{padding:4px 10px;font-size:14.5px}
button.text{padding:0;border:0;background:none;color:var(--accent);font-weight:400;text-decoration:underline}
a:focus-visible,button:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible,.editor:focus-visible{outline:3px solid var(--accent);outline-offset:1px}
label{display:block;margin:0 0 14px}
input,textarea,select{display:block;width:100%;margin-top:4px;padding:9px 11px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:inherit;font:inherit}
input[type=checkbox],input[type=radio]{display:inline-block;width:auto;margin:0}
input[type=color]{width:72px;height:42px;padding:4px}
input[type=file]{padding:8px}
label.check{display:flex;gap:9px;align-items:baseline}
.bar input,.bar select{width:auto;margin:0}
.bar input[name=q]{flex:1;min-width:180px}
textarea.code{font:14.5px/1.5 ui-monospace,Menlo,Consolas,monospace}
code{font:14.5px ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse}
th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--muted);font-size:14.5px;font-weight:600;white-space:nowrap}
tr:last-child td{border-bottom:0}
td.acts{white-space:nowrap;text-align:right}
td.acts form,.bar form{display:inline}
td pre,.pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;font:inherit}
.tag{display:inline-block;padding:1px 8px;border:1px solid var(--line);border-radius:10px;font-size:13.5px;color:var(--muted)}
.bars{display:flex;align-items:flex-end;gap:2px;height:130px;margin:10px 0 4px;border-bottom:1px solid var(--line)}
.bars i{flex:1;min-width:2px;min-height:2px;border-radius:3px 3px 0 0;background:var(--accent)}
.share{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 12px;margin-bottom:9px}
.share i{grid-column:1/-1;height:5px;border-radius:3px;background:var(--accent);min-width:2px}
.share span{overflow-wrap:anywhere}
.todo{display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center;justify-content:space-between;padding:11px 0;border-bottom:1px solid var(--line)}
.todo:last-child{border:0}
.thumbs{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:14px}
.thumbs figure{margin:0;min-width:0}
.thumbs img,.thumbs .none{display:grid;place-items:center;width:100%;height:112px;object-fit:cover;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--muted)}
.thumbs figcaption{margin:5px 0;font-size:14px;overflow-wrap:anywhere}
.thumbs button.pick{padding:0;border:0;background:none;width:100%}
.line{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px}
.line input,.line select{flex:1;min-width:120px;width:auto;margin:0}
.line button{flex:none}
.tools{display:flex;flex-wrap:wrap;gap:4px;padding:8px;border:1px solid var(--line);border-bottom:0;border-radius:9px 9px 0 0;background:var(--bg);position:sticky;top:0;z-index:2}
.tools button,.tools select{padding:5px 10px;font-size:14.5px;width:auto;margin:0;background:var(--card);color:var(--text);border:1px solid var(--line);font-weight:400}
.editor{min-height:420px;padding:18px 20px;border:1px solid var(--line);border-radius:0 0 9px 9px;background:var(--card);font-size:17px;line-height:1.65;overflow-wrap:break-word}
.editor img,.editor video{max-width:100%;height:auto;border-radius:8px}
.editor .btn{pointer-events:none}
.editor table,.editor td,.editor th{border:1px solid var(--line)}
.editor blockquote{margin-left:0;padding-left:16px;border-left:4px solid var(--accent);color:var(--muted)}
table.dns td:nth-child(2){min-width:210px}
.swatch{display:inline-flex;gap:8px;align-items:center;margin:0 14px 8px 0}
.swatch i{width:34px;height:24px;border:1px solid var(--line);border-radius:6px}
dialog{width:min(860px,94vw);max-height:86vh;border:1px solid var(--line);border-radius:12px;background:var(--card);color:var(--text)}
dialog::backdrop{background:#0008}
iframe.letter{width:100%;height:66vh;border:1px solid var(--line);border-radius:9px;background:#fff;resize:vertical}
tr.new td{font-weight:600}
td.who{width:26%;overflow-wrap:anywhere}
td.when{white-space:nowrap;color:var(--muted);font-weight:400}
.snip{color:var(--muted);font-weight:400}
details{margin-bottom:16px}
summary{cursor:pointer;color:var(--accent)}
details[open] summary{margin-bottom:12px}
@media(max-width:820px){body{display:block}aside{border-right:0;border-bottom:1px solid var(--line);padding:14px}aside nav{flex-direction:row;overflow-x:auto}aside nav a{white-space:nowrap;gap:6px}aside .me{display:flex;flex-wrap:wrap;margin:0}main{padding:20px 16px 48px}.card{padding:16px}.two{grid-template-columns:minmax(0,1fr)}}`

// panelJS работает без встроенных обработчиков: всё находится по data-атрибутам.
const panelJS = `(function(){
"use strict";
function $(s,r){return (r||document).querySelector(s)}
function all(s,r){return Array.prototype.slice.call((r||document).querySelectorAll(s))}
function csrf(){var i=$("input[name=csrf]");return i?i.value:""}

document.addEventListener("submit",function(e){
  var q=e.target.getAttribute("data-confirm");
  if(e.submitter&&e.submitter.getAttribute("data-confirm"))q=e.submitter.getAttribute("data-confirm");
  if(q&&!confirm(q))e.preventDefault();
},true);

document.addEventListener("change",function(e){
  var t=e.target;
  if(t.hasAttribute("data-all"))all("input[name=id]",t.form).forEach(function(i){i.checked=t.checked});
  if(t.hasAttribute("data-go"))t.form.submit();
});

function copyText(t,done){
  if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(done);return}
  var a=document.createElement("textarea");a.value=t;document.body.appendChild(a);a.select();
  try{document.execCommand("copy");done()}finally{a.remove()}
}

document.addEventListener("click",function(e){
  var b=e.target.closest("button,[data-copy]");if(!b)return;
  if(b.hasAttribute("data-copy")){
    var old=b.textContent;
    copyText(b.getAttribute("data-copy"),function(){b.textContent="Скопировано";setTimeout(function(){b.textContent=old},1500)});
  }else if(b.hasAttribute("data-add")){
    var box=b.closest("[data-rep]");
    $("[data-rows]",box).appendChild($("template",box).content.firstElementChild.cloneNode(true));
    var f=all("[data-row] input",box);if(f.length)f[f.length-1].closest("[data-row]").querySelector("input").focus();
  }else if(b.hasAttribute("data-del")){
    b.closest("[data-row]").remove();
  }else if(b.hasAttribute("data-up")){
    var row=b.closest("[data-row]");if(row.previousElementSibling)row.parentNode.insertBefore(row,row.previousElementSibling);
  }else if(b.hasAttribute("data-link")){
    var list=b.closest("[data-rep]"),s=$("[data-links]",list),o=s.options[s.selectedIndex];
    $("[data-rows]",list).appendChild($("template",list).content.firstElementChild.cloneNode(true));
    var last=all("[data-row]",list).pop(),i=all("input",last);i[0].value=o.textContent;i[1].value=o.value;
  }
});

// Окно выбора картинки.
var dialog=$("dialog[data-picker]"),onPick=null;
function upload(file,done){
  var f=new FormData();f.append("csrf",csrf());f.append("files",file);
  fetch("/panel/upload",{method:"POST",body:f,headers:{"X-Requested-With":"fetch"}}).then(function(r){return r.json()}).then(function(j){
    if(j.error)alert(j.error);else done(j);
  }).catch(function(){alert("Файл не загрузился.")});
}
function pick(done){
  onPick=done;
  var box=$("[data-thumbs]",dialog);box.textContent="Загружаем…";dialog.showModal();
  fetch("/panel/media?json=1",{headers:{"X-Requested-With":"fetch"}}).then(function(r){return r.json()}).then(function(list){
    box.textContent="";
    list.filter(function(m){return m.image}).forEach(function(m){
      var b=document.createElement("button"),i=document.createElement("img");
      b.type="button";b.className="pick";b.title=m.name;i.src=m.thumb;i.alt=m.name;i.loading="lazy";b.appendChild(i);
      b.addEventListener("click",function(){dialog.close();onPick(m)});
      box.appendChild(b);
    });
    if(!box.firstChild)box.textContent="Картинок пока нет. Загрузите первую.";
  }).catch(function(){box.textContent="Список не загрузился."});
}
if(dialog){
  $("[data-close]",dialog).addEventListener("click",function(){dialog.close()});
  $("input[type=file]",dialog).addEventListener("change",function(){
    if(this.files[0])upload(this.files[0],function(m){dialog.close();onPick(m)});
    this.value="";
  });
  all("[data-pick]").forEach(function(b){
    b.addEventListener("click",function(){pick(function(m){$("input[name="+b.getAttribute("data-pick")+"]").value=m.url})});
  });
}

// Редактор страницы.
var ed=$("[data-editor]"),src=$("[data-source]");
if(ed&&src){
  var form=src.form,raw=$("[data-raw]",form),tools=$(".tools",form),saved=null,dirty=false;
  var mode=function(code){src.hidden=!code;ed.hidden=tools.hidden=code};
  var isRaw=function(){return !!(raw&&raw.checked)};
  var keep=function(){var s=getSelection();if(s.rangeCount&&ed.contains(s.anchorNode))saved=s.getRangeAt(0).cloneRange()};
  var put=function(html){
    ed.focus();
    if(saved){var s=getSelection();s.removeAllRanges();s.addRange(saved);saved=null}
    document.execCommand("insertHTML",false,html);dirty=true;
  };
  var esc=function(t){var d=document.createElement("div");d.textContent=t;return d.innerHTML.replace(/"/g,"&quot;")};
  var insertFile=function(m){put(m.image?'<img src="'+esc(m.url)+'" alt="">':'<a href="'+esc(m.url)+'">'+esc(m.name)+"</a>")};
  try{document.execCommand("defaultParagraphSeparator",false,"p")}catch(x){}
  if(!isRaw())ed.innerHTML=src.value||"<p><br></p>";
  mode(isRaw());
  if(raw)raw.addEventListener("change",function(){if(raw.checked)src.value=ed.innerHTML;else ed.innerHTML=src.value;mode(raw.checked)});
  ed.addEventListener("input",function(){dirty=true});
  src.addEventListener("input",function(){dirty=true});
  form.addEventListener("submit",function(){if(!isRaw())src.value=ed.innerHTML;dirty=false});
  addEventListener("beforeunload",function(e){if(dirty)e.preventDefault()});

  tools.addEventListener("mousedown",function(e){if(e.target.closest("button"))e.preventDefault();keep()});
  tools.addEventListener("click",function(e){
    var b=e.target.closest("button");if(!b)return;
    var cmd=b.getAttribute("data-cmd"),arg=b.getAttribute("data-arg"),u;
    if(cmd==="link"){
      keep();u=prompt("Адрес ссылки: https://… или /kontakty","");
      if(!u)return;
      if(saved&&!saved.collapsed){ed.focus();var s=getSelection();s.removeAllRanges();s.addRange(saved);document.execCommand("createLink",false,u);dirty=true}
      else put('<a href="'+esc(u)+'">'+esc(u)+"</a>");
    }else if(cmd==="button"){
      keep();var t=prompt("Надпись на кнопке","Подробнее");if(!t)return;
      u=prompt("Куда ведёт кнопка","/");if(u)put('<a class="btn" href="'+esc(u)+'">'+esc(t)+"</a>&nbsp;");
    }else if(cmd==="image"){keep();pick(insertFile)}
    else if(cmd==="table"){put("<table><tbody><tr><th>Заголовок</th><th>Заголовок</th></tr><tr><td>…</td><td>…</td></tr><tr><td>…</td><td>…</td></tr></tbody></table><p><br></p>")}
    else{ed.focus();document.execCommand(cmd,false,arg);dirty=true}
  });
  all("select[data-insert]",tools).forEach(function(s){
    s.addEventListener("mousedown",keep);
    s.addEventListener("change",function(){if(s.value)put("<p>"+esc(s.value)+"</p>");s.selectedIndex=0});
  });

  // Вставленный из Word и с других сайтов текст теряет чужое оформление.
  var clean=function(html){
    var doc=new DOMParser().parseFromString(html,"text/html");
    all("script,style,meta,link,title,iframe,object,svg,form,input,button",doc).forEach(function(n){n.remove()});
    all("*",doc.body).forEach(function(n){
      Array.prototype.slice.call(n.attributes).forEach(function(a){if(["href","src","alt","colspan","rowspan"].indexOf(a.name)<0)n.removeAttribute(a.name)});
    });
    all("span,font,o\\:p",doc.body).forEach(function(n){while(n.firstChild)n.parentNode.insertBefore(n.firstChild,n);n.remove()});
    return doc.body.innerHTML;
  };
  ed.addEventListener("paste",function(e){
    var d=e.clipboardData;if(!d)return;
    if(d.files&&d.files.length){e.preventDefault();keep();upload(d.files[0],insertFile);return}
    var h=d.getData("text/html");if(h){e.preventDefault();document.execCommand("insertHTML",false,clean(h));dirty=true}
  });
  ed.addEventListener("drop",function(e){
    if(e.dataTransfer&&e.dataTransfer.files.length){e.preventDefault();keep();upload(e.dataTransfer.files[0],insertFile)}
  });
}
})();`

const panelTemplates = `
{{define "p-top"}}<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} — {{.S.Name}}</title><link rel="icon" href="/_/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/_/panel.css?v={{.Ver}}"><script src="/_/panel.js?v={{.Ver}}" defer></script></head><body>
<aside><a class="logo" href="/panel/">{{.S.Name}}</a>
<nav>{{range .Tabs}}<a href="{{.URL}}"{{if .On}} class="on"{{end}}>{{.Title}}{{if .N}} <b>{{.N}}</b>{{end}}</a>{{end}}</nav>
<div class="me"><a href="/" target="_blank">Открыть сайт</a><span class="hint">{{.User.Title}}</span>
<form method="post" action="/panel/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="text">Выйти</button></form></div></aside>
<main><h1>{{.Title}}</h1>
{{if .Ok}}<p class="ok">{{.Ok}}</p>{{end}}{{if .Err}}<p class="bad">{{.Err}}</p>{{end}}
{{end}}
{{define "p-bottom"}}</main></body></html>
{{end}}

{{define "p-picker"}}<dialog data-picker><div class="bar"><h2>Выберите картинку</h2>
<label class="btn push">Загрузить новую<input type="file" accept="image/*" hidden></label><button type="button" class="plain" data-close>Закрыть</button></div>
<div class="thumbs" data-thumbs></div></dialog>{{end}}

{{define "p-login"}}<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Вход — {{.S.Name}}</title><link rel="icon" href="/_/icon.svg" type="image/svg+xml"><link rel="stylesheet" href="/_/panel.css"></head>
<body class="solo"><div class="card"><h1>{{.S.Name}}</h1>
{{if .Ok}}<p class="ok">{{.Ok}}</p>{{end}}{{if .Err}}<p class="bad">{{.Err}}</p>{{end}}
{{if .Insecure}}<p class="bad">Соединение без шифрования: пароль пройдёт по сети открытым текстом. Включите HTTPS в разделе «Домен и HTTPS».</p>{{end}}
<form method="post"><input type="hidden" name="next" value="{{.Next}}">
<label>E-mail<input type="email" name="email" value="{{.Email}}" autocomplete="username" required autofocus></label>
<label>Пароль<input type="password" name="password" autocomplete="current-password" required></label>
<button>Войти</button></form>
<details class="hint"><summary>Забыли пароль?</summary>
<p>Если на сайте включена почта, <a href="/panel/reset">получите ссылку письмом</a>.</p>
<p>Если нет, положите в папку сайта пустой файл reset.txt и запустите программу заново: откроется страница для нового пароля.{{if .Text}} Папка сайта: <code>{{.Text}}</code>{{end}}</p></details>
</div></body></html>
{{end}}

{{define "p-setup"}}<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>Новый сайт</title><link rel="stylesheet" href="/_/panel.css"></head>
<body class="solo"><div class="card">
{{if .NeedKey}}<h1>Сайт ещё не настроен</h1>{{if .Err}}<p class="bad">{{.Err}}</p>{{end}}
<p>Адрес с ключом напечатан в окне программы. Откройте его или вставьте ключ сюда.</p>
<form method="get" action="/panel/setup"><label>Ключ<input name="key" required autofocus></label><button>Продолжить</button></form>
{{else}}<h1>Ваш новый сайт</h1><p>Он уже работает на этом компьютере. Осталось несколько вопросов, всё это можно поменять потом.</p>
{{if .Err}}<p class="bad">{{.Err}}</p>{{end}}
<form method="post" action="/panel/setup"><input type="hidden" name="key" value="{{.Key}}">
<label>Название сайта<input name="name" value="{{.Name}}" maxlength="80" required autofocus></label>
<label>Чем вы занимаетесь, одной фразой<input name="tagline" value="{{.Tagline}}" maxlength="200"></label>
<p>Что это будет</p>
<label class="check"><input type="radio" name="kind" value="card"{{if or (eq .Kind "") (eq .Kind "card")}} checked{{end}}> Сайт о себе или о деле: главная, о нас, контакты с формой</label>
<label class="check"><input type="radio" name="kind" value="blog"{{if eq .Kind "blog"}} checked{{end}}> Блог</label>
<label class="check"><input type="radio" name="kind" value="empty"{{if eq .Kind "empty"}} checked{{end}}> Пустой сайт</label>
<label>Ваш e-mail, по нему вы будете входить<input type="email" name="email" value="{{.Email}}" autocomplete="username" required></label>
<label>Пароль, от 10 символов<input type="password" name="password" minlength="10" autocomplete="new-password" required></label>
<label>Пароль ещё раз<input type="password" name="password2" minlength="10" autocomplete="new-password" required></label>
<button>Готово</button></form>{{end}}
</div></body></html>
{{end}}

{{define "p-home"}}{{template "p-top" .}}
{{if .D.Todo}}<section class="card"><h2>Что дальше</h2>{{range .D.Todo}}<div class="todo"><span>{{.Text}}</span><a class="btn small" href="{{.URL}}">{{.Link}}</a></div>{{end}}</section>{{end}}
<section class="card"><h2>Посещения за 30 дней</h2><div class="nums"><span><b>{{.D.Views}}</b>просмотров</span><span><b>{{.D.Visitors}}</b>посетителей</span></div>
<div class="bars">{{range .D.Bars}}<i style="height:{{.H}}%" title="{{.Title}}"></i>{{end}}</div><p class="hint"><a href="/panel/stats">Подробнее</a></p></section>
<div class="two"><section class="card"><h2>Сайт</h2><p>Адрес: <a href="/" target="_blank">{{.D.URL}}</a></p>
<p>Страниц: {{.D.Pages}}, записей в блоге: {{.D.Posts}}, файлов: {{.D.Files}}.</p>
<div class="bar"><a class="btn small" href="/panel/edit">Новая страница</a><a class="btn small plain" href="/panel/edit?kind=post">Новая запись</a></div></section>
{{if .Admin}}<section class="card"><h2>Сохранность</h2><p>Последний бэкап: {{.D.Backup}}.</p><p class="hint">Всё, что есть на сайте, лежит в папке <code>{{.D.Dir}}</code></p>
<div class="bar"><a class="btn small plain" href="/panel/backup">Бэкапы</a></div></section>{{end}}</div>
{{template "p-bottom" .}}{{end}}

{{define "p-pages"}}{{template "p-top" .}}
<div class="bar"><a class="btn" href="/panel/edit{{if eq .D.Kind "post"}}?kind=post{{end}}">{{if eq .D.Kind "post"}}Новая запись{{else}}Новая страница{{end}}</a></div>
<section class="card">{{if .D.Items}}<div class="scroll"><table><tr><th>Название</th><th>Адрес</th><th>{{if eq .D.Kind "post"}}Дата{{else}}Изменена{{end}}</th><th></th></tr>
{{range .D.Items}}<tr><td><a href="/panel/edit?id={{.ID}}">{{.Title}}</a>
{{if eq .ID $.D.Home}} <span class="tag">главная</span>{{end}}{{if .Draft}} <span class="tag">черновик</span>{{else if .Hidden}} <span class="tag">выйдет {{dt .Published}}</span>{{end}}{{if eq .Access "members"}} <span class="tag">для участников</span>{{end}}</td>
<td><a href="{{.URL}}" target="_blank">{{.URL}}</a></td><td>{{if eq .Kind "post"}}{{date .Published}}{{else}}{{date .Updated}}{{end}}</td>
<td class="acts"><form method="post"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}">
{{if and $.Admin (eq .Kind "page") (ne .ID $.D.Home)}}<button class="plain small" name="do" value="home">Сделать главной</button>{{end}}
<button class="plain small" name="do" value="copy">Копия</button>
<button class="red small" name="do" value="delete" data-confirm="Удалить «{{.Title}}»? Вернуть можно будет только из бэкапа.">Удалить</button></form></td></tr>{{end}}</table></div>
{{else}}<p>Здесь пока пусто.</p>{{end}}</section>
{{if and $.Admin (eq .D.Kind "page") .D.Home}}<p class="hint">Вместо главной страницы можно показывать ленту блога: для этого при настройке выбирают «Блог».</p>{{end}}
{{template "p-bottom" .}}{{end}}

{{define "p-edit"}}{{template "p-top" .}}
<form method="post" action="/panel/edit"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="id" value="{{.D.P.ID}}"><input type="hidden" name="kind" value="{{.D.P.Kind}}">
<section class="card"><label>Заголовок<input name="title" value="{{.D.P.Title}}" maxlength="200" required{{if not .D.P.ID}} autofocus{{end}}></label>
<div class="tools" hidden>
<button type="button" data-cmd="formatBlock" data-arg="p">Текст</button><button type="button" data-cmd="formatBlock" data-arg="h2">Заголовок</button><button type="button" data-cmd="formatBlock" data-arg="h3">Подзаголовок</button>
<button type="button" data-cmd="bold"><b>Ж</b></button><button type="button" data-cmd="italic"><i>К</i></button><button type="button" data-cmd="underline"><u>Ч</u></button>
<button type="button" data-cmd="insertUnorderedList">• Список</button><button type="button" data-cmd="insertOrderedList">1. Список</button><button type="button" data-cmd="formatBlock" data-arg="blockquote">Цитата</button>
<button type="button" data-cmd="link">Ссылка</button><button type="button" data-cmd="unlink">Убрать ссылку</button><button type="button" data-cmd="image">Картинка</button><button type="button" data-cmd="button">Кнопка</button><button type="button" data-cmd="table">Таблица</button>
<button type="button" data-cmd="justifyLeft">Влево</button><button type="button" data-cmd="justifyCenter">По центру</button>
<button type="button" data-cmd="removeFormat">Очистить</button><button type="button" data-cmd="undo">Отменить</button><button type="button" data-cmd="redo">Вернуть</button>
<select data-insert aria-label="Вставить"><option value="">Вставить…</option>{{range .D.Forms}}<option value="[[form:{{.ID}}]]">Форма «{{.Title}}»</option>{{end}}{{range .D.Tables}}<option value="[[table:{{.}}]]">Таблица «{{.}}»</option>{{end}}<option value="[[posts:5]]">Последние записи блога</option></select></div>
<div class="editor" data-editor contenteditable="true" role="textbox" aria-multiline="true" aria-label="Текст страницы" hidden></div>
<textarea class="code" name="body" rows="22" data-source aria-label="Текст страницы в HTML">{{.D.P.Body}}</textarea>
{{if .Admin}}<label class="check"><input type="checkbox" name="raw" value="1" data-raw{{if .D.P.Raw}} checked{{end}}> Свой HTML: показать код и сохранить его без изменений, вместе со скриптами</label>{{end}}
<div class="bar end"><button name="save" value="publish">{{if and .D.P.ID (not .D.P.Draft)}}Сохранить{{else}}Опубликовать{{end}}</button><button class="plain" name="save" value="draft">В черновики</button>
{{if .D.P.ID}}<a class="btn plain" href="{{if .D.IsHome}}/{{else}}{{.D.P.URL}}{{end}}" target="_blank">Посмотреть</a>{{end}}<a class="push" href="{{.D.List}}">К списку</a></div></section>
<details{{if eq .D.P.Kind "post"}} open{{end}}><summary>Дополнительно</summary><section class="card">
<label>Адрес страницы<input name="slug" value="{{.D.P.Slug}}" maxlength="80" placeholder="сделаем из заголовка"></label>
<label>Обложка<span class="line"><input name="cover" value="{{.D.P.Cover}}"><button type="button" class="plain" data-pick="cover">Выбрать</button></span></label>
{{if eq .D.P.Kind "post"}}<label>Метки через запятую<input name="tags" value="{{join .D.P.Tags}}"></label>
<label>Краткое описание для ленты<textarea name="excerpt" rows="2" maxlength="500">{{.D.P.Excerpt}}</textarea></label>{{end}}
<label>Дата публикации. Если поставить будущую, страница появится сама<input type="datetime-local" name="published" value="{{.D.When}}"></label>
<label>Описание для поисковиков<input name="seo" value="{{.D.P.SEO}}" maxlength="300"></label>
<label>Кто видит<select name="access"><option value="">Все</option><option value="members"{{if eq .D.P.Access "members"}} selected{{end}}>Только вошедшие на сайт</option></select></label>
</section></details></form>{{template "p-picker" .}}
{{template "p-bottom" .}}{{end}}

{{define "p-media"}}{{template "p-top" .}}
<section class="card"><form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Загрузить файлы<input type="file" name="files" multiple required></label><button>Загрузить</button></form>
<p class="hint">Фотографии уменьшаются до 2400 точек, место съёмки из них убирается.</p></section>
<form class="bar" method="get"><input name="q" value="{{.D.Q}}" placeholder="Найти по имени"><button class="plain">Найти</button><span class="hint push">Занято: {{.D.Total}}</span></form>
<section class="card">{{if .D.Items}}<div class="thumbs">{{range .D.Items}}<figure>
<a href="{{.URL}}" target="_blank">{{if .Preview}}<img src="{{.Preview}}" alt="{{.Name}}" loading="lazy">{{else}}<span class="none">файл</span>{{end}}</a>
<figcaption>{{.Name}}<br><small>{{bytes .Size}}</small></figcaption>
<form method="post"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}">
<button type="button" class="plain small" data-copy="{{.URL}}">Адрес</button> <button class="red small" name="do" value="delete" data-confirm="Удалить «{{.Name}}»? На страницах, где он стоит, будет пустое место.">Удалить</button></form></figure>{{end}}</div>
{{else}}<p>Файлов нет.</p>{{end}}</section>
{{template "p-bottom" .}}{{end}}

{{define "p-entries"}}{{template "p-top" .}}
<form class="bar" method="get"><select name="form" data-go aria-label="Форма"><option value="">Все формы</option>{{range .D.Forms}}<option value="{{.ID}}"{{if eq .ID $.D.Form}} selected{{end}}>{{.Title}}</option>{{end}}</select>
<button class="plain">Показать</button>{{if .D.Items}}<a class="btn plain" href="/panel/entries?form={{.D.Form}}&amp;csv=1">Скачать для Excel</a>{{end}}</form>
<section class="card">{{if .D.Items}}<form class="bar" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="form" value="{{.D.Form}}"><span>Всего: {{.D.Total}}</span><button class="plain small push" name="do" value="readall">Отметить всё просмотренным</button></form>
<div class="scroll"><table>{{range .D.Items}}<tr{{if .New}} class="new"{{end}}><td class="when">{{dt .At}}<br><small>{{index $.D.Titles .Form}}<br>{{.Page}}</small></td>
<td>{{range .Values}}<div><small>{{.Label}}</small><pre>{{.Value}}</pre></div>{{end}}</td>
<td class="acts"><form method="post"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="form" value="{{$.D.Form}}"><input type="hidden" name="id" value="{{.ID}}">
<button class="plain small" name="do" value="read">{{if .New}}Просмотрено{{else}}Новая{{end}}</button> <button class="red small" name="do" value="delete" data-confirm="Удалить эту заявку?">Удалить</button></form></td></tr>{{end}}</table></div>
{{if .D.Older}}<p><a href="{{.D.Older}}">Раньше →</a></p>{{end}}{{else}}<p>Заявок нет.</p>{{end}}</section>
{{if .Admin}}<section class="card"><h2>Формы</h2><p class="hint">Форму вставляют в страницу кнопкой «Вставить…» в редакторе.</p>
<table>{{range .D.Forms}}<tr><td><a href="/panel/form?id={{.ID}}">{{.Title}}</a></td><td><code>[[form:{{.ID}}]]</code></td>
<td class="acts"><form method="post"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button class="red small" name="do" value="dropform" data-confirm="Удалить форму «{{.Title}}»? Заявки останутся.">Удалить</button></form></td></tr>{{end}}</table>
<div class="bar end"><a class="btn plain" href="/panel/form">Новая форма</a></div></section>{{end}}
{{template "p-bottom" .}}{{end}}

{{define "p-field"}}<div class="line" data-row><input name="label" placeholder="Название поля" value="{{.F.Label}}" maxlength="100">
<select name="type" aria-label="Вид поля">{{range .Types}}<option value="{{index . 0}}"{{if eq (index . 0) $.F.Type}} selected{{end}}>{{index . 1}}</option>{{end}}</select>
<select name="req" aria-label="Обязательное"><option value="">можно пропустить</option><option value="1"{{if .F.Required}} selected{{end}}>обязательное</option></select>
<input name="options" placeholder="Варианты через запятую" value="{{join .F.Options}}">
<button type="button" class="plain small" data-up>Выше</button><button type="button" class="red small" data-del>Убрать</button></div>{{end}}

{{define "p-form"}}{{template "p-top" .}}
<form method="post" action="/panel/form"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="id" value="{{.D.F.ID}}">
<section class="card"><label>Название формы<input name="title" value="{{.D.F.Title}}" maxlength="100" required></label>
<h2>Поля</h2><div data-rep><div data-rows>{{range .D.F.Fields}}{{template "p-field" (pair "F" . "Types" $.D.Types)}}{{end}}</div>
<template>{{template "p-field" (pair "F" (emptyField) "Types" .D.Types)}}</template><button type="button" class="plain small" data-add>Добавить поле</button></div></section>
<section class="card"><label>Надпись на кнопке<input name="button" value="{{.D.F.Button}}" maxlength="40"></label>
<label>Что ответить после отправки<textarea name="thanks" rows="2" maxlength="500">{{.D.F.Thanks}}</textarea></label>
<label>Куда присылать письмо о новой заявке<input type="email" name="notify" value="{{.D.F.Notify}}" placeholder="{{.S.Notify}}"></label>
{{if not .D.MailOn}}<p class="hint">Почта сайта пока выключена, поэтому письма не уходят. Заявки видны здесь, в разделе «Заявки».</p>{{end}}
{{if and .D.F.ID (eq .D.Mode "files")}}<p class="hint">Для готового сайта: <code>&lt;form method="post" action="/form/{{.D.F.ID}}"&gt;</code>, поля называются f0, f1, f2… по порядку.</p>{{end}}
<div class="bar end"><button>Сохранить</button><a href="/panel/entries">К заявкам</a></div></section></form>
{{template "p-bottom" .}}{{end}}

{{define "p-menuitem"}}<div class="line" data-row><input name="menu_title" placeholder="Надпись" value="{{.Title}}" maxlength="60"><input name="menu_url" placeholder="Адрес" value="{{.URL}}"><button type="button" class="plain small" data-up>Выше</button><button type="button" class="red small" data-del>Убрать</button></div>{{end}}

{{define "p-design"}}{{template "p-top" .}}
<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}">
<section class="card"><h2>Цвета и шрифт</h2><div>{{range .D.Themes}}<label class="swatch"><input type="radio" name="theme" value="{{.ID}}"{{if eq .ID $.S.Theme}} checked{{end}}><i style="background:{{.BG}}"></i>{{.Title}}</label>{{end}}</div>
<label>Цвет кнопок и ссылок<input type="color" name="accent" value="{{.S.Accent}}"></label>
<label>Шрифт<select name="font"><option value="sans">Обычный</option><option value="serif"{{if eq .S.Font "serif"}} selected{{end}}>Книжный, с засечками</option><option value="soft"{{if eq .S.Font "soft"}} selected{{end}}>Мягкий</option><option value="mono"{{if eq .S.Font "mono"}} selected{{end}}>Как на пишущей машинке</option></select></label>
<label>Логотип вместо названия<span class="line"><input name="logo" value="{{.S.Logo}}"><button type="button" class="plain" data-pick="logo">Выбрать</button></span></label>
<label>Текст внизу страниц<textarea name="footer" rows="3" maxlength="2000" placeholder="© {{.S.Name}}">{{.S.Footer}}</textarea></label></section>
<section class="card"><h2>Меню</h2>{{if .D.Auto}}<p class="hint">Сейчас меню собирается само из ваших страниц. Если сохранить список, оно останется таким, как здесь.</p>{{end}}
<div data-rep><div data-rows>{{range .D.Menu}}{{template "p-menuitem" .}}{{end}}</div><template>{{template "p-menuitem" (emptyMenu)}}</template>
<div class="bar end"><select data-links aria-label="Страница">{{range .D.Links}}<option value="{{.URL}}">{{.Title}}</option>{{end}}</select><button type="button" class="plain small" data-link>Добавить страницу</button><button type="button" class="plain small" data-add>Добавить свой адрес</button></div></div></section>
<details><summary>Для тех, кто знает HTML и CSS</summary><section class="card"><label>Свои стили (CSS)<textarea class="code" name="css" rows="8">{{.S.CSS}}</textarea></label>
<label>Код в начало каждой страницы, например счётчик<textarea class="code" name="head" rows="6">{{.S.Head}}</textarea></label></section></details>
<button>Сохранить</button></form>{{template "p-picker" .}}
{{template "p-bottom" .}}{{end}}

{{define "p-users"}}{{template "p-top" .}}
<section class="card"><div class="scroll"><table><tr><th>Кто</th><th>Роль</th><th>Был на сайте</th><th></th></tr>{{range .D.Items}}<tr>
<td>{{.Title}}{{if eq .ID $.D.Me}} <span class="tag">это вы</span>{{end}}{{if .Blocked}} <span class="tag">закрыт</span>{{end}}{{if not .Confirmed}} <span class="tag">e-mail не подтверждён</span>{{end}}<br><small>{{.Email}}</small></td>
<td><form method="post" class="line"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="do" value="role">
<select name="role" aria-label="Роль">{{$role := .Role}}{{range $k, $v := $.D.Roles}}<option value="{{$k}}"{{if eq $k $role}} selected{{end}}>{{$v}}</option>{{end}}</select><button class="plain small">Сменить</button></form></td>
<td class="when">{{dt .Seen}}</td><td class="acts"><form method="post"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}">
<button class="plain small" name="do" value="link">Новый пароль</button> <button class="plain small" name="do" value="block">{{if .Blocked}}Открыть вход{{else}}Закрыть вход{{end}}</button>
<button class="red small" name="do" value="delete" data-confirm="Удалить {{.Email}}?">Удалить</button></form></td></tr>{{end}}</table></div>
<p class="hint">Владелец может всё. Редактор пишет страницы, загружает файлы и видит заявки. Участник — обычный посетитель со своим входом, ему видны страницы «только для вошедших».</p></section>
<section class="card"><h2>Добавить человека</h2><form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="create">
<label>E-mail<input type="email" name="email" required></label><label>Имя<input name="name" maxlength="80"></label>
<label>Роль<select name="role"><option value="editor">Редактор</option><option value="member">Участник</option><option value="admin">Владелец</option></select></label>
<label>Пароль, от 10 символов<input name="password" minlength="10" autocomplete="off" required></label><button>Добавить</button></form>
<p class="hint">{{if .D.Register}}Посетители могут регистрироваться и сами.{{else}}Посетители сами не регистрируются. Это включается в «Настройках».{{end}}</p></section>
{{template "p-bottom" .}}{{end}}

{{define "p-share"}}{{if .}}{{range .}}<div class="share"><span>{{.Name}}</span><b>{{.N}}</b><i style="width:{{.Pct}}%"></i></div>{{end}}{{else}}<p class="hint">Пока нет данных.</p>{{end}}{{end}}

{{define "p-stats"}}{{template "p-top" .}}
<div class="bar">{{range .D.Periods}}<a class="btn small{{if ne . $.D.Days}} plain{{end}}" href="/panel/stats?days={{.}}">{{.}} дней</a>{{end}}</div>
<section class="card"><div class="nums"><span><b>{{.D.Views}}</b>просмотров</span><span><b>{{.D.Visitors}}</b>посетителей по дням</span></div><div class="bars">{{range .D.Bars}}<i style="height:{{.H}}%" title="{{.Title}}"></i>{{end}}</div></section>
<div class="two"><section class="card"><h2>Страницы</h2>{{template "p-share" .D.Pages}}</section><section class="card"><h2>Откуда приходят</h2>{{template "p-share" .D.Refs}}</section></div>
<p class="hint">Сайт считает посещения сам: без cookie, без чужих счётчиков и не записывая адреса посетителей. Роботы и вы сами не учитываются.</p>
{{template "p-bottom" .}}{{end}}

{{define "p-coltype"}}<select name="type" aria-label="Что хранится">{{range .}}<option value="{{index . 0}}">{{index . 1}}</option>{{end}}</select>{{end}}

{{define "p-data"}}{{template "p-top" .}}
<div class="bar"><a class="btn plain" href="/panel/sql">Запросы SQL</a></div>
<section class="card"><h2>Таблицы</h2>{{if .D.Tables}}<table><tr><th>Название</th><th>Строк</th><th>Столбцы</th></tr>{{range .D.Tables}}<tr><td><a href="/panel/table?t={{.Name}}">{{.Name}}</a>{{if .Public}} <span class="tag">видна на сайте</span>{{end}}</td><td>{{.Rows}}</td><td><small>{{range $i, $c := .Columns}}{{if $i}}, {{end}}{{$c.Name}}{{end}}</small></td></tr>{{end}}</table>{{else}}<p>Таблиц пока нет. В них удобно держать товары, цены, расписание, список клиентов.</p>{{end}}</section>
<div class="two"><section class="card"><h2>Новая таблица</h2><form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="create">
<label>Название<input name="name" maxlength="60" placeholder="Товары" required></label><p>Столбцы</p>
<div data-rep><div data-rows><div class="line" data-row><input name="col" placeholder="Название" maxlength="60">{{template "p-coltype" .D.Types}}<button type="button" class="red small" data-del>Убрать</button></div></div>
<template><div class="line" data-row><input name="col" placeholder="Название" maxlength="60">{{template "p-coltype" .D.Types}}<button type="button" class="red small" data-del>Убрать</button></div></template>
<button type="button" class="plain small" data-add>Ещё столбец</button></div><div class="bar end"><button>Создать</button></div></form></section>
<section class="card"><h2>Таблица из Excel</h2><p class="hint">Сохраните лист как CSV. В первой строке должны быть названия столбцов.</p><form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="csv">
<label>Файл CSV<input type="file" name="files" accept=".csv,.txt" required></label><label>Название таблицы<input name="name" maxlength="60" placeholder="возьмём из имени файла"></label><button>Загрузить</button></form></section></div>
<details><summary>Доступ для своих программ</summary><section class="card"><p>Программа с ключом может выполнять SQL по сети:</p>
<p><code>curl -H "Authorization: Bearer КЛЮЧ" -d '{"sql":"SELECT * FROM Товары WHERE id = ?","args":[1]}' {{.D.URL}}/api/sql</code></p>
{{if .D.Keys}}<table><tr><th>Ключ</th><th>Можно</th><th>Пользовались</th><th></th></tr>{{range .D.Keys}}<tr><td>{{.Name}}</td><td>{{if .Write}}читать и менять{{else}}только читать{{end}}</td><td>{{dt .Used}}</td><td class="acts"><form method="post"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button class="red small" name="do" value="dropkey" data-confirm="Удалить ключ?">Удалить</button></form></td></tr>{{end}}</table>{{end}}
<form class="line" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="key"><input name="name" placeholder="Для чего ключ" maxlength="60" required><select name="write" aria-label="Права"><option value="">только читать</option><option value="1">читать и менять</option></select><button class="plain">Создать ключ</button></form></section></details>
{{template "p-bottom" .}}{{end}}

{{define "p-table"}}{{template "p-top" .}}
<form class="bar" method="get"><input type="hidden" name="t" value="{{.D.T.Name}}"><input name="q" value="{{.D.Q}}" placeholder="Найти в таблице"><button class="plain">Найти</button>
<a class="btn" href="/panel/table?t={{.D.T.Name}}&amp;new=1">Добавить строку</a><a class="btn plain" href="/panel/table?t={{.D.T.Name}}&amp;csv=1">Скачать для Excel</a><a class="push" href="/panel/data">Все таблицы</a></form>
{{if or .D.Edit .D.New}}<section class="card"><h2>{{if .D.Edit}}Строка {{.D.Edit}}{{else}}Новая строка{{end}}</h2><form method="post" action="/panel/table?t={{.D.T.Name}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="row"><input type="hidden" name="id" value="{{.D.Edit}}">
{{range $i, $c := .D.Cells}}<label>{{$c.Name}}{{if eq $c.Type "BOOLEAN"}}<select name="c{{$i}}"><option value="">не указано</option><option value="да"{{if eq $c.Value "да"}} selected{{end}}>да</option><option value="нет"{{if eq $c.Value "нет"}} selected{{end}}>нет</option></select>
{{else if eq $c.Type "DATE"}}<input type="date" name="c{{$i}}" value="{{$c.Value}}">{{else if eq $c.Type "DATETIME"}}<input type="datetime-local" name="c{{$i}}" value="{{$c.Value}}">
{{else if eq $c.Type "TEXT"}}<textarea name="c{{$i}}" rows="{{if $c.Long}}8{{else}}1{{end}}">{{$c.Value}}</textarea>{{else}}<input name="c{{$i}}" value="{{$c.Value}}" inputmode="decimal">{{end}}</label>{{end}}
<div class="bar end"><button>Сохранить</button><a href="/panel/table?t={{.D.T.Name}}">Отмена</a></div></form></section>{{end}}
<section class="card">{{if .D.Rows}}<div class="scroll"><table><tr>{{range .D.Cols}}<th>{{.}}</th>{{end}}<th></th></tr>{{range .D.Rows}}<tr>{{range .}}<td><pre>{{.}}</pre></td>{{end}}
<td class="acts"><a class="btn plain small" href="/panel/table?t={{$.D.T.Name}}&amp;edit={{index . 0}}">Изменить</a> <form method="post" action="/panel/table?t={{$.D.T.Name}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{index . 0}}"><button class="red small" name="do" value="delrow" data-confirm="Удалить строку {{index . 0}}?">Удалить</button></form></td></tr>{{end}}</table></div>
<div class="bar end"><span class="hint">Строк: {{.D.Total}}</span>{{if .D.Newer}}<a href="{{.D.Newer}}">← Новее</a>{{end}}{{if .D.Older}}<a href="{{.D.Older}}">Раньше →</a>{{end}}</div>{{else}}<p>Строк нет.</p>{{end}}</section>
<details><summary>Столбцы и доступ</summary><section class="card"><table>{{range .D.T.Columns}}<tr><td>{{.Name}}</td><td><small>{{.Type}}</small></td><td class="acts"><form method="post" action="/panel/table?t={{$.D.T.Name}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><button class="red small" name="do" value="dropcol" data-confirm="Удалить столбец «{{.Name}}» вместе с данными?">Удалить</button></form></td></tr>{{end}}</table>
<form class="line" method="post" action="/panel/table?t={{.D.T.Name}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="addcol"><input name="name" placeholder="Новый столбец" maxlength="60" required>{{template "p-coltype" .D.Types}}<button class="plain small">Добавить столбец</button></form>
<form class="bar" method="post" action="/panel/table?t={{.D.T.Name}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="on" value="{{if .D.T.Public}}0{{else}}1{{end}}">
<span>{{if .D.T.Public}}Таблицу можно вставить в страницу: <code>[[table:{{.D.T.Name}}]]</code>{{else}}Сейчас таблицу видно только в панели.{{end}}</span><button class="plain small" name="do" value="public">{{if .D.T.Public}}Закрыть для сайта{{else}}Разрешить показывать на сайте{{end}}</button>
<button class="red small push" name="do" value="drop" data-confirm="Удалить таблицу «{{.D.T.Name}}» со всеми строками?">Удалить таблицу</button></form></section></details>
{{template "p-bottom" .}}{{end}}

{{define "p-sql"}}{{template "p-top" .}}
<section class="card"><form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>Запрос<textarea class="code" name="sql" rows="7" spellcheck="false" autofocus>{{.D.SQL}}</textarea></label><button>Выполнить</button> <a href="/panel/data">К таблицам</a></form></section>
{{if .D.Done}}<section class="card">{{if .D.Note}}<p class="good">{{.D.Note}}</p>{{end}}{{if .D.Cols}}<div class="scroll"><table><tr>{{range .D.Cols}}<th>{{.}}</th>{{end}}</tr>{{range .D.Rows}}<tr>{{range .}}<td><pre>{{.}}</pre></td>{{end}}</tr>{{end}}</table></div><p class="hint">Строк: {{.D.Total}}{{if gt .D.Total 500}}, показаны первые 500{{end}}.</p>{{end}}<p class="hint">Время: {{.D.Took}}</p></section>{{end}}
<section class="card"><h2>Что можно</h2><p class="hint">SELECT с JOIN, WHERE, GROUP BY, HAVING, ORDER BY, LIMIT; INSERT, UPDATE, DELETE; CREATE, ALTER и DROP TABLE; SHOW TABLES, DESCRIBE. Имена из нескольких слов берите в двойные кавычки, текст — в одинарные. У каждой таблицы есть столбец id.</p>
<p><code>SELECT город, COUNT(*) AS сколько FROM Клиенты GROUP BY город ORDER BY сколько DESC</code></p>
{{if .D.Tables}}<table>{{range .D.Tables}}<tr><td>{{.Name}}</td><td><small>id{{range .Columns}}, {{.Name}} {{.Type}}{{end}}</small></td></tr>{{end}}</table>{{end}}</section>
{{template "p-bottom" .}}{{end}}

{{define "p-mail"}}{{template "p-top" .}}
{{if not .D.On}}<section class="card"><p>Почта на своём домене: ящики вроде info@{{if .D.Domain}}{{.D.Domain}}{{else}}ваш-домен.ru{{end}}, которые можно читать здесь, в браузере и на телефоне.</p>
{{if .D.Domain}}<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><button name="do" value="on">Включить почту</button></form>{{else}}<p>Сначала нужен домен. <a href="/panel/domain">Подключить</a></p>{{end}}
<p class="hint">Чтобы письма ходили, у сервера должен быть открыт порт 25. Многие провайдеры и хостинги его закрывают, об этом стоит спросить у них.</p></section>{{else}}
<section class="card"><h2>Ящики</h2>{{if .D.Boxes}}<div class="scroll"><table><tr><th>Адрес</th><th>Писем</th><th>Занято</th><th></th></tr>{{range .D.Boxes}}<tr><td>{{.Addr}}{{if .Unread}} <span class="tag">новых: {{.Unread}}</span>{{end}}<br><small>{{.Name}}{{if .Aliases}} · ещё {{join .Aliases}}{{end}}{{if .Forward}} · копии на {{.Forward}}{{end}}</small></td><td>{{.Count}}</td><td>{{.Size}}</td>
<td class="acts"><form method="post"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="local" value="{{.Local}}"><button class="small" name="do" value="open">Читать</button> <a class="btn plain small" href="/panel/mail?edit={{.Local}}">Изменить</a> <button class="red small" name="do" value="dropbox" data-confirm="Удалить ящик {{.Addr}} и все его письма?">Удалить</button></form></td></tr>{{end}}</table></div>{{else}}<p>Ящиков пока нет. Создайте первый, например info.</p>{{end}}
<p class="hint">Владельцы ящиков входят сами по адресу <a href="/mail" target="_blank">/mail</a>.</p></section>
<div class="two"><section class="card"><h2>{{if .D.Edit}}Ящик {{.D.Edit.Local}}{{else}}Новый ящик{{end}}</h2><form method="post" action="/panel/mail"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="box"><input type="hidden" name="new" value="{{if .D.Edit}}0{{else}}1{{end}}">
<label>Имя до @{{.D.Domain}}<input name="local" value="{{if .D.Edit}}{{.D.Edit.Local}}{{end}}" maxlength="60" placeholder="info" required{{if .D.Edit}} readonly{{end}}></label>
<label>Имя отправителя<input name="name" value="{{if .D.Edit}}{{.D.Edit.Name}}{{end}}" maxlength="80"></label>
<label>{{if .D.Edit}}Новый пароль, если нужно сменить{{else}}Пароль, от 10 символов{{end}}<input name="password" minlength="10" autocomplete="off"{{if not .D.Edit}} required{{end}}></label>
<label>Другие имена этого ящика через запятую; * — все остальные письма домена<input name="aliases" value="{{if .D.Edit}}{{join .D.Edit.Aliases}}{{end}}"></label>
<label>Пересылать копии на адрес<input type="email" name="forward" value="{{if .D.Edit}}{{.D.Edit.Forward}}{{end}}"></label><button>Сохранить</button></form></section>
<section class="card"><h2>Телефон и почтовые программы</h2><p>Сервер: <code>{{.D.Domain}}</code>, имя — адрес ящика целиком, пароль — от ящика.</p>
<table>{{range .D.Ports}}<tr><td>{{.Title}}</td><td>{{if .Port}}порт {{.Port}}{{if ne .Port .Std}} <span class="err">вместо {{.Std}}</span>{{end}}{{else}}<span class="err">не открылся</span>{{end}}{{if .Err}}<br><small>{{.Err}}</small>{{end}}</td></tr>{{end}}</table>
<p class="hint">Телефон согласится на шифрование, когда у домена будет сертификат: <a href="/panel/domain">Домен и HTTPS</a>. Там же почтовые записи DNS.</p></section></div>
{{if .D.Queue}}<section class="card"><h2>Ещё не доставлено</h2><div class="scroll"><table>{{range .D.Queue}}<tr><td>{{.subject}}<br><small>{{range $i, $x := .to}}{{if $i}}, {{end}}{{$x}}{{end}}</small></td><td>{{if eq .state "failed"}}<span class="err">не дошло</span>{{else}}ждёт{{end}}, попыток: {{.attempts}}{{if .last_error}}<br><small>{{.last_error}}</small>{{end}}</td>
<td class="acts"><form method="post"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.id}}"><button class="red small" name="do" value="dropmail" data-confirm="Убрать письмо из очереди? Оно не будет отправлено.">Убрать</button></form></td></tr>{{end}}</table></div>
<form class="bar end" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="plain" name="do" value="flush">Попробовать сейчас</button></form></section>{{end}}
<details{{if .D.Relay}} open{{end}}><summary>Отправлять через другой сервер</summary><section class="card"><p class="hint">Нужно, если провайдер закрыл порт 25: письма уйдут через почтовый сервис, где у вас есть учётная запись.</p><form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="relay">
<label>Сервер и порт<input name="relay" value="{{.D.Relay}}" placeholder="smtp.example.com:465"></label><label>Имя для входа<input name="user" value="{{.D.RelayUser}}" autocomplete="off"></label>
<label>Пароль<input type="password" name="password" autocomplete="new-password" placeholder="{{if .D.Relay}}не менять{{end}}"></label><button class="plain">Сохранить</button></form></section></details>
<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="red" name="do" value="off" data-confirm="Выключить почту? Письма останутся, но новые приходить не будут.">Выключить почту</button></form>{{end}}
{{template "p-bottom" .}}{{end}}

{{define "p-domain"}}{{template "p-top" .}}
<section class="card"><h2>1. Имя сайта</h2><form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>Домен, который вы купили у регистратора<input name="domain" value="{{if .S.Typed}}{{.S.Typed}}{{else}}{{.D.Domain}}{{end}}" placeholder="moy-sait.ru" required></label>
{{if .S.Typed}}<p class="hint">В настройках DNS и в почтовых программах этот домен пишут латиницей: <code>{{.D.Domain}}</code></p>{{end}}
<button name="do" value="save">Сохранить</button>{{if .D.Domain}} <button class="red" name="do" value="remove" formnovalidate data-confirm="Отключить домен? Сайт будет открываться только по адресу компьютера, почта выключится.">Отключить домен</button>{{end}}</form></section>
{{if .D.Domain}}<section class="card"><h2>2. Внешний адрес сервера</h2><form class="line" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="ip"><input name="ip" value="{{.S.PublicIP}}" placeholder="203.0.113.10" aria-label="Адрес IPv4"><button class="plain">Записать</button></form>
<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="ip"><button class="text">Узнать автоматически (спросим у OpenDNS)</button></form>
{{if .D.NAT}}<p class="hint">Компьютер стоит за роутером. Чтобы сайт увидели снаружи, настройте в роутере проброс портов на этот компьютер: 80 → {{.D.HTTP}}, 443 → {{.D.HTTPS}}{{if .S.MailOn}}, для почты ещё 25, 465 и 993{{end}}. Если провайдер не даёт свой внешний адрес, понадобится сервер у хостинга.</p>{{end}}</section>
<section class="card"><h2>3. Записи DNS</h2><p>Добавьте их там, где купили домен, в разделе «DNS» или «Управление зоной». Изменения расходятся по интернету от нескольких минут до суток.</p>
<div class="scroll"><table class="dns"><tr><th>Тип</th><th>Имя</th><th>Значение</th>{{if .D.Checked}}<th>Сейчас</th>{{end}}</tr>{{range .D.Rows}}<tr><td>{{.Type}}</td><td><code>{{.Name}}</code></td><td><code>{{.Value}}</code> <button type="button" class="text" data-copy="{{.Value}}">Скопировать</button><br><small>{{.Why}}</small></td>
{{if $.D.Checked}}<td>{{if eq .State "ok"}}<span class="good">есть</span>{{else if eq .State "diff"}}<span class="err">другое значение</span><br><small>{{.Found}}</small>{{else}}<span class="err">нет</span><br><small>{{.Found}}</small>{{end}}</td>{{end}}</tr>{{end}}</table></div>
<div class="bar end"><a class="btn plain" href="/panel/domain?check=1">Проверить записи</a></div></section>
<section class="card"><h2>4. HTTPS</h2>{{if .D.Secure}}<p class="good">Сертификат есть, действует до {{.D.Until}}. Продлевается сам.</p>{{else if .D.ACME}}<p>Сертификат запрошен, но ещё не получен.</p>{{if .D.Note}}<p class="bad">{{.D.Note}}</p>{{end}}{{else}}<p>Бесплатный сертификат выдаёт Let's Encrypt. Записи DNS к этому времени должны уже работать.</p>{{end}}
{{if and (not .D.Secure) (ne .D.HTTP "80")}}<p class="hint">Сайт сейчас слушает порт {{.D.HTTP}}. Let's Encrypt проверяет сайт через порт 80: он должен вести сюда.</p>{{end}}
{{if not .D.Secure}}<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>E-mail для важных сообщений о сертификате<input type="email" name="email" value="{{.D.Email}}"></label>
{{if not .D.TOS}}<label class="check"><input type="checkbox" name="agree" value="1" required><span>Согласен с <a href="https://letsencrypt.org/repository/" target="_blank" rel="noopener">условиями Let's Encrypt</a></span></label>{{end}}
<button name="do" value="https">{{if .D.ACME}}Попробовать ещё раз{{else}}Включить HTTPS{{end}}</button></form>{{end}}</section>{{end}}
{{template "p-bottom" .}}{{end}}

{{define "p-backup"}}{{template "p-top" .}}
<section class="card"><p>{{if .D.Auto}}Бэкап делается сам каждую ночь, хранятся последние {{.D.Keep}}.{{else}}Автоматические бэкапы выключены в config.json.{{end}} В нём всё: страницы, картинки, база, письма, настройки и пароли.</p>
<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><button name="do" value="create">Сделать бэкап сейчас</button></form>
<p class="hint">Бэкапы лежат на этом же компьютере: <code>{{.D.Dir}}</code>. Время от времени скачивайте свежий и храните в другом месте. Никому его не отдавайте, внутри ключи сайта.</p></section>
<section class="card">{{if .D.Rows}}<table><tr><th>Когда</th><th>Размер</th><th></th></tr>{{range .D.Rows}}<tr><td>{{.When}}<br><small>{{.Name}}</small></td><td>{{.Size}}</td><td class="acts"><a class="btn plain small" href="/panel/backup?get={{.Name}}">Скачать</a>
<form method="post"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><button class="plain small" name="do" value="restore" data-confirm="Вернуть сайт к этому бэкапу? Нынешнее состояние сохранится отдельным бэкапом. После восстановления может понадобиться войти заново.">Восстановить</button> <button class="red small" name="do" value="delete" data-confirm="Удалить этот бэкап?">Удалить</button></form></td></tr>{{end}}</table>{{else}}<p>Бэкапов пока нет.</p>{{end}}</section>
<section class="card"><h2>Перенести сайт с другого компьютера</h2><form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="upload"><label>Файл бэкапа<input type="file" name="files" accept=".gz" required></label><button class="plain">Загрузить</button></form>
<p class="hint">После загрузки он появится в списке, и его можно будет восстановить. Файл больше 250 МБ положите в папку бэкапов вручную.</p></section>
{{template "p-bottom" .}}{{end}}

{{define "p-settings"}}{{template "p-top" .}}
<section class="card"><h2>Сайт</h2><form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="main">
<label>Название<input name="name" value="{{.S.Name}}" maxlength="80" required></label><label>Описание одной фразой<input name="tagline" value="{{.S.Tagline}}" maxlength="200"></label>
<label>Язык сайта<select name="lang">{{$l := .S.Lang}}<option value="ru">Русский</option><option value="uk"{{if eq $l "uk"}} selected{{end}}>Украинский</option><option value="be"{{if eq $l "be"}} selected{{end}}>Белорусский</option><option value="kk"{{if eq $l "kk"}} selected{{end}}>Казахский</option><option value="en"{{if eq $l "en"}} selected{{end}}>Английский</option><option value="de"{{if eq $l "de"}} selected{{end}}>Немецкий</option><option value="fr"{{if eq $l "fr"}} selected{{end}}>Французский</option><option value="es"{{if eq $l "es"}} selected{{end}}>Испанский</option></select></label>
<label>Куда сообщать о заявках<input type="email" name="notify" value="{{.S.Notify}}"></label>
<label class="check"><input type="checkbox" name="register" value="1"{{if .S.Register}} checked{{end}}> Посетители могут регистрироваться</label><button>Сохранить</button></form></section>
<section class="card"><h2>Мой пароль</h2><form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="password"><input type="hidden" name="name" value="{{.User.Name}}">
<label>Старый пароль<input type="password" name="old" autocomplete="current-password" required></label><label>Новый, от 10 символов<input type="password" name="password" minlength="10" autocomplete="new-password" required></label><button class="plain">Сменить</button></form></section>
<section class="card"><h2>Готовый сайт вместо страниц панели</h2><p class="hint">Если сайт уже сделан в другой программе, загрузите его архивом zip с файлом index.html. Посетители увидят его, а страницы из панели останутся в запасе.</p>
<form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="zip"><label>Архив zip<input type="file" name="files" accept=".zip" required></label><button class="plain">Загрузить и показать</button></form>
<form class="bar end" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="mode">{{if eq .S.Mode "files"}}<span>Сейчас посетители видят загруженный сайт.</span><button class="plain" name="mode" value="cms">Вернуть страницы из панели</button>{{else if .D.HasFiles}}<span>Сейчас посетители видят страницы из панели.</span><button class="plain" name="mode" value="files">Показать загруженный сайт</button>{{end}}</form></section>
<section class="card"><h2>Запуск вместе с компьютером</h2>{{if .D.CanAutostart}}<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="do" value="autostart"><p>{{if .D.Autostart}}Включён: сайт запускается, когда вы входите в систему.{{else}}Выключен: после перезагрузки сайт нужно запускать самому.{{end}}</p>
<button class="plain" name="on" value="{{if .D.Autostart}}0{{else}}1{{end}}">{{if .D.Autostart}}Выключить{{else}}Включить{{end}}</button></form>
{{else if .D.Root}}<p>На сервере сайт лучше запускать как службу. Закройте программу и выполните:</p><p><code>{{.D.Command}}</code></p>{{else}}<p>На этой системе автозапуск настраивается вручную.</p>{{end}}</section>
<section class="card"><h2>Остановка</h2><form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><p>{{if .D.Service}}Сайт работает как служба: после остановки система сразу запустит его снова.{{else}}Посетители перестанут видеть сайт, почта не будет приниматься, пока вы снова не откроете программу.{{end}}</p>
<button class="red" name="do" value="stop" data-confirm="{{if .D.Service}}Перезапустить сайт?{{else}}Остановить сайт?{{end}}">{{if .D.Service}}Перезапустить сайт{{else}}Остановить сайт{{end}}</button></form></section>
<p class="hint">Версия {{.D.Version}}. Папка сайта: <code>{{.D.Dir}}</code></p>
{{template "p-bottom" .}}{{end}}

{{define "p-stopped"}}{{template "p-top" .}}
<section class="card"><p>{{if .D.Service}}Через несколько секунд сайт запустится снова.{{else}}Всё сохранено. Чтобы запустить сайт, откройте файл программы ещё раз.{{end}}</p></section>
{{template "p-bottom" .}}{{end}}
`

// ============================================================================
// ВНЕШНИЙ ВИД ПОЧТЫ
// ============================================================================

const mailTemplates = `
{{define "m-top"}}<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} — {{.Addr}}</title><link rel="icon" href="/_/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/_/panel.css?v={{.Ver}}"><script src="/_/panel.js?v={{.Ver}}" defer></script></head><body>
<aside><a class="logo" href="/mail">{{.Addr}}</a><a class="btn" href="/mail/new">Написать</a>
<nav>{{range .Tabs}}<a href="/mail?f={{.Name}}"{{if .On}} class="on"{{end}}>{{.Title}}{{if .N}} <b>{{.N}}</b>{{end}}</a>{{end}}<a href="/mail/settings"{{if eq .Folder "settings"}} class="on"{{end}}>Настройки</a></nav>
<div class="me"><a href="/" target="_blank">{{.S.Name}}</a><form method="post" action="/mail/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="text">Выйти</button></form></div></aside>
<main><h1>{{.Title}}</h1>
{{if .Ok}}<p class="ok">{{.Ok}}</p>{{end}}{{if .Err}}<p class="bad">{{.Err}}</p>{{end}}
{{end}}
{{define "m-bottom"}}</main></body></html>
{{end}}

{{define "m-login"}}<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Вход в почту — {{.S.Name}}</title><link rel="icon" href="/_/icon.svg" type="image/svg+xml"><link rel="stylesheet" href="/_/panel.css?v={{.Ver}}"></head>
<body class="solo"><div class="card"><h1>Почта {{.S.Domain}}</h1>{{if .Err}}<p class="bad">{{.Err}}</p>{{end}}
<form method="post" action="/mail/login"><label>Адрес<input name="user" placeholder="info@{{.S.Domain}}" autocomplete="username" required autofocus></label>
<label>Пароль<input type="password" name="password" autocomplete="current-password" required></label><button>Войти</button></form>
<p class="hint">Пароль от ящика задаёт владелец сайта.</p></div></body></html>
{{end}}

{{define "m-list"}}{{template "m-top" .}}
<form class="bar" method="get" action="/mail"><input type="hidden" name="f" value="{{.Folder}}"><input name="q" value="{{.D.Q}}" placeholder="Найти: от кого, тема, начало письма"><button class="plain">Найти</button></form>
<section class="card">{{if .D.Items}}<form method="post" action="/mail/act"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="f" value="{{.Folder}}">
<div class="bar"><label class="check"><input type="checkbox" data-all> все</label>
<button class="plain small" name="do" value="delete"{{if .D.Bin}} data-confirm="Удалить отмеченные письма насовсем?"{{end}}>Удалить</button>
{{if .D.Bin}}<button class="plain small" name="do" value="inbox">Вернуть во входящие</button>{{else if not .D.Out}}<button class="plain small" name="do" value="spam">Это спам</button>{{end}}
<button class="plain small" name="do" value="seen">Прочитано</button><button class="plain small" name="do" value="unseen">Не прочитано</button>
<select name="to" aria-label="Папка">{{range .Tabs}}<option value="{{.Name}}">{{.Title}}</option>{{end}}</select><button class="plain small" name="do" value="move">Перенести</button>
{{if .D.Bin}}<button class="red small push" name="do" value="empty" data-confirm="Удалить из этой папки все письма?">Очистить папку</button>{{end}}</div>
<table>{{range .D.Items}}<tr{{if not .Seen}} class="new"{{end}}><td><input type="checkbox" name="id" value="{{.ID}}" aria-label="Отметить"></td>
<td class="who">{{if $.D.Out}}{{.To}}{{else}}{{.From}}{{end}}</td>
<td><a href="{{if .Draft}}/mail/new?d={{.ID}}{{else}}/mail/read?id={{.ID}}{{end}}">{{if .Subject}}{{.Subject}}{{else}}(без темы){{end}}</a>{{if .Flagged}} <span class="tag">важное</span>{{end}}{{if .Files}} <span class="tag">файлы</span>{{end}} <span class="snip">{{.Snippet}}</span></td>
<td class="when">{{dt .Received}}</td></tr>{{end}}</table></form>
<div class="bar end"><span class="hint">Писем: {{.D.Total}}</span>{{if .D.Newer}}<a href="{{.D.Newer}}">← Новее</a>{{end}}{{if .D.Older}}<a href="{{.D.Older}}">Раньше →</a>{{end}}</div>
{{else}}<p>{{if .D.Q}}Ничего не нашлось.{{else}}Писем нет.{{end}}</p>{{end}}</section>
{{if eq .Folder "Junk"}}<p class="hint">Письма из спама и корзины удаляются сами через 30 дней.</p>{{end}}
<details><summary>Папки</summary><section class="card"><form class="line" method="post" action="/mail/folder"><input type="hidden" name="csrf" value="{{.CSRF}}"><input name="name" placeholder="Новая папка" maxlength="60" required><button class="plain">Создать</button></form>
{{if .D.Own}}<form method="post" action="/mail/folder"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Folder}}"><button class="red small" name="do" value="delete" data-confirm="Удалить папку «{{.Folder}}»? Её письма попадут в корзину.">Удалить папку «{{.Folder}}»</button></form>{{end}}</section></details>
{{template "m-bottom" .}}{{end}}

{{define "m-read"}}{{template "m-top" .}}{{$it := .D.It}}
<form class="bar" method="post" action="/mail/act"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="f" value="{{$it.Folder}}"><input type="hidden" name="id" value="{{$it.ID}}">
<a class="btn" href="/mail/new?re={{$it.ID}}">Ответить</a><a class="btn plain" href="/mail/new?all={{$it.ID}}">Ответить всем</a><a class="btn plain" href="/mail/new?fw={{$it.ID}}">Переслать</a>
<button class="plain" name="do" value="delete">Удалить</button>{{if eq $it.Folder "Junk"}}<button class="plain" name="do" value="inbox">Не спам</button>{{else if ne $it.Folder "Sent"}}<button class="plain" name="do" value="spam">Это спам</button>{{end}}
<button class="plain" name="do" value="unseen">Не прочитано</button><button class="plain" name="do" value="flag">{{if $it.Flagged}}Не важное{{else}}Важное{{end}}</button><a class="push" href="/mail?f={{$it.Folder}}">К списку</a></form>
{{if $it.Note}}<p class="bad">{{$it.Note}}</p>{{end}}
<section class="card"><p><small>От:</small> {{$it.From}}<br><small>Кому:</small> {{.D.To}}{{if .D.Cc}}<br><small>Копия:</small> {{.D.Cc}}{{end}}<br><small>Когда:</small> {{dt $it.Date}}</p>
{{if .D.Files}}<p>{{range .D.Files}}<a class="btn plain small" href="/mail/file?id={{$it.ID}}&amp;n={{.N}}">{{.Name}}, {{bytes64 .Size}}</a> {{end}}</p>{{end}}
{{if .D.HTML}}{{if and .D.Remote (not .D.Pictures)}}<p class="hint">Картинки из интернета не загружены: по ним отправитель узнал бы, что письмо открыли. <a href="/mail/read?id={{$it.ID}}&amp;img=1">Показать</a></p>{{end}}
<iframe class="letter" sandbox="allow-popups allow-popups-to-escape-sandbox" src="/mail/body?id={{$it.ID}}{{if .D.Pictures}}&amp;img=1{{end}}" title="Письмо"></iframe>
{{else}}<div class="pre">{{.D.Text}}</div>{{end}}</section>
{{template "m-bottom" .}}{{end}}

{{define "m-new"}}{{template "m-top" .}}
<section class="card"><form method="post" action="/mail/send" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="re" value="{{.D.Re}}"><input type="hidden" name="fw" value="{{.D.Fw}}"><input type="hidden" name="draft" value="{{.D.Draft}}">
<label>Кому<input name="to" value="{{.D.To}}" placeholder="ivan@example.com, Мария <maria@example.com>"{{if not .D.To}} autofocus{{end}}></label>
<details{{if or .D.Cc .D.Bcc}} open{{end}}><summary>Копия и скрытая копия</summary><label>Копия<input name="cc" value="{{.D.Cc}}"></label><label>Скрытая копия, другие получатели её не увидят<input name="bcc" value="{{.D.Bcc}}"></label></details>
<label>Тема<input name="subject" value="{{.D.Subject}}" maxlength="300"></label>
<label>Текст<textarea name="text" rows="16"{{if .D.To}} autofocus{{end}}>{{.D.Text}}</textarea></label>
{{if .D.Files}}<p>{{range .D.Files}}<label class="check"><input type="checkbox" name="keep" value="{{.N}}" checked> {{.Name}}, {{bytes64 .Size}}</label>{{end}}</p>{{end}}
<label>Приложить файлы, вместе до {{.D.Max}}<input type="file" name="files" multiple></label>
<div class="bar end"><button>Отправить</button><button class="plain" name="save" value="1" formnovalidate>В черновики</button></div></form></section>
{{template "m-bottom" .}}{{end}}

{{define "m-settings"}}{{template "m-top" .}}
<section class="card"><p>Писем: {{.D.Count}}, занято {{.D.Size}} из {{.D.Quota}}.</p><form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Ваше имя, его увидят получатели<input name="name" value="{{.D.Box.Name}}" maxlength="80"></label>
<label>Подпись под письмами<textarea name="sign" rows="3" maxlength="2000">{{.D.Box.Sign}}</textarea></label>
<label>Пересылать копии новых писем на адрес<input type="email" name="forward" value="{{.D.Box.Forward}}"></label>
<label>Новый пароль, если хотите сменить<input type="password" name="password" minlength="10" autocomplete="new-password"></label>
<label>Старый пароль, чтобы подтвердить смену<input type="password" name="old" autocomplete="current-password"></label><button>Сохранить</button></form></section>
<section class="card"><h2>Телефон и почтовые программы</h2><p>Сервер: <code>{{.S.Domain}}</code>, имя: <code>{{.Addr}}</code>, пароль от ящика.</p><table>{{range .D.Ports}}{{if and .Port (or .IMAP .Submit)}}<tr><td>{{.Title}}</td><td>порт {{.Port}}</td></tr>{{end}}{{end}}</table></section>
{{template "m-bottom" .}}{{end}}
`
