package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

var testHash = hashPassword("pw-test")

func writeCfg(t *testing.T, dir string, cfg map[string]any) string {
	t.Helper()
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, b, 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func mkfile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// startFCGI runs an in-process FastCGI backend that reads the whole body.
func startFCGI(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go fcgi.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprintf(w, "READ=%d", n)
	}))
	t.Cleanup(func() { l.Close() })
	return l.Addr().String()
}

func startProxy(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fmt.Fprintf(w, "PROXY %s", r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

type env struct {
	srv   *Server
	dir   string
	root  string
	cfgP  string
	token string
}

// setup builds a data dir with static/spa/proxy/fastcgi sites and a server.
func setup(t *testing.T, mutate func(cfg map[string]any, sites []map[string]any)) *env {
	dir := t.TempDir()
	root := filepath.Join(dir, "www")
	mkfile(t, filepath.Join(root, "index.html"), "INDEX")
	mkfile(t, filepath.Join(root, ".env"), "SECRET=1")
	mkfile(t, filepath.Join(root, "logo.png"), strings.Repeat("P", 100))
	mkfile(t, filepath.Join(root, "admin", "logo.png"), "ADMINPNG")
	mkfile(t, filepath.Join(root, "admin", "index.html"), "ADMIN")
	php := filepath.Join(dir, "php")
	mkfile(t, filepath.Join(php, "index.php"), "<?php")
	fcgiAddr := startFCGI(t)
	proxyURL := startProxy(t)
	auth := func() map[string]any {
		return map[string]any{"enabled": true, "realm": "r", "users": map[string]string{"u": testHash}, "paths": []string{"/admin"}}
	}
	sites := []map[string]any{
		{"name": "st", "domains": []string{"st.local"}, "default": true, "type": "static", "root": root, "auth": auth()},
		{"name": "spa", "domains": []string{"spa.local"}, "type": "spa", "root": root, "auth": auth()},
		{"name": "px", "domains": []string{"px.local"}, "type": "proxy", "upstreams": []string{proxyURL}, "auth": auth()},
		{"name": "fc", "domains": []string{"fc.local"}, "type": "fastcgi", "root": php, "fastcgi": map[string]any{"address": fcgiAddr}},
		{"name": "open", "domains": []string{"open.local"}, "type": "static", "root": root},
	}
	cfg := map[string]any{
		"data_dir": dir,
		"listen":   map[string]any{"http": "127.0.0.1:0", "https": "127.0.0.1:0", "redirect_https": false},
		"admin":    map[string]any{"enabled": true, "listen": "127.0.0.1:0", "token": "tok-123"},
		"limits":   map[string]any{"max_body_bytes_mb": 1},
		"backup":   map[string]any{"include_sites": true},
	}
	if mutate != nil {
		mutate(cfg, sites)
	}
	cfg["sites"] = sites
	cfgP := writeCfg(t, dir, cfg)
	srv, err := newServer(cfgP)
	if err != nil {
		t.Fatal(err)
	}
	return &env{srv: srv, dir: dir, root: root, cfgP: cfgP, token: "tok-123"}
}

func (e *env) do(method, host, target string, body io.Reader, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://"+host+target, body)
	req.Host = host
	req.RemoteAddr = "127.0.0.1:5555"
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, req)
	return w
}

func basic(user, pass string) map[string]string {
	r, _ := http.NewRequest("GET", "http://x/", nil)
	r.SetBasicAuth(user, pass)
	return map[string]string{"Authorization": r.Header.Get("Authorization")}
}

// ---------- 1. empty auth.users ----------

func Test01AuthEmptyUsers(t *testing.T) {
	dir := t.TempDir()
	p := writeCfg(t, dir, map[string]any{"data_dir": dir, "sites": []map[string]any{
		{"name": "a", "domains": []string{"a.local"}, "type": "static", "root": dir,
			"auth": map[string]any{"enabled": true, "users": map[string]string{}}}}})
	if _, err := loadConfig(p); err == nil || !strings.Contains(err.Error(), "auth.users is empty") {
		t.Fatalf("expected validation error, got %v", err)
	}
	// disabled auth with no users stays valid
	p = writeCfg(t, dir, map[string]any{"data_dir": dir, "sites": []map[string]any{
		{"name": "a", "domains": []string{"a.local"}, "type": "static", "root": dir,
			"auth": map[string]any{"enabled": false}}}})
	if _, err := loadConfig(p); err != nil {
		t.Fatalf("old config without auth must load: %v", err)
	}
	// fail closed at runtime
	rs := &runtimeSite{cfg: &SiteConfig{Name: "x", Type: "static", Auth: AuthConfig{Enabled: true, Realm: "r"}}}
	rs.srv = &Server{}
	h := rs.withAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("OPEN")) }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://x/", nil))
	if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "OPEN") {
		t.Fatalf("fail-closed expected 401, got %d %q", w.Code, w.Body.String())
	}
}

// ---------- 2. invalid allow/deny ----------

func Test02ACLInvalidEntry(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"allow", "deny"} {
		p := writeCfg(t, dir, map[string]any{"data_dir": dir, "sites": []map[string]any{
			{"name": "a", "domains": []string{"a.local"}, "type": "static", "root": dir,
				"acl": map[string]any{key: []string{"127.0.0.1", "10.0.0.999"}}}}})
		_, err := loadConfig(p)
		if err == nil || !strings.Contains(err.Error(), "acl."+key+"[1]") {
			t.Fatalf("%s: expected validation error, got %v", key, err)
		}
	}
	// valid old forms still load: single IPs, CIDR, IPv6
	p := writeCfg(t, dir, map[string]any{"data_dir": dir, "sites": []map[string]any{
		{"name": "a", "domains": []string{"a.local"}, "type": "static", "root": dir,
			"acl": map[string]any{"allow": []string{"127.0.0.1", "10.0.0.0/8", "::1", "fd00::/8"}}}}})
	if _, err := loadConfig(p); err != nil {
		t.Fatalf("valid ACL must load: %v", err)
	}
	// fail closed at runtime
	rs := &runtimeSite{cfg: &SiteConfig{Name: "x", ACL: ACLConfig{Allow: []string{"garbage"}}}}
	h := rs.withACL(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("OPEN")) }))
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://x/", nil)
	req.RemoteAddr = "203.0.113.5:1111"
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("fail-closed expected 403, got %d", w.Code)
	}
}

// ---------- 3. site security inherits defaults ----------

func Test03SecurityInheritance(t *testing.T) {
	e := setup(t, func(cfg map[string]any, sites []map[string]any) {
		sites[4]["security"] = map[string]any{"frame_options": "DENY"} // partial block
	})
	w := e.do("GET", "open.local", "/.env", nil, nil)
	if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "SECRET") {
		t.Fatalf("partial security block: .env must stay blocked, got %d %q", w.Code, w.Body.String())
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("site override lost: %q", w.Header().Get("X-Frame-Options"))
	}
	cfg, err := loadConfig(e.cfgP)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Sites[4].Security
	if !s.BlockDotfiles || !s.Enabled || s.HSTSMaxAgeSec != 31536000 || !s.ContentTypeOptions {
		t.Fatalf("defaults not inherited: %+v", *s)
	}

	// explicit false is respected
	e2 := setup(t, func(cfg map[string]any, sites []map[string]any) {
		sites[4]["security"] = map[string]any{"block_dotfiles": false}
	})
	w = e2.do("GET", "open.local", "/.env", nil, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "SECRET") {
		t.Fatalf("explicit block_dotfiles:false must be kept, got %d", w.Code)
	}

	// defaults.security from the file is what a partial site block inherits
	e3 := setup(t, func(cfg map[string]any, sites []map[string]any) {
		cfg["defaults"] = map[string]any{"security": map[string]any{"block_dotfiles": false, "frame_options": "SAMEORIGIN"}}
		sites[4]["security"] = map[string]any{"frame_options": "DENY"}
	})
	w = e3.do("GET", "open.local", "/.env", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("site must inherit defaults.security.block_dotfiles=false, got %d", w.Code)
	}

	// case-insensitive key, as encoding/json accepts it
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	os.WriteFile(p, []byte(fmt.Sprintf(`{"data_dir":%q,"sites":[{"name":"a","domains":["a"],"type":"static","root":%q,"Security":{"csp":"x"}}]}`, dir, dir)), 0o640)
	cfg, err = loadConfig(p)
	if err != nil || !cfg.Sites[0].Security.BlockDotfiles || cfg.Sites[0].Security.CSP != "x" {
		t.Fatalf("case-insensitive security key: %v %+v", err, cfg)
	}
}

// ---------- 4. Cache-Control on protected paths ----------

func Test04ProtectedCacheControl(t *testing.T) {
	e := setup(t, nil)
	good := basic("u", "")
	_ = good
	w := e.do("GET", "st.local", "/admin/logo.png", nil, nil)
	if w.Code != 401 {
		t.Fatalf("expected 401, got %d", w.Code)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Fatalf("401 on protected path: Cache-Control %q", cc)
	}
	// public file outside the protected prefix keeps its normal caching
	w = e.do("GET", "st.local", "/logo.png", nil, nil)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "public") {
		t.Fatalf("unprotected file: %d %q", w.Code, w.Header().Get("Cache-Control"))
	}
}

func Test04ProtectedCacheControlAuthorized(t *testing.T) {
	e := setup(t, nil)
	for _, c := range []struct{ host, path string }{{"st.local", "/admin/logo.png"}, {"spa.local", "/admin/logo.png"}, {"px.local", "/admin/x"}} {
		w := e.do("GET", c.host, c.path, nil, basic("u", "pw-test"))
		if w.Code != 200 {
			t.Fatalf("%s%s: expected 200, got %d %q", c.host, c.path, w.Code, w.Body.String())
		}
		if cc := w.Header().Get("Cache-Control"); cc != "private, no-store" {
			t.Fatalf("%s%s: Cache-Control %q", c.host, c.path, cc)
		}
		if !strings.Contains(w.Header().Get("Vary"), "Authorization") {
			t.Fatalf("%s%s: Vary %q", c.host, c.path, w.Header().Get("Vary"))
		}
	}
}

// ---------- 5. backslash bypass of auth.paths ----------

func Test05BackslashAuthBypass(t *testing.T) {
	e := setup(t, nil)
	for _, host := range []string{"st.local", "spa.local", "px.local"} {
		for _, p := range []string{`/\admin/logo.png`, `/%5Cadmin/logo.png`, `/%5cadmin/logo.png`, `/admin/logo.png`, `/admin./logo.png`, `/%5Cadmin%5Clogo.png`} {
			w := e.do("GET", host, p, nil, nil)
			if w.Code == 200 && strings.Contains(w.Body.String(), "ADMIN") {
				t.Fatalf("%s%s: protected content served without auth", host, p)
			}
			if w.Code != 401 && w.Code != 400 && w.Code != 403 && w.Code != 404 {
				t.Fatalf("%s%s: unexpected %d %q", host, p, w.Code, w.Body.String())
			}
		}
		for _, p := range []string{`/\admin/logo.png`, `/%5Cadmin/logo.png`} {
			w := e.do("GET", host, p, nil, nil)
			if w.Code != 401 {
				t.Errorf("%s%s: expected 401, got %d", host, p, w.Code)
			}
		}
		// double-encoded separator is rejected
		w := e.do("GET", host, "/%255cadmin/logo.png", nil, nil)
		if w.Code != 400 {
			t.Errorf("%s double-encoded: expected 400, got %d", host, w.Code)
		}
	}
}

// ---------- 6. header comment ----------

func Test06HeaderComment(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("gzip/deflate")) {
		t.Fatal("header still says gzip/deflate")
	}
	if !bytes.Contains(b, []byte("On-the-fly gzip compression")) {
		t.Fatal("header comment missing")
	}
}

// ---------- 7. dashboard shell ----------

func Test07DashboardShell(t *testing.T) {
	e := setup(t, nil)
	h := e.srv.adminHandler()
	get := func(path, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://127.0.0.1:9080"+path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	w := get("/", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "sessionStorage") || !strings.Contains(w.Body.String(), "type=\"password\"") {
		t.Fatalf("shell: %d", w.Code)
	}
	body := w.Body.String()
	for _, secret := range []string{e.token, e.dir, "st.local", "open.local", e.cfgP} {
		if strings.Contains(body, secret) {
			t.Fatalf("shell leaks %q", secret)
		}
	}
	if w.Header().Get("Set-Cookie") != "" || len(w.Result().Cookies()) != 0 {
		t.Fatal("shell must not set cookies")
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self'") {
		t.Fatalf("CSP: %q", csp)
	}
	for _, p := range []string{"/api/v1/status", "/api/v1/sites", "/metrics", "/api/v1/backups", "/nope"} {
		if w := get(p, ""); w.Code != 401 {
			t.Fatalf("%s without token: %d", p, w.Code)
		}
	}
	if w := get("/api/v1/status?token="+e.token, ""); w.Code != 401 {
		t.Fatalf("token in query accepted: %d", w.Code)
	}
	if w := get("/api/v1/status", e.token); w.Code != 200 {
		t.Fatalf("status with token: %d", w.Code)
	}
	if w := get("/metrics", e.token); w.Code != 200 {
		t.Fatalf("metrics with token: %d", w.Code)
	}
}

// ---------- 8. backup wording ----------

func Test08BackupContents(t *testing.T) {
	for _, withSites := range []bool{false, true} {
		e := setup(t, func(cfg map[string]any, sites []map[string]any) {
			cfg["backup"] = map[string]any{"include_sites": withSites}
		})
		req := httptest.NewRequest("POST", "http://127.0.0.1:9080/api/v1/backups", nil)
		req.Header.Set("Authorization", "Bearer "+e.token)
		w := httptest.NewRecorder()
		e.srv.adminHandler().ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("backup: %d %s", w.Code, w.Body.String())
		}
		var resp map[string]any
		json.Unmarshal(w.Body.Bytes(), &resp)
		c, _ := resp["contents"].(string)
		if withSites && !strings.Contains(c, ", site files") {
			t.Fatalf("with sites: %v", resp)
		}
		if !withSites && !strings.Contains(c, "NOT included") {
			t.Fatalf("without sites: %v", resp)
		}
		if resp["name"] == nil || resp["file"] == nil {
			t.Fatalf("old fields missing: %v", resp)
		}
	}
	b, _ := os.ReadFile("main.go")
	if bytes.Contains(bytes.ToLower(b), []byte("full backup")) {
		t.Fatal("source still says 'full backup'")
	}
}

// ---------- 9. init -domain notice ----------

func captureStdout(t *testing.T, f func() error) (string, error) {
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	err := f()
	w.Close()
	os.Stdout = old
	b, _ := io.ReadAll(r)
	return string(b), err
}

func Test09InitDomainNotice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	out, err := captureStdout(t, func() error {
		return cmdInit([]string{"-dir", dir, "-domain", "example.com", "-email", "a@example.com"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "NOTICE") || !strings.Contains(out, "agree_tos") || !strings.Contains(out, "https://letsencrypt.org/repository/") {
		t.Fatalf("no notice:\n%s", out)
	}
	cfg, err := loadConfig(filepath.Join(dir, "config.json"))
	if err != nil || !cfg.ACME.AgreeTOS || !cfg.ACME.Enabled {
		t.Fatalf("init -domain must keep a working ACME config: %v", err)
	}
	dir2 := filepath.Join(t.TempDir(), "d2")
	out, err = captureStdout(t, func() error { return cmdInit([]string{"-dir", dir2}) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "NOTICE") {
		t.Fatal("notice without -domain")
	}
}

// ---------- 10. FastCGI body too large -> 413 ----------

func Test10FastCGITooLarge(t *testing.T) {
	e := setup(t, nil)
	big := bytes.Repeat([]byte("x"), 2<<20) // limit is 1 MiB
	w := e.do("POST", "fc.local", "/index.php", bytes.NewReader(big), map[string]string{"Content-Type": "application/octet-stream"})
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("fastcgi big body: expected 413, got %d %q", w.Code, w.Body.String())
	}
	w = e.do("POST", "fc.local", "/index.php", bytes.NewReader([]byte("small")), nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "READ=5") {
		t.Fatalf("fastcgi small body: %d %q", w.Code, w.Body.String())
	}
	// chunked
	req := httptest.NewRequest("POST", "http://fc.local/index.php", io.NopCloser(bytes.NewReader(big)))
	req.Host = "fc.local"
	req.ContentLength = -1
	req.TransferEncoding = []string{"chunked"}
	rw := httptest.NewRecorder()
	e.srv.ServeHTTP(rw, req)
	if rw.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("fastcgi chunked big body: %d", rw.Code)
	}
}

// ---------- helpers for restore ----------

type tarEnt struct {
	name string
	mode int64
	typ  byte
	body string
}

func makeArchive(t *testing.T, p string, ents []tarEnt) {
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, e := range ents {
		h := &tar.Header{Name: e.name, Mode: e.mode, Typeflag: e.typ, Size: int64(len(e.body)), ModTime: time.Now()}
		if e.typ == tar.TypeDir {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
}

// ---------- 11. restored directory modes with umask 0 ----------

func Test11RestoreDirModeUmask0(t *testing.T) {
	e := setup(t, nil)
	arch := filepath.Join(t.TempDir(), "b.tar.gz")
	makeArchive(t, arch, []tarEnt{
		{"sites/st/sub/", 0o777, tar.TypeDir, ""},
		{"sites/st/sub/deep/", 0o775, tar.TypeDir, ""},
		{"sites/st/sub/deep/f.txt", 0o644, tar.TypeReg, "F"},
		{"sites/st/index.html", 0o644, tar.TypeReg, "I"},
	})
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	if _, err := e.srv.restoreBackup(arch, true); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"sub", "sub/deep"} {
		fi, err := os.Stat(filepath.Join(e.root, d))
		if err != nil {
			t.Fatalf("%s: %v", d, err)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			t.Fatalf("%s: mode %o is writable by group/others", d, fi.Mode().Perm())
		}
	}
}

// ---------- 12. restore certs through a symlink directory ----------

func Test12RestoreCertsSymlink(t *testing.T) {
	e := setup(t, nil)
	certDir := filepath.Join(e.dir, "certs")
	victim := filepath.Join(e.dir, "victim")
	os.MkdirAll(certDir, 0o700)
	mkfile(t, filepath.Join(victim, "keep.txt"), "KEEP")
	if err := os.Symlink(victim, filepath.Join(certDir, "evilsub")); err != nil {
		t.Fatal(err)
	}
	// a symlink to a directory inside certs must not redirect either
	os.MkdirAll(filepath.Join(certDir, "real"), 0o700)
	os.Symlink("real", filepath.Join(certDir, "inner"))
	arch := filepath.Join(t.TempDir(), "b.tar.gz")
	makeArchive(t, arch, []tarEnt{
		{"certs/evilsub/keep.txt", 0o600, tar.TypeReg, "PWNED"},
		{"certs/evilsub/new.txt", 0o600, tar.TypeReg, "NEW"},
		{"certs/inner/x.crt", 0o600, tar.TypeReg, "INNER"},
		{"certs/ok.crt", 0o644, tar.TypeReg, "OK"},
		{"certs/sub/ok2.crt", 0o644, tar.TypeReg, "OK2"},
	})
	rep, err := e.srv.restoreBackup(arch, false)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(victim, "keep.txt")); string(b) != "KEEP" {
		t.Fatalf("victim overwritten: %q", b)
	}
	if _, err := os.Stat(filepath.Join(victim, "new.txt")); err == nil {
		t.Fatal("file written outside certs through symlink")
	}
	if _, err := os.Stat(filepath.Join(certDir, "real", "x.crt")); err == nil {
		t.Fatal("file written through inner symlink")
	}
	if b, _ := os.ReadFile(filepath.Join(certDir, "ok.crt")); string(b) != "OK" {
		t.Fatal("normal cert not restored")
	}
	if b, _ := os.ReadFile(filepath.Join(certDir, "sub", "ok2.crt")); string(b) != "OK2" {
		t.Fatal("normal nested cert not restored")
	}
	fi, _ := os.Stat(filepath.Join(certDir, "ok.crt"))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("cert mode %o", fi.Mode().Perm())
	}
	t.Logf("report: %v", rep)
}
