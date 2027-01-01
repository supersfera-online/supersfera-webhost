# webhost 2.0.0

**Universal single-file Go website hosting server** (stdlib only, no module deps).

**Download prebuilt binaries (Linux, macOS, Windows, FreeBSD, OpenBSD, NetBSD):** 

[Latest Release (v2.0.0)](https://github.com/supersfera-online/supersfera-webhost/releases/latest)



## Build (Linux)

```bash
cd /path/to/webhost
go build -o webhost main.go
# or run from source:
chmod +x main.go && ./main.go version
```

Building from source requires Go 1.26+ (the file has `//go:build go1.26`; verified on Go 1.27). A prebuilt binary does not need Go. CGO is not needed — the binary is static.

## Quick start

```bash
# 1) Init data dir, config.json, local CA, demo site + admin token (printed once)
./webhost init -dir ~/webhost-data

# 2) Put your site files into the site root (demo uses sites/default/current)
cp -a /path/to/site/. ~/webhost-data/sites/default/current/

# 3) Optional health check of config / CA / binds
./webhost doctor -dir ~/webhost-data

# 4) Run (HTTP :8080 / HTTPS :8443 as non-root; :80/:443 if root)
./webhost run -config ~/webhost-data/config.json
```

Without arguments, `./webhost` does init-if-needed then run.

Admin token is generated on `init` and written to `config.json` (`admin.token`).  
The web dashboard at `http://127.0.0.1:9080/` opens in a normal browser and asks for the token; the token is kept in the browser tab only and sent as `Authorization: Bearer <token>`. API calls and `/metrics` need the same header; the token is never accepted in a URL or a cookie.

## HTTPS for a real domain

1. Point DNS A/AAAA of your domain to this machine.
2. Edit `config.json`:
   - site `domains`: your FQDN (not `*`)
   - `listen.http` / `listen.https`: `:80` / `:443` (needs root or CAP_NET_BIND_SERVICE)
   - site `tls.enabled: true`, `tls.acme: true`
   - top-level `acme.enabled: true`, `acme.email`, `acme.agree_tos: true`
3. Restart / `webhost reload`. ACME HTTP-01 uses port 80; certificates renew in the background.

Until ACME succeeds, SNI serves a local-CA / self-signed cert (`webhost ca` shows how to trust it).

## Site modes

Per-site `type` in `config.json`:

| type | behavior |
|------|----------|
| `static` | files from `root`, index, ETag/cache, gzip |
| `spa` | static + fallback to `index.html` |
| `proxy` | reverse proxy to `upstreams` (http/https), health checks, LB |
| `fastcgi` | PHP-FPM / FastCGI |
| `redirect` | HTTP redirect |

Also: ACL, basic auth, CORS, security headers, rate limit, body size limits, path traversal protection, custom error pages, maintenance mode, access/error rotating logs.

## Service install (systemd)

```bash
sudo ./webhost service -install -user webhost
# unit uses: webhost run -config <data>/config.json
```

Also supports OpenRC / rc.d / launchd / schtasks where available.

## Useful CLI

```bash
./webhost version
./webhost doctor -config ~/webhost-data/config.json
./webhost reload -config ~/webhost-data/config.json
./webhost deploy mysite ./dist -config ~/webhost-data/config.json
./webhost backup create -config ~/webhost-data/config.json
./webhost hash 'mypassword'          # for basic_auth in config
./webhost mail send -to you@example.com -subject 'Test' -text 'Hello' -config ~/webhost-data/config.json
./webhost service -uninstall
```

Backups (`webhost backup create`, `POST /api/v1/backups`) contain `config.json`, certificates, keys and the embedded database. Site files are included only when `backup.include_sites: true`.

`mail send` needs `mail.enabled: true` and `mail.from`; the same is available as `POST /api/v1/mail/send` (Admin API, JSON: `to`, `subject`, `text` and/or `html`, optional `from`, `headers`).

## Changes in 2.0.2

- The admin dashboard at `/` opens without a token and asks for it in the browser; API routes and `/metrics` still require the Bearer token.
- `POST /api/v1/backups` reports what the archive contains, including whether site files were included.
- `webhost init -domain` prints a notice with a link to the Let's Encrypt Subscriber Agreement.
- A `401` on a password-protected path is sent with `Cache-Control: private, no-store`.

## Changes in 2.0.1

- Security: `auth.enabled` with an empty user list answers `401`; password checks treat `\` as a path separator on static and SPA sites; authorised responses on protected paths use `Cache-Control: private, no-store` and `Vary: Authorization`.
- Restore: files under `certs/` are not written through a symlink, and restored directories are not group- or world-writable.
- FastCGI: a request body over the limit gets `413` instead of hanging and returning `502`.

## Changes in 1.2.3

- Building from source needs Go 1.26+.
- The system (error) log now uses `log/slog` format: `time=... level=INFO msg="..."`. `log.system_format: "json"` switches it to JSON. The access log is unchanged.
- Admin API: every action that changes state is `POST` only, each on its own route (`deploy`, `rollback`, `enable`, `disable`, `maintenance/on`, `maintenance/off`, backup restore, cron run, process restart). A wrong method gets `405` with `Allow`. `/healthz` no longer shows the version.
- `listen.trusted_proxies` is empty in a new config (loopback is no longer trusted by default). If a reverse proxy runs on the same machine, add `127.0.0.0/8` and `::1/128` explicitly.
- Security: `auth.enabled: true` with an empty `auth.users` is rejected at config load (and such a site answers `401`); an invalid entry in `acl.allow` / `acl.deny` is rejected at config load; a site's own `security` block now inherits the fields it does not set from `defaults.security` (so `block_dotfiles` stays on); responses on password-protected paths are sent with `Cache-Control: private, no-store` and `Vary: Authorization`; on Windows, path variants such as `/%5Cadmin/` can no longer bypass a password on a folder.
- Backups and restore: the backup contents are reported (site files only with `include_sites: true`); `restore` never writes through a symlink inside `certs/` and does not restore group/world-writable directories.
- FastCGI: a request body over the limit gets `413` instead of `502`.
- `init -domain` still sets `acme.agree_tos: true` so that HTTPS works out of the box, and now prints a notice with a link to the Let's Encrypt Subscriber Agreement.

## Notes

- **IP trust model:** Forwarding headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `X-Forwarded-Proto` / `X-Forwarded-Host` / `X-Forwarded-Port`) are honored only when the TCP peer is in `listen.trusted_proxies`. Otherwise they are ignored and stripped so they cannot spoof ACL/rate-limit or be smuggled upstream. Trusted peers: headers are walked right-to-left (skip trusted hops, chain cap, never leftmost blindly); several `X-Forwarded-For` lines are read as one chain. Rate-limit and ACL use the resolved IP from request context only.
- Default `trusted_proxies` in a new config is empty. Behind a reverse proxy on the same machine add `127.0.0.0/8` and `::1/128`; for a proxy on another host set its LAN/CIDR **and** `listen.allow_wide_trusted_proxies: true` (fail-closed without the opt-in).
- Admin must bind to a specific address (default `127.0.0.1:9080`), not `0.0.0.0`.
- Default max body size: 64 MiB (raise in `limits.max_body_bytes_mb` if needed).
- `/metrics` and Admin API require Bearer token; `/healthz` is open on the admin listener.
- **Behind a TLS-terminating proxy:** from a trusted peer, `X-Forwarded-Proto` / `X-Forwarded-Host` are passed upstream as received; PHP gets `HTTPS`, `REQUEST_SCHEME`, `SERVER_PORT` and the client's address in `REMOTE_ADDR`; HSTS is sent; requests that reached the proxy over HTTPS are not redirected to HTTPS again.
- **TLS per site:** `tls.min_version` applies to its own site (chosen by SNI). Sites with `tls.enabled: false` are served over plain HTTP: no redirect to HTTPS and no certificate for their names.
- `proxy.strip_prefix` removes whole path segments only (`/api` leaves `/apiary` alone); encoded characters such as `%2F` reach the upstream unchanged.
- `fastcgi.static_extensions` (e.g. `[".css", ".js", ".png"]`): when set, only files with these extensions are served directly; any other file goes to the front controller, so `.env`, `*.sql` and the like are never handed out raw.
- `proxy.websocket` is ignored: WebSocket connections are always proxied.
- Roots imported with `webhost roots -import` are trusted by all outbound TLS (ACME, proxy upstreams and their health checks, mail). On Windows and macOS the OS certificate store is used.
- Changing `acme.directory_url` (for example staging → production) moves the previous account and certificates to `certs/acme/previous-<host>-<time>/`. ACME settings take effect after a restart.
- Direct MX delivery with `mail.starttls: "auto"` uses opportunistic TLS (encrypted when possible, plain if the MX's TLS is broken); the certificate of a `mail.relay` is still verified.
- `webhost service -install` refuses to install when the config is missing or invalid.

## License

Apache License 2.0. See [LICENSE](LICENSE).

Copyright 2026 SuperSfera LLC
