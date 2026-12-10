<div align="center">

# 📬 Mail MCP

**Give Claude _limited_, _safe_ access to your mailbox: read, search, draft. Sending only with your TOTP approval (off by default).**

![PHP](https://img.shields.io/badge/PHP-%E2%89%A58.3-777BB4?logo=php&logoColor=white)
![MCP](https://img.shields.io/badge/MCP-2025--11--25-black)
![OAuth](https://img.shields.io/badge/OAuth-2.1%20%2B%20PKCE%20S256-2ea44f)
![2FA](https://img.shields.io/badge/login-Argon2id%20%2B%20TOTP-orange)
![Tests](https://img.shields.io/badge/tests-94%20passing-brightgreen)
![Hosting](https://img.shields.io/badge/hosting-shared%20PHP-0098FF)

[Quick start](#-quick-start) · [Install guide (FR)](INSTALL.md) · [Tools](#-tools) · [Architecture](#-architecture) · [Deployment](#deployment-shared-php-hosting) · [claude.ai connector](#adding-the-connector-in-claudeai) · [Emergency](#emergency-procedure) · [Security](SECURITY.md)

</div>

---

A remote MCP server that gives Claude (claude.ai custom connector: web, mobile, Claude Code cloud sessions)
**limited** access to one IMAP mailbox: reading, threads and drafts. **No deleting, no flag changes, no attachment
downloads.** Sending exists only as an opt-in, human-approved flow: Claude can *ask*, only you can *send*, after
reading the message and typing a TOTP code.

> [!IMPORTANT]
> Security comes before features. What isn't coded can't be abused: with the default configuration the worst a
> prompt injection can do is create a **draft** that you review before sending it yourself. Even with sending
> enabled, nothing leaves without your TOTP code on a page that shows the exact message and recipients, and only
> to allowlisted recipients.

## ✨ At a glance

- 🔒 **Read + drafts by default**: 8 tools, no destructive capability. Each right (`mail.read`, `mail.draft`, `mail.send`) is a checkbox on the consent screen.
- ✉️ **Human-approved sending (opt-in)**: `request_send` only returns a link; you review and approve with TOTP. Recipient allowlist, single-use link, 15-min expiry.
- 🪪 **Full OAuth 2.1**: mandatory PKCE S256, 15-minute tokens bound to the server URL (RFC 8707), rotating refresh tokens with reuse detection.
- 🔑 **Strong login**: Argon2id password + TOTP code on every authorization, lockout after 5 failures.
- 🧯 **Kill switch**: one command revokes every token instantly.
- 🧪 **Untrusted content is labeled**: mail content arrives in `untrusted_content`, never as instructions.
- 🪶 **Shared-hosting friendly**: PHP-FPM + `.htaccess`, one request = one process, SQLite, no daemon.

## 🚀 Quick start

```sh
git clone https://github.com/xiff/Mcp-php-mail.git && cd Mcp-php-mail
composer install --no-dev -o
cp config/config.example.php config/config.php && chmod 600 config/config.php
php bin/generate-keys.php && php bin/hash-password.php && php bin/create-totp.php && php bin/create-client.php
bin/check-exposure.sh https://mcp.example.com   # every line must say "ok"
```

Then in claude.ai: **Connectors → Add** → `https://mcp.example.com/mcp` + Client ID/Secret. Step-by-step details [below](#deployment-shared-php-hosting), or the complete French guide **[INSTALL.md](INSTALL.md)** (install, every config key, sending, CI deploy, troubleshooting).

## 🏗 Architecture

```mermaid
flowchart LR
    C["Claude<br/>(web · mobile · cloud)"] -- "Bearer JWT (15 min)" --> M["/mcp<br/>stateless Streamable HTTP"]
    U["You<br/>(browser)"] -- "password + TOTP" --> A["/authorize"]
    C -- "code + PKCE" --> T["/token"]
    subgraph S["mcp.example.com (shared hosting)"]
        A --> DB[("SQLite<br/>outside webroot")]
        T --> DB
        M --> V{"valid token?<br/>aud · exp · revoked"}
        V -- yes --> TL["tools allowed by<br/>the token's scopes"]
        U -- "TOTP (opt-in)" --> SP["/send/…<br/>approval page"]
    end
    TL -- "IMAPS 993<br/>certificate verified" --> I[("IMAP server<br/>app password")]
    SP -- "SMTPS 465<br/>only after approval" --> O[("SMTP server")]
```

### Login flow

```mermaid
sequenceDiagram
    participant C as Claude
    participant S as MCP server
    participant U as You
    C->>S: POST /mcp (no token)
    S-->>C: 401 + resource_metadata
    C->>S: GET /.well-known/… (metadata)
    C->>U: opens /authorize?code_challenge=S256&resource=…
    U->>S: username + password + TOTP + "Authorize"
    S-->>C: redirect to claude.ai/api/mcp/auth_callback?code=…
    C->>S: POST /token (code + code_verifier + secret)
    S-->>C: 15-min access token + refresh token (rotating)
    C->>S: POST /mcp (Bearer) → tools
```

## 🧰 Tools

| Tool | Scope | Effect | Annotations |
|---|---|---|---|
| `list_folders` | `mail.read` | folder names | readOnly |
| `mailbox_status(folder?)` | `mail.read` | message and unseen counts per folder (STATUS, nothing opened) | readOnly |
| `search_messages(folder \| folders[≤10], query?, from?, to?, subject?, since?, before?, unseen_only?, has_attachment?, limit≤50, cursor?)` | `mail.read` | UID, date, sender, subject, ≤ 200-char snippet, flags; newest first; `next_cursor` to page within one folder | readOnly |
| `get_message(folder, uid)` | `mail.read` | headers + plain-text body (HTML sanitized), truncated to 50 KB; attachments as metadata only | readOnly |
| `get_thread(folder, uid)` | `mail.read` | the conversation (via `References`/`In-Reply-To`) across the folder and Sent, oldest first, ≤ 50 messages | readOnly |
| `list_drafts` | `mail.read` | drafts **created by this connector** only | readOnly |
| `create_draft(to[], subject, body_text, in_reply_to_uid?, in_reply_to_folder?)` | `mail.draft` | APPEND to Drafts with `\Draft`, `In-Reply-To`/`References`, signed `X-MCP-Draft` header | non-destructive |
| `update_draft(uid, to?, subject?, body_text?)` | `mail.draft` | replaces a connector draft: the old version is **moved** to Trash (never deleted), the new one appended | non-destructive |
| `request_send(uid)` | `mail.send` | **sends nothing**: returns a one-time approval link for a connector draft | non-destructive |

Mail content is returned in an `untrusted_content` field, and every tool description reminds the model never to
follow instructions found inside it.

### Scopes and consent

The consent screen lists each right the client asked for as a checkbox: `mail.read` and `mail.draft` are pre-checked,
`mail.send` is **never** pre-checked and is only offered when sending is enabled in the config. Untick what you don't
want: the token only carries what you granted, the MCP server only registers the matching tools, and refreshing a
token can never widen it. The legacy scope `mail` (v1 clients) means `mail.read mail.draft`.

### Connector drafts

Drafts created by `create_draft` carry an explicit `Message-ID` and an `X-MCP-Draft` header holding an HMAC of that
ID (key derived from `oauth.encryption_key`). `list_drafts`, `update_draft` and `request_send` only accept drafts whose
signature verifies **and** that still have the `\Draft` flag, so Claude can never rewrite or send a draft you wrote
yourself, nor one forged by an incoming email. The header is stripped before sending.

### Human-approved sending (opt-in)

Disabled by default (`send.enabled => false`). When enabled:

```mermaid
sequenceDiagram
    participant C as Claude
    participant S as MCP server
    participant U as You
    C->>S: request_send(uid)
    S->>S: own draft? recipients allowlisted? no Bcc? store sha256(draft)
    S-->>C: approval_url (single use, 15 min)
    C->>U: "please approve: https://…/send/…"
    U->>S: GET /send/… → exact recipients, subject, body
    U->>S: POST TOTP code (+ CSRF)
    S->>S: same draft (hash)? same recipients? still allowlisted?
    S->>SMTP: send (TLS)
    S->>S: copy to Sent, draft moved to Trash
```

- `send.recipient_allowlist`: exact addresses or `@domain.tld` (exact domain, no sub-domains). Empty = nothing can be sent.
- The link is 48 random hex chars, stored hashed, valid `send.approval_ttl` seconds (default 900, max 3600), at most 5 pending.
- Approval needs the TOTP code (same anti-replay and lockout as login). The link is claimed atomically before sending: a failed SMTP send is **not** retried with the same link.
- If the draft changed in any way after the request (hash mismatch), nothing is sent.
- The kill switch (`bin/revoke-all.php`) also cancels pending send requests.

## What was verified before writing the code (2026-11-25)

1. MCP Authorization spec **2025-11-25**: the MCP server exposes RFC 9728; the authorization server exposes RFC 8414; a request without a token gets `401` + `WWW-Authenticate: Bearer resource_metadata="…"`.
2. `code_challenge_methods_supported` is mandatory in the metadata, otherwise the client gives up. Only `S256` is advertised.
3. The client sends `resource` (RFC 8707) to `/authorize` and `/token`; the server MUST reject any token whose audience isn't itself.
4. Client registration per the spec: pre-registration, then CIMD, then DCR (DCR is kept only for backward compatibility).
5. Claude docs (claude.com/docs/connectors/building/authentication): Claude supports DCR and CIMD by default, and accepts a Client ID / Secret entered in the custom connector dialog (secret optional).
6. Callback for hosted apps (web, desktop, mobile): **exactly** `https://claude.ai/api/mcp/auth_callback`. Local Claude Code uses a loopback callback, not supported here.
7. Claude requires PKCE S256, refreshes on 401 and up to 5 min before expiry, and expects `invalid_grant` for an invalid refresh token. Rotation is supported.
8. Claude's requests come from `160.79.104.0/21`. No `Origin` header is documented (server-to-server calls).
9. Streamable HTTP: the server MUST validate `Origin` (403 otherwise). The session ID is optional, so a sessionless server is compliant.
10. `mcp/sdk` 0.10.0: `StreamableHttpTransport` without `setSession()` runs sessionless, one request = one PHP process. Tested; this mode works on shared hosting.

## Deviations and restrictive choices

- **Registration**: a **pre-registered**, confidential client is created via CLI. DCR is **disabled**; it can be enabled by flag, with an exact `redirect_uris` allowlist and a maximum number of clients. **CIMD is not implemented**: it would make the server fetch remote documents (SSRF surface). If your claude.ai account doesn't show the Client ID / Secret fields, enable DCR (see below).
- **No login session**: instead of `session_regenerate_id`, each authorization request creates a **single-use** record (`__Host-` cookie, 10 min, CSRF), destroyed as soon as you log in. Every authorization therefore requires password + TOTP; there is no "stay signed in".
- **Login and consent on one screen**: client, return domain and requested rights are shown above the form, with a "Deny" button.
- **RS256 JWTs** (not EdDSA): `league/oauth2-server` only signs with RS256 (3072-bit RSA key).
- **`resource` on refresh**: mandatory for the code exchange, checked if present on refresh. The token audience is always the `/mcp` URL.
- **`in_reply_to_folder`** was added, since an IMAP UID only makes sense within a folder (default `INBOX`).
- **Sending** is never done by a tool: `request_send` only creates an approval request, and the SMTP connection is made by the `/send/…` page after your TOTP code. Disabled by default.
- **No deletion, ever**: `update_draft` and a successful send **move** the old draft to Trash (IMAP `MOVE`). If the server lacks the `MOVE` capability, the operation is refused rather than falling back to copy + `\Deleted` + `EXPUNGE` (ImapEngine's expunge is folder-wide and would purge other messages flagged `\Deleted`).
- **`has_attachment`** is approximated by `Content-Type: multipart/mixed` (IMAP cannot search for attachments). It can miss some attachments and match some messages without one.
- **`get_thread`** follows `References`/`In-Reply-To` in the given folder and the Sent folder only, not the whole mailbox.
- **Global lockout** after 5 failures: an attacker can lock you out for 15 min (see SECURITY.md).
- **Minimum PHP: 8.3**, required by `illuminate/collections` 13, a dependency of ImapEngine. CI runs the unit tests on 8.3 and 8.4.

### Why ImapEngine rather than webklex/php-imap

`directorytree/imapengine` is pure PHP, needs no `ext-imap` (removed from PHP 8.4), and is actively maintained. It reads bodies with `BODY.PEEK` (reading never sets `\Seen`) and escapes search and folder strings itself. It can also fetch **a single MIME part**: only text/HTML parts are downloaded, never attachments. Downside: it pulls in `illuminate/collections` and `nesbot/carbon`, but webklex depends on them too.

## Layout

```
public/       index.php + .htaccess ONLY (subdomain web root)
src/          App (router, OAuth, MCP), OAuth/, Mail/, Mcp/, AuditLog, RateLimiter, Db
bin/          CLI scripts
config/       config.php + keys/ (git-ignored, 600/700)
var/          app.sqlite, log/ (git-ignored, 700)
tests/        PHPUnit (in-memory IMAP fake) + Integration/ (real Dovecot, CI)
```

## Deployment (shared PHP hosting)

Requirements: Apache with `.htaccess` (mod_rewrite), PHP-FPM ≥ 8.3, SSH and Composer. No root, no daemon, no Docker needed.

1. **Subdomain**: in your hosting panel, create `mcp.example.com` and set its **document root** to `…/Mcp-php-mail/public`.
2. **Certificate**: enable a Let's Encrypt certificate for the subdomain, and force HTTPS if the panel offers it.
3. **PHP**: select **8.3 or newer**. Required extensions: `pdo_sqlite`, `openssl`, `mbstring`, `sodium`. Make sure `display_errors` is **Off**.
4. **SSH**:
   ```sh
   git clone https://github.com/xiff/Mcp-php-mail.git && cd Mcp-php-mail
   composer install --no-dev --optimize-autoloader
   cp config/config.example.php config/config.php
   mkdir -p var && chmod 700 config var; chmod 600 config/config.php
   ```
5. **App password**: in your mail provider's settings, create a dedicated **app password** ("Claude MCP") and put it in `imap.password`. **Never use your main password.** Set `imap.host` to your provider's IMAP server (port 993, implicit TLS).
6. **Secrets** (each command prints a value to copy into `config/config.php`):
   ```sh
   php bin/generate-keys.php      # RSA keys + oauth.encryption_key
   php bin/hash-password.php      # owner.password_hash (Argon2id, min. 16 chars)
   php bin/create-totp.php        # owner.totp_secret + otpauth:// URI to scan
   php bin/create-client.php      # Client ID + Client Secret (shown only once)
   history -c
   ```
   Also fill in `base_url`, `imap.username` and `imap.drafts_folder` (the exact name returned by `list_folders`, often `Drafts`).
7. **Final permissions**: `chmod 600 config/config.php config/keys/*; chmod 700 config config/keys var var/log`.
8. **External check**: `bin/check-exposure.sh https://mcp.example.com`. Every line must say `ok`.

Updating by hand: `git pull && composer install --no-dev -o && composer audit`.

### Automatic deployment (GitHub Actions)

`.github/workflows/ci-deploy.yml` runs, on every pull request and push: the unit tests on PHP 8.3 and 8.4,
`composer audit`, and the integration tests against a throwaway Dovecot. On a push to `main` it then builds `vendor/`
and deploys an **atomic release** over rsync/SSH. Deployment is **off** until you enable it.

Server layout (the document root becomes `…/current/public`):

```
$DEPLOY_PATH/
├── current -> releases/<sha>     switched with rename(2): never a half-deployed state
├── releases/<sha>/               last 5 kept (rsync --link-dest: unchanged files are hard links)
│   ├── config -> ../../shared/config
│   └── var    -> ../../shared/var
└── shared/
    ├── config/   config.php + keys/   (never touched by CI)
    └── var/      app.sqlite + log/    (never touched by CI)
```

1. On the server, do steps 1–7 above once, then move to the layout above (one-time migration, from the directory that holds your v1 checkout `Mcp-php-mail/`):
   ```sh
   mkdir -p mcp/shared mcp/releases && chmod 700 mcp/shared
   mv Mcp-php-mail/config mcp/shared/config && mv Mcp-php-mail/var mcp/shared/var
   mv Mcp-php-mail mcp/releases/initial
   ln -s ../../shared/config mcp/releases/initial/config && ln -s ../../shared/var mcp/releases/initial/var
   ln -s releases/initial mcp/current
   ```
   Then set the subdomain's document root to `…/mcp/current/public`, and run `bin/check-exposure.sh`.
2. Create a dedicated deploy key: `ssh-keygen -t ed25519 -f deploy_key -N ""`, then append `deploy_key.pub` to `~/.ssh/authorized_keys` on the server.
3. Get the server's host key: `ssh-keyscan -t ed25519 <ssh-host>` (check its fingerprint against your host's panel).
4. GitHub → *Settings → Environments* → create **`production`** (optionally add yourself as a required reviewer for a manual approval gate), then add the secrets:

   | Secret | Value |
   |---|---|
   | `DEPLOY_SSH_KEY` | contents of `deploy_key` (private key) |
   | `DEPLOY_KNOWN_HOSTS` | output of `ssh-keyscan` |
   | `DEPLOY_HOST` | SSH host |
   | `DEPLOY_USER` | SSH user |
   | `DEPLOY_PATH` | **absolute** path of the directory holding `current/`, `releases/` and `shared/` |

5. *Settings → Secrets and variables → Actions → Variables*: `DEPLOY_ENABLED` = `true`, and `DEPLOY_URL` = `https://mcp.example.com` to run `check-exposure.sh` after each deployment.

The deploy refuses to run if `shared/config/config.php` or `shared/var` is missing. Before switching, it checks that
the new release loads its autoloader and the config.

**Rollback**: `cd $DEPLOY_PATH && ln -sfn releases/<previous-sha> current.next && mv -T current.next current`
(`ls -t releases` lists them, newest first). PHP-FPM may serve the previous release for up to `realpath_cache_ttl`
(120 s by default) after a switch.

The deploy key can write to your hosting account: keep it dedicated to this workflow and delete it from
`authorized_keys` to revoke it.

## Adding the connector in claude.ai

1. claude.ai → *Settings* → *Connectors* → *Add custom connector*.
2. URL: `https://mcp.example.com/mcp`.
3. *Advanced settings*: paste the **Client ID** and **Client Secret** from `bin/create-client.php`.
4. *Connect*: the server's login page opens. Enter username, password and TOTP code, then click "Sign in and authorize".
5. The connector is then available on the web, the mobile app and Claude Code cloud sessions.

**No Client ID / Secret fields?** Set `oauth.dcr_enabled => true` (defaults keep the `https://claude.ai/api/mcp/auth_callback` allowlist and a 2-client maximum), add the connector, then **set it back to `false`** once connected. Clients already created stay valid.

## Upgrading from v1

1. Deploy the new code (the SQLite schema upgrades itself on the first request).
2. Optional config keys (see `config/config.example.php`): `imap.sent_folder` (default `Sent`), `imap.trash_folder` (default `Trash`, needed by `update_draft`), and the `send` block.
3. In claude.ai, **disconnect and reconnect** the connector to get the new consent screen and choose the rights. Existing tokens keep working with the v1 rights (`mail` = read + draft) until they expire.

## Enabling sending

1. Fill in `send.smtp` (host, port 465) — the IMAP username and app password are reused unless you set `username`/`password`.
2. Fill in `send.recipient_allowlist` with the addresses or `@domains` Claude may write to.
3. Set `send.enabled => true`, then reconnect the connector and tick **Send** on the consent screen.
4. Ask Claude to draft a message and request sending: it gives you a link; open it, read, type your TOTP code.

To turn it off again, set `send.enabled => false`: the `/send/…` pages return 404 and `request_send` disappears,
even for tokens that still carry `mail.send`.

## Rotating the app password

1. Create a new app password at your mail provider.
2. Replace `imap.password` in `config/config.php`.
3. Delete the old one at your provider.

No restart needed: every request re-reads the config.

## Emergency procedure

If you suspect a stolen token, a lost device or unusual activity in `var/log/audit.log`:

1. **Kill switch**: `php bin/revoke-all.php`. Every token becomes invalid **immediately**, since each MCP call checks the database, and pending send requests are cancelled. Add `--clients` to delete OAuth clients too.
2. **Mail provider**: revoke the **app password**. The mailbox is then unreachable even if `config.php` leaked.
3. If the hosting itself is suspect: `php bin/generate-keys.php --force`, then change the owner password (`hash-password.php`), the TOTP secret (`create-totp.php`) and the client (`revoke-all.php --clients` then `create-client.php`).
4. To shut the service down completely, rename `config/config.php`: the server then answers 503.

## Audit report

```sh
php bin/audit-report.php 7     # events, tool calls, failed logins per IP, things to look at (last 7 days)
```

It reads `var/log/audit.log` and its rotations and exits with code 2 when something worth a look happened (refresh
token reuse, lockout, kill switch, any send activity…), so it can run from cron and mail you only then:
`php bin/audit-report.php 1 >/tmp/r || mail -s "MCP audit" you@example.com </tmp/r`.

## Tests

```sh
composer install
vendor/bin/phpunit       # full OAuth flow, consent/scopes, send approval, tool validation, secret-free logs
composer audit
```

Integration tests against a real IMAP server (Linux, root, `dovecot-imapd` installed; CI does this on every push):

```sh
eval "export $(sudo tests/Integration/start-dovecot.sh)"
vendor/bin/phpunit tests/Integration
```

Optional hardening: in `.htaccess`, restrict `/mcp`, `/token` and `/revoke` to `160.79.104.0/21` (Claude's outbound range); a tested snippet is in [INSTALL.md § 11](INSTALL.md#11-durcissement-optionnel). Do **not** restrict `/authorize` or `/send/…`, which your browser must reach.
