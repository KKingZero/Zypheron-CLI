# Raw application security findings

Date: 2026-12-02. `APPSEC_CONTEXT.md` is not in this checkout. Candidates below come from the executed plan in `APPSEC_TEST_PLAN.md` plus manual review. Scanner output is not treated as a vulnerability by itself.

No request was sent to zypheron.net, Stripe, Supabase, GitHub's token API, or any other third party. Secret values are not copied into this file.

Tools that ran: Semgrep packs + `security/semgrep/zypheron.yml` (28 findings, 0 pack errors), `semgrep --test` (9/9), Gitleaks (462 commits, 211 redacted hits), `govulncheck ./...` in `zypheron-go` (exit 3, 7 called issues), OSV-Scanner against `zypheron-go/go.mod` and Python requirement files. Snyk returned an authentication error and produced no advisory list.

Tools not run: CodeQL (binary 2.27.0 is installed; no database was built), Snyk Code, TruffleHog, Trivy, Checkov, tfsec, Bandit, Gosec, pip-audit, Burp, ZAP.

## ZY-001 — Provider-shaped secrets in git history

- Component: repository history (`backend/.env.bak`, `frontend/.env.bak`, `scripts/update-env.ps1`, `scripts/update-frontend-env.ps1`)
- Class: hardcoded credentials / secret in source control
- CWE: CWE-798, CWE-540
- File: not present at HEAD. Example commits: `10cf16d4` (`backend/.env.bak`, `frontend/.env.bak`), `a61360d3` and earlier (`scripts/update-env.ps1`)
- Function: n/a (committed configuration)
- Source: file contents committed to git
- Transformations: none
- Validation: Gitleaks rule IDs only. Values were classified by shape (prefix class and token length) and were not printed or sent to a provider.
- Sink: git object store
- Data flow: a developer committed env files and scripts that assign long tokens. Later commits removed the files from the tree. `git cat-file -e HEAD:backend/.env.bak` fails, so the blobs are history-only.
- Authorization: anyone who can read the repository history
- Entry point: `git log` / clone of this repo
- Prerequisites: read access to the git history. This pass did not check whether the remote is public.
- Preliminary impact: OpenAI-shaped key (`sk-`, token length 179), Stripe test secret (`sk_test`), Stripe webhook secret (`whsec`, length 60), GCP-shaped key (length 54), and JWTs (`eyJ`, lengths 226–245) are recoverable from history. If those credentials were real and are still valid, they grant access to the corresponding accounts. This pass did not call the providers, so validity is unproven.
- Found by: Gitleaks `detect --source . --redact`, then a local classifier that printed only rule, path, line, prefix class, and length
- Confidence: High that the blobs exist and match secret rules. Medium that any individual credential is still accepted by its provider.

## ZY-002 — GitHub OAuth state cookie was not on the redirect

- Component: `zypheron-api` authentication
- Class: broken authentication / CSRF control not applied
- CWE: CWE-352
- File: `zypheron-api/app/routers/auth.py`, `github_oauth_redirect`
- Line: before the fix, `response.set_cookie(...)` on the injected `Response`, then `return RedirectResponse(...)`
- Source: `secrets.token_urlsafe(32)` state
- Transformations: placed in the GitHub authorize URL query string
- Validation: callback compares the query `state` to cookie `__Host-oauth_state` with `secrets.compare_digest`
- Sink: `Set-Cookie` on the HTTP response the browser stores
- Data flow: the handler set the cookie on FastAPI's injected `Response` and returned a different `RedirectResponse`. An in-process `GET /auth/github` (GitHub client id set only in memory) returned 307 to `https://github.com/login/oauth/authorize` with `set_cookie_present False`.
- Authorization: unauthenticated
- Entry point: `GET /auth/github`
- Prerequisites: GitHub OAuth configured (`GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`)
- Preliminary impact: the browser never stores the state cookie, so `GET /auth/github/callback` fails the CSRF check. The flow fails closed. It does not log a user in. The CSRF control does not work, and the feature does not work.
- Found by: manual review, confirmed with a local ASGI request. No request was sent to GitHub.
- Confidence: High

## ZY-003 — GitHub account linking could use an unverified profile email

- Component: `zypheron-api` authentication
- Class: broken authentication / account linking
- CWE: CWE-287
- File: `zypheron-api/app/routers/auth.py`, `github_oauth_callback` (now `verified_github_email`)
- Line: previously after the `/user/emails` parse, a fallback assigned `primary_email = github_user.get("email")` when no verified email was selected
- Source: GitHub `/user` JSON `email`, and `/user/emails`
- Transformations: none before the database lookup
- Validation: the first two loops required `verified`. The third fallback did not.
- Sink: `select(User).where(User.email == primary_email)` then set `user.github_id`, or create a user with `is_verified=True`
- Data flow: callback exchanges `code` at GitHub (fixed URL), reads emails, then links an existing password account when the email matches.
- Authorization:

```
ACTOR: person who completes GitHub OAuth
OBJECT: existing Zypheron user row with the same email
ACTION: link GitHub identity and receive a session
EXPECTED POLICY: link only when GitHub reports that email as verified
OBSERVED POLICY: fall back to the public profile email with no verified flag
```

- Entry point: `GET /auth/github/callback` (only reachable if the state cookie check passes)
- Prerequisites: ZY-002 currently stops the callback before this code. GitHub would also have to return a profile email that is not in the verified list. This pass did not ask GitHub what it returns.
- Preliminary impact: if both conditions hold, the caller is signed in as the password account that owns that email.
- Found by: manual review
- Confidence: High that the fallback existed. Medium that GitHub will put an unverified address in the public `email` field. Low that it is reachable while ZY-002 fails closed.

## ZY-004 — Security workflow cannot fail the build

- Component: CI
- Class: security control disabled
- CWE: CWE-693
- File: `.github/workflows/security.yml`
- Lines: Bandit `|| true` (about lines 75 and 80), repeated Bandit display `|| true`, `safety check ... || true` (line 107), `govulncheck ./... || true` (line 118). Gosec action args include `-no-fail` (line 48).
- Source: scanner stdout
- Transformations: shell `|| true` forces success
- Validation: none
- Sink: GitHub Actions job status
- Data flow: push, pull request, and weekly cron run the scanners and ignore their exit codes. Gitleaks is the exception: that job has no `|| true`.
- Authorization: repository writers
- Entry point: push to `main`, `develop`, or `Zypheron-CLI`
- Prerequisites: a finding that Bandit, Gosec, safety, or govulncheck would have reported
- Preliminary impact: a vulnerable dependency or a Bandit finding does not block merge. `govulncheck` in this pass already exits 3, so the current workflow would stay green.
- Found by: manual review of the workflow, corroborated by the local `govulncheck` exit code
- Confidence: High

## ZY-005 — Called vulnerabilities in Go modules

- Component: `zypheron-go`
- Class: vulnerable dependency, reachable function
- CWE: CWE-1395 (and the CWE named by each advisory)
- File: `zypheron-go/go.mod` (`golang.org/x/net v0.50.0`, indirect `github.com/gobwas/ws v1.4.0`)
- Function: `browser.parseGoogleResults` (`internal/browser/parser.go:14` calls `html.Parse`); `desktopbridge.Client.Do` (`internal/desktopbridge/client.go:80` `io.Copy`); `browser.GeminiBrowserAgent.Search` via `chromedp.Run`
- Source: HTML or WebSocket frames from the peer the CLI connects to
- Transformations: `html.Parse` builds a node tree. WebSocket frame length is taken from the peer.
- Validation: desktop bridge re-checks loopback (`verifyLoopbackURL`) before each request. HTML parser has no size cap in this function.
- Sink: `golang.org/x/net/html.Parse`; `github.com/gobwas/ws/wsutil` frame reader
- Data flow: govulncheck call analysis (not a version-only match):

| ID | Module | Found | Fixed | Example trace |
| --- | --- | --- | --- | --- |
| GO-2026-6940 | `github.com/gobwas/ws` | v1.4.0 | v1.5.0 | chromedp and desktopbridge read a frame; one trace also names `report.GeneratePDFReport` via gofpdf, which is likely an over-approx |
| GO-2026-6860 | `golang.org/x/net` | v0.50.0 | v0.62.0 | `parseGoogleResults` → `html.Parse` |
| GO-2026-5030 | `golang.org/x/net/html` | v0.50.0 | v0.55.0 | same `html.Parse` (duplicate-attribute XSS on re-serialize) |
| GO-2026-5029, 5028, 5027, 5025 | `golang.org/x/net/html` | v0.50.0 | v0.55.0 | same `html.Parse` |

govulncheck also said 2 imported and 11 required vulnerabilities are not called. Those are not listed as candidates.

- Authorization: local operator
- Entry point: CLI browser search, and the desktop control client talking to a loopback listener
- Prerequisites: a peer that can supply the malicious HTML or WebSocket frame. Desktop URL is constrained to loopback. Google result HTML is whatever the search page returns.
- Preliminary impact: parser denial of service or, for GO-2026-5030, XSS only if the tree is serialized back to a browser. This CLI extracts text. WebSocket issue is unbounded allocation from a declared frame length.
- Found by: `govulncheck ./...`. OSV-Scanner's `go.mod` scan listed the same modules plus uncalled IDs.
- Confidence: High that the vulnerable functions are in the call graph. Medium on practical impact.

## ZY-006 — Update extractor does not cap bytes

- Component: `zypheron-go` updater
- Class: uncontrolled resource consumption
- CWE: CWE-409
- File: `zypheron-go/internal/updater/updater.go`
- Function: `extractZipArchive` line 455 `io.Copy`; `extractTarGzArchive` line 513 `io.Copy`
- Source: GitHub release asset named by `getAssetName`, downloaded from `https://api.github.com/repos/KKingZero/Cobra-AI/releases/tags/<version>`
- Transformations: SHA256 checked against `SHA256SUMS` from the same release (`verifyDownloadedChecksum`). Path checked by `secureExtractPath` (prefix of the dest directory).
- Validation: checksum match, path prefix, archive type suffix. No byte cap.
- Sink: `io.Copy` to a file under the temp extract directory, then `replaceCurrentBinary`
- Data flow: operator invokes update, CLI downloads the asset and the checksum from the same GitHub release, verifies the digest, extracts.
- Authorization: local operator who can run the updater
- Entry point: updater command
- Prerequisites: a release asset whose digest matches `SHA256SUMS` and that expands far beyond its compressed size, or a GitHub release the operator trusts
- Preliminary impact: disk fill on the operator machine during update. Not a path traversal. Not a signature check: anyone who can publish both the asset and `SHA256SUMS` is trusted.
- Found by: Semgrep `go.lang.security.decompression_bomb.potential-dos-via-decompression-bomb`, confirmed by reading `secureExtractPath`
- Confidence: High that the copy is unbounded. Low that an outside attacker can supply the archive without GitHub release access.

## ZY-007 — Invite accept is check-then-act

- Component: `zypheron-api` firms
- Class: business logic race
- CWE: CWE-362, CWE-284
- File: `zypheron-api/app/routers/firms.py`, `accept_invite`
- Lines: select invite, compare `used_count` to `max_uses`, insert membership, then `used_count + 1`
- Source: path `token`
- Transformations: `_hash_token(token)` looked up server-side. Raw token is not stored.
- Validation: revoked, expiry, email bind, `firm_has_dashboard_access`, existing membership short-circuit
- Sink: `sb.insert("firm_members")` and `sb.update` of `used_count`
- Data flow: two concurrent accepts can both read `used_count < max_uses` and both insert.
- Authorization:

```
ACTOR: authenticated Supabase user who has the invite token
OBJECT: firm_members row and firm_invites.used_count
ACTION: join the firm
EXPECTED POLICY: successful joins cannot exceed max_uses
OBSERVED POLICY: read used_count, insert, then increment, with no conditional update
```

- Entry point: `POST /firms/invites/{token}/accept`
- Prerequisites: two callers who both hold the token (or one caller with two concurrent requests) and an invite that is not email-bound. Email-bound invites only match one user, and the existing-membership check makes a same-user double-click idempotent.
- Preliminary impact: an unbound single-use invite can create two memberships.
- Found by: manual review
- Confidence: Medium (no concurrent test was run; Supabase writes are separate HTTP calls)

## ZY-008 — Ollama URL check does not resolve DNS

- Component: `zypheron-api` AI providers
- Class: SSRF
- CWE: CWE-918
- File: `zypheron-api/app/services/ai_providers/ollama_client.py`, `validate_ollama_url` (line 48) and `OllamaProvider.__init__`
- Source: `base_url` argument, else `OLLAMA_BASE_URL`, else `http://localhost:11434`. The API passes `settings.ollama_base_url` from `ai_proxy.py`.
- Transformations: `urlparse`. IP literals checked for loopback allow, then link-local, private, reserved, multicast. Hostnames checked against a suffix blocklist (`.internal`, `.local`, `.corp`, `.lan`, `.intranet`) and a metadata hostname set.
- Validation: scheme http/https. `httpx.AsyncClient(..., follow_redirects=False)` in `base.py`.
- Sink: `GET {base_url}/api/tags` and `POST {base_url}/api/chat`
- Data flow: a hostname such as `evil.example` is allowed if it is not in the blocklist. The function does not resolve it, so a name that points at `169.254.169.254` is not blocked. No request field in the routers sets this URL. It is process configuration.
- Authorization: deployment operator who can set the environment
- Entry point: process start / provider init, not a user JSON field
- Prerequisites: ability to set `OLLAMA_BASE_URL` or the settings object
- Preliminary impact: the API server would call an internal address if an operator configures a public name that resolves privately. An API client cannot pass the URL.
- Found by: manual review. Semgrep did not flag it (`verify=False` is not used).
- Confidence: High on the DNS gap. High that the current caller is configuration, not the request body.

## ZY-009 — Empire TLS verify is an opt-in that still allows public hosts

- Component: `zypheron-go` Empire client
- Class: weak TLS verification
- CWE: CWE-295
- File: `zypheron-go/internal/c2/empire/client.go`, `NewFromEnv` line 62
- Source: `EMPIRE_INSECURE_TLS=1` and `EMPIRE_HOST`
- Transformations: `normalizeBaseURL`, then `hostIsLocalOrPrivate`
- Validation: verify is skipped only when the env var is `1`. Non-local hosts print a warning and still skip verify.
- Sink: `tls.Config{InsecureSkipVerify: true}`
- Data flow: operator environment to the Empire HTTP client. Default is verify on (the assignment is inside the `if`).
- Authorization: local operator
- Entry point: Empire client construction from the environment
- Prerequisites: operator sets `EMPIRE_INSECURE_TLS=1`
- Preliminary impact: MITM of the operator's Empire traffic, including the username and password sent to `/api/admin/login`, if the host is not what the operator thinks it is.
- Found by: Semgrep `zypheron-go-insecure-skip-verify` and `missing-ssl-minversion`
- Confidence: High

Metasploit (`internal/msf/client.go`) is the same pattern with `MSF_INSECURE_TLS`. The custom rule did not match because `InsecureSkipVerify` is a variable, not the literal `true`. Default is verify on (`client_tls_test.go`).

## ZY-010 — Stripe webhook idempotency is check-then-set

- Component: `zypheron-api` billing
- Class: race / replay
- CWE: CWE-362
- File: `zypheron-api/app/routers/webhooks.py`, `stripe_webhook`
- Source: Stripe event `id` after `stripe.Webhook.construct_event`
- Transformations: Redis `GET` then, after handling, `SETEX`. In-memory `OrderedDict` if Redis is down.
- Validation: Stripe signature required. Missing or bad signature is HTTP 400.
- Sink: `StripeService.handle_subscription_*` and invoice handlers, which assign license fields and `user.tier` from the event
- Data flow: two overlapping deliveries can both observe "not processed" and both run the handler. `License.stripe_subscription_id` is unique, so a second insert of the same subscription fails the constraint.
- Authorization: caller who can produce a valid Stripe signature (Stripe, or the webhook secret holder)
- Entry point: `POST /webhooks/stripe`
- Prerequisites: overlapping deliveries of one event, or Redis down plus multiple workers (in-memory map is per process)
- Preliminary impact: duplicate work and a possible 500 on the unique constraint, which makes Stripe retry. Not an unsigned webhook. Not a tier set from client JSON.
- Found by: manual review
- Confidence: Medium

## ZY-011 — SQL built with f-strings (scanner)

- Component: several
- Class: SQL injection (alleged)
- CWE: CWE-89
- Sites:
  - `zypheron-ai/tasks/store.py:172` `list_tasks`. `where_sql` is either empty or `WHERE session_id = ?` / `AND task_id = ?`. Values go in `params`. Custom rule `zypheron-sql-interpolated-query`.
  - `zypheron-api/scripts/migrate_add_token_fields.py:44,92,102,116`. `text(f"PRAGMA table_info({table_name})")` and `ALTER TABLE`. Callers in `migrate()` pass the literals `token_usage`, `prompt_tokens`, `completion_tokens`, `BIGINT`, `0`. Semgrep `avoid-sqlalchemy-text` and the custom rule.
  - `zypheron-go/internal/licensing/storage.go:299` `ClearAll`. `DELETE FROM ` + table, and `tables` is the literal slice `auth_session`, `license_cache`. Semgrep `string-formatted-query`.
  - `zypheron-ai/search/fts_search.py` interpolates a table name only inside `for table in self.ALLOWED_TABLES`. The custom rule's `pattern-not-inside` did not report it on this run.
- Source: function arguments or a constant list
- Sink: database `execute` / `text()`
- Data flow: identifiers are constants or fixed clause strings. Bound values use placeholders.
- Entry point: local task list, a one-shot migration script, logout `ClearAll`. Not an HTTP query parameter.
- Preliminary impact: none unless a later caller passes a user string into those parameters.
- Found by: Semgrep
- Confidence: High that the current callers are constant

## ZY-012 — `jwt.decode` flagged in `verify_supabase_jwt`

- Component: `zypheron-api` firms auth
- Class: JWT algorithm confusion (alleged)
- CWE: CWE-347
- File: `zypheron-api/app/dependencies/firm.py:77`
- Source: `Authorization: Bearer` via `_bearer_token`
- Transformations: `decode_kwargs` sets `algorithms: ["HS256"]`, audience `authenticated`, `require` exp/sub/aud, and issuer when `supabase_url` is set
- Validation: `jwt.decode(token, settings.supabase_jwt_secret, **decode_kwargs)`
- Sink: `jwt.decode`
- Data flow: the algorithm list is in the dict that is splatted. The custom rule matched because it only recognized a direct `algorithms=` argument. After the rule gained `pattern-not-inside` for a dict that contains `"algorithms"`, a rescan of `zypheron-api/app` did not report this line.
- Entry point: dashboard routes that depend on `verify_supabase_jwt`
- Preliminary impact: none from an unpinned algorithm. The header cannot select `none` on this call.
- Found by: Semgrep `zypheron-jwt-decode-unpinned` (first scan only)
- Confidence: High

## ZY-013 — Wildcard CORS

- Component: `zypheron-api`
- Class: overly permissive CORS (alleged)
- CWE: CWE-942
- File: `zypheron-api/app/main.py:158-167`
- Source: `settings.environment`
- Validation: `allowed_origins = ["*"]` only when `environment == "development"`. Otherwise `settings.cors_allowed_origins`. Startup raises if the `ENVIRONMENT` variable is unset (`main.py` lifespan), so the implicit default cannot boot.
- Sink: `CORSMiddleware`
- Data flow: explicit `ENVIRONMENT=development` enables `*` with `allow_credentials=True`. Explicit `production` or `staging` uses the origin list.
- Entry point: every browser request
- Preliminary impact: a deployment that sets `ENVIRONMENT=development` on a public host reflects any origin. A deployment that sets `production` does not.
- Found by: Semgrep `python.fastapi.security.wildcard-cors.wildcard-cors`
- Confidence: High

## ZY-014 — `math/rand` in the CLI UI

- Component: `zypheron-go` TUI
- Class: insecure randomness (alleged)
- CWE: CWE-338
- Files: `internal/tui/components/splash.go`, `internal/tui/views/summary.go`, `internal/ui/banner.go`
- Sink: banner glitch frames and idle-message index
- Data flow: `rand.Intn` / `rand.NewSource` chooses display text. Session tokens use `crypto/rand` or `secrets` on the API. `internal/tui/components/_legacy/scan.go` `generateScanID` imports `crypto/rand`.
- Entry point: TUI render
- Preliminary impact: none for authentication
- Found by: Semgrep `go.lang.security.audit.crypto.math_random.math-random-used`
- Confidence: High

## ZY-015 — Directory mode `0o700` flagged as too open

- Component: `zypheron-ai`
- Class: weak file permissions (alleged)
- CWE: CWE-732
- Files: `zypheron-ai/core/audit_logger.py:63`, `zypheron-ai/verification/safe_executor.py:198`
- Sink: `os.makedirs(..., 0o700)` or equivalent (Semgrep quoted `0o700`)
- Data flow: the scanner's suggested default is `0o644`, which is world-readable and is not appropriate for a private directory. `0o700` is owner-only.
- Found by: Semgrep `insecure-file-permissions`
- Confidence: High that the mode is owner-only

## ZY-016 — MD5 in the PDF loader

- Component: `zypheron-ai` search
- Class: weak hash (alleged)
- CWE: CWE-328
- File: `zypheron-ai/search/pdf_loader.py:351` and `:383`
- Sink: `hashlib.md5`
- Data flow: used to name or identify documents in the local search index, not to store passwords. The custom weak-password rule excludes `**/search/**` and did not fire.
- Found by: Semgrep `insecure-hash-algorithm-md5`
- Confidence: Medium until a reader confirms both call sites are non-secret identifiers. The surrounding search code uses MD5 as a document id.

## ZY-017 — Jinja environment without autoescape

- Component: `zypheron-ai` bounty
- Class: XSS (alleged)
- CWE: CWE-79
- File: `zypheron-ai/bounty/engine.py:78`
- Sink: `jinja2.Environment` without `autoescape`, template `bug_bounty_submission.md.j2` (line 174)
- Data flow: local operator renders a Markdown submission from bounty findings. The template is not an HTML response from the API.
- Entry point: local bounty engine
- Preliminary impact: Markdown injection in a report the operator generated. Not an API XSS sink.
- Found by: Semgrep `missing-autoescape-disabled`
- Confidence: High that the output is Markdown

## ZY-018 — TUI `bash -c`

- Component: `zypheron-go` operator console
- Class: command injection (alleged)
- CWE: CWE-78
- File: `zypheron-go/internal/tui/model.go:3497`, `executeBashCommand`
- Source: the string the operator typed, after a `cd` special case
- Sink: `exec.Command("bash", "-c", bashCmd)` with `cmd.Dir = workDir`
- Data flow: local TUI. The catalog tool path (`internal/tools/executor.go`) is a separate argv execution after `ValidateToolName` / `ValidateTarget`, not a shell.
- Entry point: operator shell inside the TUI
- Preliminary impact: the operator runs a shell on their own machine. That is the feature.
- Found by: Semgrep `zypheron-go-bash-c`
- Confidence: High

## ZY-019 — JSON decode into `interface{}`

- Component: `zypheron-go`
- Class: unsafe deserialization (alleged)
- CWE: CWE-502
- Files: `internal/c2/empire/client.go:309`, `internal/desktopbridge/gen/control_api.gen.go:611`
- Sink: `json.Unmarshal` into `interface{}` or a generated field
- Data flow: Empire JSON from the operator's Empire server, and generated OpenAPI client types for the local desktop bridge. Go's `encoding/json` does not execute gadgets the way `pickle` or Java serialization does.
- Found by: Semgrep `go-unsafe-deserialization-interface`
- Confidence: High that these are JSON maps, not code-exec deserializers

## ZY-020 — Python requirement advisories (unreviewed reachability)

- Component: `zypheron-ai` manifests
- Class: vulnerable dependency
- CWE: CWE-1395
- Files: `zypheron-ai/requirements.txt`, `requirements-ml.txt`, `requirements-web.txt`, `requirements-security.txt`, `requirements-heavy.txt`
- Source: OSV-Scanner JSON `/tmp/zypheron-osv-py.json`
- Data flow: the scanner walked virtualenvs as well as manifests. Counts below are limited to result groups whose source path ends in a first-party requirements file. They are version-level advisories, not call-graph hits. Direct pins in `requirements.txt` include `requests~=2.32.0`, `nltk~=3.9.0`, `httpx~=0.28.1`. A reported `requests@2.9.2` does not match that pin and is not treated as the installed version. Highest package counts among the filtered groups included `nltk@3.9.4` (182 advisory rows), `pillow@9.5.0` (87), `anyio@4.9.0` (16), `python-multipart@0.0.9` (16), `torch@2.9.1` (10). `zypheron-api/pyproject.toml` produced no advisory group.
- Entry point: importing the package from the local AI engine or from a transitive dependency of an extra
- Preliminary impact: unknown until each advisory's vulnerable function is checked. Pillow and torch are not in the core `requirements.txt` header; they appear through other requirement files or resolution.
- Found by: OSV-Scanner. No pip-audit. Snyk did not authenticate.
- Confidence: Low as vulnerabilities. High that OSV emitted the rows.

## ZY-021 — API container and Terraform (manual, no image scan)

- Component: deploy
- Class: configuration review, not a filed defect
- Files: `zypheron-api/Dockerfile`, `infrastructure/aws/main.tf`, `zypheron-api/docker-compose.yml`
- Observations, not scored as exploits:
  - Dockerfile uses `python:3.11-slim`, creates `appuser`, and sets `USER appuser`. No secrets in `ENV`. Image CVE scan was not run (Trivy is not installed; the image was not built).
  - Compose publishes API `8000:8000`. Postgres, Redis, and pgAdmin are bound to loopback in the compose file reviewed previously. Required secrets use `${VAR:?...}` fail-closed interpolation.
  - Terraform S3 block public access is all true, SSE AES256, CloudFront OAC, viewer policy redirect-to-https, minimum TLS `TLSv1.2_2021`. No open security group was in the portion reviewed. Semgrep `p/terraform` and `p/dockerfile` added no findings to the 28-result report.
- Found by: file read. Checkov, tfsec, and Trivy were not run.
- Confidence: High for what was read. Image packages were not assessed.

## ZY-022 — Gitleaks noise in docs, tests, and examples

- Component: docs and tests
- Class: secret scanner false lead
- 211 hits. About 117 are Markdown. Non-doc hits include tests (`tests/test_security.py`, `zypheron-api/tests/test_ai_providers.py`, `zypheron-go/internal/config/keyring_test.go`), example env files, frontend billing pages (historical), and secret-scanner pattern fixtures (`zypheron-ai/secrets/patterns.py`, `private-key` rule on a pattern string of length 12).
- Current `zypheron-api/.env.example` passwords are empty. `JWT_SECRET_KEY` in that example is 29 characters and contains the word "secret". Production startup rejects secrets shorter than 32 characters and rejects the published `dev-secret-UNSAFE-FOR-PRODUCTION` outside development (`app/core/config.py` `model_post_init`).
- The historical blobs in ZY-001 are the subset that is not explained by placeholders and fixtures.
- Found by: Gitleaks
- Confidence: High that most doc and test hits are examples. ZY-001 is the remainder.

## Controls reviewed and not filed

These were read and did not become candidates:

- Device, BYOK, and CLI-token routes scope rows with `user_id == current_user.id`.
- Firm routes call `require_firm_membership`, `require_dashboard_firm`, or `_require_admin` before service-role Supabase writes. Invite role cannot grant owner (schema `Literal`). Invite tokens are stored as hashes (`secrets.token_urlsafe(32)`).
- Stripe webhook rejects a missing or invalid signature.
- Register returns `RegisterAck` with no session. Login errors share `Invalid credentials`.
- `GET /auth/github/callback` uses `secrets.compare_digest` on the state. The bug is that the cookie was not set (ZY-002), not that the compare is wrong.
- Tool execution in `zypheron-go/internal/tools/executor.go` is `exec.CommandContext` argv after an allowlist. `zypheron-ai` subprocess sites sampled (`cloud/engine.py`, `supply_chain/dependency_scanner.py`, `mcp_interface/security.py`) use `shell=False`.
- Ollama and the shared provider client set `follow_redirects=False`.
- `Session` and `CLIToken` `is_valid` treat naive timestamps as UTC. New sessions set `expires_at`. A row with `expires_at is None` is still row-valid until the JWT `exp` check. That residual was left from the previous fix and is not re-opened here.
- Evidence signing caps declared `size_bytes`, mime, and sha256. The API still does not see the PUT body. That residual is in the desktop client, which is not this tree.
- CLI cloud tokens remain in the `0600` SQLite file. Desktop-bridge tokens use the OS keyring.
- Logout does not revoke every CLI token. That is intentional.
