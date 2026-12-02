# Application security remediation plan

Date: 2026-12-02. Sources: `APPSEC_FINDINGS_VALIDATED.md` and `APPSEC_RISK_REGISTER.md`.

Order is P1, then P2. P3 and P4 are scheduled, not treated as emergencies. Fixes that landed in this pass are marked **done**. Nothing was committed.

## 1. Immediate fixes

### ZY-001 — Rotate credentials that remain in git history

- Root cause: env files and update scripts were committed with live-looking provider tokens. Later commits deleted the files and left the blobs in history.
- Recommended change: in each provider console, revoke and replace the OpenAI key, the Stripe test secret, the Stripe webhook signing secret, the GCP key, and any JWT/Supabase secret that was in those files. Do this even if the files are gone from HEAD. Do not paste the old values into tickets or into this repo. After rotation, a history rewrite is optional and only useful once the old values are dead. A rewrite before rotation does nothing if a mirror already exists.
- Affected components: OpenAI, Stripe test mode, Stripe webhooks, GCP, and the identity provider that minted the JWTs. Application code does not need a schema change.
- Verification: provider dashboards show the old key as revoked. A new webhook secret is installed in the API environment. This pass did not call those APIs.
- Regression protection: `.gitignore` now contains `.env.bak`, `*.env.bak`, and `**/.env.bak` (**done**). Gitleaks already runs on full history in `.github/workflows/security.yml` and is allowed to fail. Do not allowlist those paths.
- Expected risk reduction: stolen history no longer unlocks the provider accounts, once rotation is finished. Until then the risk stays P1.
- Status: gitignore done. Rotation is an operator action and is not done.

### ZY-002 — Put the OAuth state cookie on the redirect

- Root cause: FastAPI drops cookies set on the injected `Response` when the handler returns a different `RedirectResponse`. The CSRF token was generated and then thrown away.
- Recommended change: construct the redirect and call `set_cookie` on it. Keep `__Host-oauth_state`, `HttpOnly`, `Secure`, `SameSite=strict`, `Path=/`.
- Affected components: `zypheron-api/app/routers/auth.py` `github_oauth_redirect`. No API schema change. Clients that follow redirects gain a cookie they never received before. GitHub login can start working on HTTPS.
- Verification: `pytest tests/test_auth.py::TestGitHubOAuth::test_authorize_redirect_sets_state_cookie` (**passed**).
- Regression protection: that test.
- Expected risk reduction: the state check in the callback is real. Login is no longer fail-closed by accident.
- Status: **done**.

### ZY-003 — Link GitHub users only on a verified email

- Root cause: after the verified-email loops, the callback trusted `github_user["email"]` from the public profile.
- Recommended change: `verified_github_email()` returns a verified primary, else another verified address, else `None`. The profile field is not read.
- Affected components: `github_oauth_callback`. Users whose GitHub account has no verified email get HTTP 400 instead of an account. That is the intended refusal.
- Verification: `test_verified_github_email_ignores_unverified_and_profile` (**passed**).
- Regression protection: that unit test. A Semgrep rule for "assign `github_user.get(\"email\")` into the account email" was not added; the helper is the single call site.
- Expected risk reduction: repairing ZY-002 cannot link an account from an unverified address.
- Status: **done**.
- Change risk: low. No database migration. Password login is unchanged.

## 2. Short-term engineering fixes

### ZY-005 — Upgrade called Go modules

- Root cause: `golang.org/x/net` v0.50.0 and `github.com/gobwas/ws` v1.4.0 are still in `zypheron-go/go.mod`. govulncheck shows `html.Parse` and the WebSocket reader on real call chains.
- Recommended change: `go get golang.org/x/net@v0.62.0` and `go get github.com/gobwas/ws@v1.5.0`, then `go mod tidy` and `go test ./internal/browser/ ./internal/desktopbridge/ ./internal/updater/`. If chromedp refuses the newer `ws` module, upgrade chromedp or document the block. Do not suppress govulncheck.
- Affected components: `zypheron-go/go.mod`, `go.sum`, browser search, desktop bridge, chromedp.
- Verification: `govulncheck ./...` no longer lists GO-2026-6940, GO-2026-6860, GO-2026-5030, GO-2026-5029, GO-2026-5028, GO-2026-5027, GO-2026-5025 as called.
- Regression protection: once the bump is green, remove `|| true` from the govulncheck step only (see section 4).
- Expected risk reduction: local parser and frame-length bugs close. This is P3 exposure (operator machine, loopback desktop), so it waits behind rotation and the OAuth fix.
- Status: **done**. `go.mod` is `go 1.26.0` with `golang.org/x/net v0.62.0` and `github.com/gobwas/ws v1.5.0`. `govulncheck ./...` reported no vulnerabilities. `go build` of browser, desktop bridge, and updater succeeded on chromedp v0.14.2. CI and install scripts now require Go 1.26.
- Change risk: module upgrade can move indirect dependencies. Run the Go test suite before merge. `GOTMPDIR` must be on an executable filesystem (`/tmp` is noexec here).

### ZY-007 — Make invite consumption conditional

- Root cause: `used_count` is read and later incremented as two Supabase HTTP calls. There is no compare-and-swap.
- Recommended change: one update filtered by `id`, `used_count=eq.{current}`, and `used_count < max_uses`, and insert the member only if that update returns a row. If PostgREST cannot express the comparison, do it in a SQL function that locks the invite row. Do not "fix" this with a regex or a client-side lock.
- Affected components: `zypheron-api/app/routers/firms.py` `accept_invite`, and possibly a Supabase RPC.
- Verification: two concurrent accepts of an unbound `max_uses=1` invite. One 200, one 410. Email-bound and already-member cases stay as they are.
- Regression protection: an async test with two tasks and a fake Supabase that records ordering, or a real transaction test if a Postgres fixture exists.
- Expected risk reduction: a shared unbound invite cannot mint two seats. Email-bound invites were already single-user.
- Status: **done**. `accept_invite` claims the seat with a conditional update (`id`, observed `used_count`, `revoked_at=is.null`) before insert, and releases that seat if the insert fails for a reason other than a same-user conflict. `tests/test_invite_accept.py`: 4 passed.
- Change risk: a wrong filter could refuse every accept. Test the success path and the exhausted path.

### ZY-006 — Cap update extraction

- Root cause: `io.Copy` trusts the archive after the checksum. The checksum does not limit size.
- Recommended change: `io.CopyN` with a documented ceiling (binary size plus margin), and reject the archive when the ceiling is hit. Keep `secureExtractPath`.
- Affected components: `extractZipArchive`, `extractTarGzArchive`.
- Verification: a unit test with a small zip and a reader that would exceed the cap.
- Regression protection: that test.
- Expected risk reduction: a hostile release cannot fill the disk during extract. The operator still trusts GitHub for code execution after a normal update. A signature (minisign or sigstore) is the long-term control, not this cap.
- Status: **done**. Each archive entry is rejected above 256MiB, and `copyLimited` stops a stream one byte past that cap. Updater tests cover zip and tar.gz. The checksum is still not a publisher signature.

## 3. Architectural security improvements

- Root cause behind ZY-003: account linking was an inline fallback instead of one function with a tested rule. The helper is now that function. Keep new OAuth providers on the same rule: verified email only, no profile-field fallback.
- Root cause behind ZY-007: service-role Supabase writes do not share a transaction with the check. Membership mutations that enforce a counter belong in one database function, not a chain of REST calls. Firm routes already re-check membership. That pattern is sound. The counter is the hole.
- Ollama (ZY-008): if a request body ever supplies a base URL, resolve the name and apply the same IP checks to every answer, and keep `follow_redirects=False`. Do not add that until a caller needs it. Today's source is the environment.
- Updater trust: publish a signature next to `SHA256SUMS`. Checksums from the same release detect corruption, not a compromised publisher.
- Python dependencies: `requirements*.txt` ranges are not a lockfile. OSV cannot tell "installed" from "a version inside the range" reliably, and the scan walked virtualenvs. Commit a lockfile (pip-tools or uv) for the API and for the AI extras that actually ship. That is what makes ZY-020 decidable.

## 4. CI/CD protections

### ZY-004 — Stop treating a green security job as a clean scan

- Root cause: `|| true` and Gosec `-no-fail` were added so the workflow would pass while scanners were noisy. `safety` is unmaintained and only reads `zypheron-ai/requirements.txt`.
- Recommended change, in this order:
  1. Add the custom Semgrep file to CI (`semgrep --config security/semgrep/zypheron.yml --error` on `zypheron-api/app`, `zypheron-go`, `zypheron-ai`, excluding venvs). The rules already have fixtures.
  2. After the ZY-005 bump is green, delete `|| true` on `govulncheck` only.
  3. Replace `safety` with `osv-scanner scan source` pointed at lockfiles, not at a directory that contains `.venv`.
  4. Leave Bandit and Gosec non-blocking until a human deletes the known false positives. Then remove `-no-fail` and `|| true`.
- Affected components: `.github/workflows/security.yml`.
- Verification: a pull request that downgrades `golang.org/x/net` to a called-vulnerable version fails the Go job. A pull request that adds `shell=True` fails Semgrep.
- Regression protection: the workflow itself is the gate. Do not wrap the new steps in `|| true`.
- Expected risk reduction: ZY-005 cannot regress silently. Custom invariants (unpinned JWT, `shell=True`, `verify=False`, pickle, interpolated SQL outside `ALLOWED_TABLES`) fail the build.
- Status: **done** for the safe part. Custom Semgrep 1.177.0 runs with `--severity ERROR --error` (0 findings on this tree). `safety` is removed. `govulncheck ./...` is blocking after a clean local run. Bandit `|| true` and Gosec `-no-fail` stay until those findings are triaged. `osv-scanner` was not added.
- Change risk: turning on `--error` for Semgrep packs (`p/python` and friends) would fail on the false positives in ZY-014 through ZY-019. Gate the custom rules, not every pack, until those are triaged in the dashboard.

Gitleaks is already a blocking job. Keep it that way.

## 5. Developer guardrails

- Custom rules live in `security/semgrep/zypheron.yml`. Tests are `security/semgrep/zypheron.py` and `zypheron.go`. `semgrep --test security/semgrep` is 9/9.
- **Done this pass:** `zypheron-jwt-decode-unpinned` no longer flags `jwt.decode(..., **kwargs)` when the dict contains `"algorithms"`. A fixture without that key still fails. This matches `verify_supabase_jwt`.
- Rules that should stay: interpolated SQL (with the `ALLOWED_TABLES` exception), `shell=True`, pickle and `yaml.load`, `eval`/`exec`, `verify=False`, `Session(...)` without `expires_at` under `zypheron-api/app`, Go `bash -c`, Go `InsecureSkipVerify: true`, MD5/SHA1 password hashing outside `search/`.
- Intentionally absent: generic XSS/SSTI/LDAP rules (the API is JSON; the one Jinja use is Markdown), and a generic secret regex (Gitleaks owns secrets).
- Accepted exceptions, do not "fix" the code to satisfy the rule: `internal/tui/model.go` `bash -c` (operator shell), Empire/MSF TLS opt-in (warning, default verify on).
- Gitignore for `.env.bak` is the guardrail for ZY-001's filename. It is not a substitute for rotation.

## 6. Long-term security improvements

- Run CodeQL `python-security-extended` on `zypheron-api/app` quarterly. The CLI is a poor CodeQL target because intentional `exec.Command` will dominate. CodeQL 2.27.0 is installed and was not run in this pass.
- Produce an SBOM from the lockfiles (Syft or `osv-scanner --format cyclonedx`) in the release workflow. Do not scan virtualenvs.
- Scan the built API image with Trivy once the image is built in CI. The Dockerfile already drops root. That was reviewed by hand. Packages inside `python:3.11-slim` were not assessed.
- Dashboard authorization is already per-handler (`require_firm_membership`, `_require_admin`). A new firm route should be impossible to merge without one of those dependencies. A Semgrep `pattern-inside` on route functions that call `sb.insert` without a preceding membership call is the right follow-up, after the current handlers are used as the allowlist of shapes.
- Device-code and session lifetimes were fixed in the previous pass (expiry, consume-once, JWT `exp` checked against the session). Do not reopen them. Residuals that remain on purpose: `expires_at is None` on old session rows, evidence PUT bytes not seen by the API, CLI tokens plaintext inside a `0600` database file.

## Task list

| ID | Root cause | Change | Components | Verification | Regression | Risk reduction | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ZY-001 | Secrets committed, history retained | Rotate provider keys. Gitignore bak files. | Git history, provider consoles | Provider shows revoked | Gitleaks full history, gitignore | Removes live use of leaked keys | Gitignore done. Rotation not done. |
| ZY-002 | Cookie set on the wrong response | `set_cookie` on `RedirectResponse` | `auth.py` | pytest cookie test | that test | CSRF check actually runs | Done |
| ZY-003 | Profile email fallback | `verified_github_email` | `auth.py` | pytest helper | that test | No unverified link | Done |
| ZY-004 | Fail-open CI | Custom Semgrep `--error`; govulncheck fails after the bump; retire safety | `security.yml` | PR that breaks a rule goes red | the job | Pipeline matches reality | Done. Bandit and Gosec still non-blocking. |
| ZY-005 | Old x/net and ws | Bump to v0.62.0 and v1.5.0 | `go.mod` | govulncheck, go test | govulncheck job | Local parser/frame bugs | Done. govulncheck clean. Go 1.26. |
| ZY-007 | Non-atomic invite counter | Conditional update or SQL function | `firms.py` | concurrent accept test | that test | max_uses holds | Done. Fake-client CAS tests, 4 passed. |
| ZY-006 | Unbounded extract | `io.CopyN` ceiling | `updater.go` | unit test | that test | Disk fill during update | Done. 256MiB cap. |
| ZY-012 | Rule missed `**kwargs` | `pattern-not-inside` algorithms dict | `security/semgrep` | `semgrep --test` | fixtures | Stops a false JWT alarm | Done |
