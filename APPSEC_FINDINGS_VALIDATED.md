# Validated application security findings

Date: 2026-12-02. Every candidate in `APPSEC_FINDINGS_RAW.md` is classified here. Scanner severity was not used as the label. False positives are kept, with the reason they were rejected.

No third-party system was attacked. The only executed proof was an in-process ASGI request and `pytest` against `GET /auth/github`, plus reading the call sites named by govulncheck.

## ZY-001 — TRUE POSITIVE

- Confidence: High that secret-shaped credentials were committed. Medium that they still work. They were not tested against OpenAI, Stripe, GCP, or a JWT verifier.
- Reachability: the blobs are in git history. `backend/.env.bak` is not at HEAD (`git cat-file -e HEAD:backend/.env.bak` fails). A fresh clone with history still has the blobs. A shallow clone without those commits does not.
- Attacker control: not attacker-controlled input. The exposure is anyone with history read access (developer, CI cache, a public remote, or a leaked mirror). Class: repository-history disclosure.
- Data flow: committed assignments → git objects → Gitleaks rules `openai-api-key`, `stripe-access-token`, `generic-api-key` (`whsec`), `gcp-api-key`, `jwt`. Classification used prefix and length only.
- Authorization: not an app authz bug.
- Mitigations: files are gone from HEAD. `.gitignore` now ignores `.env.bak` and `*.env.bak` so the same filename is harder to re-add. Ignore rules do not remove history. Gitleaks in CI scans full history (`fetch-depth: 0`) and is allowed to fail the job.
- Evidence: Gitleaks report `/tmp/zypheron-gitleaks.json` (redacted). Representative commits `10cf16d4`, `a61360d3`. OpenAI-shaped token length 179. Stripe values matched `sk_test` (test mode, still a credential). Webhook secret length 60.
- Remaining uncertainty: whether each credential was a real live key or a long-lived test fixture, and whether it has since been rotated. Do not validate by calling the provider from this repo.
- False-positive note: n/a for the history blobs. Placeholder and fixture hits are ZY-022.

## ZY-002 — TRUE POSITIVE, fixed in this pass

- Confidence: High
- Reachability: `GET /auth/github` is mounted at `/auth/github` with no auth dependency. It returns 501 when GitHub client settings are empty, and 307 when they are set.
- Attacker control: unauthenticated. The attacker does not need to influence the cookie to exploit a bypass, because the cookie never arrived. The practical result is denial of the feature, not login.
- Data flow: `secrets.token_urlsafe(32)` → `response.set_cookie` on the unused injected `Response` → `return RedirectResponse`. Confirmed before the fix: status 307, `set_cookie_present False`, location host `https://github.com/login/oauth/authorize`.
- Authorization: n/a
- Mitigations before the fix: the callback rejects a missing cookie, so the flow fails closed. That mitigation prevents account takeover and also makes GitHub login unusable.
- Fix: `github_oauth_redirect` now builds the `RedirectResponse` and calls `set_cookie` on that object (`__Host-oauth_state`, `HttpOnly`, `Secure`, `SameSite=strict`, `Path=/`).
- Retest: `zypheron-api/.venv/bin/pytest tests/test_auth.py::TestGitHubOAuth::test_authorize_redirect_sets_state_cookie` passed. The assertion checks the cookie name and flags on the 307.
- Remaining uncertainty: none for the missing cookie. Browsers still require HTTPS for a `Secure` `__Host-` cookie, which the handler already documented.

## ZY-003 — TRUE POSITIVE, fixed in this pass

- Confidence: High for the missing check. Medium for exploitability against current GitHub behavior.
- Reachability: the fallback ran only after the state cookie check. While ZY-002 failed closed, this line was not reachable from a browser. It becomes reachable as soon as the cookie is set, which is why it was fixed in the same change.
- Attacker control: authenticated-to-GitHub user. Indirectly attacker-controlled email if GitHub returns an unverified address in the public profile field.
- Data flow: `/user/emails` verified loops → else `github_user["email"]` → `User.email` lookup → set `github_id` and issue a session (`is_verified=True` on create).
- Authorization:

```
ACTOR: GitHub OAuth caller
OBJECT: Zypheron user with that email
ACTION: link identity and mint a session
REQUIRED POLICY: GitHub verified=true on the address
ACTUAL ENFORCEMENT (before fix): public profile email accepted with no verified flag
ACTUAL ENFORCEMENT (after fix): verified_github_email() returns only verified addresses
```

- Mitigations: state check (once the cookie exists), GitHub's own rule about which addresses can be public. The code no longer depends on that rule.
- Retest: `test_verified_github_email_ignores_unverified_and_profile` passed. An unverified primary returns `None`. A verified primary wins over another verified address.
- Remaining uncertainty: GitHub's current `/user` payload was not queried.

## ZY-004 — TRUE POSITIVE

- Confidence: High
- Reachability: the workflow runs on push and pull request to `main`, `develop`, and `Zypheron-CLI`, and weekly. Gitleaks is not fail-open. Bandit, safety, govulncheck, and Gosec are.
- Attacker control: a change author. This is a process bug, not a request parameter.
- Data flow: non-zero scanner exit → `|| true` or `-no-fail` → green job.
- Mitigations: Gitleaks can still fail the workflow. SARIF upload for Gosec still happens (`if: always()`), so findings can appear in GitHub code scanning if that feature is enabled. They do not block merge.
- Evidence: `.github/workflows/security.yml` lines with `|| true` and `args: '-no-fail ...'`. Local `govulncheck` exit 3 shows the Go job would be green today while vulnerabilities are called.
- Remaining uncertainty: the exact Bandit noise level was not measured (Bandit was not run). Removing `|| true` blindly would likely turn the Python job red for style findings as well as defects. That is why the workflow was not flipped in this pass.
- Not a false positive.

## ZY-005 — TRUE POSITIVE

- Confidence: High for reachability of `html.Parse` and of the WebSocket stack under chromedp. Medium for the gofpdf trace (call-graph over-approx). Medium for exploitability.
- Reachability: `parseGoogleResults` calls `html.Parse` on a string. `desktopbridge.Client.Do` copies a response body on the loopback control API; govulncheck attributes that copy to `wsutil.Reader.Read` inside the module graph. `verifyLoopbackURL` runs before the request.
- Attacker control: indirectly attacker-controlled if the operator's browser agent parses a page an attacker can influence (search HTML, or a page the agent opens). Desktop WebSocket peer is loopback-only, so a remote Internet attacker is not the peer. Class: local operator / malicious page content, not unauthenticated Internet-facing API.
- Data flow: page bytes → `html.Parse`. WebSocket frame header length → `wsutil` allocation. No application sanitizer sits in front of `html.Parse`.
- Mitigations: loopback check on the desktop client. The HTML bugs that need re-serialization (GO-2026-5030 XSS) do not match this caller, which reads text out of the tree and does not render HTML. DoS advisories (GO-2026-5028, GO-2026-6860, GO-2026-6940) still match a parse or a frame read.
- Dependency context from the tool, not from outside threat intel: fixed versions named by govulncheck are `golang.org/x/net@v0.62.0` (the html set is fixed by v0.55.0, the later advisory needs v0.62.0) and `github.com/gobwas/ws@v1.5.0`. No exploit-maturity claim is made.
- Remaining uncertainty: whether chromedp v0.14.2 builds against `gobwas/ws` v1.5.0. The bump was not applied.

## ZY-006 — TRUE POSITIVE (low practical risk)

- Confidence: High that `io.Copy` has no limit. Low that this is attacker-reachable without release publish rights.
- Reachability: updater download path. Version is interpolated into a fixed GitHub releases URL.
- Attacker control: deployment/maintainer of `KKingZero/Cobra-AI` releases, or a MITM that can also forge GitHub TLS (not assumed). The operator initiates the update.
- Data flow: asset bytes and `SHA256SUMS` from the same release → digest check → `secureExtractPath` → unbounded `io.Copy`.
- Mitigations: path prefix check blocks zip-slip. Digest check blocks a swapped asset that does not match the published sums. It does not bound expansion, and it does not authenticate the publisher beyond GitHub hosting both files.
- Sanitizer note: a checksum is not a size limit and is not a signature.
- Remaining uncertainty: GitHub's own asset size cap, which was not measured.

## ZY-007 — TRUE POSITIVE (conditional)

- Confidence: Medium. The race is visible in the source. It was not executed concurrently.
- Reachability: `POST /firms/invites/{token}/accept` after `verify_supabase_jwt`.
- Attacker control: authenticated dashboard user who already possesses the invite secret.
- Data flow: hash token → select row → compare `used_count` → insert member → update `used_count + 1`. No `WHERE used_count < max_uses` on the write.
- Authorization:

```
ACTOR: authenticated Supabase user holding the invite token
OBJECT: firm membership
ACTION: accept invite
REQUIRED POLICY: joins stop at max_uses; email-bound invites match that email
ACTUAL ENFORCEMENT: email, expiry, revoked, and entitlement checks are real. The use counter is not atomic.
```

- Mitigations: 32-byte urlsafe token stored only as a hash. Email bind removes the two-user case. Same-user retry returns the existing membership and does not increment. Firm must have dashboard entitlement.
- Remaining uncertainty: Supabase/PostgREST isolation level. Two HTTP calls are not one transaction.

## ZY-008 — FALSE POSITIVE as a remote SSRF, retained as a hardening note

- Confidence: High
- Reachability: provider init from `settings.ollama_base_url` / environment. No router body field assigns `base_url`.
- Attacker control: deployment-controlled. An API user cannot choose the host.
- Data flow: URL → scheme and IP-literal checks → hostname suffix blocklist → `httpx` with `follow_redirects=False`. DNS is not resolved. A public name can still point at a metadata address if the operator sets that name.
- Sanitizer: `validate_ollama_url` does what it says for IP literals, link-local, and the listed suffixes. It does not make a hostname safe against DNS rebinding. That gap matters only if a future caller passes a user URL into this function.
- Why this is not filed as an exploitable SSRF: the source is not attacker-controlled in the current API.
- Remaining uncertainty: none for the current caller.

## ZY-009 — FALSE POSITIVE as a default-off bug, retained as accepted risk

- Confidence: High
- Reachability: only when `EMPIRE_INSECURE_TLS=1`. Default client verifies TLS. Same for Metasploit with `MSF_INSECURE_TLS`.
- Attacker control: the operator's own environment.
- Data flow: env flag → warning if the host is not loopback/RFC1918 → `InsecureSkipVerify: true`. The warning does not refuse the connection.
- Mitigations: opt-in, warning, lab C2 is the product. `MinVersion` is unset; Go 1.22+ defaults the minimum to TLS 1.2, so the Semgrep min-version finding is not a TLS 1.0 bug on the toolchain in `go.mod` (`go 1.26.0`).
- Why rejected as a vulnerability: skipping verify is an explicit operator choice for a lab server, not a silent default. The public-host warning is weaker than a hard refusal. That is accepted for this client.
- The TUI shell and this TLS flag were not changed.

## ZY-010 — FALSE POSITIVE

- Confidence: Medium
- Reachability: `POST /webhooks/stripe` after a valid signature.
- Attacker control: Stripe, or a holder of `STRIPE_WEBHOOK_SECRET`. Not an unauthenticated forged body. `construct_event` failure returns 400.
- Data flow: signature → handler assigns `license.tier`, `user.tier`, and Stripe ids from the event object. Idempotency key is written after success, so two overlapping deliveries can both enter the handler.
- Mitigations: signature. `stripe_subscription_id` and `stripe_customer_id` are unique. A second insert of the same subscription hits the constraint and returns 500, which asks Stripe to retry. The handler sets state. It does not increment a balance.
- Why rejected: overlapping delivery does not grant a second tier and does not accept an unsigned event. The check-then-set is racy and worth a `SET NX` later. It is not a billing bypass.
- Remaining uncertainty: a handler path that inserts a license with null Stripe ids could duplicate. `handle_subscription_created` sets the subscription id on the insert.

## ZY-011 — FALSE POSITIVE

- Confidence: High
- Reachability: local task list, operator migration script, logout clear. Not an HTTP query string.
- Attacker control: effectively constant identifiers.
- Data flow:
  - `list_tasks`: fixed clause text `session_id = ?` / `task_id = ?`, values bound.
  - migration: `migrate()` passes literal `token_usage` and column names into an f-string. Dangerous if reused with outside input. Not reachable from a request.
  - `ClearAll`: slice literal `auth_session`, `license_cache`.
- Sanitizer: parameterization of values. Identifiers are not parameterized, and they do not need to be while they stay constants. The `ALLOWED_TABLES` loop in `fts_search.py` is the same pattern and was not reported.
- Why rejected: no attacker-controlled identifier reaches the SQL string.

## ZY-012 — FALSE POSITIVE

- Confidence: High
- Reachability: dashboard JWT dependency.
- Attacker control: the bearer token is attacker-controlled. The algorithm list is not.
- Data flow: `decode_kwargs["algorithms"] = ["HS256"]` plus required `exp`, `sub`, `aud`, audience `authenticated`, and issuer when configured → `jwt.decode(..., **decode_kwargs)`.
- Sanitizer: pinning `algorithms` is the correct control for algorithm confusion. Passing it through a dict is fine. The first Semgrep rule did not understand `**kwargs`.
- Why rejected: the header cannot select `none` or RS256 on this call.
- Rule update: `pattern-not-inside` a dict that contains `"algorithms"`, with a bad fixture that splats a dict without that key. `semgrep --test security/semgrep` is 9/9. A rescan did not report `firm.py`.

## ZY-013 — FALSE POSITIVE for production

- Confidence: High
- Reachability: CORS middleware on every response.
- Attacker control: the browser's `Origin` header, only if `ENVIRONMENT=development`.
- Data flow: unset `ENVIRONMENT` refuses startup. `development` sets `allow_origins=["*"]` and `allow_credentials=True`. `staging` and `production` use `cors_allowed_origins`.
- Why rejected: the wildcard is an explicit development setting, and the process will not boot on the implicit default. A public host with `ENVIRONMENT=development` is a misconfiguration, not the production path.
- Remaining uncertainty: Starlette's exact behavior when `*` is combined with credentials (some versions echo the request origin). That still requires the development flag.

## ZY-014 — FALSE POSITIVE

- Confidence: High
- `math/rand` selects banner frames and idle copy. It is not used for tokens, reset codes, or device codes. Device and OAuth tokens use `secrets` or `crypto/rand`.
- Why rejected: the sink is display text.

## ZY-015 — FALSE POSITIVE

- Confidence: High
- `0o700` is owner read/write/execute. The rule's suggested `0o644` is world-readable and would be a worse mode for a private directory.
- Why rejected: the finding is inverted.

## ZY-016 — FALSE POSITIVE

- Confidence: Medium
- MD5 in `pdf_loader.py` identifies documents in a local index. It is not a password hash and not a signature. Collision resistance is irrelevant for that use.
- Why rejected: wrong sink for CWE-328 as a cryptographic signature. Not reclassified as a password bug.

## ZY-017 — FALSE POSITIVE

- Confidence: High
- Jinja renders `bug_bounty_submission.md.j2`. Autoescape matters for HTML documents served to browsers. This output is a local Markdown report.
- Why rejected: no HTML XSS sink. Template injection would require `Template` to be built from finding text. The loader is `FileSystemLoader(TEMPLATE_DIR)` of a repository template.

## ZY-018 — FALSE POSITIVE (accepted product behavior)

- Confidence: High
- The TUI operator console runs `bash -c` on the string the operator typed. Catalog tools use an argument vector.
- Why rejected: this is the intentional local shell. It was not sandboxed.

## ZY-019 — FALSE POSITIVE

- Confidence: High
- `encoding/json` into `interface{}` builds maps and slices. It does not deserialize executable objects. The desktop file is generated client code. Empire JSON comes from the operator's server.
- Why rejected: CWE-502 here does not match Go JSON.

## ZY-020 — NEEDS FURTHER VALIDATION

- Confidence: Low
- Reachability: not established. OSV reported advisories against resolved versions in requirement files, and it also walked `.venv` and `venv`. Rows whose source path is a virtualenv were ignored. Remaining rows are still "this version has an advisory", not "this function is called".
- Attacker control: depends on each CVE. Not assessed one by one. No exploit-maturity claims.
- Why it is not a true positive: `requests~=2.32.0` cannot be the `requests@2.9.2` row. Pillow 9.5.0 and torch are not the core API service. Promoting 389 rows would be scanner-count theater.
- Escalation: the `nltk~=3.9.0` pin (reported resolved as 3.9.4 with a large advisory count) is the one manifest worth a follow-up call-graph pass. It is not escalated to P0/P1 because impact is unread.
- `zypheron-api` pyproject produced no OSV group. That is not a claim that the API has zero CVEs. It is a claim that this scan did not report one.

## ZY-021 — no defect filed

- Dockerfile runs as `appuser`. Terraform public-access block, SSE, OAC, and TLS 1.2 were present in the file that was read. Semgrep dockerfile and terraform packs were silent. Image packages were not scanned. Compose API `8000:8000` is exposure of whatever binds `0.0.0.0` inside the container (uvicorn does). That is normal for a published API and is not, by itself, a vulnerability. Host firewall and the production `ENVIRONMENT` still matter.
- Classification: not a finding. Recorded so the gap (no image CVE scan) is explicit.

## ZY-022 — FALSE POSITIVE (scanner noise)

- Confidence: High for tests, pattern fixtures, and current `.env.example` passwords (empty).
- The 29-character `JWT_SECRET_KEY` example contains the word "secret" and is rejected outside development by the length check (`< 32`) and by the `UNSAFE` default check. It is a weak sample, not a production key.
- Historical non-placeholder credentials stay in ZY-001 and are not dismissed here.
- Why the rest were rejected: Gitleaks on documentation curls, `sk-` test strings, and PEM-shaped regex fixtures.

## Fixes applied while validating

| ID | Change | Proof |
| --- | --- | --- |
| ZY-002 | State cookie set on the `RedirectResponse` | pytest `test_authorize_redirect_sets_state_cookie` passed |
| ZY-003 | `verified_github_email` ignores unverified addresses and the profile email | pytest `test_verified_github_email_ignores_unverified_and_profile` passed |
| ZY-001 | `.gitignore` gains `.env.bak`, `*.env.bak`, `**/.env.bak` | history is unchanged; re-add of that filename is ignored |
| ZY-012 | Semgrep rule understands `algorithms` inside a splatted dict | `semgrep --test` 9/9; `firm.py` no longer matches |

ZY-004, ZY-005, ZY-006, and ZY-007 were not code-fixed. Reasons are in `APPSEC_REMEDIATION_PLAN.md`.
