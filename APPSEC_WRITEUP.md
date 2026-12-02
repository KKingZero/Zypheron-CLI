# Zypheron application security writeup

Date: 2026-12-02. This is the narrative of the source review and the fixes that followed it. The evidence lives in `APPSEC_TEST_PLAN.md`, `APPSEC_FINDINGS_RAW.md`, `APPSEC_FINDINGS_VALIDATED.md`, `APPSEC_RISK_REGISTER.md`, and `APPSEC_REMEDIATION_PLAN.md`. No request was sent to zypheron.net, Stripe, Supabase, GitHub token APIs, or any other third party. Secret values are not copied here.

The review covered `zypheron-api`, `zypheron-go`, `zypheron-ai`, Compose, the Dockerfiles, `infrastructure/aws`, and the GitHub workflows. Electron and mobile were out of scope. The product is a pentest CLI, so `exec.Command` on an allowlisted tool, and the operator shell in the TUI, were reviewed as guardrails. They were not filed as bugs for existing.

## What was run

| Tool | What it showed |
| --- | --- |
| Semgrep 1.177.0 | Packs plus the custom rules. 588 files, 28 findings, exit 0. |
| Custom Semgrep | `semgrep --test security/semgrep` passed 9/9 after the JWT fixture was corrected. |
| Gitleaks | 462 commits, 211 hits. The high-signal credentials are in history, not at HEAD. |
| govulncheck | Before the bump: exit 3, 7 called issues in `golang.org/x/net` v0.50.0 and `github.com/gobwas/ws` v1.4.0. After the bump: no vulnerabilities. |
| OSV-Scanner 2.5.1 | Go source scan reported 43 advisory IDs. The Python scan walked virtualenvs, so that row count is not a backlog. |
| Snyk | Authentication failed. No vulnerability result. |
| CodeQL 2.27.0 | Installed. No database was built. |

Not run: TruffleHog, Trivy, Checkov, tfsec, Grype, Syft, Bandit, Gosec, pip-audit, GitGuardian, Burp, and ZAP.

## What was actually wrong

One issue dominates. Git history still contains `backend/.env.bak` and `frontend/.env.bak` (commit `10cf16d4`) and the PowerShell env scripts that wrote provider material (`a61360d3`, `9ba13854`, `267dafd0`, `e6117a60`). The shapes are an OpenAI-style key, a Stripe test secret, a Stripe webhook secret, a GCP-style key, and JWTs. Those blobs are not at HEAD. This pass did not call the providers, so it did not prove the keys still work. Rotation is the only fix that removes them. A history rewrite before rotation would publish the same values into every mirror that still has the old commits.

The authentication defects were real and are fixed.

GitHub login built a redirect and then set the OAuth state cookie on FastAPI's injected `Response`. The browser received the redirect without `Set-Cookie`, so the callback's CSRF check could never succeed. An ASGI `GET /auth/github` before the fix returned 307 to GitHub and no state cookie. The cookie is now set on the `RedirectResponse` that is returned (`__Host-oauth_state`, HttpOnly, Secure, SameSite strict, 10 minutes).

The same callback would fall back to the public GitHub profile email when no verified address was present. Repairing the cookie without closing that fallback would have let an unverified profile email link an existing Zypheron user. Linking now uses a verified primary address, then any other verified address, and fails if neither exists. `tests/test_auth.py::TestGitHubOAuth` passed, 2 tests.

The other confirmed engineering issues were smaller.

Invite acceptance read `used_count`, inserted a firm member, then incremented the counter as a second HTTP call. Two authenticated users with the same unbound invite could both pass `used_count < max_uses`. Email-bound invites were already limited to one address. The accept path now claims the seat with a conditional update on the invite id, the observed count, and `revoked_at=is.null`, and inserts the member only after that update returns a row. A failed insert releases the seat, except a same-user unique conflict, which keeps it. A person who already joined gets their role again and does not consume another use. `tests/test_invite_accept.py` passed, 4 tests. This is still two PostgREST calls, not one database function. A crash between the claim and the insert can burn a seat. It cannot mint two members from one use.

The updater extracted a checksum-valid archive with `io.Copy` and no size ceiling. Path traversal was already rejected. Each entry is now refused above 256MiB, and the copy stops one byte past that cap. Zip and tar.gz tests cover the rejection. `SHA256SUMS` still comes from the same GitHub release, so it detects corruption, not a compromised publisher.

`golang.org/x/net` v0.50.0 and `github.com/gobwas/ws` v1.4.0 were on called paths (`html.Parse` in the browser parser, and the WebSocket stack used by the desktop bridge). They are now v0.62.0 and v1.5.0. Those modules require Go 1.26, so `go.mod`, the workflows, the install scripts, and the install docs moved to that floor. `govulncheck ./...` then reported no vulnerabilities. The browser, desktop bridge, and updater packages built with chromedp v0.14.2.

The security workflow could stay green while `govulncheck`, Bandit, and `safety` failed. Custom Semgrep 1.177.0 now runs with `--severity ERROR --error` on `zypheron-api/app`, `zypheron-go`, and `zypheron-ai`. That scan reported 0 findings after `list_tasks` stopped building its SQL in a way the rule could not tell from an injection. `safety` is removed. `govulncheck` fails the job. Bandit and Gosec stay non-blocking until someone triages their noise. Upstream Semgrep packs are not a blocking gate. Empire's opt-in `InsecureSkipVerify` and the TUI operator shell are warning-level on purpose.

Earlier in the same effort, and included in the security commit: JWT expiry is always set, login lockout does not reveal whether the account exists, device-code consume is atomic, metrics are loopback or token-gated, quota failure is a 503, evidence uploads are size-bounded, WebSocket broadcasts stay owner-scoped, production docs are off, Compose requires database passwords, and the CLI database file is mode `0700`/`0600`. Logout does not revoke every CLI token. That is intentional.

## What was reviewed and left alone

Scanner hits that are not vulnerabilities: Ollama's base URL is deployment configuration, not a request field. Stripe webhook handling assigns state and relies on unique Stripe ids. Firm JWT decode pins the algorithm. Search SQL is an allowlist. `math/rand` is used for UI, and scan ids use `crypto/rand`. The `0o700` "too open" alert is inverted. MD5 in search is a document id, not a password hash. The Jinja use is a Markdown template. JSON decode into `interface{}` in the CLI is not an auth boundary. Compose, the Dockerfile, and the Terraform file had no defect in the manual read. An image CVE scan was not run.

Accepted product behavior: Empire and Metasploit verify TLS unless the operator sets the insecure flag. The TUI `bash -c` is the operator shell. Wildcard CORS with credentials is development-only, and an unset `ENVIRONMENT` refuses to boot. Weak JWT placeholders are rejected outside development.

`ZY-020` (Python OSV) is not ranked. The scan was polluted by virtualenvs. The only later call-graph candidate noted was `nltk~=3.9.0`.

## What is still open

1. Rotate the OpenAI, Stripe test, Stripe webhook, and GCP credentials, and any JWT signing material, that appeared in those historical files. Confirm each provider shows the old secret revoked. Do that before any history rewrite. `.gitignore` now ignores `.env.bak`, which only stops a new copy.
2. Publish a signature next to `SHA256SUMS` if an update must survive a compromised GitHub release.
3. Triage Bandit and Gosec, then remove `|| true` and `-no-fail`. Do not flip them while the noise is unreviewed.
4. Put a lockfile on the API and the AI extras that ship, then point a dependency scanner at the lockfile. That is what makes `ZY-020` decidable.
5. A single SQL function for invite consumption would close the crash window between the claim and the insert. The conditional update is the control in the tree today.

## Commits

Pushed to `https://github.com/KKingZero/Zypheron-CLI` `main`.

- `8c8a945` — Fix reviewed AppSec findings in auth, invites, updates, and CI
- `517fb73` — Regenerate the desktop bridge client from the control API schema

The second commit is the control-API spec and the generated desktop-bridge commands. It is not part of the vulnerability fix. `graphify-out/` was left untracked. Nothing in this writeup rotates a live credential.
