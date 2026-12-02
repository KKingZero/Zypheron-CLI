# Zypheron application security test plan

Date: 2026-12-02. `APPSEC_CONTEXT.md` is not in this checkout. Scope is the source in this repository: `zypheron-api` (FastAPI), `zypheron-go` (CLI), `zypheron-ai` (local engine), `infrastructure/aws` (Terraform for the binary CDN), Dockerfiles, Compose, and `.github/workflows`. No request is sent to zypheron.net, Stripe, Supabase, or any other external system.

This is a pentest product. Operators intentionally run nmap, sqlmap, Metasploit, Empire, and a local shell. Those paths are in scope as supply-chain and guardrail problems. They are not treated as bugs merely because a scanner sees `exec.Command`.

## Ordered program

Run in this order. Stop and triage after each stage instead of merging raw alert piles.

1. Secret scan of tracked files and git history (Gitleaks).
2. Custom Semgrep rules for this repository's invariants.
3. Semgrep security packs on first-party code only.
4. Dependency scan of manifests (OSV-Scanner, `govulncheck`). Reachability is a separate manual step.
5. Manual review of authentication, authorization, command execution, SSRF, and session lifetime.
6. Read Docker, Compose, and Terraform. Do not build or push images in this pass.
7. Authenticated API checks stay in pytest. No Burp or ZAP run unless a local API is started on purpose later.

CI already runs Gitleaks, Gosec, Bandit, and `safety`, and several of those jobs end with `|| true` (`.github/workflows/security.yml`). A green workflow does not mean the scanners were clean.

## What this application actually is

| Surface | Trust boundary | Highest-value bugs |
| --- | --- | --- |
| `zypheron-api` | Internet-facing API. Bearer JWT, opaque CLI tokens, Supabase JWT for firms, Stripe webhooks | Session lifetime, authz on firm/sync objects, quota bypass, SSRF via provider URLs, metrics and health disclosure |
| `zypheron-go` | Local operator CLI. Tokens in `~/.zypheron` | Argument injection into external tools, `bash -c`, TLS verify skipped for lab C2, token file mode |
| `zypheron-ai` | Local process beside the CLI | Shell execution, SQL built with format strings, pickle/yaml, path joins |
| Compose + Dockerfile | Anyone who runs the published stack | Default secrets, root containers, published ports |
| `infrastructure/aws` | Release CDN | Public bucket, missing encryption, overly broad IAM |
| CI | Developer credentials and release artifacts | Scanners that cannot fail the job, unpinned actions, secret leakage in logs |

There is no GraphQL API, no Kubernetes, no Helm, and no CloudFormation in this tree.

## SAST

### Semgrep (required)

Appropriate because the three codebases are Python and Go, the dangerous APIs are visible syntactically (`subprocess`, `exec.Command`, `jwt.decode`, `text()`, `httpx`), and custom rules can encode invariants that generic packs do not know.

Covers: shell execution, SQL string building, weak JWT decode, disabled TLS verify, pickle, `eval`/`exec`, unsafe YAML, Dockerfile and Terraform misconfiguration when those packs are enabled, plus the custom rules below.

Misses: cross-function authorization ("this handler forgot `require_firm_membership`"), business-logic replay, race conditions, whether an allowlist is complete, and whether a sanitizer matches the sink. Interprocedural taint across FastAPI dependencies is weak.

False positives: pentest tool wrappers, test fixtures, f-strings whose value is an allowlisted identifier, lab TLS flags that are opt-in, Markdown examples.

Command (first-party trees only):

```bash
semgrep --metrics=off --error --quiet \
  --config p/python --config p/golang --config p/security-audit \
  --config p/dockerfile --config p/terraform \
  --config security/semgrep/zypheron.yml \
  --exclude .venv --exclude venv --exclude mcp-venv --exclude htmlcov \
  --exclude __pycache__ --exclude .tmp --exclude dist --exclude node_modules \
  --exclude docs/archive \
  --json --output /tmp/zypheron-semgrep.json \
  zypheron-api zypheron-go zypheron-ai infrastructure .github
```

Registry packs need network on first use. If a pack fails to download, record that and still run `security/semgrep/zypheron.yml`.

Test the custom rules:

```bash
semgrep --test --metrics=off security/semgrep
```

### CodeQL (optional, quarterly, API only)

Appropriate for `zypheron-api` path-problem and request-taint queries that Semgrep's single-file taint misses. Not required on every commit: database build is slow, and the Go CLI's intentional process execution produces a high volume of command-injection queries that duplicate the manual allowlist review.

Covers: Python request data reaching SQL, redirects, filesystem paths, and some SSRF sinks inside one database.

Misses: the same authorization and business-logic gaps as Semgrep. Go security queries will flag the operator shell.

False positives: helpers that validate after the source is named, Supabase filters passed through `httpx` params.

```bash
codeql database create /tmp/codeql-zypheron-api --language=python \
  --source-root zypheron-api/app
codeql database analyze /tmp/codeql-zypheron-api \
  codeql/python-queries:codeql-suites/python-security-extended.qls \
  --format=sarif-latest --output=/tmp/codeql-api.sarif
```

Do not scan `zypheron-api/.venv` or `zypheron-ai` virtualenvs.

### Snyk Code (optional)

Use only if the org already pays for Snyk and the CLI is authenticated. It overlaps Semgrep on this stack. Do not add it as a fourth required SAST.

```bash
snyk code test zypheron-api zypheron-go zypheron-ai
```

### Language analyzers already in CI

| Tool | Verdict | Why |
| --- | --- | --- |
| Bandit | Optional overlap | Same Python sinks as Semgrep, plus assert/try noise. CI runs it with `\|\| true`. |
| Gosec | Optional overlap | Useful for `InsecureSkipVerify` and `exec`. Semgrep Go rules plus manual review cover the same bugs with a written allowlist. CI uses `-no-fail`. |
| `go vet` | Required in the Go test job, not a security scanner | Catches real Go mistakes. Does not catch authz. |
| Ruff / pyright | Not security gates | Style and types only. |

Do not add Semgrep, Bandit, Gosec, Snyk Code, and CodeQL all as blocking gates. Required static gate: custom Semgrep plus `p/python`, `p/golang`, and `p/security-audit`. CodeQL is the periodic deep pass on the API.

## Custom Semgrep

Rules live in `security/semgrep/zypheron.yml`. Fixtures live beside them and are checked with `semgrep --test`.

### Sources

- FastAPI body, query, path, and header models (`LoginRequest`, `DeviceTokenRequest`, sync payloads, AI chat bodies).
- WebSocket text frames.
- CLI flags and TUI input that become `exec.Command` arguments.
- Environment variables used as URLs (`OLLAMA_BASE_URL`).
- Supabase row fields copied into a second query or storage path.
- Webhook bodies before signature verification.

### Sinks

- `cursor.execute`, `text()`, SQLAlchemy `text()`.
- `subprocess.*` with `shell=True`, `os.system`, `os.popen`, `exec.Command("bash","-c", ...)`.
- `httpx` / `requests` URL argument, especially Ollama `base_url`.
- `open`, `Path.write_text`, `send_file` with a joined path.
- `pickle.loads`, `yaml.load` without `SafeLoader`, `eval`, `exec`.
- `jwt.decode` without a pinned `algorithms` list.
- `RedirectResponse` and Go `http.Redirect`.
- `verify=False` and `InsecureSkipVerify: true`.
- `Session(...)` constructed in application code without `expires_at`.

### Sanitizers and required wrappers

These are the functions reviewers should expect to see. A rule match inside one of them is not automatically safe. Read the wrapper.

| Wrapper | Guarantee it claims |
| --- | --- |
| `hash_token` | SHA-256 before session or CLI-token lookup |
| `decode_access_token` | python-jose decode; caller must still bind `sub` to the session row |
| `verify_supabase_jwt` | HS256, `aud=authenticated`, required `exp`/`sub`/`aud` |
| `require_firm_membership`, `require_dashboard_firm`, `_require_admin` | Firm membership, and admin where the name says so |
| `_safe_leaf_name` | Strips path separators from a single evidence filename. Does not bound size or content |
| `validation.ValidateToolName`, `validation.ValidateTarget` | CLI tool name and scan target shape |
| Ollama URL check called from `OllamaProvider.__init__` | SSRF filter on the base URL. Must be read, not trusted by name |
| Stripe signature verification in `webhooks.py` | Rejects unsigned webhook bodies |
| `hmac.compare_digest` for the metrics token | Comparison only. Loopback is a separate decision |

### Propagators

- Pydantic models that copy a string field into a URL, path, or query.
- f-strings and `.format` around a value that later reaches `execute` or `text`.
- `filepath.Join` / `os.path.join` of a user segment.
- Go `exec.Command(name, args...)` where `args` was appended from flags.

### Organization invariants the rules encode

- Application code does not build a session with `Session(...)` and omit `expires_at`. Tests may.
- New SQL is parameterized. An identifier may be interpolated only inside `for $T in self.ALLOWED_TABLES`.
- `shell=True`, `os.system`, and `bash -c` do not appear in new code. The TUI operator shell is an existing exception and must stay matched so a second copy is visible.
- `jwt.decode` always passes `algorithms=[...]`.
- TLS verification is not disabled on the API's outbound clients. Lab C2 clients in Go may set `InsecureSkipVerify` only behind the existing local-host or explicit opt-in guard.
- Device-code token issue must go through a conditional update to `consumed` (reviewed manually; a regex rule is too brittle).

### Rules that are intentionally not custom

XSS and browser template injection are low value. The API returns JSON. Report templates are Markdown, not HTML. LDAP is not used. A generic "secret constant" regex duplicates Gitleaks and was not added.

Authorization bypass is mostly manual: Semgrep cannot see that a new route forgot `Depends(require_firm_membership)`. The manual checklist below is the control for that.

## SCA and supply chain

Manifests that matter:

- `zypheron-go/go.mod` and `go.sum` (lockfile present).
- `zypheron-api/pyproject.toml` and `requirements.lock` if present. There is no fully pinned transitive lock for every extra.
- `zypheron-ai/requirements*.txt`. These are direct-dependency lists, not a complete lock, so transitive CVE coverage is partial.

| Tool | Role | Required? |
| --- | --- | --- |
| `govulncheck` | Go CVEs with module-level call reachability | Required |
| OSV-Scanner | CVE IDs for Python manifests and Go modules, including some transitive data from the lockfile | Required |
| Dependabot or Renovate | Ongoing PRs. Not a local discovery tool | Required as a standing config, not as a one-off scan |
| Snyk Open Source | Same CVE set as OSV if the org already has a Snyk org. Optional otherwise | Optional |
| `safety` | Already in CI. Unmaintained and `\|\| true`. Do not add it to the required set | Drop when OSV-Scanner is in CI |
| `pip-audit` | Acceptable substitute for OSV-Scanner on Python. Do not run both as required | Optional |
| Syft + a committed SBOM | Useful at release time for the API image and the CLI tarball | Optional at release |
| npm audit | No application `package.json` | Do not run |

Malicious packages and dependency confusion are not something a CVE database settles. Review new dependencies in `go.sum` and requirement files at review time. The module path is `github.com/KKingZero/Cobra-AI/zypheron-go`. A public module with that name under a different owner would be a confusion issue. No extra scanner is required for that check.

What SCA misses: a vulnerable function that is imported but not called, a patch that does not fix the issue you care about, and typosquats with no CVE.

```bash
cd zypheron-go && govulncheck ./...
osv-scanner scan --lockfile=zypheron-go/go.sum \
  -r zypheron-api/pyproject.toml \
  -r zypheron-ai/requirements.txt
```

If OSV-Scanner cannot parse `pyproject.toml`, scan `requirements.lock` or the installed environment in `zypheron-api/.venv` and say which one ran.

False positives: dev-only tools, vulnerabilities in a function the CLI never calls. `govulncheck` is the reachability filter for Go. Python reachability is manual.

## Secrets

| Tool | Use |
| --- | --- |
| Gitleaks | Required. Working tree and git history. Already the CI job, and that job checks out full history |
| GitHub secret scanning / push protection | Required on the GitHub repo if the plan is enabled. Cannot be executed from this checkout |
| TruffleHog | Optional second opinion for verified live credentials. Not installed here. Do not add it beside a working Gitleaks job |
| GitGuardian | Optional paid overlap. Not required |

Scan source, history, workflow files, `.env.example`, Compose, fixtures, and tests. Do not scan `.venv`, `htmlcov`, or `zypheron-go/.tmp`.

```bash
gitleaks detect --source . --redact --report-path /tmp/zypheron-gitleaks.json --exit-code 0
```

Gitleaks on a git checkout scans history. A second `--no-git` pass is only needed for untracked files.

False positives: test JWTs, documentation placeholders, high-entropy fixture IDs, the string `GENERATE_A_SECURE_SECRET_HERE`.

What it misses: secrets generated at runtime, secrets in ignored `.env` files that were never committed, and secrets stuffed into a binary release artifact outside git.

## IaC

In this repo the IaC is:

- `zypheron-api/docker-compose.yml`
- `zypheron-api/Dockerfile` and `Dockerfile.test`
- `infrastructure/aws/main.tf` (S3, CloudFront, ACM, Route53)

No Kubernetes, Helm, or CloudFormation.

| Tool | Verdict |
| --- | --- |
| `terraform validate` and reading `main.tf` | Required. The file is small |
| Semgrep `p/terraform` and `p/dockerfile` | Required, same Semgrep invocation as SAST |
| Checkov or tfsec | Optional. One Terraform file does not justify a second IaC product if Semgrep's Terraform pack runs. tfsec is deprecated upstream in favor of Trivy |
| Trivy config | Optional and not installed in this environment |

Review specifically: public S3 access block, bucket encryption, CloudFront TLS minimum, security group `0.0.0.0/0`, Compose password interpolation, API port publish `8000:8000` versus localhost binds, container `USER`.

## Containers

The API image is `python:3.11-slim`, installs build tools, copies `app/`, and switches to `appuser`. Compose publishes the API on `8000:8000` and binds Postgres, Redis, and pgAdmin to `127.0.0.1`.

Trivy and Grype are not installed. An image CVE scan requires a built image and is out of this source-only pass. Do not build and push.

When an image scan is added later:

```bash
trivy image --severity HIGH,CRITICAL zypheron-api:local
```

That would cover OS packages in the base image. It would not cover the application authorization bugs.

Manual container checks for this pass: non-root user, no secrets in `ENV`, capabilities not added, healthcheck does not leak tokens, Compose secrets are required variables.

## DAST and manual testing

Burp Suite and OWASP ZAP are not part of the required toolchain. There is no GraphQL endpoint. A scanner pointed at a running API would mostly repeat missing-header and CORS findings and would not see firm isolation or device-code replay without a scripted authenticated scenario.

The local harness is pytest in `zypheron-api` (`tests/test_auth.py`, `tests/test_device_auth.py`, `tests/test_security_remediation.py`) and `go test` in `zypheron-go/internal/licensing`. Use those to confirm a fix. Do not point a proxy at production or at Stripe.

If a future test environment is explicitly authorized, the only DAST worth writing is a small authenticated API suite: register/login oracle, expired JWT, device-code replay, firm IDOR, evidence size cap, `/metrics` from a non-loopback peer, `/health` field allowlist. That suite belongs in pytest, not in ZAP.

### Manual review checklist

Review these on every security pass. Scanners will not close them.

- Every new route under `app/routers/`: authentication dependency, object owner, firm membership, role.
- `get_current_user`: JWT `exp`, session row, CLI-token fallback does not accept a dead JWT.
- Device code: single consume, expiry on the CLI token.
- Stripe webhook: signature before any state change. Tier changes only from the webhook or server-side fulfillment, not from the client.
- AI proxy: provider URL is a constant or passes the Ollama SSRF check. User content is a model prompt, not a URL.
- Sync/evidence: firm id comes from membership resolution. Leaf name cannot escape the prefix. Declared size is not confused with a measured body.
- Go `Execute`: tool name allowlist, argument array, no shell. TUI `executeBashCommand` stays the only `bash -c`.
- Empire and Metasploit TLS: skip-verify is opt-in and not the default for remote hosts.
- WebSocket: token not in the query string. Broadcast includes `owner_user_id`.
- Config: production refuses the public JWT secret and the published database passwords.

## Out of scope for tooling

- Nuclei, nmap, or exploit PoCs against deployed hosts.
- Scanning third-party SaaS.
- Mobile (no iOS or Android tree).
- The Electron app (different repository).
- Fuzzing the local AI engine in this pass.

## Definition of done for a pass

- Custom Semgrep tests pass.
- Semgrep, Gitleaks, OSV-Scanner, and `govulncheck` have a recorded exit status and a triage note. A tool that is not installed is listed as not run.
- Each surviving candidate has an owner, a file, and a reason it is exploitable or not.
- CI does not hide a required scanner behind `|| true`.

## Execution record (2026-12-02)

This section records what was actually run. It is not a finding list.

| Tool | Result |
| --- | --- |
| Semgrep 1.177.0 | Ran. Packs `p/python`, `p/golang`, `p/security-audit`, `p/dockerfile`, `p/terraform` plus `security/semgrep/zypheron.yml`. 588 files, 28 findings, 0 pack errors. Report `/tmp/zypheron-semgrep.json`. |
| Custom Semgrep tests | `semgrep --test security/semgrep` passed 9/9 after the JWT kwargs case was added. |
| Gitleaks | Ran on this checkout with history, redacted report. 462 commits, 211 hits. Report `/tmp/zypheron-gitleaks.json`. |
| govulncheck | Ran `govulncheck ./...` in `zypheron-go`. Exit 3. 7 called vulnerabilities in `github.com/gobwas/ws@v1.4.0` and `golang.org/x/net@v0.50.0`. |
| OSV-Scanner 2.5.1 | `go.sum` is not a supported lockfile extractor (exit 127, no JSON). A source scan of `zypheron-go` did parse `go.mod` (43 advisory IDs). A recursive Python scan also walked virtualenvs; only `requirements*.txt` rows are treated as first-party. `zypheron-api/pyproject.toml` produced no advisory group. |
| Snyk 1.1307.3 | `snyk test --file=zypheron-go/go.mod` returned `Use snyk auth to authenticate`. No vulnerability results. Snyk Code was not run. |
| CodeQL 2.27.0 | Installed. Database was not created and no query suite was run. |
| Not installed / not run | TruffleHog, Trivy, Checkov, tfsec, Grype, Syft, Bandit, Gosec, pip-audit, GitGuardian, Burp, ZAP. |
| Local proof | ASGI request to `GET /auth/github` showed no `Set-Cookie` before the fix. After the fix, `tests/test_auth.py::TestGitHubOAuth` passed (2 tests). |
