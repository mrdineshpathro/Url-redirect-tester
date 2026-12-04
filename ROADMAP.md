# Roadmap — Url-redirect-tester

> **Status (v2.0.0):** All phases below are implemented — Phases 1–4 in the
> single-file script, Phase 5 packaging (pytest suite + CI, `--self-test`,
> `--version`, config profiles, `pyproject.toml`/pipx, Dockerfile). The only
> roadmap item intentionally skipped is *signed releases* (needs GPG
> infrastructure). See the release notes for v2.0.0.

Plan for growing `open_redirect_detector.py` from a focused checker (v1.0)
into a more powerful, still-safe auditing tool.

## Guiding principles (non-negotiable)

1. **Authorized targets only.** The banner, the docs, and the defaults keep
   saying so. Any feature that widens scope is **opt-in, off by default, and
   loudly announced at runtime**.
2. **Single file stays single file.** The script remains one runnable
   `.py` with only `requests` as a dependency (tests/CI live alongside it but
   never ship inside the script).
3. **Safe defaults never regress.** Sequential GETs, timeouts, polite delay,
   `allow_redirects=False`, TLS verification always on, no body downloads,
   no credential storage — these stay hard-coded behavior, not flags.
4. **Findings stay "potential".** No feature may upgrade a finding to
   "confirmed vulnerability" automatically; verification support is offered,
   claims are not.
5. **Auditability.** Every run can produce a reproducible request log and
   report; nothing about a run is hidden from the operator.

---

## Phase 1 — Detection depth (same scope, smarter probes) → v1.1

| # | Feature | How | Why it matters |
|---|---------|-----|----------------|
| 1.1 | **Curated parameter wordlists** | `--wordlist common\|oauth\|cdn\|all`, `--params-file FILE`, `--extra-params a,b` merged on top of the current 13 | Catches framework-specific params (`goto`, `redir`, `returnTo`, `callback`, `continueTo`, `nextPage`, `imageUrl`, `logout`, `forward`, `r`, `u`, `link`, `src`, `href`, `to`, `up`, …) without unbounded fuzzing. Lists are finite, curated, shipped in-file. |
| 1.2 | **More marker forms** | `--forms absolute,srel,encoded,backslash` (default: `absolute,srel` as today) | `https%3A%2F%2F…`, `/\marker-host`, `https:/\/…` catch servers that decode or mangle values. Still only harmless marker strings — no attack payloads, still never requested. |
| 1.3 | **Baseline request** | One extra GET of the bare URL per target, on by default (`--no-baseline` to skip) | Distinguishes "page doesn't redirect" from "page always redirects"; marks parameter-influence results as inconclusive when the baseline already 3xx-redirects. |
| 1.4 | **Parameter-pollution probe** | `--pollute`: also tests `?next=/good&next=<marker>` (duplicate param) alongside plain replace | Many stacks take the *last* or *first* duplicate — a classic open-redirect bypass. |
| 1.5 | **CRLF / header-injection indicator** | Detect CR/LF or encoded `%0d%0a` inside a reflected `Location`; report as a *separate* category | Header injection is a different bug class; keeping it separate avoids mixing it into open-redirect counts. |
| 1.6 | **Optional body scan (informational only)** | `--body-scan` (default OFF): read at most first 64 KB, regex for `<meta http-equiv="refresh"`, `window.location=`, `location.replace(` | JS/meta redirects can't be seen with headers-only. Strictly capped, clearly labeled "informational", never counted as a 3xx finding, never dumped to terminal/report beyond a 1-line excerpt + byte offset. |
| 1.7 | **Case-insensitive param matching** | `--params-case-insensitive` | Some frameworks treat `Next`/`NEXT` as the same param. |

## Phase 2 — Workflow & batch handling → v1.2

| # | Feature | How | Notes |
|---|---------|-----|-------|
| 2.1 | **stdin targets** | `--file -` reads URLs from stdin | Plays nice with pipes/`xargs`. |
| 2.2 | **Authorized-hosts allowlist guardrail** | `--allow-hosts FILE` + `--require-authorization`: hard-fail (exit 2) on any target host not listed | Defense against stale batch files accidentally pointing at hosts you don't own. Strongly recommended for `--file` batches. |
| 2.3 | **Resumable runs** | `--state-file STATE.jsonl` (append one JSON line per completed probe), `--resume` skips completed combos | Long batches survive Ctrl-C / network blips; pairs with existing partial-results reporting. |
| 2.4 | **Network-error retries** | `--retries N` (default 0): retry only connection/timeout errors, never re-probe findings | Reduces noise from flaky links; delay still applies. |
| 2.5 | **Caps & sanity guards** | `--max-targets` (default 100), `--max-probes` (default 1000); refuse to start beyond caps unless `--force` | Keeps "low-impact" promise quantitative, not just aspirational. |
| 2.6 | **Scope-widening opt-in: sitemap/robots import** | `--from-sitemap` (default OFF): fetch `robots.txt` + `sitemap.xml` of the *single given host only*, extract same-host URLs, apply caps + allowlist, print the full list and require confirmation (`--yes` to skip) | The one feature that touches "discovery". Deliberately narrow: one host, declared sources only, no link extraction from HTML, no recursion. Users who want more can generate lists with their own authorized tooling and feed `--file`. |
| 2.7 | **Dry run** | `--dry-run`: print the exact request plan (URLs, count, pacing) and send nothing | Auditable before firing; great for bug-bounty writeups. |

## Phase 3 — Output & reporting quality → v1.2/v1.3

| # | Feature | How |
|---|---------|-----|
| 3.1 | **More report formats** | `--csv PATH`, `--md PATH` (table + ready-to-paste reproduction steps incl. the exact `curl` command per finding) |
| 3.2 | **Finding grouping & ranking** | Group probes by (target, param); show which forms triggered; rank params by hit rate across the batch |
| 3.3 | **Multi-marker cross-check** | `--marker-url` repeatable (max 3): confirm a finding isn't an artifact of one marker's shape |
| 3.4 | **Determinism re-check** | `--verify-round N` (default 0): re-run finding probes N times; report stable/flaky | Some apps redirect only on first hit or only for fresh sessions. |
| 3.5 | **Colored, TTY-aware terminal output** | ANSI colors auto-disabled when piped or `--no-color`; ETA for long batches |
| 3.6 | **Audit log** | `--log-file LOG`: timestamped line per request (method, URL, status, duration); header values redacted | Reproducible evidence trail. |

## Phase 4 — Authenticated testing (carefully) → v1.3

| # | Feature | How | Safety rails |
|---|---------|-----|--------------|
| 4.1 | **Operator-supplied headers** | `--header 'Name: value'` (repeatable), `--header-file FILE` | Many real redirects live behind login. The operator supplies their *own* session headers; the tool never harvests, generates, or stores credentials. |
| 4.2 | **Redaction everywhere** | Any header value matching `cookie\|authorization\|token\|session\|key` is shown as `[REDACTED]` in terminal, logs, JSON/CSV/MD reports, and state files | Non-negotiable companion to 4.1. |
| 4.3 | **Auth-baseline check** | With headers supplied, first probe an operator-given `--auth-check URL`; if it 3xx/401s, warn that the session may be expired before wasting the batch | Optional quality-of-life. |

## Phase 5 — Packaging & quality → v2.0

| # | Item | How |
|---|------|-----|
| 5.1 | **Real test suite** | Move this session's fixture-server tests + unit tests into `tests/` (pytest); CI via GitHub Actions (ruff + pytest on push/PR) |
| 5.2 | **`--self-test`** | Built-in offline checks (host normalization, probe-URL builder, finding rule) so a Kali user can verify integrity without network |
| 5.3 | **`--version`, `--config FILE`** | TOML config for reusable profiles (`--profile polite\|normal\|fast` = delay/timeout presets) |
| 5.4 | **`pyproject.toml` + pipx** | `pipx install url-redirect-tester` for people who want a `ord` command; the single-file script remains the canonical artifact |
| 5.5 | **Dockerfile** | `python:3.12-slim`, non-root, for reproducible runs |
| 5.6 | **Signed releases** | Tagged releases with SHA256 of the script |

---

## Explicit non-goals (what we will NOT add, ever)

- Crawling, HTML link extraction, path/directory fuzzing, subdomain
  brute-forcing, vhost enumeration.
- Submitting forms, using methods other than GET, or following redirects.
- `verify=False` or any TLS-verification disable path.
- WAF/IDS/rate-limit evasion (no user-agent spoofing beyond the honest
  identifier, no jitter-to-look-human, no proxy rotation tricks).
- Exploitation beyond detection: no token/session theft chains, no automatic
  phishing-lure construction, no "one-click exploit" generators.
- Storing, harvesting, or auto-filling credentials.

## Suggested release mapping & effort

| Release | Contents | Rough effort |
|---------|----------|--------------|
| v1.1 | Phase 1 (1.1–1.5, 1.7) + 2.7 dry-run | ~1 day |
| v1.2 | Phase 1.6 body-scan, Phase 2, Phase 3.1–3.3 | ~1–2 days |
| v1.3 | Phase 3.4–3.6, Phase 4 (auth headers + redaction) | ~1 day |
| v2.0 | Phase 5 packaging/CI, docs polish | ~1 day |

Each phase stays backward compatible: v1.0 commands keep working with
identical default behavior.