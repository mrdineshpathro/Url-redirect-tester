# Url-redirect-tester

![Url-redirect-tester logo](logo.png)

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)

**`open_redirect_detector.py`** — a single-file, low-impact CLI tool that
checks web pages **you own or have explicit written permission to test** for
*potential* open redirects caused by redirect query parameters.

> ⚠️ **Authorized testing only.** Use this tool exclusively on URLs you own or
> are explicitly authorized to test. Unauthorized testing of third-party
> systems may be illegal.

## Safety model (what the tool deliberately does NOT do)

- **No crawling**, HTML link extraction, path discovery, subdomain scanning,
  brute-forcing, or form submission — it only requests the exact URLs you
  pass via `--url`/`--file` (plus the opt-in, single-host, confirmation-gated
  `--from-sitemap` import).
- **Never follows redirects** (`allow_redirects=False`); the redirect
  destination and the marker URLs are **never requested**.
- **Sequential GET requests only**, one at a time, each with a timeout and a
  polite delay (`--delay`, or `--profile polite|normal|fast`).
- **TLS certificate verification is always ON** (`verify=True`); there is no
  option to disable it.
- **Response bodies are not downloaded** (`stream=True`, headers only). With
  the explicit, off-by-default `--body-scan`, at most the first 64 KB is read
  for meta-refresh/JS redirect patterns — labeled *informational*, never a
  finding.
- **No credential harvesting** — URLs with embedded `user:pass@` are rejected.
  `--header`/`--header-file` let *you* supply your own session headers for
  authorized login-protected testing; values are shown as `[REDACTED]`
  everywhere (terminal, logs, reports) and never stored.
- **Hard caps**: `--max-targets` (100) and `--max-probes` (1000) refuse to run
  beyond the limits unless `--force`.
- Findings are labelled **POTENTIAL**, never "confirmed": a report requires a
  3xx whose `Location` header resolves to a marker host by **exact,
  normalized hostname comparison**.

## Installation (Kali Linux)

Requires Python 3.8+ and `requests` (Kali usually ships it already):

```bash
sudo apt update
sudo apt install -y python3-requests     # preferred on Kali
# or, with pip if needed:
python3 -m pip install --user requests
```

The tool is a single runnable file — no installation needed:

```bash
chmod +x open_redirect_detector.py
./open_redirect_detector.py --url https://example.com/login
```

Optionally install as a command (`ord-detector`) via pipx:

```bash
pipx install .          # from a checkout of this repo
```

Or run it containerized (non-root):

```bash
docker build -t url-redirect-tester .
docker run --rm url-redirect-tester --url https://example.com/login
```

## Usage

```
python3 open_redirect_detector.py (--url URL | --file PATH) [options]
```

### Targets & parameters

| Option | Description | Default |
|---|---|---|
| `--url` | A single http(s) URL to test (mutually exclusive with `--file`) | — |
| `--file` | File with one URL per line (`-` = stdin; `#` comments ignored) | — |
| `--params` | Comma-separated parameter names (repeatable); overrides wordlists | 13 v1.0 core names |
| `--wordlist` | Curated finite wordlist: `common`, `oauth`, `cdn`, `all` | off |
| `--params-file` / `--extra-params` | Extra names from a file / CLI | off |
| `--params-case-insensitive` | Match existing query params ignoring case | off |

### Markers & probes

| Option | Description | Default |
|---|---|---|
| `--marker-url` | Harmless marker URL, repeatable (max 3); **never requested** | `https://redirect-check.invalid/probe` |
| `--forms` | Marker forms: `absolute`, `srel`, `encoded`, `backslash` | `absolute,srel` |
| `--no-baseline` | Skip the one baseline GET of each bare URL | baseline on |
| `--pollute` | Also probe duplicate-parameter pollution (`?p=/good&p=<marker>`) | off |
| `--body-scan` | Informational meta-refresh/JS scan of first 64 KB only | off |
| `--verify-round N` | Re-run each finding N times (determinism check) | 0 |
| `--nested-depth N` | v2.1: nested marker wrappers + follow same-host redirect chains up to N hops (host-locked, never off-target) | 0 |
| `--nested-params LIST` | Parameter names used for the nested wrapper | `redirect_uri` |
| `--map-redirectors` | v2.1: report first-party redirector endpoints seen in `Location` headers of **our own** requests (no crawling) | off |
| `--map-probe` | Second pass probing discovered redirectors with the markers (capped, confirmed unless `--yes`) | off |
| `--max-redirectors N` | Cap on discovered redirector endpoints to probe | 5 |
| `--learn-safe` | Remember benign first-party redirect destinations (cosmetic note-shortening only; never affects findings) | off |

### Pacing, limits, guardrails

| Option | Description | Default |
|---|---|---|
| `--timeout` / `--delay` | Per-request timeout / delay between requests | `10` / `1.0` |
| `--profile` | `polite` (3s/15s), `normal` (1s/10s), `fast` (0.25s/8s) | — |
| `--config` | JSON/TOML config file (any option as key) | — |
| `--retries N` | Retry connection/timeout errors only (never findings) | 0 |
| `--max-targets` / `--max-probes` / `--force` | Hard caps on run size | 100 / 1000 / off |
| `--dry-run` | Print the exact request plan; send nothing | off |
| `--adaptive-backoff` | v2.1: on 403/429/503 double the delay (capped 60 s) and announce it — *more* polite, never evasion | off |
| `--stop-on-throttle` | Stop the run on the first throttling response (exit code 3) | off |
| `--allow-hosts` + `--require-authorization` | Hard-fail targets whose host isn't authorized | off |
| `--from-sitemap` + `--yes` | OPT-IN: import URLs from robots.txt/sitemap.xml of the **single given host** (capped, confirmed) | off |

### Authenticated testing & output

| Option | Description | Default |
|---|---|---|
| `--header 'K: V'` / `--header-file` | Your own session headers; values always `[REDACTED]` | off |
| `--auth-check URL` | Warn (don't abort) on 401/403 so expired sessions are noticed | off |
| `--json-report` / `--csv` / `--md` | JSON, CSV, and Markdown reports (MD includes curl repro steps) | off |
| `--log-file` | Timestamped audit log (URLs + statuses; never header values) | off |
| `--state-file` + `--resume` | Resumable runs (JSON Lines checkpoint per probe) | off |
| `--no-color` | Disable ANSI colors (auto-off when piped or `NO_COLOR` set) | auto |
| `--self-test` / `--version` | Built-in offline integrity checks / version | — |

## Examples

Replace the placeholder with a target you own or are authorized to test:

```bash
# v1.0-compatible single-URL check
python3 open_redirect_detector.py --url https://example.com/login

# Bigger curated wordlist, all marker forms — preview the plan first
python3 open_redirect_detector.py --url https://example.com/login \
    --wordlist common --forms absolute,srel,encoded,backslash --dry-run

# Polite resumable batch with the authorization guardrail + all reports
python3 open_redirect_detector.py --file targets.txt \
    --allow-hosts authorized.txt --require-authorization \
    --profile polite --state-file run.jsonl --resume \
    --json-report report.json --csv report.csv --md report.md

# Login-protected flow using YOUR OWN session header (values redacted)
python3 open_redirect_detector.py --url https://example.com/account \
    --header 'Cookie: session=YOUR-OWN-SESSION' \
    --auth-check https://example.com/account

# Opt-in single-host sitemap import (capped, confirmation required)
python3 open_redirect_detector.py --url https://example.com/ --from-sitemap

# v2.1: second-order chains + discovered first-party redirectors
python3 open_redirect_detector.py --url https://example.com/login \
    --nested-depth 2 --map-redirectors --map-probe --yes

# v2.1: polite throttling behavior + learned safe destinations
python3 open_redirect_detector.py --file targets.txt \
    --adaptive-backoff --learn-safe --state-file run.jsonl
```

## Interpreting results

- `!!! POTENTIAL OPEN REDIRECT` — 3xx whose `Location` (resolved against the
  requested URL when relative) matches a marker host **exactly** (normalized).
- `[CRLF indicator]` — encoded CR/LF in a `Location` value: a separate
  header-injection bug class, reported separately.
- `[body indicator]` — informational only, requires `--body-scan`.
- `POTENTIAL NESTED OPEN REDIRECT` — with `--nested-depth`, a bounded,
  **same-host-only** hop chain whose final `Location` hits the marker host.
- `[echo indicator]` — the marker value echoed inside the capped body (needs
  `--body-scan`); informational, hints at client-side redirects.
- 200/404/5xx, redirects elsewhere, look-alike hosts
  (`marker-host.evil.example`), and body-only markers are **not** findings.
- **Exit codes:** `0` no potential findings · `1` potential finding(s) ·
  `2` usage/IO error · `3` stopped on throttle · `130` interrupted (partial
  results summarized).

A "potential" finding is a strong indicator, **not a confirmed
vulnerability** — verify manually (real browser flow, auth requirements,
impact) before reporting.

## Development

```bash
python3 -m pip install --user requests pytest ruff
python3 open_redirect_detector.py --self-test   # offline integrity checks
pytest -q                                       # localhost fixture tests
ruff check .
```

See [ROADMAP.md](ROADMAP.md) for the design history and non-goals.

## Author

- GitHub: [https://github.com/mrdineshpathro](https://github.com/mrdineshpathro)
- Instagram: [https://www.instagram.com/mr_dineshpatro](https://www.instagram.com/mr_dineshpatro)
- Buy me a coffee: [https://buymeacoffee.com/mrdineshpathro](https://buymeacoffee.com/mrdineshpathro)

## License

MIT — see [LICENSE](LICENSE).