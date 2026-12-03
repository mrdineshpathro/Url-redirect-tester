# Url-redirect-tester

![Url-redirect-tester logo](logo.png)

**`open_redirect_detector.py`** — a small, single-file, low-impact CLI tool that
checks web pages **you own or have explicit written permission to test** for
*potential* open redirects caused by common redirect query parameters.

> ⚠️ **Authorized testing only.** Use this tool exclusively on URLs you own or
> are explicitly authorized to test. Unauthorized testing of third-party
> systems may be illegal.

![safety](https://img.shields.io/badge/redirects-followed-never-red) ![safety](https://img.shields.io/badge/TLS-verification%20ON-brightgreen)

## Safety model (what the tool deliberately does NOT do)

- **No crawling**, path discovery, subdomain scanning, brute-forcing, or form
  submission — it only requests the exact URLs you pass via `--url` or `--file`.
- **Never follows redirects** (`allow_redirects=False`); the redirect
  destination and the marker URL are **never requested**.
- **Sequential GET requests only**, one at a time, each with a timeout and a
  polite delay (`--delay`, default 1.0 s) between requests.
- **TLS certificate verification is always ON** (`verify=True`); there is no
  option to disable it.
- **Response bodies are never downloaded, printed, or stored**
  (`stream=True`, headers only). A marker that appears only in the body is
  explicitly **not** a finding.
- **No credential handling** — URLs with embedded `user:pass@` are rejected.
- Findings are labelled **POTENTIAL**, never "confirmed": a report requires a
  3xx whose `Location` header resolves (after normalization, exact hostname
  comparison) to the marker host.

## Installation (Kali Linux)

Requires Python 3.8+ and `requests` (Kali usually ships it already):

```bash
sudo apt update
sudo apt install -y python3-requests     # preferred on Kali
# or, with pip if needed:
python3 -m pip install --user requests
```

No installation of the script itself is needed — it is a single file:

```bash
chmod +x open_redirect_detector.py
```

## Usage

```
python3 open_redirect_detector.py (--url URL | --file PATH)
    [--params NAMES] [--marker-url URL] [--timeout SECONDS]
    [--delay SECONDS] [--json-report PATH]
```

| Option | Description | Default |
|---|---|---|
| `--url` | A single http(s) URL to test (mutually exclusive with `--file`) | — |
| `--file` | File with one URL per line (`#` comments and blanks ignored) | — |
| `--params` | Comma-separated redirect parameter names; repeatable | `next,url,redirect,redirect_url,redirect_uri,return,return_url,continue,dest,destination,target,go,out` |
| `--marker-url` | Harmless marker URL; **never requested** by the tool | `https://redirect-check.invalid/probe` |
| `--timeout` | Per-request timeout (seconds) | `10` |
| `--delay` | Delay between sequential requests (seconds) | `1.0` |
| `--json-report` | Optional path for a machine-readable JSON report | off |

The default marker host uses the reserved `.invalid` TLD (RFC 2606), which can
never resolve to a real server. Only two small marker forms are generated per
parameter: the **absolute** form and the **scheme-relative** form
(`//marker-host/...`). Unrelated query parameters on your target URL are
preserved while testing.

## Examples

Replace the placeholder target with a URL you own or are authorized to test:

```bash
# Single URL with the built-in parameter list
python3 open_redirect_detector.py --url https://example.com/login

# Smaller custom parameter list
python3 open_redirect_detector.py --url https://example.com/login --params next,url

# Batch list, slower/politer pacing, JSON report
python3 open_redirect_detector.py --file targets.txt --delay 2 --timeout 15 --json-report report.json

# Custom marker URL
python3 open_redirect_detector.py --url https://example.com/search \
    --marker-url https://my-authorized-test.example/proof
```

## Interpreting results

- `!!! POTENTIAL OPEN REDIRECT` — the server answered 3xx and its `Location`
  header (resolved against the requested URL when relative) points at the
  marker host by **exact, normalized hostname match**.
- Anything else (200/404/5xx, redirect to another host, marker only in the
  body, 3xx without `Location`) is **not** a finding.
- **Exit codes:** `0` no potential findings · `1` potential finding(s) ·
  `2` usage/IO error · `130` interrupted (partial results still summarized).

A "potential" finding is a strong indicator, **not a confirmed
vulnerability** — verify manually (real browser flow, auth requirements,
impact) before reporting.

## Author

- GitHub: [https://github.com/mrdineshpathro](https://github.com/mrdineshpathro)
- Instagram: [https://www.instagram.com/mr_dineshpatro](https://www.instagram.com/mr_dineshpatro)
- Buy me a coffee: [https://buymeacoffee.com/mrdineshpathro](https://buymeacoffee.com/mrdineshpathro)

## License

See [LICENSE](LICENSE).