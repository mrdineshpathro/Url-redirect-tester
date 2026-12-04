#!/usr/bin/env python3
"""
open_redirect_detector.py
=========================

A low-impact command-line tool that checks web pages you own (or have
explicit written permission to test) for *potential* open redirects caused by
redirect query parameters.

SAFETY MODEL -- what this tool does on purpose
----------------------------------------------
* It only requests the EXACT URLs you pass via --url / --file (or the
  opt-in, single-host, confirmation-gated --from-sitemap import).
  There is NO crawling, NO HTML link extraction, NO path discovery, NO
  subdomain scanning, NO brute-forcing, and NO form submission.
* Redirects are NEVER followed: every request uses allow_redirects=False and
  the redirect destination (Location header value) is only parsed, never
  requested.
* Marker URLs are never requested. The default marker host uses the reserved
  ".invalid" TLD (RFC 2606), which can never resolve to a real server.
* Requests are strictly sequential (one at a time), each with a timeout and a
  polite delay (--delay, default 1.0 s; --profile polite|normal|fast presets).
* TLS certificate verification is ALWAYS enabled (verify=True). There is no
  option to disable it and no "verify=False" anywhere in this script.
* Response bodies are NOT downloaded by default (stream=True, headers only).
  With the explicit, off-by-default --body-scan flag, at most the first 64 KB
  of the body is read to detect meta-refresh/JS redirects; such hits are
  labeled *informational* and are never counted as 3xx findings.
* No credential harvesting: URLs with embedded user:pass@ are rejected.
  --header/--header-file let YOU supply your own session headers for
  authorized, login-protected testing; values are never printed, logged, or
  stored (shown as [REDACTED] everywhere).
* Findings are labelled POTENTIAL, never "confirmed".

WHAT IS REPORTED
----------------
* POTENTIAL OPEN REDIRECT  : 3xx response whose Location header resolves
  (against the requested URL when relative) to a marker host by EXACT,
  normalized hostname comparison.
* HEADER-INJECTION INDICATOR : Location value containing encoded CRLF
  (%0d%0a etc.) -- a separate bug class, reported separately.
* BODY-BASED INDICATOR (informational, only with --body-scan): meta-refresh
  or window.location patterns in the first 64 KB of a non-redirect response.

INSTALLATION (Kali Linux)
-------------------------
Requires Python 3.8+ and the "requests" library (Kali usually ships it):

    sudo apt update
    sudo apt install -y python3-requests
    # or: python3 -m pip install --user requests

USAGE EXAMPLES (replace the placeholder with an authorized target)
------------------------------------------------------------------
    # v1.0-compatible run (same defaults: 13 params, 2 marker forms):
    python3 open_redirect_detector.py --url https://example.com/login

    # Bigger curated wordlist + extra marker forms + dry run first:
    python3 open_redirect_detector.py --url https://example.com/login \
        --wordlist common --forms absolute,srel,encoded,backslash --dry-run

    # Polite batch with allowlist guardrail, resumable state, JSON+CSV+MD:
    python3 open_redirect_detector.py --file targets.txt \
        --allow-hosts authorized.txt --require-authorization \
        --profile polite --state-file run.jsonl --resume \
        --json-report report.json --csv report.csv --md report.md

    # Login-protected flow with your own session header (values redacted):
    python3 open_redirect_detector.py --url https://example.com/account \
        --header 'Cookie: session=YOUR-OWN-SESSION' --auth-check https://example.com/account

    # Opt-in single-host sitemap import (capped, confirmation required):
    python3 open_redirect_detector.py --url https://example.com/ --from-sitemap --yes

EXIT CODES
----------
    0    run completed, no potential findings
    1    at least one potential open redirect was observed
    2    usage / configuration / I/O error
    130  interrupted (Ctrl-C); partial results are still summarized
"""

from __future__ import annotations

import argparse
import csv
import html as html_mod
import json
import os
import re
import shlex
import sys
import time
from datetime import datetime, timezone
from urllib.parse import (
    parse_qsl,
    quote,
    quote_plus,
    urljoin,
    urlparse,
    urlunsplit,
)

try:
    import requests
except ImportError:  # pragma: no cover - depends on the host system
    sys.stderr.write(
        "Error: the 'requests' library is required but not installed.\n"
        "On Kali Linux install it with:\n"
        "    sudo apt update && sudo apt install -y python3-requests\n"
        "or with pip:\n"
        "    python3 -m pip install --user requests\n"
    )
    raise SystemExit(2) from None

TOOL_NAME = "open_redirect_detector.py"
VERSION = "2.0.0"

# --------------------------------------------------------------------------
# Constants and curated data
# --------------------------------------------------------------------------

# Default marker URL. ".invalid" is a reserved TLD (RFC 2606): it can never
# resolve, so even an accidental follow could not reach a real host.
# (This tool never follows redirects anyway.)
DEFAULT_MARKER_URL = "https://redirect-check.invalid/probe"
MAX_MARKERS = 3

# The original v1.0 parameter list; used when no --params/--wordlist/--params-
# file/--extra-params is given, so v1.0 commands behave identically.
CORE_PARAMS = [
    "next", "url", "redirect", "redirect_url", "redirect_uri",
    "return", "return_url", "continue", "dest", "destination",
    "target", "go", "out",
]

# Curated, finite wordlists (Phase 1.1). These are NOT fuzzing lists: every
# name is a parameter actually seen in redirect-capable web frameworks.
WORDLISTS = {
    "common": [
        *CORE_PARAMS,
        "goto", "redir", "redirect_to", "returnto", "return_path",
        "callback", "continue_to", "nextpage", "next_page", "image_url",
        "img_url", "file", "filename", "path", "pg", "page", "load",
        "fetch", "forward", "jump", "link", "location", "move", "navigate",
        "open", "openurl", "ref", "r", "u", "site", "src", "target_url",
        "to", "up", "view", "window", "checkout_url", "download", "logout",
        "data", "origin", "domain", "href", "source",
    ],
    "oauth": [
        "redirect_uri", "callback", "goto", "return", "returnto", "continue",
        "dest", "destination", "success_url", "cancel_url", "failure_url",
        "error_uri", "target_uri", "rd", "next", "url", "redirect",
        "redirect_url",
    ],
    "cdn": [
        "image_url", "img_url", "src", "url", "file", "path", "download",
        "fetch", "load", "cdn", "asset", "static", "media", "resource",
        "ref", "source", "href", "data", "target", "dest",
    ],
}
WORDLISTS["all"] = list(dict.fromkeys(
    WORDLISTS["common"] + WORDLISTS["oauth"] + WORDLISTS["cdn"]
))

# Available marker forms (Phase 1.2). Default = v1.0 behaviour (absolute +
# scheme-relative). All forms are harmless marker strings; none are ever
# requested by this tool.
FORM_NAMES = ("absolute", "srel", "encoded", "backslash")
DEFAULT_FORMS = ("absolute", "srel")

# Delay/timeout presets (Phase 5.3).
PROFILES = {
    "polite": {"delay": 3.0, "timeout": 15.0},
    "normal": {"delay": 1.0, "timeout": 10.0},
    "fast": {"delay": 0.25, "timeout": 8.0},
}

REDIRECT_STATUS_MIN = 300
REDIRECT_STATUS_MAX = 399

# Hard caps keep the "low-impact" promise quantitative (Phase 2.5).
DEFAULT_MAX_TARGETS = 100
DEFAULT_MAX_PROBES = 1000

# Body-scan cap (Phase 1.6): only used with --body-scan, never more than this
# many bytes, and results are informational only.
BODY_SCAN_LIMIT = 65536
BODY_SCAN_RE = re.compile(
    r"<meta[^>]*http-equiv\s*=\s*[\"']?refresh"
    r"|window\.location\s*="
    r"|location\.(?:href|assign|replace)\s*[=(]",
    re.IGNORECASE,
)
# Encoded CR/LF (and tab) sequences inside a Location value indicate a
# header-injection attempt (Phase 1.5) -- a separate bug class.
CRLF_RE = re.compile(r"%0[ad]|%09", re.IGNORECASE)

# <loc> extraction for sitemap import without an XML parser (avoids parser
# attack surface entirely; input size is capped anyway).
SITEMAP_LOC_RE = re.compile(r"<loc[^>]*>\s*(.*?)\s*</loc>", re.IGNORECASE | re.DOTALL)
FETCH_LIMIT = 262144  # 256 KB cap for robots.txt / sitemap.xml

BANNER = (
    "\n"
    "============================================================\n"
    " Open Redirect Detector \u2014 authorized testing only\n"
    " GitHub: https://github.com/mrdineshpathro\n"
    " Instagram: https://www.instagram.com/mr_dineshpatro\n"
    " Buy me a coffee: https://buymeacoffee.com/mrdineshpathro\n"
    "============================================================\n"
)


def print_banner() -> None:
    """Print the authorization banner (exact links) at the start of every run."""
    sys.stdout.write(BANNER)


def die(message: str, code: int = 2) -> None:
    """Print a clean error to stderr and exit (code 2 = usage/IO error)."""
    sys.stderr.write("Error: " + message + "\n")
    raise SystemExit(code)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Low-impact checker for POTENTIAL open redirects. Only test URLs "
            "you own or have explicit permission to test. Redirects are never "
            "followed and marker URLs are never requested."
        ),
        epilog=(
            "examples (replace the placeholder with an authorized target):\n"
            "  python3 open_redirect_detector.py --url https://example.com/login\n"
            "  python3 open_redirect_detector.py --url https://example.com/login --wordlist common --dry-run\n"
            "  python3 open_redirect_detector.py --file targets.txt --require-authorization --allow-hosts ok.txt --resume --state-file run.jsonl\n"
            "  python3 open_redirect_detector.py --url https://example.com/account --header 'Cookie: <your-own-session>'\n"
            "\nexit codes: 0 = no potential findings, 1 = potential finding(s), "
            "2 = usage/IO error, 130 = interrupted"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    source = p.add_mutually_exclusive_group(required=False)
    source.add_argument("--url", metavar="URL",
                        help="a single http(s) URL to test (yours / authorized)")
    source.add_argument("--file", metavar="PATH",
                        help="file with one URL per line ('-' = stdin); '#' "
                             "comments and blanks are ignored")

    g = p.add_argument_group("parameter selection")
    g.add_argument("--params", action="append", default=None, metavar="NAMES",
                   help="comma-separated parameter names (repeatable). "
                        "Overrides wordlists; default: the 13 v1.0 core names")
    g.add_argument("--wordlist", choices=("common", "oauth", "cdn", "all"),
                   default=None, help="use a curated finite wordlist")
    g.add_argument("--params-file", default=None, metavar="PATH",
                   help="file with extra parameter names (one per line)")
    g.add_argument("--extra-params", action="append", default=None,
                   metavar="NAMES", help="comma-separated extra names (repeatable)")
    g.add_argument("--params-case-insensitive", action="store_true",
                   default=None, help="match existing query params ignoring case")

    g = p.add_argument_group("markers")
    g.add_argument("--marker-url", action="append", default=None, metavar="URL",
                   help=f"absolute http(s) marker URL; repeatable (max "
                        f"{MAX_MARKERS}). NEVER requested. Default: "
                        f"{DEFAULT_MARKER_URL}")
    g.add_argument("--forms", default=None, metavar="LIST",
                   help="comma-separated marker forms from {" +
                        ",".join(FORM_NAMES) + "} (default: absolute,srel)")

    g = p.add_argument_group("pacing and limits")
    g.add_argument("--timeout", type=float, default=None, metavar="SECONDS",
                   help="per-request timeout (default: 10)")
    g.add_argument("--delay", type=float, default=None, metavar="SECONDS",
                   help="delay between sequential requests (default: 1.0)")
    g.add_argument("--profile", choices=tuple(PROFILES), default=None,
                   help="delay/timeout preset (config < profile < CLI flags)")
    g.add_argument("--config", default=None, metavar="PATH",
                   help="JSON or TOML config file with any option name as key")
    g.add_argument("--retries", type=int, default=None, metavar="N",
                   help="retry connection/timeout errors up to N times "
                        "(default: 0); findings are never re-probed by retries")
    g.add_argument("--max-targets", type=int, default=None, metavar="N",
                   help=f"refuse to run above N targets (default: "
                        f"{DEFAULT_MAX_TARGETS})")
    g.add_argument("--max-probes", type=int, default=None, metavar="N",
                   help=f"refuse to run above N total requests (default: "
                        f"{DEFAULT_MAX_PROBES})")
    g.add_argument("--force", action="store_true",
                   help="override the max-targets/max-probes caps")
    g.add_argument("--dry-run", action="store_true",
                   help="print the exact request plan and send nothing")

    g = p.add_argument_group("probe behaviour")
    g.add_argument("--no-baseline", action="store_true",
                   help="skip the one baseline GET of each bare URL")
    g.add_argument("--pollute", action="store_true", default=None,
                   help="also probe duplicate-parameter pollution "
                        "(?p=/good&p=<marker>)")
    g.add_argument("--body-scan", action="store_true", default=None,
                   help="INFORMATIONAL: read at most the first 64 KB of each "
                        "response for meta-refresh/JS redirect patterns; "
                        "never counted as a 3xx finding")
    g.add_argument("--verify-round", type=int, default=None, metavar="N",
                   help="re-run each finding's probe N times to check "
                        "determinism (default: 0)")

    g = p.add_argument_group("authorization guardrails")
    g.add_argument("--allow-hosts", default=None, metavar="PATH",
                   help="file with one authorized host per line")
    g.add_argument("--require-authorization", action="store_true",
                   help="hard-fail unless --allow-hosts is given and every "
                        "target host is listed in it")
    g.add_argument("--from-sitemap", action="store_true",
                   help="OPT-IN scope widening: import URLs from robots.txt/"
                        "sitemap.xml of the single given host only (capped, "
                        "confirmation required unless --yes)")
    g.add_argument("--yes", action="store_true",
                   help="skip interactive confirmations (e.g. --from-sitemap)")

    g = p.add_argument_group("authenticated testing (your own session)")
    g.add_argument("--header", action="append", default=None, metavar="'K: V'",
                   help="extra request header (repeatable). Values are never "
                        "printed, logged, or stored ([REDACTED] everywhere)")
    g.add_argument("--header-file", default=None, metavar="PATH",
                   help="file with 'K: V' header lines ('#' comments allowed)")
    g.add_argument("--auth-check", default=None, metavar="URL",
                   help="GET this URL first with the given headers; warn (do "
                        "not abort) on 401/403 so an expired session is noticed")

    g = p.add_argument_group("output")
    g.add_argument("--json-report", default=None, metavar="PATH")
    g.add_argument("--csv", dest="csv_report", default=None, metavar="PATH",
                   help="write every probe result as CSV")
    g.add_argument("--md", dest="md_report", default=None, metavar="PATH",
                   help="write a Markdown report with reproduction steps")
    g.add_argument("--log-file", default=None, metavar="PATH",
                   help="append a timestamped audit log (URLs + statuses; "
                        "header values are never logged)")
    g.add_argument("--state-file", default=None, metavar="PATH",
                   help="JSON Lines file recording every completed probe")
    g.add_argument("--resume", action="store_true",
                   help="with --state-file: skip probes already recorded")
    g.add_argument("--no-color", action="store_true",
                   help="disable ANSI colors (also auto-off when piped or "
                        "NO_COLOR is set)")

    g = p.add_argument_group("meta")
    g.add_argument("--self-test", action="store_true",
                   help="run built-in offline integrity checks and exit")
    g.add_argument("--version", action="version",
                   version=f"{TOOL_NAME} {VERSION}")
    return p


# --------------------------------------------------------------------------
# Configuration resolution (defaults < config file < profile < CLI flags)
# --------------------------------------------------------------------------

# Options that a config file / profile may set. CLI flags win over both.
CONFIGURABLE = (
    "wordlist", "params_file", "extra_params", "marker_url", "forms",
    "timeout", "delay", "pollute", "params_case_insensitive", "body_scan",
    "retries", "max_targets", "max_probes", "verify_round",
)


def load_config(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        die(f"cannot read --config {path!r}: {exc}")
    if path.endswith(".toml"):
        try:
            import tomllib  # Python 3.11+
        except ImportError:
            die("TOML config requires Python 3.11+ (tomllib); use a JSON "
                "config file instead.")
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            die(f"invalid TOML in {path!r}: {exc}")
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            die(f"invalid JSON in {path!r}: {exc}")
    if not isinstance(data, dict):
        die(f"--config {path!r} must contain a JSON object / TOML table.")
    unknown = [k for k in data if k not in CONFIGURABLE and k != "profile"]
    if unknown:
        die(f"unknown key(s) in config {path!r}: {', '.join(sorted(unknown))}")
    return data


def resolve_settings(args, config: dict) -> dict:
    """Merge defaults < config file < --profile < CLI flags."""
    profile = PROFILES.get(args.profile or config.get("profile", ""), {})

    def pick(name, default):
        cli_val = getattr(args, name, None)
        if cli_val is not None:
            return cli_val
        if name in config:
            return config[name]
        if name in profile:
            return profile[name]
        return default

    eff = {}
    for name in CONFIGURABLE:
        default = {
            "wordlist": None, "params_file": None, "extra_params": None,
            "marker_url": [DEFAULT_MARKER_URL], "forms": list(DEFAULT_FORMS),
            "timeout": 10.0, "delay": 1.0, "pollute": False,
            "params_case_insensitive": False, "body_scan": False,
            "retries": 0, "max_targets": DEFAULT_MAX_TARGETS,
            "max_probes": DEFAULT_MAX_PROBES, "verify_round": 0,
        }[name]
        eff[name] = pick(name, default)

    # CLI boolean flag --no-baseline is one-way (never re-enabled by config).
    eff["baseline"] = not args.no_baseline
    # Normalize list-typed settings that may arrive as strings.
    for name in ("extra_params", "marker_url"):
        val = eff[name]
        if isinstance(val, str):
            val = [val]
        eff[name] = list(val) if val else ([DEFAULT_MARKER_URL]
                                           if name == "marker_url" else [])
    forms = eff["forms"]
    if isinstance(forms, str):
        forms = [f.strip() for f in forms.split(",") if f.strip()]
    eff["forms"] = forms
    for f in eff["forms"]:
        if f not in FORM_NAMES:
            die(f"unknown marker form {f!r}; choose from {', '.join(FORM_NAMES)}")
    if not eff["forms"]:
        die("--forms produced an empty list.")
    if len(eff["marker_url"]) > MAX_MARKERS:
        die(f"at most {MAX_MARKERS} --marker-url values are allowed.")
    if eff["retries"] < 0:
        die("--retries must be zero or positive.")
    if eff["verify_round"] < 0:
        die("--verify-round must be zero or positive.")
    if eff["timeout"] <= 0:
        die("--timeout must be a positive number of seconds.")
    if eff["delay"] < 0:
        die("--delay must be zero or a positive number.")
    if eff["max_targets"] <= 0 or eff["max_probes"] <= 0:
        die("--max-targets and --max-probes must be positive.")
    return eff


def resolve_params(args, eff: dict) -> list:
    """Effective parameter list.

    Precedence: --params (v1.0 behaviour) wins; otherwise wordlist (if any)
    + --params-file names + --extra-params names; otherwise the 13 v1.0 core
    names. Names are validated to plain identifier-ish characters so a
    crafted value cannot inject URL structure (SAFETY CHECK).
    """
    names = []

    def add(raw_chunks):
        for chunk in raw_chunks or []:
            for part in (chunk.split(",") if isinstance(chunk, str) else chunk):
                part = part.strip()
                if part and part not in names:
                    names.append(part)

    if args.params:
        add(args.params)
    else:
        if eff["wordlist"]:
            add([WORDLISTS[eff["wordlist"]]])
        elif not eff["params_file"] and not eff["extra_params"]:
            add([CORE_PARAMS])  # identical to v1.0 default behaviour
        if eff["params_file"]:
            try:
                with open(eff["params_file"], encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            add([line])
            except OSError as exc:
                die(f"cannot read --params-file {eff['params_file']!r}: {exc}")
        add(eff["extra_params"])

    if not names:
        die("no parameter names resolved; pass --params, --wordlist, "
            "--params-file, or --extra-params.")
    for name in names:
        if any(ch in name for ch in "=&?#/%\\ \t\r\n"):
            die(f"{name!r} is not a valid parameter name. Use plain names "
                "such as 'next' or 'redirect_url'.")
    return names


# --------------------------------------------------------------------------
# URL / target validation
# --------------------------------------------------------------------------


def validate_http_url(raw: str):
    """Validate an http(s) URL; raise ValueError with a helpful message.

    SAFETY CHECKS: only http/https schemes; a real host required; embedded
    credentials (user:pass@host) rejected so nothing is sent or logged.
    """
    if not raw or not raw.strip():
        raise ValueError("empty URL")
    raw = raw.strip()
    try:
        parsed = urlparse(raw)
    except ValueError as exc:
        raise ValueError(f"{raw!r} is not a parsable URL ({exc})") from exc
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(
            f"{raw!r} must be an http:// or https:// URL "
            f"(got scheme {parsed.scheme!r})")
    if not parsed.hostname:
        raise ValueError(f"{raw!r} has no valid host name")
    if parsed.username or parsed.password:
        raise ValueError(
            f"{raw!r} embeds credentials (user:pass@host). Remove them \u2014 "
            "this tool never sends or stores credentials.")
    return parsed


def normalize_host(host: str) -> str:
    """Lower-case + strip trailing root dot for EXACT hostname comparison."""
    return (host or "").strip().lower().rstrip(".")


def read_allow_hosts(path: str) -> set:
    """Read the authorization allowlist: one host per line, '#' comments."""
    allowed = set()
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip().lower()
                if line and not line.startswith("#"):
                    allowed.add(line)
    except OSError as exc:
        die(f"cannot read --allow-hosts {path!r}: {exc}")
    if not allowed:
        die(f"--allow-hosts {path!r} lists no hosts.")
    return allowed


def load_targets(args, eff: dict):
    """Build the validated, de-duplicated target list.

    Returns (targets, skipped_invalid) where targets is a list of
    (display_url, parsed). --file '-' reads stdin. Invalid --url aborts;
    invalid file lines are warned and skipped.
    """
    raw_items = []
    if args.url is not None:
        raw_items.append((args.url, "--url"))
    if args.file is not None:
        if args.file == "-":
            lines = sys.stdin.read().splitlines()
            labeled = [(ln, "<stdin>") for ln in lines]
        else:
            try:
                with open(args.file, encoding="utf-8",
                          errors="replace") as fh:
                    labeled = [(ln, f"{args.file}:{i}")
                               for i, ln in enumerate(fh, start=1)]
            except OSError as exc:
                die(f"cannot read --file {args.file!r}: {exc}")
        for line, label in labeled:
            line = line.strip()
            if line and not line.startswith("#"):
                raw_items.append((line, label))

    targets, seen, skipped = [], set(), 0
    for raw, label in raw_items:
        try:
            parsed = validate_http_url(raw)
        except ValueError as exc:
            if label == "--url":
                die(f"--url: {exc}")
            print(f"Warning: skipping {label}: {exc}", file=sys.stderr)
            skipped += 1
            continue
        no_fragment = urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))
        key = (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path,
               parsed.query)
        if key in seen:
            continue
        seen.add(key)
        targets.append((no_fragment, parsed))
    if not targets:
        die("no valid http(s) URLs to test.")

    # Authorization allowlist guardrail (Phase 2.2).
    if args.require_authorization or args.allow_hosts:
        if not args.allow_hosts:
            die("--require-authorization needs --allow-hosts FILE.")
        allowed = read_allow_hosts(args.allow_hosts)
        offenders = sorted({
            normalize_host(p.hostname or "") for _, p in targets
        } - allowed)
        if offenders:
            die("target host(s) not in the --allow-hosts authorization "
                "list: " + ", ".join(offenders))
    return targets, skipped


def dedupe_targets(targets):
    seen, out = set(), []
    for url, parsed in targets:
        key = (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path,
               parsed.query)
        if key not in seen:
            seen.add(key)
            out.append((url, parsed))
    return out


# --------------------------------------------------------------------------
# Markers and probe-URL construction
# --------------------------------------------------------------------------


def build_markers(marker_urls: list):
    """Validate markers; return list of dicts with host + form values."""
    markers, seen = [], set()
    for raw in marker_urls:
        try:
            parsed = validate_http_url(raw)
        except ValueError as exc:
            die(f"--marker-url: {exc}")
        host = normalize_host(parsed.hostname or "")
        if not host:
            die("--marker-url must include a host name.")
        if raw in seen:
            continue
        seen.add(raw)
        path = parsed.path or "/"
        query = ("?" + parsed.query) if parsed.query else ""
        absolute = urlunsplit((parsed.scheme, parsed.netloc, path,
                               parsed.query, ""))
        values = {
            "absolute": absolute,
            "srel": "//" + parsed.netloc + path + query,
            # Fully percent-encoded absolute form (catches servers that
            # URL-decode parameter values before using them).
            "encoded": quote(absolute, safe=""),
            # Backslash-prefixed host form (some stacks treat /\ as //).
            "backslash": "/\\" + parsed.netloc + path,
        }
        markers.append({"url": raw, "host": host, "values": values})
    return markers


def build_probe_url(parsed, param: str, value: str,
                    case_insensitive: bool = False, polluted: bool = False):
    """Return a probe URL with `param` set to `value`.

    * Unrelated query parameters are preserved (names/order/values are
      re-encoded faithfully).
    * The tested parameter's value is replaced (or appended if absent).
    * polluted=True instead appends a SECOND occurrence of the parameter
      (after the existing value, or after a harmless "/" placeholder) to
      test first/last-value handling (Phase 1.4).
    * The marker value is inserted as-is: it contains only characters legal
      and unambiguous inside a query string, mirroring manual testing.
    """
    pairs = parse_qsl(parsed.query, keep_blank_values=True)

    def matches(key: str) -> bool:
        return key.casefold() == param.casefold() if case_insensitive \
            else key == param

    parts = [quote_plus(k) + "=" + quote_plus(v) for k, v in pairs]
    exists = any(matches(k) for k, _ in pairs)

    if polluted:
        # Keep every existing occurrence and append the marker as an extra
        # occurrence. If the param is absent, add a harmless placeholder
        # value first so the application sees two occurrences.
        if not exists:
            parts.append(quote_plus(param) + "=" + quote_plus("/"))
        parts.append(quote_plus(param) + "=" + value)
    elif not exists:
        parts.append(quote_plus(param) + "=" + value)
    else:
        # Replace the (first) matching occurrence in-place.
        for i, (key, _) in enumerate(pairs):
            if matches(key):
                parts[i] = quote_plus(param) + "=" + value
                break
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, "&".join(parts), ""))


# --------------------------------------------------------------------------
# Networking (strictly sequential, single GET, never following redirects)
# --------------------------------------------------------------------------


def parse_header_specs(header_args, header_file: str) -> dict:
    """Parse --header/--header-file 'K: V' specs. Values are never printed."""
    headers = {}
    lines = []
    for spec in header_args or []:
        lines.append(("--header", spec))
    if header_file:
        try:
            with open(header_file, encoding="utf-8") as fh:
                for i, line in enumerate(fh, start=1):
                    line = line.strip()
                    if line and not line.startswith("#"):
                        lines.append((f"{header_file}:{i}", line))
        except OSError as exc:
            die(f"cannot read --header-file {header_file!r}: {exc}")
    for src, line in lines:
        if ":" not in line:
            die(f"invalid header spec from {src}: expected 'Name: Value'.")
        key, value = line.split(":", 1)
        key, value = key.strip(), value.strip()
        if not key or re.search(r"[\r\n]", key + value):
            die(f"invalid header spec from {src}: bad name/value characters.")
        if key.lower() in {k.lower() for k in headers}:
            die(f"duplicate header {key!r} from {src}.")
        headers[key] = value
    return headers


def redacted_headers(headers: dict):
    """Header list for display/logs/reports: names only, values redacted."""
    return [f"{k}: [REDACTED]" for k in headers]


def probe_once(session, probe_url: str, timeout: float, body_scan: bool,
               headers: dict) -> dict:
    """Send ONE GET; inspect status + headers (and optionally <=64 KB body).

    SAFETY CHECKS (all deliberate):
      * allow_redirects=False  -> the Location target / marker URL is never
        requested.
      * verify=True (explicit) -> TLS certificates always verified; there is
        no code path that disables verification.
      * stream=True            -> the body is NOT downloaded unless
        --body-scan was passed; even then at most BODY_SCAN_LIMIT bytes are
        read, purely for informational indicators.
      * timeout                -> no request can hang indefinitely.
    """
    out = {
        "status": None, "location": None, "error": None, "attempts": 1,
        "body_indicator": False, "body_excerpt": None, "body_offset": None,
    }
    try:
        with session.get(
            probe_url,
            allow_redirects=False,  # never follow redirects
            timeout=timeout,        # never hang
            verify=True,            # never disable TLS verification
            stream=True,            # never download the body by default
            headers=headers or None,
        ) as resp:
            out["status"] = resp.status_code
            out["location"] = resp.headers.get("Location")
            if body_scan:
                # Informational only; hard-capped; never part of findings.
                try:
                    raw = resp.raw.read(BODY_SCAN_LIMIT, decode_content=True)
                except Exception:  # pragma: no cover - defensive
                    raw = b""
                text = (raw or b"").decode("utf-8", errors="replace")
                m = BODY_SCAN_RE.search(text)
                if m:
                    out["body_indicator"] = True
                    out["body_offset"] = m.start()
                    ctx = text[max(0, m.start() - 40): m.end() + 80]
                    out["body_excerpt"] = " ".join(ctx.split())[:160]
    except requests.exceptions.SSLError as exc:
        out["error"] = ("TLS certificate error (verification is always ON "
                        "and cannot be disabled): " + _short(str(exc)))
    except requests.exceptions.Timeout:
        out["error"] = f"timed out after {timeout:g}s"
        out["_retryable"] = True
    except requests.exceptions.ConnectionError as exc:
        out["error"] = "connection failed: " + _short(str(exc))
        out["_retryable"] = True
    except requests.exceptions.RequestException as exc:
        out["error"] = exc.__class__.__name__ + ": " + _short(str(exc))
    return out


def probe_with_retries(session, probe_url, timeout, retries, delay, body_scan,
                       headers) -> dict:
    """probe_once with retries for transient network errors ONLY.

    A response (finding or not) is never retried; only connection/timeout
    failures are, and the polite delay still applies between attempts.
    """
    attempt = 0
    while True:
        res = probe_once(session, probe_url, timeout, body_scan, headers)
        res["attempts"] = attempt + 1
        if res.get("_retryable") and attempt < retries:
            attempt += 1
            time.sleep(delay)
            continue
        res.pop("_retryable", None)
        return res


def fetch_text_same_host(session, url: str, base_netloc: str, timeout: float):
    """Fetch small text resources (robots.txt/sitemap.xml) from the SAME host
    only, without following redirects, capped at FETCH_LIMIT bytes."""
    try:
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https"):
            return None
        if (parsed.netloc or "").lower() != base_netloc.lower():
            return None  # SAFETY: never fetch off-host during import
        with session.get(url, allow_redirects=False, timeout=timeout,
                         verify=True, stream=True) as resp:
            if resp.status_code != 200:
                return None
            data = resp.raw.read(FETCH_LIMIT, decode_content=True) or b""
            return data.decode("utf-8", errors="replace")
    except requests.exceptions.RequestException:
        return None


# --------------------------------------------------------------------------
# Result evaluation
# --------------------------------------------------------------------------


def evaluate_result(res: dict, probe_url: str, markers: list) -> dict:
    """Classify a probe result.

    A POTENTIAL finding requires ALL of:
      1. a 3xx status,
      2. a Location header,
      3. the Location (resolved against the requested URL when relative) has
         a hostname EXACTLY equal (normalized) to one of the marker hosts.
    Body-based indicators are informational only and never findings. A marker
    appearing only in the body can never be a finding because the body is not
    read unless --body-scan was explicitly passed.
    """
    res["finding"] = False
    res["matched_marker"] = None
    res["location_resolved"] = None
    res["location_host"] = None
    res["crlf_indicator"] = False
    notes = []

    if res["error"]:
        res["note"] = "request failed"
        return res

    status, location = res["status"], res["location"]

    # Phase 1.5: encoded CRLF inside a Location value is a header-injection
    # indicator -- a separate category, reported separately.
    if location and CRLF_RE.search(location):
        res["crlf_indicator"] = True
        notes.append("Location contains encoded CR/LF (header-injection "
                     "indicator, separate category)")

    if status is not None and REDIRECT_STATUS_MIN <= status <= REDIRECT_STATUS_MAX:
        if not location:
            notes.append(f"HTTP {status} without a Location header "
                         "(nothing to evaluate)")
        else:
            resolved = urljoin(probe_url, location)
            loc_host = normalize_host(urlparse(resolved).hostname or "")
            res["location_resolved"] = resolved
            res["location_host"] = loc_host or None
            for marker in markers:
                if loc_host and loc_host == marker["host"]:
                    res["finding"] = True
                    res["matched_marker"] = marker["host"]
                    break
            if res["finding"]:
                notes.append(f"Location host matches marker host "
                             f"({res['matched_marker']}) exactly "
                             "\u2014 POTENTIAL open redirect (verify manually)")
            else:
                notes.append(f"HTTP {status} redirects to "
                             f"{loc_host or '(relative/unparseable)'} "
                             "\u2014 not a marker host")
    else:
        notes.append(f"HTTP {status} \u2014 no redirect observed")

    if res.get("body_indicator"):
        notes.append("body-based redirect pattern (INFORMATIONAL, only with "
                     "--body-scan)")
    res["note"] = "; ".join(notes) + "."
    return res


def describe_result(res: dict, palette) -> str:
    if res["error"]:
        return palette.err("ERROR: " + res["error"])
    if res["finding"]:
        return palette.finding(
            f"POTENTIAL OPEN REDIRECT \u2014 {res['status']} \u2192 "
            f"{res['location_resolved']}")
    extra = ""
    if res.get("crlf_indicator"):
        extra += " [CRLF indicator]"
    if res.get("body_indicator"):
        extra += " [body indicator]"
    return res["note"] + extra


# --------------------------------------------------------------------------
# Colours (TTY-aware; auto-disabled when piped or NO_COLOR set)
# --------------------------------------------------------------------------


class Palette:
    def __init__(self, enabled: bool):
        self.on = enabled
        self.finding_c = "\033[1;31m" if enabled else ""
        self.err_c = "\033[33m" if enabled else ""
        self.dim_c = "\033[2m" if enabled else ""
        self.off = "\033[0m" if enabled else ""

    def _wrap(self, color, text):
        return f"{color}{text}{self.off}" if self.on and text else text

    def finding(self, text):
        return self._wrap(self.finding_c, text)

    def err(self, text):
        return self._wrap(self.err_c, text)

    def dim(self, text):
        return self._wrap(self.dim_c, text)


def make_palette(no_color_flag: bool) -> Palette:
    enabled = (
        not no_color_flag
        and not os.environ.get("NO_COLOR")
        and sys.stdout.isatty()
    )
    return Palette(enabled)


# --------------------------------------------------------------------------
# State file (resumable runs, Phase 2.3)
# --------------------------------------------------------------------------


def state_key(rec: dict) -> str:
    return json.dumps([
        rec.get("target"), rec.get("param"), rec.get("form"),
        rec.get("marker_host"), bool(rec.get("polluted")),
    ])


def load_state(path: str) -> dict:
    state = {}
    if not path:
        return state
    if not os.path.exists(path):
        return state
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue  # tolerate a torn last line from Ctrl-C
                state[state_key(rec)] = rec
    except OSError as exc:
        die(f"cannot read --state-file {path!r}: {exc}")
    return state


def append_state(fh, rec: dict) -> None:
    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    fh.flush()


# --------------------------------------------------------------------------
# Sitemap import (Phase 2.6) -- opt-in, single host, capped, confirmed
# --------------------------------------------------------------------------


def collect_sitemap_urls(targets, session, timeout, delay, max_urls, yes,
                         palette) -> list:
    """Import same-host URLs from robots.txt/sitemap.xml of the single host
    present in --url/--file. No crawling: declared sources only."""
    hosts = {(p.scheme.lower(), p.netloc.lower()) for _, p in targets}
    if len(hosts) != 1:
        die("--from-sitemap requires all given targets on ONE host "
            f"(found {len(hosts)} distinct hosts).")
    scheme, netloc = next(iter(hosts))
    base = f"{scheme}://{netloc}"

    urls = []
    robots = fetch_text_same_host(session, base + "/robots.txt", netloc,
                                  timeout)
    time.sleep(delay)
    if robots:
        for line in robots.splitlines():
            if line.lower().startswith("sitemap:"):
                urls.append(line.split(":", 1)[1].strip())
    sitemap_urls = list(dict.fromkeys(urls)) or [base + "/sitemap.xml"]

    imported = []
    for sm_url in sitemap_urls[:5]:  # at most 5 sitemap documents
        text = fetch_text_same_host(session, sm_url, netloc, timeout)
        time.sleep(delay)
        if not text:
            continue
        for m in SITEMAP_LOC_RE.finditer(text):
            u = html_mod.unescape(m.group(1).strip())
            try:
                parsed = validate_http_url(u)
            except ValueError:
                continue
            if (parsed.netloc or "").lower() != netloc.lower():
                continue  # SAFETY: same host only
            no_frag = urlunsplit(
                (parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))
            if no_frag not in imported:
                imported.append(no_frag)
            if len(imported) >= max_urls:
                break
        if len(imported) >= max_urls:
            break

    if not imported:
        die(f"--from-sitemap: no same-host URLs found under {base} "
            "(robots.txt/sitemap.xml).")

    print(palette.dim(f"--from-sitemap: imported {len(imported)} URL(s) from "
                       f"{base}:"))
    for u in imported[:20]:
        print("    " + u)
    if len(imported) > 20:
        print(f"    ... and {len(imported) - 20} more")
    if not yes:
        try:
            answer = input(f"Add these {len(imported)} URL(s) as targets "
                           "and proceed? [y/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            die("--from-sitemap declined at confirmation; nothing was sent.")
    return [(u, urlparse(u)) for u in imported]


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------


def group_findings(target_records):
    """Group probe findings by (target, param); list the forms that hit."""
    grouped = {}
    for target in target_records:
        for probe in target["probes"]:
            if not probe["finding"]:
                continue
            key = (target["url"], probe["param"])
            entry = grouped.setdefault(key, {
                "target": target["url"], "param": probe["param"],
                "forms": [], "example": probe,
            })
            label = probe["form"] + ("+polluted" if probe.get("polluted") else "")
            if probe.get("marker_host"):
                label += f" [marker {probe['marker_host']}]"
            entry["forms"].append(label)
    return list(grouped.values())


def print_findings_detail(target_records, palette) -> int:
    groups = group_findings(target_records)
    print()
    print("============================================================")
    print(" POTENTIAL OPEN REDIRECTS (manual confirmation required)")
    print("============================================================")
    if not groups:
        print(" None observed in this run.")
        return 0
    for i, g in enumerate(groups, start=1):
        ex = g["example"]
        verify = ex.get("verify")
        print(f" {i}. Target   : {g['target']}")
        print(f"    Parameter: {g['param']}")
        print(f"    Forms    : {', '.join(g['forms'])}")
        print(f"    Probe    : {ex['probe_url']}")
        print(f"    Response : HTTP {ex['status']}")
        print(f"    Location : {ex['location']}")
        if ex["location_resolved"] != ex["location"]:
            print(f"    Resolved : {ex['location_resolved']}")
        if verify:
            stable = "stable" if verify["stable"] else "FLAKY"
            print(f"    Re-check : {verify['rounds']} round(s) -> "
                  f"{verify['statuses']} ({stable})")
        print()
    print(palette.dim(
        " 'Potential' means the server's Location header pointed at the\n"
        " marker host. This is NOT a confirmed vulnerability \u2014 verify the\n"
        " behavior manually (auth requirements, real browser flow, impact)\n"
        " before reporting it."))
    return sum(len(g["forms"]) for g in groups)


def print_indicator_sections(target_records, palette) -> tuple:
    crlf, body = [], []
    for target in target_records:
        for probe in target["probes"]:
            if probe["crlf_indicator"]:
                crlf.append((target["url"], probe))
            if probe["body_indicator"]:
                body.append((target["url"], probe))
    if crlf:
        print()
        print("------------------------------------------------------------")
        print(" HEADER-INJECTION INDICATORS (encoded CRLF in Location)")
        print("------------------------------------------------------------")
        for url, probe in crlf:
            print(f" * {url}")
            print(f"   param={probe['param']} form={probe['form']} "
                  f"Location: {probe['location']}")
    if body:
        print()
        print("------------------------------------------------------------")
        print(" BODY-BASED INDICATORS (informational; --body-scan only)")
        print("------------------------------------------------------------")
        for url, probe in body:
            print(f" * {url}  (param={probe['param']}, byte offset "
                  f"{probe['body_offset']})")
            print(f"   excerpt: {probe['body_excerpt']}")
    return len(crlf), len(body)


def print_summary(target_count, params, forms, markers, probes_sent,
                  findings, crlf_count, body_count, errors, baseline_3xx,
                  skipped_invalid, resumed_count, interrupted, palette):
    print()
    print("============================================================")
    print(" SUMMARY")
    print("============================================================")
    print(f" Targets tested          : {target_count}")
    print(f" Parameters tested       : {len(params)}")
    print(f" Marker forms            : {', '.join(forms)}")
    print(f" Markers                 : {len(markers)} "
          f"({', '.join(m['host'] for m in markers)})")
    print(f" Requests sent (GET only): {probes_sent}")
    if resumed_count:
        print(f" Skipped (resumed)       : {resumed_count}")
    print(f" Potential findings      : {findings}")
    print(f" CRLF indicators         : {crlf_count}")
    print(f" Body indicators (info)  : {body_count}")
    print(f" Baseline already 3xx    : {baseline_3xx}")
    print(f" Request errors          : {errors}")
    print(f" Invalid URLs skipped    : {skipped_invalid}")
    if interrupted:
        print(" NOTE: run was interrupted (Ctrl-C); results are partial.")
    print()
    print(palette.dim(
        " Findings are POTENTIAL indicators only. Marker URLs were never\n"
        " requested and redirects were never followed."))


def param_ranking(target_records):
    counts = {}
    for target in target_records:
        for probe in target["probes"]:
            if probe["finding"]:
                counts[probe["param"]] = counts.get(probe["param"], 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


def write_text_report(path: str, text: str) -> None:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError as exc:
        die(f"cannot write report {path!r}: {exc}")


def write_json_report(path, payload):
    write_text_report(path, json.dumps(payload, indent=2, ensure_ascii=False)
                      + "\n")


def write_csv_report(path, target_records):
    try:
        with open(path, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["target", "param", "form", "polluted", "marker_host",
                        "status", "location", "location_resolved",
                        "location_host", "finding", "crlf_indicator",
                        "body_indicator", "error"])
            for target in target_records:
                if target.get("baseline"):
                    b = target["baseline"]
                    w.writerow([target["url"], "__baseline__", "", "", "",
                                b["status"], b.get("location"), "", "",
                                "", "", "", b["error"] or ""])
                for p in target["probes"]:
                    w.writerow([
                        target["url"], p["param"], p["form"],
                        bool(p.get("polluted")), p.get("marker_host") or "",
                        p["status"], p.get("location"),
                        p.get("location_resolved"), p.get("location_host"),
                        bool(p["finding"]), bool(p["crlf_indicator"]),
                        bool(p["body_indicator"]), p.get("error") or "",
                    ])
    except OSError as exc:
        die(f"cannot write CSV report {path!r}: {exc}")


def write_md_report(path, meta, target_records, findings, crlf_count,
                    body_count, errors, probes_sent):
    lines = []
    lines.append("# Open Redirect Detection Report")
    lines.append("")
    lines.append(f"- **Tool:** {TOOL_NAME} {VERSION}")
    lines.append(f"- **Generated:** {meta['generated_at']}")
    lines.append(f"- **Markers:** {meta['markers']}")
    lines.append(f"- **Parameters:** {len(meta['params'])} tested")
    lines.append(f"- **Requests sent:** {probes_sent}")
    lines.append(f"- **Potential findings:** {findings}")
    lines.append(f"- **CRLF indicators:** {crlf_count} | "
                 f"**Body indicators (info):** {body_count} | "
                 f"**Errors:** {errors}")
    lines.append("")
    groups = group_findings(target_records)
    if groups:
        lines.append("## Potential open redirects (verify manually)")
        lines.append("")
        lines.append("| # | Target | Parameter | Forms | Location |")
        lines.append("|---|--------|-----------|-------|----------|")
        for i, g in enumerate(groups, start=1):
            ex = g["example"]
            lines.append(
                f"| {i} | `{g['target']}` | `{g['param']}` | "
                f"{', '.join(g['forms'])} | `{ex['location']}` |")
        lines.append("")
        lines.append("### Reproduction (do NOT add -L/--location: this tool "
                     "never follows redirects)")
        lines.append("")
        for i, g in enumerate(groups, start=1):
            lines.append(f"{i}. `{g['target']}` / `{g['param']}`:")
            lines.append("")
            lines.append("   ```bash")
            lines.append("   curl -sS -i " + shlex.quote(g['example']['probe_url']))
            lines.append("   ```")
            lines.append("")
    else:
        lines.append("## Potential open redirects")
        lines.append("")
        lines.append("None observed in this run.")
        lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("*Findings are POTENTIAL indicators (3xx Location resolving "
                 "to the marker host by exact hostname match). Not a "
                 "confirmed vulnerability; verify manually. Marker URLs were "
                 "never requested; redirects were never followed.*")
    write_text_report(path, "\n".join(lines) + "\n")


# --------------------------------------------------------------------------
# Self-test (offline integrity checks, Phase 5.2)
# --------------------------------------------------------------------------


def run_self_test() -> int:
    checks = []

    def check(name, fn):
        try:
            fn()
            checks.append((name, True, ""))
        except AssertionError as exc:
            checks.append((name, False, str(exc)))
        except Exception as exc:  # pragma: no cover
            checks.append((name, False, f"{exc.__class__.__name__}: {exc}"))

    def t_normalize():
        assert normalize_host("Redirect-Check.INVALID.") == "redirect-check.invalid"
        assert normalize_host("EXAMPLE.com") == "example.com"

    def t_finding_exact():
        r = {"status": 302, "location": "HTTPS://REDIRECT-CHECK.INVALID./p",
             "error": None}
        evaluate_result(r, "http://x/login?next=1",
                        [{"host": "redirect-check.invalid"}])
        assert r["finding"] is True

    def t_finding_lookalike():
        for loc in ("https://redirect-check.invalid.evil.com/",
                    "https://notredirect-check.invalid/",
                    "https://evil.com/redirect-check.invalid"):
            r = {"status": 302, "location": loc, "error": None}
            evaluate_result(r, "http://x/login?next=1",
                            [{"host": "redirect-check.invalid"}])
            assert r["finding"] is False, loc

    def t_relative_same_host():
        r = {"status": 302, "location": "/dashboard", "error": None}
        evaluate_result(r, "http://x/login?next=1",
                        [{"host": "redirect-check.invalid"}])
        assert r["finding"] is False
        assert r["location_resolved"] == "http://x/dashboard"

    def t_200_not_finding():
        r = {"status": 200, "location": None, "error": None}
        evaluate_result(r, "http://x/login?next=1",
                        [{"host": "redirect-check.invalid"}])
        assert r["finding"] is False

    def t_crlf_indicator():
        r = {"status": 302,
             "location": "https://redirect-check.invalid/p%0d%0aX-Evil: 1",
             "error": None}
        evaluate_result(r, "http://x/login?next=1",
                        [{"host": "redirect-check.invalid"}])
        assert r["crlf_indicator"] is True
        assert r["finding"] is True  # host still matches; both reported

    def t_probe_url_preserve():
        u = build_probe_url(
            urlparse("https://a.com/p?id=1&next=/x&tag=a%20b"),
            "next", "https://m.invalid/p")
        assert u == "https://a.com/p?id=1&next=https://m.invalid/p&tag=a+b", u

    def t_probe_url_append():
        u = build_probe_url(urlparse("https://a.com/p?id=1"), "out",
                            "//m.invalid/p")
        assert u == "https://a.com/p?id=1&out=//m.invalid/p", u

    def t_probe_url_case_insensitive():
        u = build_probe_url(urlparse("https://a.com/p?Next=/x"), "next",
                            "https://m.invalid/p", case_insensitive=True)
        assert u == "https://a.com/p?next=https://m.invalid/p", u

    def t_pollution():
        u = build_probe_url(urlparse("https://a.com/p?next=/home"), "next",
                            "https://m.invalid/p", polluted=True)
        assert u == ("https://a.com/p?next=%2Fhome&next=https://m.invalid/p"), u
        u = build_probe_url(urlparse("https://a.com/p?id=1"), "next",
                            "https://m.invalid/p", polluted=True)
        assert u == ("https://a.com/p?id=1&next=%2F&next=https://m.invalid/p"), u

    def t_forms():
        markers = build_markers([DEFAULT_MARKER_URL])
        vals = markers[0]["values"]
        assert vals["absolute"] == DEFAULT_MARKER_URL
        assert vals["srel"] == "//redirect-check.invalid/probe"
        assert vals["encoded"] == quote(DEFAULT_MARKER_URL, safe="")
        assert "://" not in vals["encoded"]
        assert vals["backslash"] == "/\\redirect-check.invalid/probe"
        assert set(vals) == set(FORM_NAMES)

    def t_wordlists():
        for name, words in WORDLISTS.items():
            assert words, name
            assert len(words) == len(set(words)), f"{name} has duplicates"
            for w in words:
                assert re.fullmatch(r"[A-Za-z0-9_\-]+", w), (name, w)
        assert set(CORE_PARAMS) <= set(WORDLISTS["common"])
        assert set(WORDLISTS["common"]) <= set(WORDLISTS["all"])

    def t_redaction():
        hdrs = {"Cookie": "session=SUP3RS3CRET", "X-Test": "value"}
        shown = redacted_headers(hdrs)
        assert "SUP3RS3CRET" not in " ".join(shown)
        assert any("[REDACTED]" in s for s in shown)

    def t_state_roundtrip():
        rec = {"target": "http://a/", "param": "next", "form": "absolute",
               "marker_host": "redirect-check.invalid", "polluted": False,
               "status": 302, "finding": True}
        assert state_key(rec) == json.dumps(
            ["http://a/", "next", "absolute", "redirect-check.invalid",
             False])

    check("normalize_host", t_normalize)
    check("finding: exact match", t_finding_exact)
    check("finding: look-alike hosts rejected", t_finding_lookalike)
    check("finding: relative same-host not a finding", t_relative_same_host)
    check("finding: HTTP 200 not a finding", t_200_not_finding)
    check("CRLF indicator detected", t_crlf_indicator)
    check("build_probe_url preserves params", t_probe_url_preserve)
    check("build_probe_url appends missing param", t_probe_url_append)
    check("build_probe_url case-insensitive", t_probe_url_case_insensitive)
    check("pollution builder", t_pollution)
    check("marker forms", t_forms)
    check("wordlists sane", t_wordlists)
    check("header redaction", t_redaction)
    check("state key", t_state_roundtrip)

    passed = sum(1 for _, ok, _ in checks if ok)
    for name, ok, msg in checks:
        status = "PASS" if ok else "FAIL"
        print(f"  [{status}] {name}" + (f" -- {msg}" if msg and not ok else ""))
    print(f"SELF-TEST: {passed}/{len(checks)} passed")
    return 0 if passed == len(checks) else 1


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


def _short(text: str, limit: int = 180) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.self_test:
        print(f"{TOOL_NAME} {VERSION} -- offline self-test")
        return run_self_test()

    print_banner()

    config = load_config(args.config) if args.config else {}
    eff = resolve_settings(args, config)
    palette = make_palette(args.no_color)

    if args.url is None and args.file is None:
        die("--url or --file is required (or use --self-test / --version).")

    headers = parse_header_specs(args.header, args.header_file)
    if headers:
        print("Custom headers (values redacted): "
              + ", ".join(redacted_headers(headers)))

    # -- targets ------------------------------------------------------------
    targets_list, skipped_invalid = load_targets(args, eff)
    params = resolve_params(args, eff)
    markers = build_markers(eff["marker_url"])

    if args.from_sitemap:
        session_tmp = requests.Session()
        session_tmp.headers.update({"User-Agent": f"{TOOL_NAME}/{VERSION} "
                                                  "(authorized-security-testing)"})
        imported = collect_sitemap_urls(
            targets_list, session_tmp, eff["timeout"], eff["delay"],
            max(1, eff["max_targets"] - len(targets_list)), args.yes, palette)
        targets_list = dedupe_targets(targets_list + imported)
        # Re-apply the allowlist guardrail to imported targets too.
        if args.require_authorization or args.allow_hosts:
            allowed = read_allow_hosts(args.allow_hosts)
            offenders = sorted({normalize_host(p.hostname or "")
                                for _, p in targets_list} - allowed)
            if offenders:
                die("sitemap-imported host(s) not authorized: "
                    + ", ".join(offenders))

    # -- caps (Phase 2.5) ----------------------------------------------------
    n_targets = len(targets_list)
    polluted_factor = 2 if eff["pollute"] else 1
    n_main = n_targets * len(params) * len(eff["forms"]) * len(markers) \
        * polluted_factor
    n_baseline = n_targets if eff["baseline"] else 0
    total_probes = n_main + n_baseline
    if n_targets > eff["max_targets"] and not args.force:
        die(f"{n_targets} targets exceed --max-targets "
            f"{eff['max_targets']} (use --force to override).")
    if total_probes > eff["max_probes"] and not args.force:
        die(f"{total_probes} planned requests exceed --max-probes "
            f"{eff['max_probes']} (use --force to override).")

    print(f" Targets        : {n_targets}")
    print(f" Parameters     : {len(params)}")
    print(f" Markers        : {len(markers)} "
          f"({', '.join(m['host'] for m in markers)}; never requested)")
    print(f" Forms          : {', '.join(eff['forms'])}"
          + (" (+polluted)" if eff["pollute"] else ""))
    print(f" Plan           : {total_probes} sequential GET request(s) "
          f"(baseline {n_baseline}, probes {n_main}), timeout "
          f"{eff['timeout']:g}s, delay {eff['delay']:g}s, retries "
          f"{eff['retries']}")
    print(" Safety         : redirects NOT followed, TLS verification ON, "
          "response bodies NOT downloaded"
          + (" (EXCEPT capped --body-scan, informational)"
             if eff["body_scan"] else ""))

    # -- dry run (Phase 2.7) --------------------------------------------------
    if args.dry_run:
        print()
        print("# dry-run: planned requests (nothing was sent):")
        for url, parsed in targets_list:
            if eff["baseline"]:
                print(f"# baseline {url}")
            for pname in params:
                for form in eff["forms"]:
                    for marker in markers:
                        for polluted in ([False, True] if eff["pollute"]
                                         else [False]):
                            probe_url = build_probe_url(
                                parsed, pname, marker["values"][form],
                                case_insensitive=eff["params_case_insensitive"],
                                polluted=polluted)
                            tag = f"{pname}/{form}"
                            if polluted:
                                tag += "+polluted"
                            print(f"# {tag} marker={marker['host']} {probe_url}")
        print(f"# total: {total_probes} request(s); pacing: delay "
              f"{eff['delay']:g}s between requests")
        return 0

    # -- session / state / log setup ------------------------------------------
    session = requests.Session()
    session.headers.update({
        "User-Agent": f"{TOOL_NAME}/{VERSION} (authorized-security-testing)"
    })

    state_fh = None
    state = {}
    if args.state_file:
        state = load_state(args.state_file) if args.resume else {}
        try:
            # Held open for the whole run so every completed probe is
            # checkpointed immediately (crash/resume safety).
            state_fh = open(args.state_file, "a", encoding="utf-8")  # noqa: SIM115
        except OSError as exc:
            die(f"cannot open --state-file {args.state_file!r}: {exc}")

    log_fh = None
    if args.log_file:
        try:
            # Held open for the whole run (audit log is appended live).
            log_fh = open(args.log_file, "a", encoding="utf-8")  # noqa: SIM115
        except OSError as exc:
            die(f"cannot open --log-file {args.log_file!r}: {exc}")

    def log(line: str) -> None:
        if log_fh:
            ts = datetime.now(timezone.utc).isoformat()
            log_fh.write(ts + "\t" + line + "\n")
            log_fh.flush()

    log(f"RUN tool={TOOL_NAME}/{VERSION} targets={n_targets} params="
        f"{len(params)} markers={len(markers)} forms={','.join(eff['forms'])} "
        f"pollute={eff['pollute']} body_scan={eff['body_scan']} "
        f"headers={len(headers)} (values never logged)")

    # -- auth check (Phase 4.3) ------------------------------------------------
    if args.auth_check:
        try:
            check_parsed = validate_http_url(args.auth_check)
        except ValueError as exc:
            die(f"--auth-check: {exc}")
        t0 = time.monotonic()
        res = probe_with_retries(session, args.auth_check, eff["timeout"],
                                 eff["retries"], eff["delay"], False, headers)
        log(f"GET\t{args.auth_check}\t"
            f"{res['status'] or 'ERR'}\t{int((time.monotonic() - t0) * 1000)}ms"
            "\t#auth-check")
        if res["status"] in (401, 403):
            print(palette.err(
                f"WARNING: --auth-check {args.auth_check} returned "
                f"{res['status']} \u2014 the supplied session may be expired. "
                "Continuing anyway (Ctrl-C to stop)."))
        elif res["error"]:
            print(palette.err(f"WARNING: --auth-check failed: {res['error']}"))
        else:
            print(f"Auth check OK: HTTP {res['status']} for {check_parsed.netloc}")

    # -- main probe loop ---------------------------------------------------------
    target_records = []
    current = None
    probes_sent = 0
    errors = 0
    resumed_count = 0
    interrupted = False
    started = time.monotonic()

    def do_probe(url, parsed, pname, form, marker, polluted):
        """Probe one (target, param, form, marker[, polluted]) combination."""
        nonlocal probes_sent, errors
        probe_url = build_probe_url(
            parsed, pname, marker["values"][form],
            case_insensitive=eff["params_case_insensitive"], polluted=polluted)
        key = json.dumps([url, pname, form, marker["host"], bool(polluted)])
        if args.resume and key in state:
            rec = state[key]
            rec["resumed"] = True
            rec.setdefault("polluted", bool(polluted))
            rec.setdefault("marker_host", marker["host"])
            rec.setdefault("target", url)
            rec.setdefault("param", pname)
            rec.setdefault("form", form)
            rec.setdefault("probe_url", probe_url)
            evaluate_result(rec, probe_url, markers)
            nonlocal_probe[0] += 1
            return rec
        if probes_sent:
            time.sleep(eff["delay"])
        probes_sent += 1
        t0 = time.monotonic()
        res = probe_with_retries(session, probe_url, eff["timeout"],
                                 eff["retries"], eff["delay"],
                                 eff["body_scan"], headers)
        dur_ms = int((time.monotonic() - t0) * 1000)
        log(f"GET\t{probe_url}\t{res['status'] or 'ERR'}\t{dur_ms}ms")
        if res["error"]:
            errors += 1
        res.update({"target": url, "param": pname, "form": form,
                    "marker_host": marker["host"], "polluted": bool(polluted),
                    "probe_url": probe_url})
        evaluate_result(res, probe_url, markers)
        if state_fh:
            append_state(state_fh, res)
        return res

    nonlocal_probe = [0]  # small hack so do_probe can bump resumed count

    try:
        for display_url, parsed in targets_list:
            print(f"--- Target: {display_url}")
            current = {"url": display_url, "probes": [], "partial": False,
                       "baseline": None}
            target_records.append(current)

            # Baseline request (Phase 1.3): one GET of the bare URL so the
            # run can distinguish "does not redirect" from "always redirects".
            if eff["baseline"]:
                # Key must match state_key(): marker_host is None for baselines.
                b_key = json.dumps([display_url, "__baseline__", "", None,
                                    False])
                if args.resume and b_key in state:
                    current["baseline"] = dict(state[b_key])
                    current["baseline"]["resumed"] = True
                    nonlocal_probe[0] += 1
                else:
                    if probes_sent:
                        time.sleep(eff["delay"])
                    probes_sent += 1
                    t0 = time.monotonic()
                    b_res = probe_with_retries(session, display_url,
                                               eff["timeout"], eff["retries"],
                                               eff["delay"], False, headers)
                    dur_ms = int((time.monotonic() - t0) * 1000)
                    log(f"GET\t{display_url}\t{b_res['status'] or 'ERR'}\t"
                        f"{dur_ms}ms\t#baseline")
                    if b_res["error"]:
                        errors += 1
                    b_res.update({"target": display_url, "param": "__baseline__",
                                  "form": "", "marker_host": None,
                                  "polluted": False, "probe_url": display_url,
                                  "finding": False, "crlf_indicator": False,
                                  "body_indicator": False})
                    current["baseline"] = b_res
                    if state_fh:
                        append_state(state_fh, b_res)
                    if (b_res["status"] is not None and REDIRECT_STATUS_MIN
                            <= b_res["status"] <= REDIRECT_STATUS_MAX):
                        print(palette.dim(
                            f"  baseline: HTTP {b_res['status']} before any "
                            "parameter (page already redirects; parameter "
                            "influence may be inconclusive)"))

            for pname in params:
                for form in eff["forms"]:
                    for marker in markers:
                        for polluted in ([False, True] if eff["pollute"]
                                         else [False]):
                            res = do_probe(display_url, parsed, pname, form,
                                           marker, polluted)
                            current["probes"].append(res)
                            flag = ("!!!" if res["finding"] else
                                    ("ERR" if res["error"] else "   "))
                            tag = f"{pname} ({form}"
                            tag += ",polluted)" if res.get("polluted") else ")"
                            if res.get("resumed"):
                                tag += ",resumed"
                            elapsed = time.monotonic() - started
                            done = probes_sent
                            eta = ""
                            if total_probes > 20 and done:
                                remaining = total_probes - done
                                eta = (f" ~{int(remaining * elapsed / done)}s"
                                       " left")
                            print(f"  [{probes_sent}/{total_probes}]{eta} "
                                  f"{palette.finding(flag) if res['finding'] else (palette.err(flag) if res['error'] else flag)} "
                                  f"{tag}: {describe_result(res, palette)}")
    except KeyboardInterrupt:
        interrupted = True
        if current is not None:
            current["partial"] = True
        print("\nInterrupted by user \u2014 summarizing partial results.",
              file=sys.stderr)
    finally:
        if state_fh:
            state_fh.close()
        if log_fh:
            log_fh.close()

    resumed_count = nonlocal_probe[0]

    # -- verification rounds (Phase 3.4) -----------------------------------------
    if eff["verify_round"] > 0:
        finding_probes = [
            (t, p) for t in target_records for p in t["probes"]
            if p["finding"] and not p.get("resumed")
        ]
        for _target, probe in finding_probes:
            statuses = []
            for _ in range(eff["verify_round"]):
                time.sleep(eff["delay"])
                res = probe_once(session, probe["probe_url"], eff["timeout"],
                                 False, headers)
                statuses.append(res["status"] if not res["error"] else "ERR")
                probes_sent += 1  # verification requests count toward the total
                log(f"VERIFY\t{probe['probe_url']}\t"
                    f"{res['status'] or 'ERR'}")
            stable = len(set(statuses)) == 1 and statuses[0] == probe["status"]
            probe["verify"] = {"rounds": eff["verify_round"],
                               "statuses": statuses, "stable": stable}

    # -- reporting ---------------------------------------------------------------
    findings = print_findings_detail(target_records, palette)
    crlf_count, body_count = print_indicator_sections(target_records, palette)
    baseline_3xx = sum(
        1 for t in target_records
        if t.get("baseline") and t["baseline"].get("status") is not None
        and REDIRECT_STATUS_MIN <= t["baseline"]["status"] <= REDIRECT_STATUS_MAX
    )
    ranking = param_ranking(target_records)
    if ranking:
        print()
        print(" Parameter hit ranking: "
              + ", ".join(f"{p}={c}" for p, c in ranking[:8]))
    print_summary(len(target_records), params, eff["forms"], markers,
                  probes_sent, findings, crlf_count, body_count, errors,
                  baseline_3xx, skipped_invalid, resumed_count, interrupted,
                  palette)

    meta = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "markers": ", ".join(m["host"] for m in markers),
        "params": params,
    }
    if args.json_report:
        write_json_report(args.json_report, {
            "tool": TOOL_NAME,
            "version": VERSION,
            "generated_at": meta["generated_at"],
            "config": {
                "marker_urls": [m["url"] for m in markers],
                "marker_hosts": [m["host"] for m in markers],
                "marker_forms": eff["forms"],
                "params_tested": params,
                "wordlist": eff["wordlist"],
                "timeout_seconds": eff["timeout"],
                "delay_seconds": eff["delay"],
                "profile": args.profile,
                "pollute": eff["pollute"],
                "body_scan": eff["body_scan"],
                "baseline": eff["baseline"],
                "retries": eff["retries"],
                "verify_round": eff["verify_round"],
                "custom_headers": redacted_headers(headers),  # names only
            },
            "targets": target_records,
            "summary": {
                "targets": len(target_records),
                "probes_sent": probes_sent,
                "resumed": resumed_count,
                "potential_findings": findings,
                "crlf_indicators": crlf_count,
                "body_indicators": body_count,
                "baseline_redirects": baseline_3xx,
                "request_errors": errors,
                "invalid_urls_skipped": skipped_invalid,
                "interrupted": interrupted,
                "param_ranking": dict(ranking),
            },
            "disclaimer": (
                "Findings are POTENTIAL open redirects indicated by a 3xx "
                "Location header resolving to a marker host (exact normalized "
                "hostname match). Not a confirmed vulnerability; verify "
                "manually. Marker URLs were never requested and redirects "
                "were never followed."),
        })
        print(f"\nJSON report written to: {args.json_report}")
    if args.csv_report:
        write_csv_report(args.csv_report, target_records)
        print(f"CSV report written to: {args.csv_report}")
    if args.md_report:
        write_md_report(args.md_report, meta, target_records, findings,
                        crlf_count, body_count, errors, probes_sent)
        print(f"Markdown report written to: {args.md_report}")

    if interrupted:
        return 130
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())