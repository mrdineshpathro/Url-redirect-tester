#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
open_redirect_detector.py
=========================

A small, deliberately LOW-IMPACT command-line tool that checks web pages you
own (or have explicit written permission to test) for *potential* open
redirects caused by common redirect query parameters.

SAFETY MODEL -- what this tool does on purpose
----------------------------------------------
* It only requests the EXACT URLs you pass via --url or --file.
  There is NO crawling, NO path discovery, NO subdomain scanning, NO
  brute-forcing, and NO form submission.
* Redirects are NEVER followed: every request uses allow_redirects=False and
  the redirect destination (the Location header value) is only parsed, never
  requested.
* The marker URL is never requested either. It is only injected into query
  parameters so you can observe whether a Location header reflects it.
  The default marker host uses the reserved ".invalid" TLD (RFC 2606), which
  can never resolve to a real server.
* Requests are strictly sequential (one at a time), each with a timeout and a
  configurable delay (--delay, default 1.0 s) between requests to keep load
  on the target modest.
* TLS certificate verification is ALWAYS enabled (verify=True). There is no
  option to disable it and no "verify=False" anywhere in this script.
* Response bodies are never downloaded, printed, or stored: responses are
  opened with stream=True and only the status line and headers are read.
  A marker that appears only in the response BODY is explicitly NOT a
  finding.
* No credentials are collected, sent, or stored. URLs with embedded
  user:pass@ credentials are rejected on purpose.
* A marker in the body is ignored; only a 3xx Location header that resolves
  to the marker HOST (exact, normalized hostname comparison) is reported.

"FINDINGS" ARE POTENTIAL, NOT CONFIRMED
---------------------------------------
A 3xx Location header pointing at the marker host shows that the parameter
influences the redirect target. That is a strong indicator -- but you must
still confirm the behavior manually (real browser session, authentication
requirements, actual exploitability, etc.) before reporting anything as a
vulnerability. This tool never claims a vulnerability is confirmed.

INSTALLATION (Kali Linux)
-------------------------
Requires Python 3.8+ and the "requests" library. Kali ships Python 3 and
usually python3-requests already; if the import fails, install it with:

    sudo apt update
    sudo apt install -y python3-requests

or, if you prefer pip (newer Kali/PEP 668 systems may need the override flag):

    python3 -m pip install --user requests
    # or: python3 -m pip install --user --break-system-packages requests

USAGE / EXAMPLES
----------------
Replace the placeholder target below with a URL you own or are explicitly
authorized to test (example.com is a reserved documentation domain).

    # Single URL, built-in parameter list, default marker URL:
    python3 open_redirect_detector.py --url https://example.com/login

    # Smaller custom list of redirect parameter names:
    python3 open_redirect_detector.py --url https://example.com/login \
        --params next,url

    # Batch list (one URL per line, blank lines and '#' comments ignored),
    # with a slower, more polite request rate:
    python3 open_redirect_detector.py --file targets.txt --delay 2 --timeout 15

    # Custom marker URL and an optional JSON report:
    python3 open_redirect_detector.py --url https://example.com/search \
        --marker-url https://my-authorized-test.example/proof \
        --json-report report.json

EXIT CODES
----------
    0    run completed, no potential findings
    1    at least one potential open redirect was observed
    2    usage / configuration / I/O error (bad URL, unreadable file, ...)
    130  interrupted by the user (Ctrl-C); partial results are still summarized
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from urllib.parse import (
    parse_qsl,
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
    raise SystemExit(2)

TOOL_NAME = "open_redirect_detector.py"
VERSION = "1.0.0"

# --------------------------------------------------------------------------
# Configuration defaults
# --------------------------------------------------------------------------

# Default marker URL. ".invalid" is a reserved top-level domain (RFC 2606):
# it can never resolve, so even an accidental follow could not reach a real
# host. (This tool never follows redirects anyway.)
DEFAULT_MARKER_URL = "https://redirect-check.invalid/probe"

# A finite, common list of redirect query-parameter names to test.
DEFAULT_PARAMS = [
    "next",
    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "return",
    "return_url",
    "continue",
    "dest",
    "destination",
    "target",
    "go",
    "out",
]

# Only these status codes count as "a redirect happened" for reporting.
REDIRECT_STATUS_MIN = 300
REDIRECT_STATUS_MAX = 399

# Banner printed at the beginning of every run.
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
    """Print a clean error to stderr and exit.

    Uses exit code 2 for usage / configuration / I/O errors so that code 1
    stays reserved for "potential findings observed" (see module docstring).
    """
    sys.stderr.write("Error: " + message + "\n")
    raise SystemExit(code)


# --------------------------------------------------------------------------
# Argument parsing and input validation
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Low-impact checker for POTENTIAL open redirects. Only test URLs "
            "you own or have explicit permission to test. Redirects are never "
            "followed and the marker URL is never requested."
        ),
        epilog=(
            "examples (replace the placeholder with an authorized target):\n"
            "  python3 open_redirect_detector.py --url https://example.com/login\n"
            "  python3 open_redirect_detector.py --url https://example.com/login --params next,url\n"
            "  python3 open_redirect_detector.py --file targets.txt --delay 2 --json-report report.json\n"
            "\nexit codes: 0 = no potential findings, 1 = potential finding(s), "
            "2 = usage/IO error, 130 = interrupted"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--url",
        metavar="URL",
        help="a single http(s) URL to test (must be yours / authorized)",
    )
    source.add_argument(
        "--file",
        metavar="PATH",
        help="file with one http(s) URL per line; blank lines and lines "
        "starting with '#' are ignored",
    )
    parser.add_argument(
        "--params",
        action="append",
        default=None,
        metavar="NAMES",
        help="comma-separated redirect parameter names to test (repeatable). "
        "Example: --params next,url. Default: the built-in common list "
        "(" + ", ".join(DEFAULT_PARAMS) + ")",
    )
    parser.add_argument(
        "--marker-url",
        default=DEFAULT_MARKER_URL,
        metavar="URL",
        help="absolute http(s) URL used as the harmless redirect marker "
        "(default: %(default)s). The tool NEVER requests this URL; it only "
        "checks whether a Location header points at its host.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        metavar="SECONDS",
        help="per-request network timeout in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=1.0,
        metavar="SECONDS",
        help="polite delay between sequential requests in seconds "
        "(default: %(default)s)",
    )
    parser.add_argument(
        "--json-report",
        default=None,
        metavar="PATH",
        help="optional: write a machine-readable JSON report to PATH",
    )
    return parser


def validate_http_url(raw: str):
    """Validate that *raw* is a safe-to-request http(s) URL.

    Returns the parsed URL. Raises ValueError with a helpful message otherwise
    (the caller adds context such as "--url" or the file line number).

    SAFETY CHECKS:
      * only http/https schemes are accepted (no file://, ftp://, gopher://,
        javascript:, data:, etc.);
      * a real host name must be present;
      * embedded credentials (user:pass@host) are rejected so nothing is
        accidentally sent or logged.
    """
    if not raw or not raw.strip():
        raise ValueError("empty URL")
    raw = raw.strip()
    try:
        parsed = urlparse(raw)
    except ValueError as exc:
        raise ValueError(f"{raw!r} is not a parsable URL ({exc})")
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(
            f"{raw!r} must be an http:// or https:// URL "
            f"(got scheme {parsed.scheme!r})"
        )
    if not parsed.hostname:
        raise ValueError(f"{raw!r} has no valid host name")
    if parsed.username or parsed.password:
        raise ValueError(
            f"{raw!r} embeds credentials (user:pass@host). "
            "Remove them \u2014 this tool never sends or stores credentials."
        )
    return parsed


def load_targets(args) -> list:
    """Build the validated, de-duplicated list of targets to probe.

    Returns (targets, skipped_invalid): targets is a list of
    (display_url, parsed) tuples. display_url has any fragment removed,
    because fragments are never sent to the server.

    A bad --url aborts immediately with a clear message. Invalid lines inside
    --file are reported and skipped so one typo does not kill a whole batch.
    """
    raw_items = []  # (raw_string, label_for_error_messages)
    if args.url is not None:
        raw_items.append((args.url, "--url"))
    if args.file is not None:
        try:
            with open(args.file, "r", encoding="utf-8", errors="replace") as fh:
                for lineno, line in enumerate(fh, start=1):
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue  # skip blanks and comments
                    raw_items.append((line, f"{args.file}:{lineno}"))
        except OSError as exc:
            die(f"cannot read --file {args.file!r}: {exc}")

    targets = []
    seen = set()
    skipped = 0
    for raw, label in raw_items:
        try:
            parsed = validate_http_url(raw)
        except ValueError as exc:
            if label == "--url":
                # Single explicit URL: fail fast with a helpful message.
                die(f"--url: {exc}")
            # Batch file: warn and skip this line only.
            print(f"Warning: skipping {label}: {exc}", file=sys.stderr)
            skipped += 1
            continue
        # Drop the fragment: it is client-side only and never reaches the
        # server, so probing it would be meaningless.
        no_fragment = urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, parsed.query, "")
        )
        key = (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path,
               parsed.query)
        if key in seen:
            continue  # de-duplicate, keep first occurrence
        seen.add(key)
        targets.append((no_fragment, parsed))
    if not targets:
        die("no valid http(s) URLs to test.")
    return targets, skipped


def resolve_params(param_args) -> list:
    """Turn --params values (repeatable, comma-separated) into a name list.

    SAFETY CHECK: parameter names are validated to contain only characters
    that are safe inside a query string, so a crafted --params value cannot
    inject extra URL structure.
    """
    if not param_args:
        return list(DEFAULT_PARAMS)
    names = []
    for chunk in param_args:
        for part in chunk.split(","):
            part = part.strip()
            if part and part not in names:
                names.append(part)
    if not names:
        die("--params was supplied but no parameter names could be parsed "
            "from it.")
    for name in names:
        if any(ch in name for ch in "=&?#/%\\ \t"):
            die(f"{name!r} is not a valid parameter name. Use plain names "
                "such as 'next' or 'redirect_url'.")
    return names


def normalize_host(host: str) -> str:
    """Normalize a hostname for EXACT comparison.

    Lower-cases and strips a trailing root dot, so 'Redirect-Check.INVALID.'
    and 'redirect-check.invalid' compare equal. Ports are already excluded by
    urlparse().hostname. This avoids false matches from case or FQDN dots,
    while still refusing substring 'contains' style false positives.
    """
    return (host or "").strip().lower().rstrip(".")


def build_marker_forms(marker_url: str):
    """Validate the marker URL and build a SMALL set of marker forms.

    Only two forms are generated on purpose (keep it minimal):
      1. absolute        e.g. https://redirect-check.invalid/probe
      2. scheme-relative e.g. //redirect-check.invalid/probe
    The marker URL is NEVER requested by this tool.

    Returns (forms, normalized_marker_host) where forms is a list of
    (form_name, form_value) tuples.
    """
    try:
        parsed = validate_http_url(marker_url)
    except ValueError as exc:
        die(f"--marker-url: {exc}")
    marker_host = normalize_host(parsed.hostname or "")
    if not marker_host:
        die("--marker-url must include a host name.")
    path = parsed.path or "/"
    query = ("?" + parsed.query) if parsed.query else ""
    forms = [
        ("absolute", urlunsplit((parsed.scheme, parsed.netloc, path,
                                 parsed.query, ""))),
        ("scheme-relative", "//" + parsed.netloc + path + query),
    ]
    return forms, marker_host


def build_probe_url(parsed, param: str, value: str) -> str:
    """Return a probe URL: <parsed> with `param` set to `value`.

    Unrelated query parameters are PRESERVED (names, order, and values are
    re-encoded faithfully). If the target URL already contains `param`, its
    value is replaced; otherwise `param=value` is appended.

    The marker `value` is inserted as-is (it contains only characters that
    are legal and unambiguous inside a query string), which mirrors how a
    human tester would type it and avoids double-encoding artifacts.
    """
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    parts = []
    replaced = False
    for key, val in pairs:
        if key == param:
            parts.append(param + "=" + value)
            replaced = True
        else:
            # Re-encode unrelated params so the query stays well-formed.
            parts.append(quote_plus(key) + "=" + quote_plus(val))
    if not replaced:
        parts.append(param + "=" + value)
    new_query = "&".join(parts)
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, new_query, "")
    )


# --------------------------------------------------------------------------
# Network probing (strictly sequential, single GET, no redirect following)
# --------------------------------------------------------------------------


def probe_once(session: requests.Session, probe_url: str,
               timeout: float) -> dict:
    """Send ONE GET request and inspect only the status line + headers.

    SAFETY CHECKS (all deliberate):
      * allow_redirects=False  \u2192 we never request the Location target,
        so the marker URL (and any other redirect destination) is never hit.
      * verify=True (the default, passed explicitly) \u2192 TLS certificates are
        always verified. There is no code path that disables verification.
      * stream=True            \u2192 the response body is NOT downloaded; we
        read only headers and close the response, minimizing impact and
        guaranteeing we never dump or scan page content.
      * timeout                \u2192 no request can hang indefinitely.
    """
    out = {"status": None, "location": None, "error": None}
    try:
        with session.get(
            probe_url,
            allow_redirects=False,  # never follow redirects
            timeout=timeout,        # never hang
            verify=True,            # never disable TLS verification
            stream=True,            # never download the body
        ) as resp:
            out["status"] = resp.status_code
            out["location"] = resp.headers.get("Location")
    except requests.exceptions.SSLError as exc:
        out["error"] = (
            "TLS certificate error (verification is always ON and cannot be "
            "disabled; fix the target's certificate or trust store instead): "
            + _short(str(exc))
        )
    except requests.exceptions.Timeout:
        out["error"] = f"timed out after {timeout:g}s"
    except requests.exceptions.ConnectionError as exc:
        out["error"] = "connection failed: " + _short(str(exc))
    except requests.exceptions.RequestException as exc:
        out["error"] = exc.__class__.__name__ + ": " + _short(str(exc))
    return out


def _short(text: str, limit: int = 180) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def evaluate_result(res: dict, probe_url: str, marker_host: str) -> dict:
    """Decide whether a probe result is a *potential* open redirect.

    A finding requires ALL of:
      1. the response is a 3xx redirect,
      2. a Location header is present,
      3. the Location (resolved against the requested URL when relative) has
         a hostname that EXACTLY matches the normalized marker hostname.

    A marker that merely appears in the response body can never be a finding,
    because the body is never read (stream=True) and only headers are parsed.
    """
    res["finding"] = False
    res["location_resolved"] = None
    res["location_host"] = None
    res["note"] = ""

    if res["error"]:
        res["note"] = "request failed"
        return res

    status = res["status"]
    location = res["location"]

    if status is not None and REDIRECT_STATUS_MIN <= status <= REDIRECT_STATUS_MAX:
        if not location:
            res["note"] = (
                f"HTTP {status} without a Location header \u2014 nothing to "
                "evaluate (not a finding)."
            )
            return res
        # Resolve relative Location values (e.g. "/dashboard" or
        # "//host/path") against the URL we actually requested.
        resolved = urljoin(probe_url, location)
        loc_host = normalize_host(urlparse(resolved).hostname or "")
        res["location_resolved"] = resolved
        res["location_host"] = loc_host or None
        if loc_host and loc_host == marker_host:
            # EXACT, normalized hostname match against the marker host only.
            res["finding"] = True
            res["note"] = (
                "Location host matches the marker host exactly \u2014 "
                "POTENTIAL open redirect (verify manually)."
            )
        else:
            res["note"] = (
                f"HTTP {status} redirects to "
                f"{loc_host or '(relative/unparseable)'} \u2014 not the "
                "marker host (not a finding)."
            )
        return res

    res["note"] = f"HTTP {status} \u2014 no redirect observed."
    return res


def describe_result(res: dict) -> str:
    """One-line, human-readable outcome for terminal output."""
    if res["error"]:
        return "ERROR: " + res["error"]
    if res["finding"]:
        return (
            f"POTENTIAL OPEN REDIRECT \u2014 {res['status']} \u2192 "
            f"{res['location_resolved']}"
        )
    return res["note"]


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------


def print_findings_detail(targets: list) -> int:
    """Print the detailed block of potential findings. Returns the count."""
    findings = [
        (t["url"], p)
        for t in targets
        for p in t["probes"]
        if p["finding"]
    ]
    print()
    print("============================================================")
    print(" POTENTIAL OPEN REDIRECTS (manual confirmation required)")
    print("============================================================")
    if not findings:
        print(" None observed in this run.")
        return 0
    for i, (url, p) in enumerate(findings, start=1):
        print(f" {i}. Target   : {url}")
        print(f"    Parameter: {p['param']}")
        print(f"    Form     : {p['form']}")
        print(f"    Probe    : {p['probe_url']}")
        print(f"    Response : HTTP {p['status']}")
        print(f"    Location : {p['location']}")
        if p["location_resolved"] != p["location"]:
            print(f"    Resolved : {p['location_resolved']}")
        print()
    print(
        " 'Potential' means the server's Location header pointed at the\n"
        " marker host. This is NOT a confirmed vulnerability \u2014 verify the\n"
        " behavior manually (auth requirements, real browser flow, impact)\n"
        " before reporting it."
    )
    return len(findings)


def print_summary(target_count: int, params: list, forms: list,
                  probes_sent: int, findings: int, errors: int,
                  skipped_invalid: int, interrupted: bool) -> None:
    print()
    print("============================================================")
    print(" SUMMARY")
    print("============================================================")
    print(f" Targets tested          : {target_count}")
    print(f" Parameters tested       : {len(params)} "
          f"({', '.join(params)})")
    print(f" Marker forms per param  : {len(forms)} "
          f"({', '.join(name for name, _ in forms)})")
    print(f" Requests sent (GET only): {probes_sent}")
    print(f" Potential findings      : {findings}")
    print(f" Request errors          : {errors}")
    print(f" Invalid URLs skipped    : {skipped_invalid}")
    if interrupted:
        print(" NOTE: run was interrupted (Ctrl-C); results are partial.")
    print()
    print(" Remember: findings are POTENTIAL indicators only. The marker URL")
    print(" was never requested and redirects were never followed.")


def write_json_report(path: str, payload: dict) -> None:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
    except OSError as exc:
        die(f"cannot write --json-report {path!r}: {exc}")


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    print_banner()

    # -- input validation ---------------------------------------------------
    if args.timeout <= 0:
        die("--timeout must be a positive number of seconds.")
    if args.delay < 0:
        die("--delay must be zero or a positive number.")

    targets_list, skipped_invalid = load_targets(args)
    params = resolve_params(args.params)
    forms, marker_host = build_marker_forms(args.marker_url)

    total_probes = len(targets_list) * len(params) * len(forms)
    print(f" Targets        : {len(targets_list)}")
    print(f" Parameters     : {len(params)} -> {', '.join(params)}")
    print(f" Marker host    : {marker_host} (marker URL is NEVER requested)")
    print(f" Marker forms   : {', '.join(f'{name}={value}' for name, value in forms)}")
    print(f" Plan           : {total_probes} sequential GET request(s), "
          f"timeout {args.timeout:g}s, delay {args.delay:g}s between requests")
    print(" Safety         : redirects NOT followed, TLS verification ON, "
          "response bodies NOT downloaded")
    print()

    # -- sequential probing --------------------------------------------------
    session = requests.Session()
    # Identifiable, honest User-Agent (no spoofing of browsers).
    session.headers.update({
        "User-Agent": f"{TOOL_NAME}/{VERSION} (authorized-security-testing)"
    })

    target_records = []   # list of {"url":..., "probes":[...], "partial": bool}
    current = None
    probes_sent = 0
    errors = 0
    interrupted = False

    try:
        for display_url, parsed in targets_list:
            print(f"--- Target: {display_url}")
            # Register the record up front so that, if the run is interrupted,
            # partial results for the in-progress target are still reported.
            current = {"url": display_url, "probes": [], "partial": False}
            target_records.append(current)
            for pname in params:
                for form_name, form_value in forms:
                    # Polite pacing: wait between consecutive requests only.
                    if probes_sent:
                        time.sleep(args.delay)
                    probe_url = build_probe_url(parsed, pname, form_value)
                    probes_sent += 1
                    res = probe_once(session, probe_url, args.timeout)
                    res.update({"param": pname, "form": form_name,
                                "probe_url": probe_url})
                    evaluate_result(res, probe_url, marker_host)
                    if res["error"]:
                        errors += 1
                    flag = "!!!" if res["finding"] else (
                        "ERR" if res["error"] else "   ")
                    print(f"  [{probes_sent}/{total_probes}] {flag} "
                          f"{pname} ({form_name}): {describe_result(res)}")
                    current["probes"].append(res)
    except KeyboardInterrupt:
        # Partial results are still reported; nothing is hidden.
        interrupted = True
        if current is not None:
            current["partial"] = True
        print("\nInterrupted by user \u2014 summarizing partial results.",
              file=sys.stderr)

    # -- reporting -----------------------------------------------------------
    findings = print_findings_detail(target_records)
    print_summary(
        target_count=len(target_records),
        params=params,
        forms=forms,
        probes_sent=probes_sent,
        findings=findings,
        errors=errors,
        skipped_invalid=skipped_invalid,
        interrupted=interrupted,
    )

    if args.json_report:
        payload = {
            "tool": TOOL_NAME,
            "version": VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "config": {
                "marker_url": args.marker_url,
                "marker_host": marker_host,
                "marker_forms": [
                    {"name": name, "value": value} for name, value in forms
                ],
                "params_tested": params,
                "timeout_seconds": args.timeout,
                "delay_seconds": args.delay,
            },
            "targets": target_records,
            "summary": {
                "targets": len(target_records),
                "probes_sent": probes_sent,
                "potential_findings": findings,
                "request_errors": errors,
                "invalid_urls_skipped": skipped_invalid,
                "interrupted": interrupted,
            },
            "disclaimer": (
                "Findings are POTENTIAL open redirects indicated by a 3xx "
                "Location header resolving to the marker host. Not a "
                "confirmed vulnerability; verify manually. The marker URL "
                "was never requested and redirects were never followed."
            ),
        }
        write_json_report(args.json_report, payload)
        print(f"\nJSON report written to: {args.json_report}")

    if interrupted:
        return 130
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())