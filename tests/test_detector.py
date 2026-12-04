"""Integration tests for open_redirect_detector.py (v2.0.0).

Every test runs the real CLI as a subprocess against the local fixture
server (127.0.0.1, ephemeral port). Nothing here touches the network
beyond localhost, and the fixture never serves anything off-host.
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
SCRIPT = ROOT / "open_redirect_detector.py"
sys.path.insert(0, str(TESTS_DIR))

from fixture_server import AUTH_TOKEN, MARKER_HOST, STATE, make_server  # noqa: E402


@pytest.fixture(scope="module")
def server():
    srv = make_server()
    yield srv
    srv.shutdown()


@pytest.fixture(scope="module")
def base(server):
    return f"http://127.0.0.1:{server.server_address[1]}"


def run_cli(*args, expect=None, timeout=180):
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        check=False, capture_output=True, text=True, timeout=timeout,
    )
    if expect is not None:
        assert proc.returncode == expect, (
            f"exit {proc.returncode} (expected {expect})\n"
            f"CMD: {args}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


# ----------------------------------------------------------------------
# Core detection behavior
# ----------------------------------------------------------------------

def test_v1_defaults_detect_finding(base, tmp_path):
    report = tmp_path / "r.json"
    proc = run_cli("--url", f"{base}/login", "--params", "next",
                   "--delay", "0", "--json-report", str(report), expect=1)
    data = json.loads(report.read_text())
    s = data["summary"]
    # 3 requests = 1 baseline GET (v2.0 default) + next x (absolute, srel)
    assert s["probes_sent"] == 3
    assert s["potential_findings"] == 2
    assert data["targets"][0]["baseline"]["status"] is not None
    assert all(p["finding"] for t in data["targets"] for p in t["probes"])
    # v1.0 compatibility: default marker + two default forms
    assert data["config"]["marker_hosts"] == [MARKER_HOST]
    assert data["config"]["marker_forms"] == ["absolute", "srel"]
    assert "authorized testing only" in proc.stdout


def test_no_false_positives(base, tmp_path):
    targets = tmp_path / "t.txt"
    targets.write_text(f"{base}/ok\n{base}/loop\n{base}/noloc\n")
    report = tmp_path / "r.json"
    proc = run_cli("--file", str(targets), "--params", "next",
                   "--delay", "0", "--json-report", str(report), expect=0)
    data = json.loads(report.read_text())
    assert data["summary"]["potential_findings"] == 0
    assert data["summary"]["body_indicators"] == 0   # body never read
    assert "None observed in this run." in proc.stdout
    # marker-in-body must never be reported
    assert "POTENTIAL OPEN REDIRECT —" not in proc.stdout


def test_body_scan_informational_only(base, tmp_path):
    report = tmp_path / "r.json"
    proc = run_cli("--url", f"{base}/meta", "--params", "next",
                   "--body-scan", "--delay", "0",
                   "--json-report", str(report), expect=0)
    data = json.loads(report.read_text())
    # 2 probes (absolute+srel), both hit the meta pattern -> informational
    assert data["summary"]["body_indicators"] == 2
    assert data["summary"]["potential_findings"] == 0
    assert "BODY-BASED INDICATORS" in proc.stdout
    # Without --body-scan the body is never read -> no indicators
    report2 = tmp_path / "r2.json"
    run_cli("--url", f"{base}/meta", "--params", "next", "--delay", "0",
            "--json-report", str(report2), expect=0)
    data2 = json.loads(report2.read_text())
    assert data2["summary"]["body_indicators"] == 0


def test_crlf_indicator_separate_category(base, tmp_path):
    report = tmp_path / "r.json"
    run_cli("--url", f"{base}/crlf", "--params", "next", "--delay", "0",
            "--json-report", str(report), expect=1)
    data = json.loads(report.read_text())
    assert data["summary"]["crlf_indicators"] == 2
    assert data["summary"]["potential_findings"] == 2  # host still matches


def test_marker_forms_encoded_backslash_no_false_positives(base, tmp_path):
    report = tmp_path / "r.json"
    run_cli("--url", f"{base}/login", "--params", "next",
            "--forms", "absolute,srel,encoded,backslash",
            "--delay", "0", "--json-report", str(report), expect=1)
    data = json.loads(report.read_text())
    probes = [p for t in data["targets"] for p in t["probes"]]
    assert len(probes) == 4
    findings = {p["form"] for p in probes if p["finding"]}
    # The fixture decodes query values (parse_qs), so the percent-encoded
    # form decodes back to the marker URL and is a TRUE positive. The
    # backslash form stays a same-host relative path -> must NOT be a
    # finding (no false positives).
    assert findings == {"absolute", "srel", "encoded"}
    assert not any(p["finding"] for p in probes if p["form"] == "backslash")


def test_pollution(base, tmp_path):
    report = tmp_path / "r.json"
    run_cli("--url", f"{base}/login", "--params", "next", "--pollute",
            "--delay", "0", "--json-report", str(report), expect=1)
    data = json.loads(report.read_text())
    probes = [p for t in data["targets"] for p in t["probes"]]
    assert len(probes) == 4  # 2 forms x (plain + polluted)
    assert all(p["finding"] for p in probes)
    polluted = [p for p in probes if p["polluted"]]
    assert len(polluted) == 2
    assert "next=%2F&next=" in polluted[0]["probe_url"] or \
           "next=/&next=" in polluted[0]["probe_url"]


def test_wordlist_sizes(base):
    proc = run_cli("--url", f"{base}/login", "--wordlist", "oauth",
                   "--dry-run", expect=0)
    # oauth = 18 params x 2 forms + 1 baseline = 37 planned requests
    assert "37 sequential GET" in proc.stdout
    assert "# goto/absolute" in proc.stdout


def test_dry_run_sends_nothing(base):
    before = len(STATE.snapshot())
    proc = run_cli("--url", f"{base}/login", "--params", "next",
                   "--dry-run", expect=0)
    assert len(STATE.snapshot()) == before  # zero requests hit the server
    assert "dry-run: planned requests (nothing was sent)" in proc.stdout
    assert f"# next/absolute marker={MARKER_HOST}" in proc.stdout


# ----------------------------------------------------------------------
# Batch workflow: caps, allowlist, resume, sitemap import
# ----------------------------------------------------------------------

def test_caps_and_force(base, tmp_path):
    proc = run_cli("--url", f"{base}/login", "--params", "next",
                   "--max-probes", "1", expect=2)
    assert "exceed --max-probes" in proc.stderr
    report = tmp_path / "r.json"
    run_cli("--url", f"{base}/login", "--params", "next", "--max-probes", "1",
            "--force", "--delay", "0", "--json-report", str(report), expect=1)
    data = json.loads(report.read_text())
    assert data["summary"]["probes_sent"] == 3  # baseline + 2 probes


def test_allow_hosts_guardrail(base, tmp_path):
    good = tmp_path / "ok.txt"
    good.write_text("127.0.0.1\n")
    bad = tmp_path / "bad.txt"
    bad.write_text("evil.example.com\n")
    run_cli("--url", f"{base}/ok", "--params", "next", "--delay", "0",
            "--allow-hosts", str(good), "--require-authorization", expect=0)
    proc = run_cli("--url", f"{base}/ok", "--params", "next", "--delay", "0",
                   "--allow-hosts", str(bad), "--require-authorization",
                   expect=2)
    assert "not in the --allow-hosts" in proc.stderr


def test_resume_skips_completed_probes(base, tmp_path):
    state = tmp_path / "run.jsonl"
    r1 = tmp_path / "r1.json"
    run_cli("--url", f"{base}/login", "--params", "next", "--delay", "0",
            "--state-file", str(state), "--json-report", str(r1), expect=1)
    assert state.exists()
    r2 = tmp_path / "r2.json"
    proc = run_cli("--url", f"{base}/login", "--params", "next", "--delay", "0",
                   "--state-file", str(state), "--resume",
                   "--json-report", str(r2), expect=1)
    data = json.loads(r2.read_text())
    assert data["summary"]["probes_sent"] == 0     # nothing re-sent
    assert data["summary"]["resumed"] == 3         # baseline + 2 probes
    assert data["summary"]["potential_findings"] == 2  # still reported
    assert "Skipped (resumed)" in proc.stdout


def test_from_sitemap_same_host_only(base, tmp_path):
    report = tmp_path / "r.json"
    proc = run_cli("--url", f"{base}/", "--from-sitemap", "--yes",
                   "--params", "next", "--delay", "0",
                   "--json-report", str(report), expect=0)
    data = json.loads(report.read_text())
    # imported /ok + /loop (off-host evil.example.com URL filtered out),
    # plus the original target = 3 targets
    assert data["summary"]["targets"] == 3
    assert "imported 2 URL(s)" in proc.stdout
    assert "evil.example.com" not in report.read_text()
    assert "evil.example.com" not in proc.stdout


# ----------------------------------------------------------------------
# Authenticated testing: headers used, values never leaked
# ----------------------------------------------------------------------

def test_auth_header_used_and_redacted(base, tmp_path):
    report = tmp_path / "r.json"
    log = tmp_path / "audit.log"
    header_spec = f"X-Test-Auth: {AUTH_TOKEN}"
    proc = run_cli("--url", f"{base}/auth", "--params", "next",
                   "--header", header_spec, "--delay", "0",
                   "--json-report", str(report), "--log-file", str(log),
                   expect=0)  # 200 with header -> no redirects at all
    assert "[REDACTED]" in proc.stdout
    for leak in (AUTH_TOKEN,):
        assert leak not in proc.stdout
        assert leak not in report.read_text()
        assert leak not in log.read_text()
    assert "X-Test-Auth: [REDACTED]" in report.read_text()


def test_auth_check_warns_on_401(base):
    proc = run_cli("--url", f"{base}/auth", "--params", "next",
                   "--header", "X-Test-Auth: wrong",
                   "--auth-check", f"{base}/auth",
                   "--delay", "0", expect=0)
    assert "WARNING" in proc.stdout
    assert "401" in proc.stdout


# ----------------------------------------------------------------------
# CLI hygiene
# ----------------------------------------------------------------------

def test_usage_errors(tmp_path):
    run_cli("--url", "ftp://example.com/x", expect=2)
    run_cli("--url", "http://", expect=2)
    run_cli("--url", "https://user:pass@example.com/", expect=2)
    run_cli("--url", "http://127.0.0.1:1/x", "--timeout", "0", expect=2)
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--url", "http://a.com",
         "--file", "f.txt"],
        check=False, capture_output=True, text=True)
    assert proc.returncode == 2  # mutually exclusive
    run_cli(expect=2)  # no source at all


def test_self_test_and_version():
    proc = run_cli("--self-test", expect=0)
    assert "SELF-TEST:" in proc.stdout and "passed" in proc.stdout
    proc = run_cli("--version", expect=0)
    assert "2.1.0" in proc.stdout


# ----------------------------------------------------------------------
# Phase 6: nested chains, redirector mapping, learn-safe, backoff, echo
# ----------------------------------------------------------------------

def test_nested_chain_finding(base, tmp_path):
    report = tmp_path / "r.json"
    plain_report = tmp_path / "plain.json"
    # Without nesting: only the two direct findings, no chain records.
    run_cli("--url", f"{base}/login", "--params", "next", "--delay", "0",
            "--json-report", str(plain_report), expect=1)
    plain = json.loads(plain_report.read_text())
    assert plain["summary"]["potential_findings"] == 2
    assert not any(pr.get("chain")
                   for t in plain["targets"] for pr in t["probes"])
    # With nesting: wrapped probes create same-host hops that land on the
    # marker -> POTENTIAL NESTED findings (chain recorded in the report).
    run_cli("--url", f"{base}/login", "--params", "next",
            "--nested-depth", "1", "--delay", "0",
            "--json-report", str(report), expect=1)
    data = json.loads(report.read_text())
    chained = [pr for t in data["targets"] for pr in t["probes"]
               if pr.get("chain")]
    assert len(chained) == 2  # absolute + srel nested wrappers
    assert all(pr["finding"] for pr in chained)
    assert data["summary"]["nested_chains"] == 2
    for pr in chained:
        host = pr["chain_final"].split("//")[-1].split("/")[0]
        assert host == "redirect-check.invalid"


def test_nested_depth_bounds_hops(base):
    # /loop -> /login?next=/home -> /dashboard. With depth 1 the chain must
    # stop before /dashboard is ever requested.
    before = len(STATE.snapshot())
    run_cli("--url", f"{base}/loop", "--params", "next",
            "--nested-depth", "1", "--delay", "0", expect=0)
    seen = STATE.snapshot()[before:]
    assert not any("/dashboard" in r["full"] for r in seen)
    before = len(STATE.snapshot())
    run_cli("--url", f"{base}/loop", "--params", "next",
            "--nested-depth", "2", "--delay", "0", expect=0)
    seen = STATE.snapshot()[before:]
    assert any("/dashboard" in r["full"] for r in seen)


def test_map_redirectors_report_and_probe(base, tmp_path):
    proc = run_cli("--url", f"{base}/loop", "--params", "next",
                   "--map-redirectors", "--delay", "0", expect=0)
    assert "OBSERVED FIRST-PARTY REDIRECTOR ENDPOINTS" in proc.stdout
    assert "/login?next" in proc.stdout
    # Second pass probes the discovered endpoint; the fixture reflects the
    # marker -> finding recorded on a "discovered redirector" target.
    report = tmp_path / "d.json"
    run_cli("--url", f"{base}/loop", "--params", "next",
            "--map-redirectors", "--map-probe", "--yes", "--delay", "0",
            "--json-report", str(report), expect=1)
    data = json.loads(report.read_text())
    disc_targets = [t for t in data["targets"] if "discovered" in t["url"]]
    assert disc_targets
    disc_probes = [pr for t in disc_targets for pr in t["probes"]]
    assert all(pr.get("discovered") for pr in disc_probes)
    assert any(pr["finding"] for pr in disc_probes)


def test_learn_safe_downgrade(base, tmp_path):
    state = tmp_path / "s.jsonl"
    run_cli("--url", f"{base}/loop", "--params", "next", "--learn-safe",
            "--state-file", str(state), "--delay", "0", expect=0)
    assert "__safe__" in state.read_text()
    proc = run_cli("--url", f"{base}/loop", "--params", "next",
                   "--learn-safe", "--state-file", str(state),
                   "--delay", "0", expect=0)
    assert "known-safe" in proc.stdout


def test_backoff_and_stop_on_throttle(base):
    proc = run_cli("--url", f"{base}/throttle", "--params", "next",
                   "--adaptive-backoff", "--delay", "0", expect=0)
    assert "backing off" in proc.stdout
    proc = run_cli("--url", f"{base}/throttle", "--params", "next",
                   "--stop-on-throttle", "--delay", "0", expect=3)
    assert "stopping the run" in proc.stdout


def test_echo_indicator(base, tmp_path):
    report = tmp_path / "e.json"
    proc = run_cli("--url", f"{base}/ok", "--params", "next",
                   "--body-scan", "--delay", "0",
                   "--json-report", str(report), expect=0)
    data = json.loads(report.read_text())
    assert data["summary"]["echo_indicators"] == 2
    assert data["summary"]["potential_findings"] == 0
    assert "REFLECTION ECHO" in proc.stdout