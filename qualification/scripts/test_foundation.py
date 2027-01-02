"""Offline tests for ledger, frozen specs, HostNetGuard, heavy_lock, signals, prepare_host, and run.py."""

import json
import os
import signal
import socket
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import ledger  # noqa: E402
import prepare_host  # noqa: E402
import run as qual_run  # noqa: E402


def test_frozen_specs_checksums_and_structure():
    specs = ledger.check_specs()
    assert list(specs) == list(ledger.SUITES)
    total_controls = sum(len(spec["negative_controls"]) for spec in specs.values())
    assert total_controls == 8
    corpus_path = ledger.ROOT / "spec/dns_golden_corpus.json"
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    assert len(corpus["cases"]) == 17
    assert specs["dns_wire_conformance"]["parameters"]["corpus_sha256"] == (
        "89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5"
    )
    assert specs["bench_soak_tma_parity"]["parameters"]["corpus_sha256"] == (
        "89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5"
    )


def test_spec_tamper_rejected(tmp_path, monkeypatch):
    spec_copy = tmp_path / "spec"
    spec_copy.mkdir()
    for src in (ledger.ROOT / "spec").iterdir():
        (spec_copy / src.name).write_bytes(src.read_bytes())
    (spec_copy / "wire_abi_matrix.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(ledger, "ROOT", tmp_path)
    with pytest.raises(ledger.SpecError, match="checksum mismatch"):
        ledger.check_specs()


def test_heavy_lock_nesting_and_parent_dir_creation(tmp_path, monkeypatch):
    lock_file = tmp_path / "nested/dir/cares-qual.lock"
    monkeypatch.setattr(ledger, "LOCK_PATH", lock_file)
    monkeypatch.delenv("QUAL_LOCK_HELD", raising=False)
    monkeypatch.delenv("CARES_QUAL_LOCK_HELD", raising=False)
    with ledger.heavy_lock():
        assert lock_file.is_file()
        assert os.environ.get("QUAL_LOCK_HELD") == "1"
        assert os.environ.get("CARES_QUAL_LOCK_HELD") == "1"
        # Nested lock inherits QUAL_LOCK_HELD and does not deadlock.
        with ledger.heavy_lock():
            assert os.environ.get("QUAL_LOCK_HELD") == "1"
    assert "QUAL_LOCK_HELD" not in os.environ
    assert "CARES_QUAL_LOCK_HELD" not in os.environ


def test_ledger_write_read_and_reconcile(tmp_path):
    specs = ledger.check_specs()
    spec = specs["resilience_failover_cache"]
    rows = [
        ledger.record(
            "resilience_failover_cache.multi_upstream_failover",
            "quick",
            "PASS",
            10.5,
            {
                "failover_queries_passed": 4,
                "server_state_fail_events": 2,
                "server_state_ok_events": 4,
                "reinit_passed": 1,
                "failures": 0,
            },
        ),
        ledger.record(
            "resilience_failover_cache.cache_ttl_and_neg_contract",
            "quick",
            "PASS",
            22.0,
            {
                "cache_hits_passed": 10000,
                "wire_queries_during_cache": 0,
                "hosts_lookup_passed": 1,
                "active_slots_after": 0,
                "failures": 0,
            },
        ),
        ledger.record(
            "resilience_failover_cache.dual_stack_and_cancel_storm",
            "quick",
            "PASS",
            31.2,
            {
                "dual_stack_partial_passed": 1,
                "cancel_storm_submitted": 256,
                "post_storm_queries_passed": 4,
                "fd_delta": 0,
                "failures": 0,
            },
        ),
        ledger.record(
            "resilience_failover_cache.neg_cache_servfail_or_slot_exhaustion",
            "quick",
            "NEG_CAUGHT",
            5.0,
            {"violation": "slot_exhaustion_or_servfail_cached", "caught": 1},
        ),
    ]
    out = tmp_path / "results.jsonl"
    ledger.write_ledger(out, rows)
    loaded = ledger.read_ledger(out)
    assert loaded == rows
    assert ledger.reconcile_ledger(loaded, "resilience_failover_cache", "quick", spec) == []

    problems = ledger.reconcile_ledger(loaded[:-1], "resilience_failover_cache", "quick", spec)
    assert any("missing" in p for p in problems)

    bad_ctrl = dict(rows[-1], metrics={"violation": "wrong", "caught": 1})
    problems = ledger.reconcile_ledger([*rows[:-1], bad_ctrl], "resilience_failover_cache", "quick", spec)
    assert any("expected violation" in p for p in problems)

    with pytest.raises(ValueError):
        ledger.record(
            "resilience_failover_cache.multi_upstream_failover",
            "quick",
            "PASS",
            1.0,
            {"x": float("nan")},
        )


def test_build_env_hygiene(tmp_path, monkeypatch):
    monkeypatch.setenv("LD_PRELOAD", "/fake/preload.so")
    monkeypatch.setenv("RUSTC_WRAPPER", "sccache")
    build_dir = tmp_path / "drivers"
    env = ledger.build_env(build_dir)
    assert "LD_PRELOAD" not in env
    assert env["CARGO_BUILD_JOBS"] == "3"
    assert env["CARGO_BUILD_RUSTC_WRAPPER"] == ""
    assert env["RUSTC_WRAPPER"] == ""
    assert env["TMPDIR"] == str(build_dir / "tmp")
    assert Path(env["TMPDIR"]).is_dir()
    assert not str(ledger.ROOT / "target/drivers").startswith("/tmp")


def test_unwind_on_termination_handles_sigterm():
    with pytest.raises(SystemExit) as exc:
        with ledger.unwind_on_termination():
            os.kill(os.getpid(), signal.SIGTERM)
    assert exc.value.code == 128 + signal.SIGTERM


def test_run_program_sends_sigterm_before_sigkill(monkeypatch):
    sent = []

    class FakePopen:
        pid = 424242

        def __init__(self, *_a, **_kw):
            self.wait_calls = 0

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def poll(self):
            return None

        def wait(self, timeout=None):
            self.wait_calls += 1
            if self.wait_calls <= 2:
                raise subprocess.TimeoutExpired("fake", timeout or 1)
            return 0

    monkeypatch.setattr(qual_run.subprocess, "Popen", FakePopen)
    monkeypatch.setattr(qual_run.os, "killpg", lambda pid, sig: sent.append((pid, sig)))
    with pytest.raises(subprocess.TimeoutExpired):
        qual_run._run_program(["fake"], timeout=1)
    assert sent == [(424242, signal.SIGTERM), (424242, signal.SIGKILL)]


def test_host_net_guard_loopback_and_docker_route_filtering(monkeypatch):
    assert ledger.HostNetGuard.require_loopback("127.0.0.1") == "127.0.0.1"
    assert ledger.HostNetGuard.require_loopback("::1") == "::1"
    with pytest.raises(ledger.HostNetworkError):
        ledger.HostNetGuard.require_loopback("192.0.2.1")
    with pytest.raises(ledger.HostNetworkError):
        ledger.HostNetGuard.require_loopback("example.com")

    filtered = ledger._routes(
        [
            {"dev": "docker0", "dst": "192.0.2.0/24"},
            {"dev": "br-0123456789ab", "dst": "198.51.100.0/24"},
            {"dev": "veth1a2b3c4", "dst": "fe80::/64"},
            {"dev": "eth0", "dst": "default", "expires": 99, "flags": ["linkdown"]},
        ]
    )
    assert len(filtered) == 1
    assert "eth0" in filtered[0]

    snap_calls = [
        {"loopback interface": [], "IPv4 routes": ["a"], "IPv6 routes": [], "IPv4 rules": [], "IPv6 rules": []},
        {"loopback interface": [], "IPv4 routes": ["b"], "IPv6 routes": [], "IPv4 rules": [], "IPv6 rules": []},
    ]
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: snap_calls.pop(0)))
    with pytest.raises(ledger.HostNetworkError, match="host network changed"):
        with ledger.HostNetGuard():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(("127.0.0.1", 0))


def test_prepare_host_and_run_orchestration(tmp_path, monkeypatch):
    fake_bin = tmp_path / "usr/sbin"
    fake_bin.mkdir(parents=True)
    fake_dnsmasq = fake_bin / "dnsmasq"
    fake_dnsmasq.write_text("#!/usr/bin/env python3\nprint('Dnsmasq version 2.91')\n", encoding="utf-8")
    fake_dnsmasq.chmod(0o755)
    monkeypatch.setattr(prepare_host.shutil, "which", lambda _name: None)
    found_path, version = prepare_host.find_tool("dnsmasq", r"^Dnsmasq version 2\.91", root=str(tmp_path))
    assert found_path == fake_dnsmasq
    assert version == "Dnsmasq version 2.91"

    head_sha, tree_sha = prepare_host._git_identity()
    assert head_sha and len(head_sha) == 40
    assert tree_sha and len(tree_sha) == 40

    monkeypatch.setattr(
        prepare_host,
        "inspect",
        lambda _suites: {"tools": {}, "errors": ["docker: missing"], "ready": False},
    )
    assert prepare_host.main(["--check", "--strict-tools", "--out", str(tmp_path / "host.json")]) == 2
    assert (tmp_path / "host.json").is_file()

    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "qual.lock")
    assert qual_run.main(["--suite", "dns_wire_conformance", "--strict-tools", "--out-dir", str(tmp_path / "r1")]) == 2

    monkeypatch.setattr(
        prepare_host,
        "inspect",
        lambda _suites: {"tools": {}, "errors": [], "ready": True},
    )
    specs = ledger.check_specs()
    spec = specs["resilience_failover_cache"]
    good_rows = [
        ledger.record(
            "resilience_failover_cache.multi_upstream_failover",
            "quick",
            "PASS",
            1.0,
            {
                "failover_queries_passed": 4,
                "server_state_fail_events": 1,
                "server_state_ok_events": 1,
                "reinit_passed": 1,
                "failures": 0,
            },
        ),
        ledger.record(
            "resilience_failover_cache.cache_ttl_and_neg_contract",
            "quick",
            "PASS",
            1.0,
            {
                "cache_hits_passed": 10000,
                "wire_queries_during_cache": 0,
                "hosts_lookup_passed": 1,
                "active_slots_after": 0,
                "failures": 0,
            },
        ),
        ledger.record(
            "resilience_failover_cache.dual_stack_and_cancel_storm",
            "quick",
            "PASS",
            1.0,
            {
                "dual_stack_partial_passed": 1,
                "cancel_storm_submitted": 256,
                "post_storm_queries_passed": 4,
                "fd_delta": 0,
                "failures": 0,
            },
        ),
        ledger.record(
            "resilience_failover_cache.neg_cache_servfail_or_slot_exhaustion",
            "quick",
            "NEG_CAUGHT",
            1.0,
            {"violation": "slot_exhaustion_or_servfail_cached", "caught": 1},
        ),
    ]
    monkeypatch.setattr(qual_run, "_run_suite", lambda *_a: (good_rows, []))
    out_dir = tmp_path / "run_ok"
    assert qual_run.main(["--suite", "resilience_failover_cache", "--mode", "quick", "--out-dir", str(out_dir)]) == 0
    assert len(ledger.read_ledger(out_dir / "results.jsonl")) == len(spec["cases"]) + len(spec["negative_controls"])

    bad_rows = ledger.failed_rows("resilience_failover_cache", "quick", "boom")
    monkeypatch.setattr(qual_run, "_run_suite", lambda *_a: (bad_rows, ["failed"]))
    assert qual_run.main(["--suite", "resilience_failover_cache", "--mode", "quick", "--out-dir", str(tmp_path / "run_fail")]) == 1
