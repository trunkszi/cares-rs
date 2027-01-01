"""Offline tests for run_proactor_fd_timer_chaos and run_fuzz_san_miri_oom (mocking subprocess.run)."""

import contextlib
import json
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import dns_peers  # noqa: E402
import ledger  # noqa: E402
import run_fuzz_san_miri_oom as fuzz_runner  # noqa: E402
import run_proactor_fd_timer_chaos as chaos_runner  # noqa: E402


def _ok(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(args=["mock"], returncode=returncode, stdout=stdout, stderr=stderr)


def test_chaos_runner_via_subprocess_mock(tmp_path, monkeypatch):
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "qual.lock")
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: {}))
    monkeypatch.setattr(chaos_runner, "_responder_bin", lambda: tmp_path / "fast_dns_responder")
    monkeypatch.setattr(chaos_runner, "_chaos_bin", lambda: tmp_path / "chaos_driver")

    @contextlib.contextmanager
    def fake_responder(*_a, **_kw):
        yield {"host": "127.0.0.1", "port": 15354}

    monkeypatch.setattr(dns_peers, "fast_responder_peer", fake_responder)

    emfile_val = 1
    stale_caught = 1

    def fake_subproc(cmd, **_kw):
        if "--neg-fd-leak" in cmd:
            return _ok(json.dumps({"violation": "fd_or_timer_leak_detected", "caught": 1, "fd_delta": 1}))
        if "--neg-stale-cqe" in cmd:
            return _ok(json.dumps({"violation": "stale_cqe_or_reentrant_drive_violation", "caught": stale_caught}))
        mode = cmd[cmd.index("--mode") + 1]
        payload = {
            "ring-modes": {
                "event_driven_queries": 32,
                "sqpoll_queries": 32,
                "sqpoll_wait_calls": 0,
                "fd_delta": 0,
                "failures": 0,
            },
            "fd-aba": {
                "high_fd_checked": 64,
                "aba_cycles_passed": 32,
                "emfile_rollback_passed": emfile_val,
                "forged_cqe_rejected": 1,
                "fd_delta": 0,
                "failures": 0,
            },
            "timer-backpressure": {
                "blackhole_timeout_ms": 260,
                "tiny_ring_backpressure_passed": 1,
                "fd_delta": 0,
                "failures": 0,
            },
            "shared-reentrancy": {
                "shared_resolvers_passed": 2,
                "reentrant_submit_passed": 1,
                "reentrant_drive_rejected": 1,
                "panic_poison_isolated": 2,
                "fd_delta": 0,
                "failures": 0,
            },
        }[mode]
        return _ok(json.dumps(payload))

    monkeypatch.setattr(chaos_runner.subprocess, "run", fake_subproc)
    out = tmp_path / "chaos_ok"
    assert chaos_runner.main(["--mode", "quick", "--out-dir", str(out)]) == 0
    rows = ledger.read_ledger(out / "results.jsonl")
    assert sum(1 for r in rows if r["status"] == "NEG_CAUGHT") == 2

    # Failing emfile_rollback_passed=0 must fail reconciliation.
    emfile_val = 0
    assert chaos_runner.main(["--mode", "quick", "--out-dir", str(tmp_path / "chaos_emfile_fail")]) == 1

    # Failing negative control must fail reconciliation.
    emfile_val = 1
    stale_caught = 0
    assert chaos_runner.main(["--mode", "quick", "--out-dir", str(tmp_path / "chaos_neg_fail")]) == 1


def test_fuzz_san_miri_oom_via_subprocess_mock(tmp_path, monkeypatch):
    assert fuzz_runner._parse_fuzz_runs("stat::number_of_executed_units: 42190\n") == 42190
    assert fuzz_runner._parse_fuzz_runs("#1024 DONE cov: 50 ft: 88\n") == 1024
    assert fuzz_runner._parse_fuzz_runs("no stats") == 0

    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "qual.lock")
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: {}))
    monkeypatch.setattr(fuzz_runner, "_responder_bin", lambda: tmp_path / "fast_dns_responder")
    monkeypatch.setattr(ledger, "build_driver", lambda *_a, **_kw: tmp_path / "drivers")

    @contextlib.contextmanager
    def fake_responder(*_a, **_kw):
        yield {"host": "127.0.0.1", "port": 15358}

    monkeypatch.setattr(dns_peers, "fast_responder_peer", fake_responder)

    recorded_cmds = []
    neg_caught = 1

    def fake_subproc(cmd, **kw):
        recorded_cmds.append((cmd, kw.get("env", {})))
        if "fuzz" in cmd and "run" in cmd:
            return _ok("stat::number_of_executed_units: 5000\n")
        if "miri" in cmd:
            return _ok("test result: ok. 4 passed; 0 failed;\n")
        if cmd[0].endswith("oom_tsan_driver"):
            mode = cmd[cmd.index("--mode") + 1]
            if mode == "asan":
                assert "--port" in cmd
                return _ok(json.dumps({"checks_passed": 5, "sanitizer_errors": 0}))
            if mode == "tsan":
                return _ok(json.dumps({"threads": 8, "cycles_completed": 64, "sanitizer_errors": 0}))
            if mode == "oom":
                assert "--port" in cmd
                return _ok(
                    json.dumps(
                        {
                            "injection_points_tested": 96,
                            "oom_errors_caught": 24,
                            "recovery_queries_passed": 2,
                            "failures": 0,
                        }
                    )
                )
            if mode == "neg-corrupted-rr":
                return _ok(json.dumps({"violation": "corrupted_rr_or_ub_detected", "caught": neg_caught}))
        return _ok("")

    monkeypatch.setattr(fuzz_runner.subprocess, "run", fake_subproc)
    out = tmp_path / "fuzz_ok"
    assert fuzz_runner.main(["--mode", "quick", "--out-dir", str(out)]) == 0
    rows = ledger.read_ledger(out / "results.jsonl")
    assert len(rows) == 10
    assert sum(1 for r in rows if r["status"] == "NEG_CAUGHT") == 1

    # Verify fuzz commands pass writable work corpus first and read-only seed corpus second.
    fuzz_cmds = [cmd for cmd, _env in recorded_cmds if "fuzz" in cmd and "run" in cmd]
    assert len(fuzz_cmds) == 5
    for cmd in fuzz_cmds:
        sep = cmd.index("--")
        work_arg, seed_arg = cmd[sep - 2], cmd[sep - 1]
        assert str(out / "fuzz_corpus") in work_arg
        assert str(ledger.ROOT / "fuzz/corpus") in seed_arg

    # Verify ASan and TSan builds instrument C code via CFLAGS and TSan uses a staged manifest.
    asan_builds = [(cmd, env) for cmd, env in recorded_cmds if "build" in cmd and "-Zsanitizer=address" in env.get("RUSTFLAGS", "")]
    tsan_builds = [(cmd, env) for cmd, env in recorded_cmds if "build" in cmd and "-Zsanitizer=thread" in env.get("RUSTFLAGS", "")]
    assert len(asan_builds) == 1 and "-fsanitize=address" in asan_builds[0][1]["CFLAGS"]
    assert len(tsan_builds) == 1 and "-fsanitize=thread" in tsan_builds[0][1]["CFLAGS"]
    assert str(out / "tsan_stage/Cargo.toml") in tsan_builds[0][0]
    assert "--offline" in tsan_builds[0][0]

    # Negative control failing must fail suite.
    neg_caught = 0
    assert fuzz_runner.main(["--mode", "quick", "--out-dir", str(tmp_path / "fuzz_neg_fail")]) == 1
