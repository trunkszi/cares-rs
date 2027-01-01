"""Offline tests for run_resilience_failover_cache, run_bench_soak_tma_parity, and unified compare_cross_lang."""

import contextlib
import json
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import compare_cross_lang  # noqa: E402
import dns_peers  # noqa: E402
import ledger  # noqa: E402
import prepare_host  # noqa: E402
import run_bench_soak_tma_parity as bench_runner  # noqa: E402
import run_resilience_failover_cache as res_runner  # noqa: E402


def _ok(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(args=["mock"], returncode=returncode, stdout=stdout, stderr=stderr)


def test_resilience_runner_via_subprocess_mock(tmp_path, monkeypatch):
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "qual.lock")
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: {}))
    monkeypatch.setattr(res_runner, "_bins", lambda: (tmp_path / "fast", tmp_path / "res"))

    @contextlib.contextmanager
    def fake_responder(*_a, **_kw):
        yield {"host": "127.0.0.1", "port": 15355}

    monkeypatch.setattr(dns_peers, "fast_responder_peer", fake_responder)

    active_after = 0
    neg_caught = 1
    seen_neg_cmd = []

    def fake_subproc(cmd, **_kw):
        if "--neg-slot-exhaustion" in cmd:
            seen_neg_cmd.append(cmd)
            return _ok(json.dumps({"violation": "slot_exhaustion_or_servfail_cached", "caught": neg_caught}))
        mode = cmd[cmd.index("--mode") + 1]
        payload = {
            "failover": {
                "failover_queries_passed": 4,
                "server_state_fail_events": 2,
                "server_state_ok_events": 4,
                "reinit_passed": 1,
                "failures": 0,
            },
            "cache": {
                "cache_hits_passed": 10000,
                "wire_queries_during_cache": 0,
                "hosts_lookup_passed": 1,
                "active_slots_after": active_after,
                "failures": 0,
            },
            "dual-stack-cancel": {
                "dual_stack_partial_passed": 1,
                "cancel_storm_submitted": 256,
                "post_storm_queries_passed": 4,
                "fd_delta": 0,
                "failures": 0,
            },
        }[mode]
        return _ok(json.dumps(payload))

    monkeypatch.setattr(res_runner.subprocess, "run", fake_subproc)
    out = tmp_path / "res_ok"
    assert res_runner.main(["--mode", "quick", "--out-dir", str(out)]) == 0
    rows = ledger.read_ledger(out / "results.jsonl")
    assert sum(1 for r in rows if r["status"] == "NEG_CAUGHT") == 1
    assert "--healthy-port" in seen_neg_cmd[0] and "--servfail-port" in seen_neg_cmd[0]

    active_after = 5
    assert res_runner.main(["--mode", "quick", "--out-dir", str(tmp_path / "res_fail")]) == 1

    active_after = 0
    neg_caught = 0
    assert res_runner.main(["--mode", "quick", "--out-dir", str(tmp_path / "res_neg_fail")]) == 1


def test_bench_runner_pmu_open_loop_and_neg_control(tmp_path, monkeypatch):
    parsed = bench_runner.parse_perf_stat_csv("100000,,cycles:u,100,100.00\n250000,,instructions:u,100,100.00\n12,,branch-misses,100,100.00\n")
    assert parsed == {"cycles": 100000, "instructions": 250000, "branch-misses": 12}

    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "qual.lock")
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: {}))
    monkeypatch.setattr(bench_runner, "_bins", lambda: (tmp_path / "fast", tmp_path / "bench"))
    monkeypatch.setattr(prepare_host, "find_tool", lambda name, _pat: (Path(f"/usr/bin/{name}"), "ok"))

    @contextlib.contextmanager
    def fake_responder(*_a, **_kw):
        yield {"host": "127.0.0.1", "port": 15356}

    monkeypatch.setattr(dns_peers, "fast_responder_peer", fake_responder)

    alloc_count = 0
    rss_kb_val = 256
    recorded = []

    def fake_subproc(cmd, **_kw):
        recorded.append(cmd)
        if cmd[0] == "taskset" and "stat" in cmd:
            scale = int(cmd[cmd.index("--scale") + 1])
            cycles = 1_000_000 * scale
            insns = 3_000_000 * scale
            bmiss = 100 * scale
            stderr = f"{cycles},,cycles:u\n{insns},,instructions:u\n{bmiss},,branch-misses:u\n"
            return _ok(json.dumps({"scale": scale, "iters": 200000 * scale, "elapsed_ns": 100000 * scale, "ns_per_op": 0.5, "checksum": 42}), stderr=stderr)
        if cmd[0].endswith("AMDuProfPcm"):
            return _ok("ok\n")
        if cmd[0].endswith("llvm-objdump"):
            return _ok("0000000000001000 <cares_qual_hot_kernel>:\n  1000: add rax, 1\n  1004: ret\n")
        if cmd[0].endswith("llvm-mca"):
            return _ok("Block RThroughput: 0.5\n")
        if "--neg-alloc" in cmd:
            return _ok(json.dumps({"violation": "hotpath_allocation_detected", "caught": 1, "hotpath_allocs": 1}))
        mode = cmd[cmd.index("--mode") + 1]
        payload = {
            "micro": {
                "operations": 1800000,
                "hotpath_allocs": alloc_count,
                "query_table_ns_per_op": 12.5,
                "record_extract_ns_per_op": 25.0,
                "flush_unchanged_ns_per_op": 45.0,
                "three_point_linearity_pct": 1.2,
                "checksum": 42,
            },
            "e2e-udp": {
                "samples": 4000,
                "throughput_qps": 3995.0,
                "p50_us": 180.0,
                "p99_us": 420.0,
                "p999_us": 900.0,
                "wait_calls": 500,
                "errors": 0,
            },
            "e2e-sqpoll": {
                "samples": 4000,
                "throughput_qps": 3999.0,
                "p50_us": 150.0,
                "p99_us": 360.0,
                "p999_us": 780.0,
                "wait_calls": 0,
                "errors": 0,
            },
            "e2e-tcp": {
                "samples": 1000,
                "throughput_qps": 998.0,
                "p50_us": 620.0,
                "p99_us": 1400.0,
                "p999_us": 2800.0,
                "wait_calls": 200,
                "errors": 0,
            },
            "soak": {
                "duration_sec": 15.1,
                "queries_completed": 120000,
                "throughput_qps": 7947.0,
                "p50_us": 110.0,
                "p99_us": 320.0,
                "fd_delta": 0,
                "rss_delta_kb": rss_kb_val,
                "errors": 0,
            },
            "corpus-parity": {
                "cares_version": "1.35.0-DEV",
                "cares_track": "c-ares-main",
                "cases_total": 17,
                "valid_parsed": 14,
                "upstream_134_delta": 0,
                "malformed_rejected": 3,
                "mismatches": 0,
                "semantic_summary": {"a_single": {"kind": "valid", "parsed": True, "ares_status": "ARES_SUCCESS"}},
            },
        }[mode]
        return _ok(json.dumps(payload))

    monkeypatch.setattr(bench_runner.subprocess, "run", fake_subproc)
    out = tmp_path / "bench_ok"
    assert bench_runner.main(["--mode", "quick", "--strict-tools", "--out-dir", str(out)]) == 0
    rows = ledger.read_ledger(out / "results.jsonl")
    assert sum(1 for r in rows if r["status"] == "NEG_CAUGHT") == 1
    assert any(cmd[0] == "taskset" and "stat" in cmd for cmd in recorded)
    assert any(cmd[0].endswith("AMDuProfPcm") for cmd in recorded)
    assert any(
        cmd[0].endswith("llvm-objdump") and "--disassemble-symbols=cares_qual_hot_kernel" in cmd
        for cmd in recorded
    )
    assert any(cmd[0].endswith("llvm-mca") for cmd in recorded)
    assert any("--target-qps" in cmd for cmd in recorded)

    # Exceeding quick mode RSS delta cap (32768 KB) must fail reconciliation.
    rss_kb_val = 40000
    assert bench_runner.main(["--mode", "quick", "--out-dir", str(tmp_path / "bench_rss_fail")]) == 1

    # Hotpath allocation > 0 must fail reconciliation.
    rss_kb_val = 128
    alloc_count = 2
    assert bench_runner.main(["--mode", "quick", "--out-dir", str(tmp_path / "bench_alloc_fail")]) == 1


def test_compare_cross_lang_unified_schema_and_upstream_delta(tmp_path):
    rs_ledger = tmp_path / "rs_top_results.jsonl"
    cpp_ledger = tmp_path / "cpp_suite_results.jsonl"
    sha = "89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5"
    shared = {
        "a_single": {"kind": "valid", "parsed": True, "ares_status": "ARES_SUCCESS", "rcode": 0, "a_addrs": ["192.0.2.10"]},
        "caa_prohibition_semicolon": {"kind": "valid", "parsed": True, "ares_status": "ARES_SUCCESS", "caa_tag": "issue", "caa_value_len": 1},
        "malformed_compression_loop": {"kind": "malformed", "parsed": False, "ares_status": "ARES_EBADRESP"},
    }
    rs_summary = {
        **shared,
        "caa_empty_value_rfc8659": {
            "kind": "valid",
            "parsed": True,
            "ares_status": "ARES_SUCCESS",
            "caa_tag": "issue",
            "caa_value_len": 0,
        },
    }
    cpp_summary = {
        **shared,
        "caa_empty_value_rfc8659": {
            "kind": "valid",
            "parsed": False,
            "ares_status": "ARES_EBADRESP",
        },
    }
    rs_rows = [
        {"suite": "dns_wire_conformance", "case_id": "dns_wire_conformance.golden_corpus_wire", "metrics": {}},
        {
            "suite": "bench_soak_tma_parity",
            "case_id": "bench_soak_tma_parity.e2e_udp_event_driven",
            "metrics": {"throughput_qps": 4000.0, "p50_us": 160.0, "p99_us": 380.0, "p999_us": 700.0},
        },
        {
            "suite": "bench_soak_tma_parity",
            "case_id": "bench_soak_tma_parity.golden_corpus_parity",
            "metrics": {
                "corpus_sha256": sha,
                "cares_track": "c-ares-main",
                "cases_total": 4,
                "valid_parsed": 3,
                "upstream_134_delta": 0,
                "malformed_rejected": 1,
                "mismatches": 0,
                "semantic_summary": rs_summary,
            },
        },
    ]
    cpp_rows = [
        {
            "suite": "bench_soak_tma_parity",
            "case_id": "bench_soak_tma_parity.e2e_udp_event_driven",
            "metrics": {"throughput_qps": 3200.0, "p50_us": 200.0, "p99_us": 400.0, "p999_us": 800.0},
        },
        {
            "suite": "bench_soak_tma_parity",
            "case_id": "bench_soak_tma_parity.golden_corpus_parity",
            "metrics": {
                "corpus_sha256": sha,
                "cares_track": "c-ares-1.34.x",
                "cases_total": 4,
                "valid_parsed": 2,
                "upstream_134_delta": 1,
                "malformed_rejected": 1,
                "mismatches": 0,
                "semantic_summary": cpp_summary,
            },
        },
    ]
    rs_ledger.write_text("\n".join(json.dumps(r) for r in rs_rows) + "\n", encoding="utf-8")
    cpp_ledger.write_text("\n".join(json.dumps(r) for r in cpp_rows) + "\n", encoding="utf-8")

    out_json = tmp_path / "parity.json"
    out_md = tmp_path / "parity.md"
    assert compare_cross_lang.main(
        ["--rust-ledger", str(rs_ledger), "--cpp-ledger", str(cpp_ledger), "--out-json", str(out_json), "--out-md", str(out_md)]
    ) == 0
    report = json.loads(out_json.read_text(encoding="utf-8"))
    parity = report["golden_corpus_parity"]
    assert parity["equal"] is True
    assert parity["matched_cases"] == 3
    assert parity["documented_upstream_deltas"] == 1
    assert parity["mismatches"] == 0
    qps_row = next(r for r in report["performance"] if r["metric"] == "throughput_qps")
    assert qps_row["ratio_rs_over_cpp"] == 1.25
    assert "Documented upstream 1.34.x deltas: 1" in out_md.read_text(encoding="utf-8")

    # Unexpected mismatch on a shared case must exit 1.
    cpp_rows[1]["metrics"]["semantic_summary"]["a_single"]["a_addrs"] = ["192.0.2.99"]
    cpp_ledger.write_text("\n".join(json.dumps(r) for r in cpp_rows) + "\n", encoding="utf-8")
    assert compare_cross_lang.main(
        ["--rust-ledger", str(rs_ledger), "--cpp-ledger", str(cpp_ledger), "--out-json", str(out_json), "--out-md", str(out_md)]
    ) == 1
    bad_report = json.loads(out_json.read_text(encoding="utf-8"))
    assert bad_report["golden_corpus_parity"]["equal"] is False
    assert bad_report["golden_corpus_parity"]["mismatches"] == 1
