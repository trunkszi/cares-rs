"""Compare cares-rs vs cares ledgers (offline) or run same-session interleaved ABBA benchmarks."""

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import dns_peers
import ledger

PERF_CASES = (
    (
        "bench_soak_tma_parity.micro_hotpath_tma",
        ("query_table_ns_per_op", "record_extract_ns_per_op", "flush_unchanged_ns_per_op", "ipc"),
    ),
    (
        "bench_soak_tma_parity.e2e_udp_event_driven",
        ("throughput_qps", "p50_us", "p99_us", "p999_us"),
    ),
    (
        "bench_soak_tma_parity.e2e_udp_sqpoll",
        ("throughput_qps", "p50_us", "p99_us", "p999_us"),
    ),
    (
        "bench_soak_tma_parity.e2e_tcp_fallback",
        ("throughput_qps", "p50_us", "p99_us", "p999_us"),
    ),
    (
        "bench_soak_tma_parity.mixed_soak",
        ("throughput_qps", "p50_us", "p99_us", "rss_delta_kb"),
    ),
)

UPSTREAM_134_DELTA_CASE = "caa_empty_value_rfc8659"


def _load_rows(path):
    rows = {}
    with Path(path).open(encoding="utf-8", newline="\n") as stream:
        for line in stream:
            if not line.strip():
                continue
            item = json.loads(line)
            if item.get("suite") == "bench_soak_tma_parity" or str(item.get("case_id", "")).startswith(
                "bench_soak_tma_parity."
            ):
                rows[item["case_id"]] = item
    return rows


def _extract_parity_payload(ledger_path, rows):
    parity_row = rows.get("bench_soak_tma_parity.golden_corpus_parity", {})
    metrics = dict(parity_row.get("metrics", {}))
    summary = metrics.get("semantic_summary")
    if not isinstance(summary, dict):
        # Support sidecar golden_corpus_parity.json next to suite or top-level results.jsonl.
        for candidate in (
            Path(ledger_path).parent / "golden_corpus_parity.json",
            Path(ledger_path).parent / "bench_soak_tma_parity" / "golden_corpus_parity.json",
        ):
            if candidate.is_file():
                sidecar = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(sidecar.get("semantic_summary"), dict):
                    summary = sidecar["semantic_summary"]
                    break
    return {
        "corpus_sha256": metrics.get("corpus_sha256"),
        "cares_track": metrics.get("cares_track"),
        "cares_version": metrics.get("cares_version"),
        "semantic_summary": summary if isinstance(summary, dict) else {},
    }


def _verify_documented_upstream_delta(rust_track, cpp_track, r_case, c_case):
    if rust_track == cpp_track:
        return False
    tracks = {rust_track: r_case, cpp_track: c_case}
    if "c-ares-1.34.x" not in tracks or "c-ares-main" not in tracks:
        return False
    old_case = tracks["c-ares-1.34.x"]
    new_case = tracks["c-ares-main"]
    old_ok = old_case.get("parsed") is False and old_case.get("ares_status") == "ARES_EBADRESP"
    new_ok = (
        new_case.get("parsed") is True
        and new_case.get("caa_tag") == "issue"
        and new_case.get("caa_value_len") == 0
    )
    return old_ok and new_ok


def compare_ledgers(rust_path, cpp_path):
    """Compare cares-rs and cares bench_soak_tma_parity ledgers and return a structured report."""
    rust_rows = _load_rows(rust_path)
    cpp_rows = _load_rows(cpp_path)

    perf_comparisons = []
    for case_id, metric_keys in PERF_CASES:
        r_metrics = rust_rows.get(case_id, {}).get("metrics", {})
        c_metrics = cpp_rows.get(case_id, {}).get("metrics", {})
        for key in metric_keys:
            r_val = r_metrics.get(key)
            c_val = c_metrics.get(key)
            if isinstance(r_val, (int, float)) and isinstance(c_val, (int, float)):
                ratio = round(r_val / c_val, 4) if c_val != 0 else None
                perf_comparisons.append(
                    {
                        "case_id": case_id,
                        "metric": key,
                        "cares_rs": r_val,
                        "cares_cpp": c_val,
                        "ratio_rs_over_cpp": ratio,
                    }
                )

    rust_parity = _extract_parity_payload(rust_path, rust_rows)
    cpp_parity = _extract_parity_payload(cpp_path, cpp_rows)
    rust_cases = rust_parity["semantic_summary"]
    cpp_cases = cpp_parity["semantic_summary"]
    rust_sha = rust_parity["corpus_sha256"]
    cpp_sha = cpp_parity["corpus_sha256"]
    sha_match = bool(rust_sha) and rust_sha == cpp_sha

    all_ids = sorted(set(rust_cases) | set(cpp_cases))
    mismatches = []
    matched_cases = 0
    documented_upstream_deltas = 0

    if not sha_match:
        mismatches.append(
            {
                "case_id": "__corpus_sha256__",
                "reason": "corpus_sha256 mismatch or missing",
                "cares_rs": rust_sha,
                "cares_cpp": cpp_sha,
            }
        )

    for cid in all_ids:
        if cid not in rust_cases:
            mismatches.append({"case_id": cid, "reason": "missing in cares-rs"})
            continue
        if cid not in cpp_cases:
            mismatches.append({"case_id": cid, "reason": "missing in cares"})
            continue
        r_case = rust_cases[cid]
        c_case = cpp_cases[cid]
        if r_case == c_case:
            matched_cases += 1
            continue
        if cid == UPSTREAM_134_DELTA_CASE and _verify_documented_upstream_delta(
            rust_parity["cares_track"], cpp_parity["cares_track"], r_case, c_case
        ):
            documented_upstream_deltas += 1
            continue
        all_fields = sorted(set(r_case) | set(c_case))
        diffs = [
            {"field": field, "cares_rs": r_case.get(field), "cares_cpp": c_case.get(field)}
            for field in all_fields
            if r_case.get(field) != c_case.get(field)
        ]
        mismatches.append({"case_id": cid, "diffs": diffs})

    parity_ok = bool(all_ids) and sha_match and not mismatches
    return {
        "schema_version": 1,
        "rust_ledger": str(rust_path),
        "cpp_ledger": str(cpp_path),
        "golden_corpus_parity": {
            "equal": parity_ok,
            "corpus_sha256_match": sha_match,
            "rust_track": rust_parity["cares_track"],
            "cpp_track": cpp_parity["cares_track"],
            "total_cases": len(all_ids),
            "matched_cases": matched_cases,
            "documented_upstream_deltas": documented_upstream_deltas,
            "mismatches": len(mismatches),
            "mismatch_details": mismatches,
        },
        "performance": perf_comparisons,
    }


def render_markdown(report):
    parity = report["golden_corpus_parity"]
    lines = [
        "# Cross-Language Parity Report (`cares-rs` vs `cares`)",
        "",
        "## Golden Corpus Semantic Parity",
        "",
        f"- Status: {'PASS' if parity['equal'] else 'FAIL'}",
        f"- Tracks: `cares-rs` (`{parity['rust_track']}`) vs `cares` (`{parity['cpp_track']}`)",
        f"- Corpus SHA-256 match: {parity['corpus_sha256_match']}",
        f"- Exact matches: {parity['matched_cases']} / {parity['total_cases']}",
        f"- Documented upstream 1.34.x deltas: {parity['documented_upstream_deltas']}",
        f"- Mismatches: {parity['mismatches']}",
        "",
    ]
    if parity["mismatch_details"]:
        lines.append("### Mismatches")
        lines.append("")
        for item in parity["mismatch_details"]:
            lines.append(f"- `{item['case_id']}`: `{json.dumps(item, sort_keys=True)}`")
        lines.append("")
    lines += [
        "## Throughput and Latency Comparison",
        "",
        "| Case | Metric | cares-rs | cares (C++) | Ratio (rs/cpp) |",
        "| :--- | :--- | ---: | ---: | ---: |",
    ]
    for row in report["performance"]:
        ratio = "n/a" if row["ratio_rs_over_cpp"] is None else f"{row['ratio_rs_over_cpp']:.4f}"
        lines.append(
            f"| `{row['case_id']}` | `{row['metric']}` | {row['cares_rs']} | {row['cares_cpp']} | {ratio} |"
        )
    lines.append("")
    return "\n".join(lines)


def _read_proc_cpu_ticks():
    ticks = {}
    stat = Path("/proc/stat")
    if not stat.is_file():
        return ticks
    for line in stat.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if not parts or not parts[0].startswith("cpu") or parts[0] == "cpu":
            continue
        try:
            cpu_id = int(parts[0][3:])
            nums = [int(x) for x in parts[1:]]
        except ValueError:
            continue
        if len(nums) >= 4:
            idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
            ticks[cpu_id] = (sum(nums), idle)
    return ticks


def select_least_busy_physical_core(sample_sec=0.1):
    """Select the least-busy allowed physical CPU core (preferring core < 16 on Zen 5 SMT)."""
    allowed = sorted(os.sched_getaffinity(0))
    physical = [cpu for cpu in allowed if cpu < 16] or allowed
    t0 = _read_proc_cpu_ticks()
    if t0 and sample_sec > 0:
        time.sleep(sample_sec)
        t1 = _read_proc_cpu_ticks()
        scored = []
        for cpu in physical:
            if cpu in t0 and cpu in t1:
                dt = max(1, t1[cpu][0] - t0[cpu][0])
                di = max(0, t1[cpu][1] - t0[cpu][1])
                busy_ratio = (dt - di) / dt
                scored.append((busy_ratio, -cpu, cpu))
        if scored:
            scored.sort()
            return scored[0][2]
    return physical[-1]


def detect_cpp_cli(cpp_driver):
    """Detect whether the C++ benchmark driver accepts --mode flags or positional subcommands."""
    probe = subprocess.run(
        [str(cpp_driver), "--help"],
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        timeout=15,
        check=False,
    )
    text = probe.stdout
    flag_mode = "--mode" in text
    use_underscores = "e2e_udp" in text and "e2e-udp" not in text
    samples_flag = "--samples" if ("--samples" in text and "--queries" not in text) else "--queries"
    iters_flag = "--operations" if ("--operations" in text and "--iters" not in text) else "--iters"
    return {
        "flag_mode": flag_mode,
        "use_underscores": use_underscores,
        "samples_flag": samples_flag,
        "iters_flag": iters_flag,
        "has_host": ("--host" in text) or flag_mode,
    }


def _driver_cmd(driver_path, lang, mode_name, extra_args, *, cpp_cli=None, pin_core=None):
    prefix = ["taskset", "-c", str(pin_core)] if pin_core is not None else []
    if lang == "rust":
        return [*prefix, str(driver_path), "--mode", mode_name, *extra_args]
    if mode_name == "micro":
        return [*prefix, str(driver_path), "micro", *extra_args]
    cpp_mode_map = {"e2e-udp": "event", "e2e-sqpoll": "sqpoll", "e2e-tcp": "tcp"}
    cpp_mode = cpp_mode_map.get(mode_name, mode_name)
    return [*prefix, str(driver_path), "e2e", "--mode", cpp_mode, *extra_args]


def _run_json_cmd(cmd, timeout=300):
    done = subprocess.run(
        cmd,
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )
    for line in reversed(done.stdout.strip().splitlines()):
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            return json.loads(stripped)
    raise RuntimeError(f"driver produced no JSON line: {cmd}")


def _abba_summarize(case_id, metrics_keys, runs):
    """Aggregate A1, B1, B2, A2 runs (A=cpp, B=rust) with averages, ratios, and session drift %."""
    a1, b1, b2, a2 = runs["cpp_1"], runs["rust_1"], runs["rust_2"], runs["cpp_2"]
    rows = []
    for key in metrics_keys:
        av1, av2 = a1.get(key), a2.get(key)
        bv1, bv2 = b1.get(key), b2.get(key)
        if not all(isinstance(v, (int, float)) for v in (av1, av2, bv1, bv2)):
            continue
        a_avg = (av1 + av2) * 0.5
        b_avg = (bv1 + bv2) * 0.5
        ratio = round(b_avg / a_avg, 4) if a_avg != 0 else None
        a_drift = round((abs(av1 - av2) / abs(a_avg)) * 100.0, 2) if a_avg != 0 else 0.0
        b_drift = round((abs(bv1 - bv2) / abs(b_avg)) * 100.0, 2) if b_avg != 0 else 0.0
        rows.append(
            {
                "case_id": case_id,
                "metric": key,
                "cares_rs_avg": round(b_avg, 3),
                "cares_cpp_avg": round(a_avg, 3),
                "cares_rs_runs": [round(bv1, 3), round(bv2, 3)],
                "cares_cpp_runs": [round(av1, 3), round(av2, 3)],
                "ratio_rs_over_cpp": ratio,
                "cares_rs_drift_pct": b_drift,
                "cares_cpp_drift_pct": a_drift,
            }
        )
    return rows


def run_interleaved_abba(cpp_driver, rust_driver, responder, *, mode="quick", work_dir=None):
    """Execute same-session A-B-B-A (cpp, rust, rust, cpp) micro and shared-responder E2E benchmarks."""
    specs = ledger.check_specs()
    params = specs["bench_soak_tma_parity"]["parameters"]
    core = select_least_busy_physical_core()
    cpp_cli = detect_cpp_cli(cpp_driver)
    work = Path(work_dir or (ledger.ROOT / "out/abba")).resolve()
    work.mkdir(parents=True, exist_ok=True)

    micro_iters = ledger.rule_for(params["tma_base_iters"], mode)
    udp_samples = ledger.rule_for(params["e2e_udp_samples"], mode)
    udp_qps = ledger.rule_for(params["e2e_udp_target_qps"], mode)
    tcp_samples = ledger.rule_for(params["e2e_tcp_samples"], mode)
    tcp_qps = ledger.rule_for(params["e2e_tcp_target_qps"], mode)

    def _run_abba_sequence(mode_name, rust_args, cpp_args, *, pin=None):
        order = (
            ("cpp_1", "cpp", cpp_driver, cpp_args),
            ("rust_1", "rust", rust_driver, rust_args),
            ("rust_2", "rust", rust_driver, rust_args),
            ("cpp_2", "cpp", cpp_driver, cpp_args),
        )
        out = {}
        for slot, lang, drv, drv_args in order:
            cmd = _driver_cmd(drv, lang, mode_name, drv_args, cpp_cli=cpp_cli, pin_core=pin)
            out[slot] = _run_json_cmd(cmd)
        return out

    all_rows = []
    raw_runs = {}

    micro_runs = _run_abba_sequence(
        "micro",
        ["--iters", str(micro_iters)],
        ["--iters", str(micro_iters)],
        pin=core,
    )
    raw_runs["micro_hotpath_tma"] = micro_runs
    all_rows.extend(
        _abba_summarize(
            "bench_soak_tma_parity.micro_hotpath_tma",
            ("query_table_ns_per_op", "record_extract_ns_per_op", "flush_unchanged_ns_per_op"),
            micro_runs,
        )
    )

    with dns_peers.fast_responder_peer(responder, mode="normal", work_dir=work, ttl=0) as peer:
        host, port = peer["host"], str(peer["port"])
        for case_id, mode_name in (
            ("bench_soak_tma_parity.e2e_udp_event_driven", "e2e-udp"),
            ("bench_soak_tma_parity.e2e_udp_sqpoll", "e2e-sqpoll"),
        ):
            r_args = ["--host", host, "--port", port, "--queries", str(udp_samples), "--target-qps", str(udp_qps)]
            c_args = ["--port", port, "--samples", str(udp_samples), "--target-qps", str(udp_qps)]
            runs = _run_abba_sequence(mode_name, r_args, c_args)
            raw_runs[mode_name] = runs
            all_rows.extend(_abba_summarize(case_id, ("throughput_qps", "p50_us", "p99_us", "p999_us"), runs))

    with dns_peers.fast_responder_peer(responder, mode="tc-fallback", work_dir=work, ttl=0) as peer:
        host, port = peer["host"], str(peer["port"])
        r_args = ["--host", host, "--port", port, "--queries", str(tcp_samples), "--target-qps", str(tcp_qps)]
        c_args = ["--port", port, "--samples", str(tcp_samples), "--target-qps", str(tcp_qps)]
        runs = _run_abba_sequence("e2e-tcp", r_args, c_args)
        raw_runs["e2e-tcp"] = runs
        all_rows.extend(
            _abba_summarize(
                "bench_soak_tma_parity.e2e_tcp_fallback",
                ("throughput_qps", "p50_us", "p99_us", "p999_us"),
                runs,
            )
        )

    return {
        "schema_version": 1,
        "mode": mode,
        "order": ["cpp", "rust", "rust", "cpp"],
        "pinned_core": core,
        "cpp_driver": str(cpp_driver),
        "rust_driver": str(rust_driver),
        "responder": str(responder),
        "comparisons": all_rows,
        "raw_runs": raw_runs,
    }


def render_abba_markdown(report):
    lines = [
        "# Interleaved ABBA Benchmark Comparison (`cares-rs` vs `cares`)",
        "",
        f"- Mode: `{report['mode']}`",
        f"- Order: `A1(cpp) -> B1(rust) -> B2(rust) -> A2(cpp)`",
        f"- Micro pinned physical core: `{report['pinned_core']}`",
        "",
        "| Case | Metric | cares-rs (avg) | cares C++ (avg) | Ratio (rs/cpp) | Drift (rs / cpp) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: |",
    ]
    for row in report["comparisons"]:
        ratio = "n/a" if row["ratio_rs_over_cpp"] is None else f"{row['ratio_rs_over_cpp']:.4f}"
        drift = f"{row['cares_rs_drift_pct']:.2f}% / {row['cares_cpp_drift_pct']:.2f}%"
        lines.append(
            f"| `{row['case_id']}` | `{row['metric']}` | {row['cares_rs_avg']} | "
            f"{row['cares_cpp_avg']} | {ratio} | {drift} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--interleaved-abba",
        action="store_true",
        help="run live same-session A-B-B-A benchmarks pinned to one core with a shared responder",
    )
    parser.add_argument(
        "--rust-ledger",
        "--rust",
        dest="rust_ledger",
        type=Path,
        help="cares-rs top-level or bench_soak_tma_parity results.jsonl",
    )
    parser.add_argument(
        "--cpp-ledger",
        "--cpp",
        dest="cpp_ledger",
        type=Path,
        help="cares top-level or bench_soak_tma_parity results.jsonl",
    )
    parser.add_argument("--cpp-driver", type=Path, help="C++ bench_soak_tma_driver binary for ABBA mode")
    parser.add_argument("--rust-driver", type=Path, help="Rust bench_soak_tma_driver binary for ABBA mode")
    parser.add_argument("--responder", type=Path, help="shared fast_dns_responder binary for ABBA mode")
    parser.add_argument("--mode", choices=("quick", "full"), default="quick", help="workload scale for ABBA mode")
    parser.add_argument("--out-json", type=Path, required=True, help="output JSON report path")
    parser.add_argument("--out-md", type=Path, required=True, help="output Markdown report path")
    args = parser.parse_args(argv)

    if args.interleaved_abba:
        if not (args.cpp_driver and args.rust_driver and args.responder):
            parser.error("--interleaved-abba requires --cpp-driver, --rust-driver, and --responder")
        with ledger.unwind_on_termination(), ledger.heavy_lock():
            report = run_interleaved_abba(
                args.cpp_driver,
                args.rust_driver,
                args.responder,
                mode=args.mode,
                work_dir=args.out_json.parent / "abba_work",
            )
        ledger.write_text(args.out_json, json.dumps(report, indent=2, sort_keys=True) + "\n")
        ledger.write_text(args.out_md, render_abba_markdown(report))
        return 0 if report["comparisons"] else 1

    if not (args.rust_ledger and args.cpp_ledger):
        parser.error("offline ledger comparison requires --rust-ledger and --cpp-ledger")
    report = compare_ledgers(args.rust_ledger, args.cpp_ledger)
    ledger.write_text(args.out_json, json.dumps(report, indent=2, sort_keys=True) + "\n")
    ledger.write_text(args.out_md, render_markdown(report))
    return 0 if report["golden_corpus_parity"]["equal"] else 1


if __name__ == "__main__":
    sys.exit(main())
