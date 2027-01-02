"""Suite 6: bench_soak_tma_parity - hotpath zero-alloc/3-point PMU TMA, open-loop E2E, mixed soak, golden parity, and 1 negative control."""

import hashlib
import json
import os
import re
import subprocess
import sys

import dns_peers
import ledger
import prepare_host

SUITE = "bench_soak_tma_parity"
_BIN_CACHE = {}


def _bins():
    if "driver" not in _BIN_CACHE:
        bin_dir = ledger.build_driver(
            "fast_dns_responder", "bench_soak_tma_driver", profile="release", target_subdir="drivers"
        )
        _BIN_CACHE["responder"] = bin_dir / "fast_dns_responder"
        _BIN_CACHE["driver"] = bin_dir / "bench_soak_tma_driver"
    return _BIN_CACHE["responder"], _BIN_CACHE["driver"]


def _run_driver(*args, timeout=600):
    _, driver = _bins()
    done = subprocess.run(
        [str(driver), *args],
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )
    return json.loads(done.stdout.strip().splitlines()[-1])


def _select_pin_core():
    """Select one allowed physical CPU core (preferring core <= 15 so AMDuProfPcm core=<id> aligns 1:1)."""
    allowed = sorted(os.sched_getaffinity(0))
    physical = [cpu for cpu in allowed if cpu < 16]
    return physical[-1] if physical else allowed[-1]


def parse_perf_stat_csv(stderr_text):
    """Parse perf stat -x, output into a dict mapping event name to integer count."""
    counters = {}
    for line in stderr_text.splitlines():
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 3 or not parts[0] or parts[0].startswith("#"):
            continue
        raw_val, event = parts[0], parts[2]
        if raw_val in ("<not supported>", "<not counted>"):
            continue
        try:
            val = int(float(raw_val))
        except ValueError:
            continue
        key = event.split(":", 1)[0]
        counters[key] = val
    return counters


def _run_static_mca_audit(ctx, driver_bin):
    """Run Tier-1 llvm-objdump + llvm-mca on exported hot symbol cares_qual_hot_kernel."""
    objdump, _ = prepare_host.find_tool("llvm-objdump", r"LLVM version 23\.")
    mca, _ = prepare_host.find_tool("llvm-mca", r"LLVM version 23\.")
    dis = subprocess.run(
        [
            str(objdump),
            "--disassemble-symbols=cares_qual_hot_kernel",
            "--no-show-raw-insn",
            "-M",
            "intel",
            str(driver_bin),
        ],
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    asm_lines = [".intel_syntax noprefix"]
    for line in dis.stdout.splitlines():
        match = re.match(r"^\s*[0-9a-fA-F]+:\s+(.*)$", line)
        if match:
            insn = match.group(1).split("#", 1)[0].strip()
            if insn and not insn.startswith(("call", "jmp", "j", "ret", "ud2", "int3")):
                asm_lines.append(f"  {insn}")
    insns_analyzed = max(0, len(asm_lines) - 1)
    asm_text = "\n".join(asm_lines) + "\n"
    mca_run = subprocess.run(
        [str(mca), "-mcpu=native", "--bottleneck-analysis"],
        input=asm_text,
        env=ledger.clean_env(),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    ledger.write_text(
        ctx.out_dir / "hot_kernel_mca.txt",
        mca_run.stdout if mca_run.returncode == 0 else (mca_run.stdout + "\n" + mca_run.stderr),
    )
    if ctx.strict_tools and (mca_run.returncode != 0 or insns_analyzed == 0):
        raise RuntimeError(
            f"llvm-mca failed on cares_qual_hot_kernel (rc={mca_run.returncode}, insns={insns_analyzed}): "
            f"{mca_run.stderr[-300:]}"
        )
    return {"mca_exit": mca_run.returncode, "insns_analyzed": insns_analyzed}


def _collect_tma_three_point(ctx, base_iters):
    """Run pinned 3-point [1x, 5x, 9x] perf stat + AMDuProfPcm + llvm-mca audit."""
    _, driver = _bins()
    core = _select_pin_core()
    scales = ctx.parameters["tma_scales"]
    perf_path, _ = prepare_host.find_tool("perf", r"^perf version [0-9]+\.[0-9]+")
    points = []
    for scale in scales:
        cmd = [
            "taskset",
            "-c",
            str(core),
            str(perf_path),
            "stat",
            "-x,",
            "-e",
            "cycles,instructions,branches,branch-misses",
            "--",
            str(driver),
            "--mode",
            "tma-kernel",
            "--iters",
            str(base_iters),
            "--scale",
            str(scale),
        ]
        probe = subprocess.run(
            cmd,
            env=ledger.clean_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        counters = parse_perf_stat_csv(probe.stderr)
        if probe.returncode != 0 or not {"cycles", "instructions", "branch-misses"} <= counters.keys():
            raise RuntimeError(
                f"perf stat failed at scale={scale} (rc={probe.returncode}): {probe.stderr[-400:]}"
            )
        row = json.loads(probe.stdout.strip().splitlines()[-1])
        row["pmu"] = counters
        points.append(row)

    c1, c5, c9 = (p["pmu"]["cycles"] for p in points)
    i1, _i5, i9 = (p["pmu"]["instructions"] for p in points)
    bm1, _bm5, bm9 = (p["pmu"]["branch-misses"] for p in points)
    delta_ops = 4.0 * base_iters
    d1 = (c5 - c1) / delta_ops
    d2 = (c9 - c5) / delta_ops
    if d1 <= 0.0 or d2 <= 0.0:
        raise RuntimeError(f"non-positive 3-point PMU cycles/op slopes: d1={d1} d2={d2}")
    avg_slope = (d1 + d2) * 0.5
    linearity_pct = (abs(d1 - d2) / avg_slope) * 100.0
    pmu_cycles = c9 - c1
    pmu_instructions = i9 - i1
    if pmu_cycles <= 0 or pmu_instructions <= 0:
        raise RuntimeError(f"non-positive differential PMU counts: cycles={pmu_cycles} insns={pmu_instructions}")
    ipc = pmu_instructions / pmu_cycles
    branch_misses_per_op = max(0.0, (bm9 - bm1) / (8.0 * base_iters))

    # Run AMDuProfPcm pinned to the same physical core and persist CSV.
    uprof_path, _ = prepare_host.find_tool("AMDuProfPcm", r"AMDuProfPcm Version [0-9]+\.[0-9]+")
    uprof_csv = ctx.out_dir / "uprof_pcm.csv"
    uprof_csv.unlink(missing_ok=True)
    uprof_probe = subprocess.run(
        [
            str(uprof_path),
            "-m",
            "ipc,pipeline_util,l1,l2,dc",
            "-c",
            f"core={core}",
            "-C",
            "-o",
            str(uprof_csv),
            "--",
            "taskset",
            "-c",
            str(core),
            str(driver),
            "--mode",
            "tma-kernel",
            "--iters",
            str(base_iters),
            "--scale",
            "5",
        ],
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    uprof_bytes = uprof_csv.stat().st_size if uprof_csv.is_file() else 0
    if ctx.strict_tools and (uprof_probe.returncode != 0 or uprof_bytes <= 0):
        raise RuntimeError(
            f"AMDuProfPcm failed or wrote empty CSV (rc={uprof_probe.returncode}, bytes={uprof_bytes}): "
            f"{uprof_probe.stderr[-300:]}"
        )

    mca_info = _run_static_mca_audit(ctx, driver)
    report = {
        "core": core,
        "points": points,
        "pmu_cycles": pmu_cycles,
        "pmu_instructions": pmu_instructions,
        "ipc": round(ipc, 4),
        "branch_misses_per_op": round(branch_misses_per_op, 6),
        "three_point_linearity_pct": round(linearity_pct, 3),
        "uprof_exit": uprof_probe.returncode,
        "uprof_csv": str(uprof_csv),
        "uprof_pcm_bytes": uprof_bytes,
        "mca": mca_info,
    }
    ledger.write_text(ctx.out_dir / "tma_three_point.json", json.dumps(report, indent=2) + "\n")
    return report


def case_micro_hotpath_tma(ctx):
    base_iters = ledger.rule_for(ctx.parameters["tma_base_iters"], ctx.mode)
    data = _run_driver("--mode", "micro", "--iters", str(base_iters))
    tma = _collect_tma_three_point(ctx, base_iters)
    return {
        "operations": data["operations"],
        "hotpath_allocs": data["hotpath_allocs"],
        "query_table_ns_per_op": round(data["query_table_ns_per_op"], 3),
        "record_extract_ns_per_op": round(data["record_extract_ns_per_op"], 3),
        "flush_unchanged_ns_per_op": round(data["flush_unchanged_ns_per_op"], 3),
        "three_point_linearity_pct": tma["three_point_linearity_pct"],
        "pmu_cycles": tma["pmu_cycles"],
        "pmu_instructions": tma["pmu_instructions"],
        "ipc": tma["ipc"],
        "branch_misses_per_op": tma["branch_misses_per_op"],
    }


def case_e2e_udp_event_driven(ctx):
    responder, _ = _bins()
    samples = ledger.rule_for(ctx.parameters["e2e_udp_samples"], ctx.mode)
    target_qps = ledger.rule_for(ctx.parameters["e2e_udp_target_qps"], ctx.mode)
    with dns_peers.fast_responder_peer(responder, mode="normal", work_dir=ctx.out_dir) as peer:
        data = _run_driver(
            "--mode",
            "e2e-udp",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
            "--queries",
            str(samples),
            "--target-qps",
            str(target_qps),
        )
    return {
        "samples": data["samples"],
        "throughput_qps": round(data["throughput_qps"], 2),
        "p50_us": round(data["p50_us"], 3),
        "p99_us": round(data["p99_us"], 3),
        "p999_us": round(data["p999_us"], 3),
        "errors": data["errors"],
    }


def case_e2e_udp_sqpoll(ctx):
    responder, _ = _bins()
    samples = ledger.rule_for(ctx.parameters["e2e_udp_samples"], ctx.mode)
    target_qps = ledger.rule_for(ctx.parameters["e2e_udp_target_qps"], ctx.mode)
    with dns_peers.fast_responder_peer(responder, mode="normal", work_dir=ctx.out_dir) as peer:
        data = _run_driver(
            "--mode",
            "e2e-sqpoll",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
            "--queries",
            str(samples),
            "--target-qps",
            str(target_qps),
        )
    return {
        "samples": data["samples"],
        "throughput_qps": round(data["throughput_qps"], 2),
        "p50_us": round(data["p50_us"], 3),
        "p99_us": round(data["p99_us"], 3),
        "p999_us": round(data["p999_us"], 3),
        "wait_calls": data["wait_calls"],
        "errors": data["errors"],
    }


def case_e2e_tcp_fallback(ctx):
    responder, _ = _bins()
    samples = ledger.rule_for(ctx.parameters["e2e_tcp_samples"], ctx.mode)
    target_qps = ledger.rule_for(ctx.parameters["e2e_tcp_target_qps"], ctx.mode)
    with dns_peers.fast_responder_peer(responder, mode="tc-fallback", work_dir=ctx.out_dir) as peer:
        data = _run_driver(
            "--mode",
            "e2e-tcp",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
            "--queries",
            str(samples),
            "--target-qps",
            str(target_qps),
        )
    return {
        "samples": data["samples"],
        "throughput_qps": round(data["throughput_qps"], 2),
        "p50_us": round(data["p50_us"], 3),
        "p99_us": round(data["p99_us"], 3),
        "p999_us": round(data["p999_us"], 3),
        "errors": data["errors"],
    }


def case_mixed_soak(ctx):
    responder, _ = _bins()
    duration = ledger.rule_for(ctx.parameters["soak_seconds"], ctx.mode)
    with dns_peers.fast_responder_peer(responder, mode="mixed", work_dir=ctx.out_dir) as peer:
        data = _run_driver(
            "--mode",
            "soak",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
            "--duration-sec",
            str(duration),
            timeout=duration + 120,
        )
    return {
        "duration_sec": round(data["duration_sec"], 3),
        "queries_completed": data["queries_completed"],
        "throughput_qps": round(data["throughput_qps"], 2),
        "p50_us": round(data["p50_us"], 3),
        "p99_us": round(data["p99_us"], 3),
        "fd_delta": data["fd_delta"],
        "rss_delta_kb": data["rss_delta_kb"],
        "errors": data["errors"],
    }


def case_golden_corpus_parity(ctx):
    corpus = ledger.ROOT / "spec" / ctx.parameters["corpus_file"]
    out_json = ctx.out_dir / "golden_corpus_parity.json"
    data = _run_driver("--mode", "corpus-parity", "--corpus", str(corpus), "--out-json", str(out_json))
    digest = hashlib.sha256(corpus.read_bytes()).hexdigest()
    return {
        "corpus_sha256": digest,
        "cares_version": data["cares_version"],
        "cares_track": data["cares_track"],
        "cases_total": data["cases_total"],
        "valid_parsed": data["valid_parsed"],
        "upstream_134_delta": data["upstream_134_delta"],
        "malformed_rejected": data["malformed_rejected"],
        "mismatches": data["mismatches"],
        "semantic_summary": data["semantic_summary"],
    }


def neg_hotpath_alloc_or_regression_injected(ctx):
    data = _run_driver("--neg-alloc")
    return {
        "violation": data["violation"],
        "caught": data["caught"],
        "hotpath_allocs": data["hotpath_allocs"],
    }


CASES = {
    f"{SUITE}.micro_hotpath_tma": case_micro_hotpath_tma,
    f"{SUITE}.e2e_udp_event_driven": case_e2e_udp_event_driven,
    f"{SUITE}.e2e_udp_sqpoll": case_e2e_udp_sqpoll,
    f"{SUITE}.e2e_tcp_fallback": case_e2e_tcp_fallback,
    f"{SUITE}.mixed_soak": case_mixed_soak,
    f"{SUITE}.golden_corpus_parity": case_golden_corpus_parity,
    f"{SUITE}.neg_hotpath_alloc_or_regression_injected": neg_hotpath_alloc_or_regression_injected,
}


def main(argv=None):
    return ledger.suite_main(SUITE, CASES, argv)


if __name__ == "__main__":
    sys.exit(main())
