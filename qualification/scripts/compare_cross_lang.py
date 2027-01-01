"""Compare cares-rs vs cares bench_soak_tma_parity ledgers (performance ratios + unified 17-case corpus parity)."""

import argparse
import json
import sys
from pathlib import Path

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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--rust-ledger",
        "--rust",
        dest="rust_ledger",
        type=Path,
        required=True,
        help="cares-rs top-level or bench_soak_tma_parity results.jsonl",
    )
    parser.add_argument(
        "--cpp-ledger",
        "--cpp",
        dest="cpp_ledger",
        type=Path,
        required=True,
        help="cares top-level or bench_soak_tma_parity results.jsonl",
    )
    parser.add_argument("--out-json", type=Path, required=True, help="output JSON report path")
    parser.add_argument("--out-md", type=Path, required=True, help="output Markdown report path")
    args = parser.parse_args(argv)
    report = compare_ledgers(args.rust_ledger, args.cpp_ledger)
    ledger.write_text(args.out_json, json.dumps(report, indent=2, sort_keys=True) + "\n")
    ledger.write_text(args.out_md, render_markdown(report))
    return 0 if report["golden_corpus_parity"]["equal"] else 1


if __name__ == "__main__":
    sys.exit(main())
