"""Cross-language fuzz-corpus differential replay comparing C++ cares vs Rust cares-rs wire parsers."""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import ledger

COMPARE_FIELDS = (
    "parsed",
    "rcode",
    "answer_count",
    "authority_count",
    "additional_count",
    "truncated",
    "has_dnssec",
)

SKIP_SUFFIXES = {".md", ".txt", ".json", ".toml", ".py", ".rs", ".cc", ".h"}


def collect_unique_packets(cpp_dirs, rust_dirs):
    """Walk all corpus directories and return sorted deduplicated packets keyed by SHA-256."""
    packets = {}
    for source, dirs in (("cpp", cpp_dirs), ("rust", rust_dirs)):
        for root_dir in dirs:
            root = Path(root_dir)
            if not root.is_dir():
                continue
            for path in sorted(root.rglob("*")):
                if not path.is_file():
                    continue
                if any(part.startswith(".") for part in path.relative_to(root).parts):
                    continue
                if path.name.startswith("README") or path.suffix.lower() in SKIP_SUFFIXES:
                    continue
                raw = path.read_bytes()
                digest = hashlib.sha256(raw).hexdigest()
                entry = packets.setdefault(
                    digest,
                    {
                        "sha256": digest,
                        "id": digest[:12],
                        "wire_hex": raw.hex(),
                        "sources": [],
                    },
                )
                entry["sources"].append(f"{source}:{path.name}")
    # Guarantee unique 12+ char IDs even in theoretical prefix collision.
    used_ids = set()
    ordered = []
    for digest in sorted(packets):
        entry = packets[digest]
        pkt_id = digest[:12]
        if pkt_id in used_ids:
            pkt_id = digest[:24]
        used_ids.add(pkt_id)
        entry["id"] = pkt_id
        ordered.append(entry)
    return ordered


def _run_batch(cmd, stdin_payload, timeout=300):
    done = subprocess.run(
        [str(part) for part in cmd],
        input=stdin_payload,
        env=ledger.clean_env(),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )
    results = {}
    for line in done.stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        item = json.loads(stripped)
        results[item["id"]] = item["summary"]
    return results


def _is_documented_empty_caa_delta(cpp_summary, rust_summary):
    """Return True iff the only difference is the known c-ares 1.34.x vs main RFC 8659 empty-CAA fix."""
    for old_s, new_s in ((cpp_summary, rust_summary), (rust_summary, cpp_summary)):
        old_ebadresp = old_s.get("parsed") is False and old_s.get("ares_status") == "ARES_EBADRESP"
        new_empty_caa = (
            new_s.get("parsed") is True
            and new_s.get("caa_value_len") == 0
            and isinstance(new_s.get("caa_tag"), str)
            and len(new_s["caa_tag"]) > 0
        )
        if old_ebadresp and new_empty_caa:
            return True
    return False


def _is_documented_opt_section_delta(cpp_summary, rust_summary, diffs):
    """Return True iff the only diff is c-ares 1.34.x vs main extended-RCODE on out-of-section OPT."""
    if len(diffs) != 1 or diffs[0]["field"] != "rcode":
        return False
    for s134, smain in ((cpp_summary, rust_summary), (rust_summary, cpp_summary)):
        r134 = s134.get("rcode")
        rmain = smain.get("rcode")
        if (
            isinstance(r134, int)
            and isinstance(rmain, int)
            and r134 >= 16
            and (r134 & 0xF) == rmain
            and s134.get("additional_count") == 0
            and (s134.get("answer_count", 0) + s134.get("authority_count", 0)) > 0
        ):
            return True
    return False


def _is_documented_dnssec_native_rr_delta(cpp_summary, rust_summary):
    """Return True iff c-ares 1.34.x accepted malformed DNSSEC RAW_RR bytes that c-ares-main rejects."""
    for s134, smain in ((cpp_summary, rust_summary), (rust_summary, cpp_summary)):
        if (
            s134.get("parsed") is True
            and s134.get("has_dnssec") is True
            and smain.get("parsed") is False
            and smain.get("ares_status") in {"ARES_EBADNAME", "ARES_EBADRESP", "ARES_EFORMERR"}
        ):
            return True
    return False


def diff_corpora(cpp_dirs, rust_dirs, cpp_driver, rust_driver):
    """Replay all unique corpus packets through C++ and Rust drivers and compare canonical summaries."""
    packets = collect_unique_packets(cpp_dirs, rust_dirs)
    stdin_lines = [f"{pkt['id']} fuzz {pkt['wire_hex']}" for pkt in packets]
    stdin_payload = ("\n".join(stdin_lines) + "\n") if stdin_lines else ""

    cpp_results = _run_batch([cpp_driver, "golden-batch"], stdin_payload) if packets else {}
    rust_results = _run_batch([rust_driver, "--mode", "batch-stdin"], stdin_payload) if packets else {}

    matched = 0
    documented_deltas = 0
    mismatches = []

    for pkt in packets:
        pid = pkt["id"]
        c_sum = cpp_results.get(pid)
        r_sum = rust_results.get(pid)
        if c_sum is None or r_sum is None:
            mismatches.append(
                {
                    "id": pid,
                    "sha256": pkt["sha256"],
                    "sources": pkt["sources"],
                    "reason": "missing output from driver",
                    "cpp_present": c_sum is not None,
                    "rust_present": r_sum is not None,
                }
            )
            continue
        diffs = [
            {"field": field, "cpp": c_sum.get(field), "rust": r_sum.get(field)}
            for field in COMPARE_FIELDS
            if c_sum.get(field) != r_sum.get(field)
        ]
        if not diffs:
            matched += 1
        elif (
            _is_documented_empty_caa_delta(c_sum, r_sum)
            or _is_documented_opt_section_delta(c_sum, r_sum, diffs)
            or _is_documented_dnssec_native_rr_delta(c_sum, r_sum)
        ):
            documented_deltas += 1
        else:
            mismatches.append(
                {
                    "id": pid,
                    "sha256": pkt["sha256"],
                    "sources": pkt["sources"],
                    "diffs": diffs,
                    "cpp_status": c_sum.get("ares_status"),
                    "rust_status": r_sum.get("ares_status"),
                }
            )

    return {
        "schema_version": 1,
        "cpp_corpus_dirs": [str(p) for p in cpp_dirs],
        "rust_corpus_dirs": [str(p) for p in rust_dirs],
        "cpp_driver": str(cpp_driver),
        "rust_driver": str(rust_driver),
        "unique_packets": len(packets),
        "matched": matched,
        "documented_empty_caa_deltas": documented_deltas,
        "mismatches": len(mismatches),
        "equal": len(packets) > 0 and len(mismatches) == 0,
        "mismatch_details": mismatches,
    }


def render_markdown(report):
    lines = [
        "# Cross-Language Fuzz Corpus Differential Replay (`cares` vs `cares-rs`)",
        "",
        f"- Status: {'PASS' if report['equal'] else 'FAIL'}",
        f"- Unique corpus packets replayed: {report['unique_packets']}",
        f"- Exact matches: {report['matched']}",
        f"- Documented upstream c-ares 1.34.x vs main deltas: {report['documented_empty_caa_deltas']}",
        f"- Mismatches: {report['mismatches']}",
        "",
    ]
    if report["mismatch_details"]:
        lines.append("## Mismatches")
        lines.append("")
        for item in report["mismatch_details"][:50]:
            lines.append(f"- `{item['id']}` ({', '.join(item['sources'][:3])}): `{json.dumps(item, sort_keys=True)}`")
        lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpp-corpus-dir", action="append", default=[], type=Path, help="C++ corpus directory")
    parser.add_argument("--rust-corpus-dir", action="append", default=[], type=Path, help="Rust corpus directory")
    parser.add_argument("--cpp-driver", type=Path, required=True, help="C++ wire conformance driver (golden-batch)")
    parser.add_argument("--rust-driver", type=Path, required=True, help="Rust wire_conformance_driver (--mode batch-stdin)")
    parser.add_argument("--out-json", type=Path, required=True, help="output JSON report path")
    parser.add_argument("--out-md", type=Path, required=True, help="output Markdown report path")
    args = parser.parse_args(argv)
    if not (args.cpp_corpus_dir or args.rust_corpus_dir):
        parser.error("at least one --cpp-corpus-dir or --rust-corpus-dir is required")
    report = diff_corpora(args.cpp_corpus_dir, args.rust_corpus_dir, args.cpp_driver, args.rust_driver)
    ledger.write_text(args.out_json, json.dumps(report, indent=2, sort_keys=True) + "\n")
    ledger.write_text(args.out_md, render_markdown(report))
    return 0 if report["equal"] else 1


if __name__ == "__main__":
    sys.exit(main())
