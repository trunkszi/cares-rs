"""Suite 4: fuzz_san_miri_oom - 5 cargo-fuzz targets, Miri SB+TB, live ASan/LSan, TSan, OOM sweep, and 1 negative control."""

import json
import re
import shutil
import subprocess
import sys

import dns_peers
import ledger

SUITE = "fuzz_san_miri_oom"
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
_BIN_CACHE = {}

PURE_CARES_MIRI_FILTERS = (
    "proactor::polls::active::tests",
    "proactor::polls::tests::readiness_values_have_proven_compact_register_layouts",
    "timer::generation_tests::timer_generation_exhaustion_never_reissues_an_old_identity",
    "resolver::completion::tests",
    "options::tests::unit_scenario_failover_delay_respects_signed_time_boundary",
    "record_rr::tests::binary_pointer_validation_precedes_slice_construction",
)


def _responder_bin():
    if "responder" not in _BIN_CACHE:
        bin_dir = ledger.build_driver("fast_dns_responder", profile="release", target_subdir="drivers")
        _BIN_CACHE["responder"] = bin_dir / "fast_dns_responder"
    return _BIN_CACHE["responder"]


def _parse_fuzz_runs(output):
    match = re.search(r"stat::number_of_executed_units:\s*(\d+)", output)
    if match:
        return int(match.group(1))
    matches = re.findall(r"#(\d+)\s+(?:DONE|pulse|INITED|NEW|REDUCE)", output)
    return int(matches[-1]) if matches else 0


def _make_fuzz_case(target_name):
    def _run_fuzz(ctx):
        seconds = ledger.rule_for(ctx.parameters["fuzz_seconds"], ctx.mode)
        rss_mb = ctx.parameters["rss_limit_mb"]
        fuzz_dir = ledger.ROOT / "fuzz"
        target_dir = ledger.ROOT / "target/fuzz"
        seed_corpus_dir = fuzz_dir / "corpus" / target_name
        # First corpus arg to libFuzzer receives all new inputs; keep git-tracked seed corpus strictly read-only.
        work_corpus_dir = ctx.out_dir / "fuzz_corpus" / target_name
        work_corpus_dir.mkdir(parents=True, exist_ok=True)
        artifact_dir = ctx.out_dir / "fuzz_artifacts" / target_name
        artifact_dir.mkdir(parents=True, exist_ok=True)
        env = ledger.build_env(
            target_dir,
            extra={"CARGO_TARGET_DIR": str(target_dir)},
            stable=False,
        )
        done = subprocess.run(
            [
                "cargo",
                "+nightly",
                "fuzz",
                "run",
                "--fuzz-dir",
                str(fuzz_dir),
                target_name,
                str(work_corpus_dir),
                str(seed_corpus_dir),
                "--",
                f"-max_total_time={seconds}",
                f"-rss_limit_mb={rss_mb}",
                f"-artifact_prefix={artifact_dir}/",
                "-print_final_stats=1",
            ],
            cwd=ledger.ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=max(600, seconds * 10),
            check=False,
        )
        crashes = sum(1 for p in artifact_dir.iterdir() if p.is_file())
        runs = _parse_fuzz_runs(done.stdout)
        if done.returncode != 0 or crashes > 0:
            raise RuntimeError(
                f"{target_name} failed (rc={done.returncode}, crashes={crashes}): {done.stdout[-500:]}"
            )
        return {"runs": runs, "crashes": crashes}

    return _run_fuzz


def _run_miri_pass(target_dir, miriflags):
    env = ledger.build_env(
        target_dir,
        extra={"MIRIFLAGS": miriflags, "CARGO_TARGET_DIR": str(target_dir)},
        stable=False,
    )
    commands = [
        ["cargo", "+nightly", "miri", "test", "--locked", "-p", "cares-macros", "--lib"],
        ["cargo", "+nightly", "miri", "test", "--locked", "-p", "cares-macros", "--test", "macros_test"],
        ["cargo", "+nightly", "miri", "test", "--locked", "-p", "cares-macros", "--test", "query_boundaries"],
        ["cargo", "+nightly", "miri", "test", "--locked", "-p", "cares-macros", "--test", "query_compression"],
        ["cargo", "+nightly", "miri", "test", "--locked", "-p", "cares", "--test", "uarch_scalar_contracts"],
    ]
    for flt in PURE_CARES_MIRI_FILTERS:
        commands.append(["cargo", "+nightly", "miri", "test", "--locked", "-p", "cares", "--lib", "--", flt])
    passed = 0
    for cmd in commands:
        done = subprocess.run(
            cmd,
            cwd=ledger.REPOSITORY,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=600,
            check=True,
        )
        for match in re.finditer(r"test result: ok\.\s+(\d+)\s+passed;", done.stdout):
            passed += int(match.group(1))
    return passed


def case_miri_sb_tb_pure_modules(ctx):
    sb_passed = _run_miri_pass(ledger.ROOT / "target/miri_sb", "-Zmiri-strict-provenance")
    tb_passed = _run_miri_pass(
        ledger.ROOT / "target/miri_tb", "-Zmiri-tree-borrows -Zmiri-strict-provenance"
    )
    return {
        "sb_tests_passed": sb_passed,
        "tb_tests_passed": tb_passed,
        "failures": 0,
    }


def _stage_tsan_manifest(stage_dir):
    """Create an isolated staged Cargo.toml + Cargo.lock so -Zbuild-std never mutates tracked lockfiles."""
    stage_dir.mkdir(parents=True, exist_ok=True)
    orig_toml = (ledger.ROOT / "Cargo.toml").read_text(encoding="utf-8")
    cares_path = str(ledger.REPOSITORY / "crates/cares")
    cares_sys_path = str(ledger.REPOSITORY / "crates/cares-sys")
    lib_rs = str(ledger.ROOT / "src/lib.rs")
    bin_rs = str(ledger.ROOT / "src/bin/oom_tsan_driver.rs")
    staged = orig_toml.replace('path = "../crates/cares"', f'path = "{cares_path}"').replace(
        'path = "../crates/cares-sys"', f'path = "{cares_sys_path}"'
    )
    staged += (
        f'\n[lib]\nname = "cares_qualification"\npath = "{lib_rs}"\n\n'
        f'[[bin]]\nname = "oom_tsan_driver"\npath = "{bin_rs}"\n'
    )
    manifest = stage_dir / "Cargo.toml"
    manifest.write_text(staged, encoding="utf-8")
    shutil.copy2(ledger.ROOT / "Cargo.lock", stage_dir / "Cargo.lock")
    return manifest


def _build_asan_driver():
    if "asan_driver" in _BIN_CACHE and _BIN_CACHE["asan_driver"].is_file():
        return _BIN_CACHE["asan_driver"]
    target_dir = ledger.ROOT / "target/asan"
    env = ledger.build_env(
        target_dir,
        extra={
            "RUSTFLAGS": "-Zsanitizer=address",
            "CFLAGS": "-fsanitize=address -fno-omit-frame-pointer",
            "CXXFLAGS": "-fsanitize=address -fno-omit-frame-pointer",
        },
        stable=False,
    )
    subprocess.run(
        [
            "cargo",
            "+nightly",
            "build",
            "--manifest-path",
            str(ledger.ROOT / "Cargo.toml"),
            "-p",
            "cares-qualification",
            "--bin",
            "oom_tsan_driver",
            "--features",
            "no-mimalloc",
            "--locked",
            "--target",
            TARGET_TRIPLE,
            "--target-dir",
            str(target_dir),
        ],
        cwd=ledger.ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        check=True,
    )
    binary = target_dir / TARGET_TRIPLE / "debug/oom_tsan_driver"
    _BIN_CACHE["asan_driver"] = binary
    return binary


def case_asan_lsan_ffi_suite(ctx):
    binary = _build_asan_driver()
    with dns_peers.fast_responder_peer(_responder_bin(), mode="normal", work_dir=ctx.out_dir) as peer:
        done = subprocess.run(
            [
                str(binary),
                "--mode",
                "asan",
                "--port",
                str(peer["port"]),
                "--work-dir",
                str(ctx.out_dir),
            ],
            env=ledger.clean_env({"ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1"}),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        )
    data = json.loads(done.stdout.strip().splitlines()[-1])
    return {
        "checks_passed": data["checks_passed"],
        "sanitizer_errors": data["sanitizer_errors"],
    }


def case_tsan_multithread_lifecycle(ctx):
    target_dir = ledger.ROOT / "target/tsan"
    stage_dir = ctx.out_dir / "tsan_stage"
    staged_manifest = _stage_tsan_manifest(stage_dir)
    env = ledger.build_env(
        target_dir,
        extra={
            "RUSTFLAGS": "-Zsanitizer=thread -Cpanic=abort",
            "CFLAGS": "-fsanitize=thread -fno-omit-frame-pointer",
            "CXXFLAGS": "-fsanitize=thread -fno-omit-frame-pointer",
        },
        stable=False,
    )
    subprocess.run(
        [
            "cargo",
            "+nightly",
            "build",
            "--manifest-path",
            str(staged_manifest),
            "-p",
            "cares-qualification",
            "--bin",
            "oom_tsan_driver",
            "--release",
            "--features",
            "no-mimalloc",
            "--offline",
            "-Zbuild-std=std,panic_abort",
            "--target",
            TARGET_TRIPLE,
            "--target-dir",
            str(target_dir),
        ],
        cwd=stage_dir,
        env=env,
        stdin=subprocess.DEVNULL,
        check=True,
    )
    binary = target_dir / TARGET_TRIPLE / "release/oom_tsan_driver"
    threads = ctx.parameters["tsan_threads"]
    iters = ledger.rule_for(ctx.parameters["tsan_iters"], ctx.mode)
    done = subprocess.run(
        [str(binary), "--mode", "tsan", "--threads", str(threads), "--iters", str(iters)],
        env=ledger.clean_env({"TSAN_OPTIONS": "halt_on_error=1:exitcode=66"}),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=300,
        check=True,
    )
    data = json.loads(done.stdout.strip().splitlines()[-1])
    return {
        "threads": data["threads"],
        "cycles_completed": data["cycles_completed"],
        "sanitizer_errors": data["sanitizer_errors"],
    }


def case_oom_alloc_fault_injection(ctx):
    bin_dir = ledger.build_driver("oom_tsan_driver", profile="release", target_subdir="drivers")
    limit = ledger.rule_for(ctx.parameters["oom_sweep_limit"], ctx.mode)
    with dns_peers.fast_responder_peer(_responder_bin(), mode="normal", work_dir=ctx.out_dir) as peer:
        done = subprocess.run(
            [
                str(bin_dir / "oom_tsan_driver"),
                "--mode",
                "oom",
                "--oom-limit",
                str(limit),
                "--port",
                str(peer["port"]),
            ],
            env=ledger.clean_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        )
    data = json.loads(done.stdout.strip().splitlines()[-1])
    return {
        "injection_points_tested": data["injection_points_tested"],
        "oom_errors_caught": data["oom_errors_caught"],
        "recovery_queries_passed": data["recovery_queries_passed"],
        "failures": data["failures"],
    }


def _run_miri_ub_mutant(ctx):
    """Run a zero-dependency aliasing UB mutant under Miri and assert Miri rejects it."""
    mutant_dir = ctx.out_dir / "miri_ub_mutant"
    src_dir = mutant_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    manifest = mutant_dir / "Cargo.toml"
    manifest.write_text(
        '[workspace]\nresolver = "3"\n\n'
        '[package]\nname = "miri-ub-mutant"\nversion = "0.0.1"\nedition = "2024"\npublish = false\n',
        encoding="utf-8",
    )
    (src_dir / "lib.rs").write_text(
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    #[test]\n"
        "    fn aliasing_ub_mutant() {\n"
        "        let mut x: u32 = 1;\n"
        "        let p1 = &mut x as *mut u32;\n"
        "        let p2 = unsafe { &mut *p1 as *mut u32 };\n"
        "        unsafe {\n"
        "            *p1 = 2;\n"
        "            *p2 = 3;\n"
        "            let _ = *p1;\n"
        "        }\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    target_dir = mutant_dir / "target"
    env = ledger.build_env(
        target_dir,
        extra={"MIRIFLAGS": "-Zmiri-strict-provenance", "CARGO_TARGET_DIR": str(target_dir)},
        stable=False,
    )
    probe = subprocess.run(
        [
            "cargo",
            "+nightly",
            "miri",
            "test",
            "--offline",
            "--manifest-path",
            str(manifest),
            "--target-dir",
            str(target_dir),
        ],
        cwd=mutant_dir,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        timeout=300,
        check=False,
    )
    return int(probe.returncode != 0 and "Undefined Behavior:" in probe.stdout)


def _run_asan_ub_mutant():
    """Run the ASan heap-OOB mutant binary and assert AddressSanitizer kills it."""
    asan_bin = _build_asan_driver()
    probe = subprocess.run(
        [str(asan_bin), "--mode", "neg-asan-mutant"],
        env=ledger.clean_env({"ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1"}),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        timeout=60,
        check=False,
    )
    return int(probe.returncode != 0 and "AddressSanitizer:" in probe.stdout)


def neg_corrupted_rr_or_ub_injected(ctx):
    bin_dir = ledger.build_driver("oom_tsan_driver", profile="release", target_subdir="drivers")
    done = subprocess.run(
        [str(bin_dir / "oom_tsan_driver"), "--mode", "neg-corrupted-rr"],
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    data = json.loads(done.stdout.strip().splitlines()[-1])
    codec_caught = int(data.get("caught") == 1)
    miri_ub_caught = _run_miri_ub_mutant(ctx)
    asan_ub_caught = _run_asan_ub_mutant()
    return {
        "violation": data["violation"],
        "caught": int(codec_caught == 1 and miri_ub_caught == 1 and asan_ub_caught == 1),
        "codec_rejected": data.get("rejected_count", 0),
        "miri_ub_caught": miri_ub_caught,
        "asan_ub_caught": asan_ub_caught,
    }


CASES = {
    f"{SUITE}.fuzz_wire_parse_roundtrip": _make_fuzz_case("fuzz_wire_parse_roundtrip"),
    f"{SUITE}.fuzz_query_table_decode": _make_fuzz_case("fuzz_query_table_decode"),
    f"{SUITE}.fuzz_hosts_and_options": _make_fuzz_case("fuzz_hosts_and_options"),
    f"{SUITE}.fuzz_tcp_stream_framing": _make_fuzz_case("fuzz_tcp_stream_framing"),
    f"{SUITE}.fuzz_state_machine_ops": _make_fuzz_case("fuzz_state_machine_ops"),
    f"{SUITE}.miri_sb_tb_pure_modules": case_miri_sb_tb_pure_modules,
    f"{SUITE}.asan_lsan_ffi_suite": case_asan_lsan_ffi_suite,
    f"{SUITE}.tsan_multithread_lifecycle": case_tsan_multithread_lifecycle,
    f"{SUITE}.oom_alloc_fault_injection": case_oom_alloc_fault_injection,
    f"{SUITE}.neg_corrupted_rr_or_ub_injected": neg_corrupted_rr_or_ub_injected,
}


def main(argv=None):
    return ledger.suite_main(SUITE, CASES, argv)


if __name__ == "__main__":
    sys.exit(main())
