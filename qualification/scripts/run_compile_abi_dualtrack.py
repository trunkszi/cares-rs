"""Suite 2: compile_abi_dualtrack - threadless static ABI, dual c-ares tracks, macro hygiene, musl/deny, and 1 negative control."""

import re
import shutil
import subprocess
import sys
from pathlib import Path

import ledger
import prepare_host

SUITE = "compile_abi_dualtrack"
PTHREAD_FORBIDDEN = ("pthread_create", "pthread_join", "pthread_mutex_init")


def _run(cmd, *, cwd=ledger.REPOSITORY, env=None, timeout=600, check=True):
    return subprocess.run(
        [str(part) for part in cmd],
        cwd=cwd,
        env=env or ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
    )


def _check_threadless_header(config_text):
    """Return True if ares_config.h defines CARES_THREADS (violating threadless build contract)."""
    for line in config_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#define"):
            tokens = stripped[len("#define") :].split()
            if tokens and tokens[0] == "CARES_THREADS":
                return True
    return False


def audit_threadless_and_symbols(ares_config_text, libcares_nm_text, rlib_nm_text):
    """Shared threadless/static/symbol audit exercised by both positive audit and negative control."""
    has_threads_define = _check_threadless_header(ares_config_text)
    pthread_refs = 0
    for line in libcares_nm_text.splitlines():
        tokens = line.split()
        if not tokens:
            continue
        sym = tokens[-1].split("@", 1)[0]
        if sym in PTHREAD_FORBIDDEN:
            pthread_refs += 1
    abi_probe_hits = sum(
        1
        for text in (libcares_nm_text, rlib_nm_text)
        for line in text.splitlines()
        if "abi_probe" in line
    )
    return {
        "ares_config_threadless": int(not has_threads_define),
        "pthread_refs_in_libcares": pthread_refs,
        "abi_probe_symbols_in_release": abi_probe_hits,
        "passed": (not has_threads_define) and pthread_refs == 0 and abi_probe_hits == 0,
    }


def discover_dep_dirs(profile_dir):
    """Discover dependency search paths across both conventional deps/ and Cargo 1.103 separated build/ layouts."""
    profile = Path(profile_dir)
    dirs = []
    deps = profile / "deps"
    if deps.is_dir():
        dirs.append(deps)
    build = profile / "build"
    if build.is_dir():
        for pkg in sorted(build.iterdir()):
            if not pkg.is_dir():
                continue
            direct_out = pkg / "out"
            if direct_out.is_dir():
                dirs.append(direct_out)
            for variant in sorted(pkg.iterdir()):
                out = variant / "out"
                if out.is_dir():
                    dirs.append(out)
    return dirs


def discover_cares_artifacts(profile_dir):
    """Locate libcares.a, ares_config.h, libcares_sys*.rlib, and libcares*.rmeta across Cargo layouts."""
    profile = Path(profile_dir)
    dep_dirs = discover_dep_dirs(profile)
    rlibs, rmetas, archives, configs = [], [], [], []
    for search_dir in [profile, *dep_dirs]:
        if not search_dir.is_dir():
            continue
        for item in search_dir.glob("libcares_sys*.rlib"):
            if item.is_file() and item.stat().st_size > 0:
                rlibs.append(item)
        for item in search_dir.glob("libcares-*.rmeta"):
            if item.is_file() and item.stat().st_size > 0:
                rmetas.append(item)
        lib_a = search_dir / "lib/libcares.a"
        if lib_a.is_file():
            archives.append(lib_a)
        cfg_h = search_dir / "build/ares_config.h"
        if cfg_h.is_file():
            configs.append(cfg_h)
    # Sort newest first so the current build's artifact wins.
    key = lambda p: p.stat().st_mtime
    return {
        "dep_dirs": dep_dirs,
        "rlibs": sorted(set(rlibs), key=key, reverse=True),
        "rmetas": sorted(set(rmetas), key=key, reverse=True),
        "archives": sorted(set(archives), key=key, reverse=True),
        "configs": sorted(set(configs), key=key, reverse=True),
    }


def case_static_threadless_audit(ctx):
    target_dir = ledger.ROOT / "target/abi_release"
    env = ledger.build_env(target_dir, stable=False)
    _run(
        [
            "cargo",
            "nextest",
            "run",
            "--locked",
            "-p",
            "cares-sys",
            "--test",
            "abi_and_symbols",
            "--target-dir",
            str(target_dir),
            "-E",
            "test(=static_library_has_no_thread_support)",
        ],
        env=env,
    )
    _run(
        [
            "cargo",
            "build",
            "--locked",
            "--release",
            "-p",
            "cares-sys",
            "--lib",
            "--target-dir",
            str(target_dir),
        ],
        env=env,
    )
    driver_dir = ledger.build_driver("wire_conformance_driver", profile="release", target_subdir="drivers")
    driver_bin = driver_dir / "wire_conformance_driver"
    ldd_out = _run(["ldd", str(driver_bin)], env=ledger.clean_env()).stdout
    shared_cares = sum(1 for line in ldd_out.splitlines() if "libcares.so" in line)

    llvm_nm, _ = prepare_host.find_tool("llvm-nm", r"LLVM version 23\.")
    artifacts = discover_cares_artifacts(target_dir / "release")
    if not artifacts["configs"] or not artifacts["archives"] or not artifacts["rlibs"]:
        raise RuntimeError(
            f"missing release cares-sys artifacts under {target_dir / 'release'}: "
            f"configs={len(artifacts['configs'])} archives={len(artifacts['archives'])} rlibs={len(artifacts['rlibs'])}"
        )
    ares_config_text = artifacts["configs"][0].read_text(encoding="utf-8", errors="replace")
    libcares_nm = _run([str(llvm_nm), str(artifacts["archives"][0])], env=ledger.clean_env()).stdout
    rlib_nm = _run([str(llvm_nm), "--defined-only", str(artifacts["rlibs"][0])], env=ledger.clean_env()).stdout
    audit = audit_threadless_and_symbols(ares_config_text, libcares_nm, rlib_nm)

    checks_passed = (
        1
        + audit["ares_config_threadless"]
        + int(audit["pthread_refs_in_libcares"] == 0)
        + int(shared_cares == 0)
        + int(audit["abi_probe_symbols_in_release"] == 0)
    )
    return {
        "threadsafety_false": 1,
        "ares_config_threadless": audit["ares_config_threadless"],
        "pthread_refs_in_libcares": audit["pthread_refs_in_libcares"],
        "shared_libcares_deps": shared_cares,
        "abi_probe_symbols_in_release": audit["abi_probe_symbols_in_release"],
        "checks_passed": checks_passed,
    }


def _run_track_tests(track_name, *, stable):
    target_dir = ledger.ROOT / f"target/track_{track_name.replace('-', '_')}"
    env = ledger.build_env(target_dir, stable=stable)
    feat_args = ["--no-default-features", "--features", "stable"] if stable else []
    _run(
        [
            "cargo",
            "nextest",
            "run",
            "--locked",
            "-p",
            "cares-sys",
            "--test",
            "abi_and_symbols",
            *feat_args,
            "--target-dir",
            str(target_dir),
        ],
        env=env,
    )
    _run(
        [
            "cargo",
            "nextest",
            "run",
            "--locked",
            "-p",
            "cares",
            "--lib",
            *feat_args,
            "--target-dir",
            str(target_dir),
            "-E",
            "test(=record_rr::tests::unordered_service_parameters_are_rejected_on_write_and_read) "
            "| test(=record_rr::tests::rfc8659_empty_caa_value_round_trips)",
        ],
        env=env,
    )
    _run(
        [
            "cargo",
            "nextest",
            "run",
            "--locked",
            "-p",
            "cares",
            "--test",
            "dnssec_wire",
            *feat_args,
            "--target-dir",
            str(target_dir),
        ],
        env=env,
    )


def case_dual_cares_track_abi(ctx):
    tracks_passed = 0
    svcb_verified = 0
    for track, stable in (("pre-release", False), ("stable", True)):
        _run_track_tests(track, stable=stable)
        tracks_passed += 1
        svcb_verified += 1
    return {
        "tracks_passed": tracks_passed,
        "svcb_ordering_verified": svcb_verified,
        "failures": 0,
    }


def case_compile_contracts_and_hygiene(ctx):
    contracts_dir = ledger.ROOT / "target/contracts"
    _run(
        [
            "cargo",
            "nextest",
            "run",
            "--locked",
            "-p",
            "cares",
            "--test",
            "compile_contracts",
            "--target-dir",
            str(contracts_dir),
        ],
        env=ledger.build_env(contracts_dir, stable=False),
    )
    hygiene_dir = ledger.ROOT / "target/hygiene"
    hygiene_manifest = ledger.ROOT / "consumers/hygiene_check/Cargo.toml"
    _run(
        [
            "cargo",
            "nextest",
            "run",
            "--manifest-path",
            str(hygiene_manifest),
            "-p",
            "hygiene-check",
            "--lib",
            "--locked",
            "--target-dir",
            str(hygiene_dir),
        ],
        cwd=ledger.ROOT / "consumers/hygiene_check",
        env=ledger.build_env(hygiene_dir, stable=False),
    )
    return {
        "compile_contracts_passed": 1,
        "hygiene_check_passed": 1,
        "failures": 0,
    }


def case_musl_static_and_deny_audit(ctx):
    musl_target = ctx.parameters["musl_target"]
    musl_dir = ledger.ROOT / "target/musl_check"
    extra = {}
    if shutil.which("musl-gcc"):
        extra["CC_x86_64_unknown_linux_musl"] = "musl-gcc"
    _run(
        [
            "cargo",
            "check",
            "--locked",
            "-p",
            "cares",
            "--lib",
            "--target",
            musl_target,
            "--target-dir",
            str(musl_dir),
        ],
        env=ledger.build_env(musl_dir, extra=extra, stable=False),
    )
    _run(
        ["cargo", "deny", "--offline", "check", "sources", "licenses"],
        cwd=ledger.REPOSITORY,
        env=ledger.clean_env(),
    )
    return {
        "musl_check_passed": 1,
        "deny_sources_licenses_passed": 1,
        "failures": 0,
    }


def neg_threaded_cares_or_abi_escape(ctx):
    # 1. Feed mutated ares_config.h (#define CARES_THREADS 1) and mutated symbol table (U pthread_create)
    #    through the EXACT SAME shared audit helper used by case_static_threadless_audit.
    threaded_header_audit = audit_threadless_and_symbols("/* mutated */\n#define CARES_THREADS 1\n", "", "")
    pthread_sym_audit = audit_threadless_and_symbols("", "                 U pthread_create\n", "")
    header_caught = not threaded_header_audit["passed"] and threaded_header_audit["ares_config_threadless"] == 0
    pthread_caught = not pthread_sym_audit["passed"] and pthread_sym_audit["pthread_refs_in_libcares"] == 1

    # 2. Compile record_escape.rs against built cares metadata using ALL Cargo 1.103 separated dep dirs,
    #    verifying rustc rejects it specifically with a borrow-checker lifetime error (never E0463).
    contracts_dir = ledger.ROOT / "target/contracts"
    _run(
        [
            "cargo",
            "build",
            "--locked",
            "-p",
            "cares",
            "--lib",
            "--target-dir",
            str(contracts_dir),
        ],
        env=ledger.build_env(contracts_dir, stable=False),
    )
    artifacts = discover_cares_artifacts(contracts_dir / "debug")
    escape_rejected = False
    if artifacts["rmetas"]:
        fixture = ledger.REPOSITORY / "crates/cares/tests/fixtures/compile/record_escape.rs"
        out_meta = ctx.out_dir / "neg_record_escape.rmeta"
        dep_flags = []
        for dep_dir in artifacts["dep_dirs"]:
            dep_flags.extend(["-L", f"dependency={dep_dir}"])
        probe = _run(
            [
                "rustc",
                "--edition=2024",
                "--crate-type=lib",
                "--emit=metadata",
                "--crate-name=neg_escape_probe",
                *dep_flags,
                "--extern",
                f"cares={artifacts['rmetas'][0]}",
                str(fixture),
                "-o",
                str(out_meta),
            ],
            env=ledger.clean_env(),
            check=False,
        )
        out_meta.unlink(missing_ok=True)
        escape_rejected = (
            probe.returncode != 0
            and "E0463" not in probe.stderr
            and bool(re.search(r"lifetime may not live long enough|borrowed data escapes", probe.stderr))
        )
    return {
        "violation": "threaded_cares_or_abi_escape",
        "caught": int(header_caught and pthread_caught and escape_rejected),
    }


CASES = {
    f"{SUITE}.static_threadless_audit": case_static_threadless_audit,
    f"{SUITE}.dual_cares_track_abi": case_dual_cares_track_abi,
    f"{SUITE}.compile_contracts_and_hygiene": case_compile_contracts_and_hygiene,
    f"{SUITE}.musl_static_and_deny_audit": case_musl_static_and_deny_audit,
    f"{SUITE}.neg_threaded_cares_or_abi_escape": neg_threaded_cares_or_abi_escape,
}


def main(argv=None):
    return ledger.suite_main(SUITE, CASES, argv)


if __name__ == "__main__":
    sys.exit(main())
