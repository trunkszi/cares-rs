"""Inspect and verify all host tools, Docker images, and io_uring SQPOLL support for cares-rs."""

import argparse
import ctypes
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import ledger

BUILD_TOOLS = {
    "rustc-nightly": r"^rustc 1\.[0-9]+\.[0-9]+-nightly\b",
    "cargo": r"^cargo 1\.[0-9]+\.[0-9]+",
}

HOST_TOOLS = {
    "pytest": r"^pytest [0-9]+\.[0-9]+",
    "rumdl": r"^rumdl [0-9]+\.[0-9]+",
    "AMDuProfCLI": r"AMDuProfCLI Version [0-9]+\.[0-9]+",
}

FALLBACKS = {
    "dnsmasq": ("usr/sbin/dnsmasq", "sbin/dnsmasq"),
    "perf": ("usr/lib/linux-tools-*/perf",),
    "AMDuProfCLI": ("usr/local/bin/AMDuProfCLI", "opt/AMDuProf*/bin/AMDuProfCLI"),
    "AMDuProfPcm": ("usr/local/bin/AMDuProfPcm", "opt/AMDuProf*/bin/AMDuProfPcm"),
    "llvm-mca": ("usr/lib/llvm-23/bin/llvm-mca",),
    "llvm-nm": ("usr/lib/llvm-23/bin/llvm-nm",),
    "llvm-objdump": ("usr/lib/llvm-23/bin/llvm-objdump",),
    "ip": ("usr/sbin/ip", "sbin/ip"),
}

VERSION_FLAGS = {"ip": "-V"}

NR_IO_URING_SETUP = 425
IORING_SETUP_SQPOLL = 1 << 1


class Unavailable(Exception):
    """A required tool or capability is missing or unsuitable."""


def _run(*argv, timeout=30, **options):
    try:
        done = subprocess.run(
            [str(part) for part in argv],
            env=ledger.clean_env({"LC_ALL": "C"}),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            **options,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Unavailable(str(error)) from error
    if done.returncode:
        raise Unavailable(done.stdout.strip()[-300:] or f"{argv[0]} exited with {done.returncode}")
    return done.stdout.strip()


def _candidates(name, root="/"):
    paths = []
    # Prefer LLVM 23 binaries directly before generic PATH wrappers.
    if name.startswith("llvm-"):
        for pattern in FALLBACKS.get(name, ()):
            paths += sorted(Path(root).glob(pattern), reverse=True)
    if found := shutil.which(name):
        paths.append(Path(found))
    if not name.startswith("llvm-"):
        for pattern in FALLBACKS.get(name, ()):
            paths += sorted(Path(root).glob(pattern), reverse=True)
    deduped = []
    seen = set()
    for path in paths:
        key = str(path)
        if key not in seen:
            seen.add(key)
            deduped.append(path)
    return deduped


def find_tool(name, pattern="", root="/"):
    """Return (path, version_line) for the first candidate matching pattern."""
    reasons = []
    for path in _candidates(name, root):
        if not path.is_file():
            continue
        try:
            text = _run(path, VERSION_FLAGS.get(name, "--version"))
        except Unavailable as error:
            reasons.append(f"{path}: {error}")
            continue
        match = re.search(pattern, text, re.MULTILINE)
        if match:
            line_start = text.rfind("\n", 0, match.start()) + 1
            line = text[line_start:].partition("\n")[0].strip()
            return path, line
        reasons.append(f"{path}: version does not match {pattern}")
    raise Unavailable("; ".join(reasons) or "not found")


def _find_rustc_nightly(pattern):
    rustc = shutil.which("rustc")
    if not rustc:
        raise Unavailable("rustc not found")
    text = _run(rustc, "--version")
    if not re.search(pattern, text, re.MULTILINE):
        text = _run(rustc, "+nightly", "--version")
    if not re.search(pattern, text, re.MULTILINE):
        raise Unavailable(f"{rustc}: version does not match {pattern}")
    return Path(rustc), text.splitlines()[0].strip()


def _find_cargo_subcommand(subcommand, pattern, use_nightly=False):
    cargo = shutil.which("cargo")
    if not cargo:
        raise Unavailable("cargo not found")
    argv = [cargo, "+nightly", subcommand, "--version"] if use_nightly else [cargo, subcommand, "--version"]
    text = _run(*argv)
    if not re.search(pattern, text, re.MULTILINE):
        raise Unavailable(f"cargo {subcommand}: version does not match {pattern}")
    return Path(cargo), text.splitlines()[0].strip()


def _find_coredns_image(pattern):
    specs = ledger.check_specs()
    image = specs["dns_wire_conformance"]["parameters"]["coredns_image"]
    docker = shutil.which("docker")
    if not docker:
        raise Unavailable("docker not found")
    out = _run(docker, "image", "inspect", image, "--format", "{{range .RepoDigests}}{{.}}\n{{end}}")
    for line in out.splitlines():
        _, sep, digest = line.strip().partition("@")
        candidate = digest if sep else line.strip()
        if re.search(pattern, candidate):
            return Path(docker), candidate
    raise Unavailable(f"{image} digest does not match {pattern} (got: {out!r})")


def _probe_io_uring_sqpoll(pattern):
    class IoUringParams(ctypes.Structure):
        _fields_ = [
            ("sq_entries", ctypes.c_uint32),
            ("cq_entries", ctypes.c_uint32),
            ("flags", ctypes.c_uint32),
            ("pad", ctypes.c_uint8 * 108),
        ]

    libc = ctypes.CDLL(None, use_errno=True)
    params = IoUringParams()
    params.flags = IORING_SETUP_SQPOLL
    fd = libc.syscall(NR_IO_URING_SETUP, 8, ctypes.byref(params))
    if fd < 0:
        err = ctypes.get_errno()
        raise Unavailable(f"io_uring_setup(SQPOLL) failed with errno {err}: {os.strerror(err)}")
    os.close(fd)
    token = "sqpoll_supported"
    if not re.search(pattern, token):
        raise Unavailable(f"io_uring SQPOLL status did not match {pattern}")
    return Path("/proc/sys/kernel"), token


def _git_identity():
    """Return (HEAD commit SHA, HEAD^{tree} SHA) for cryptographic reproducibility."""
    head_sha = None
    tree_sha = None
    try:
        head_sha = _run("git", "rev-parse", "HEAD", cwd=ledger.REPOSITORY)
        tree_sha = _run("git", "rev-parse", "HEAD^{tree}", cwd=ledger.REPOSITORY)
    except Unavailable:
        pass
    return head_sha, tree_sha


def inspect(suites):
    """Inspect all tools required by suites without stopping at the first error."""
    specs = ledger.check_specs()
    required = dict(BUILD_TOOLS)
    if set(suites) == set(ledger.SUITES):
        required |= HOST_TOOLS
    for suite in suites:
        required |= specs[suite]["tools"]
    special = {
        "rustc-nightly": _find_rustc_nightly,
        "cargo-miri": lambda pat: _find_cargo_subcommand("miri", pat, use_nightly=True),
        "cargo-fuzz": lambda pat: _find_cargo_subcommand("fuzz", pat),
        "cargo-nextest": lambda pat: _find_cargo_subcommand("nextest", pat),
        "cargo-deny": lambda pat: _find_cargo_subcommand("deny", pat),
        "coredns-image": _find_coredns_image,
        "io_uring-sqpoll": _probe_io_uring_sqpoll,
    }
    git_head_sha, git_tree_sha = _git_identity()
    report = {
        "git_head_sha": git_head_sha,
        "git_tree_sha": git_tree_sha,
        "tools": {},
        "errors": [],
    }
    for name, pattern in sorted(required.items()):
        entry = {"required": True, "path": None, "version": None, "error": None}
        try:
            path, entry["version"] = special[name](pattern) if name in special else find_tool(name, pattern)
            entry["path"] = str(path)
        except Unavailable as error:
            entry["error"] = str(error)
            report["errors"].append(f"{name}: {error}")
        report["tools"][name] = entry
    report["ready"] = not report["errors"]
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="inspect host tools without modifying the host")
    parser.add_argument("--strict-tools", action="store_true", help="exit 2 when any required tool is unavailable")
    parser.add_argument("--suite", choices=("all", *ledger.SUITES), default="all")
    parser.add_argument("--json", action="store_true", help="print report as JSON")
    parser.add_argument("--out", type=Path, default=ledger.ROOT / "out/host.json", help="output path for host.json")
    args = parser.parse_args(argv)
    try:
        report = inspect(ledger.SUITES if args.suite == "all" else (args.suite,))
    except ledger.SpecError as error:
        report = {"tools": {}, "errors": [str(error)], "ready": False}
    if args.out:
        ledger.write_text(args.out, json.dumps(report, indent=2, sort_keys=True) + "\n")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for name, entry in report["tools"].items():
            print(f"{name}: {entry['version'] or entry['error']}")
        print("\n".join(report["errors"]) or "All required tools are available.")
    if not report["ready"] and (args.strict_tools or args.check):
        return 2
    return 0 if report["ready"] else 2


if __name__ == "__main__":
    sys.exit(main())
