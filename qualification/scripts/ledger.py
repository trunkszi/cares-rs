"""Frozen specifications, ledger records, host protection, and targeted builds for cares-rs."""

import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = ROOT.parent
LOCK_PATH = Path("/run/lock/cares-qual.lock")

# Each canonical suite mapped to its required negative-control count (total = 8).
SUITES = {
    "dns_wire_conformance": 2,
    "compile_abi_dualtrack": 1,
    "proactor_fd_timer_chaos": 2,
    "fuzz_san_miri_oom": 1,
    "resilience_failover_cache": 1,
    "bench_soak_tma_parity": 1,
}
MODES = ("quick", "full")
SCHEMA = "result_schema.json"
CORPUS = "dns_golden_corpus.json"
MATRICES = (
    "wire_abi_matrix.json",
    "chaos_fuzz_matrix.json",
    "resilience_perf_matrix.json",
)
RESULTS = "results.jsonl"
BUILD_JOBS = "3"
TERMINATION_SIGNALS = (signal.SIGTERM, signal.SIGHUP)


class SpecError(ValueError):
    """A frozen specification is altered, incomplete, or inconsistent."""


class HostNetworkError(RuntimeError):
    """The host network is unusable or was mutated during a qualification run."""


@dataclass(frozen=True)
class RunContext:
    """Parameters passed to every suite case function."""

    mode: str
    out_dir: Path
    strict_tools: bool
    parameters: dict


def clean_env(extra=None):
    """Return a child process environment with LD_PRELOAD stripped."""
    env = {**os.environ, **(extra or {})}
    env.pop("LD_PRELOAD", None)
    return env


def cached_cares_dir(stable=False):
    """Return the pre-cached upstream c-ares source tree if present under repository target/."""
    name = "c-ares-v1.34.9" if stable else "c-ares-main"
    candidate = REPOSITORY / "target" / name
    if (candidate / "CMakeLists.txt").is_file() and (candidate / "include/ares.h").is_file():
        return candidate
    return None


def build_env(build_dir, extra=None, *, stable=False):
    """Build environment: bounded parallelism, no rustc wrapper, local tmpdir, no LD_PRELOAD."""
    temporary = Path(build_dir) / "tmp"
    temporary.mkdir(parents=True, exist_ok=True)
    values = {
        "TMPDIR": str(temporary),
        "TMP": str(temporary),
        "TEMP": str(temporary),
        "CARGO_BUILD_JOBS": BUILD_JOBS,
        "CARGO_BUILD_RUSTC_WRAPPER": "",
        "RUSTC_WRAPPER": "",
        "CMAKE_BUILD_PARALLEL_LEVEL": BUILD_JOBS,
    }
    if not (extra and "CARES_DIR" in extra):
        cached = cached_cares_dir(stable=stable)
        if cached is not None:
            values["CARES_DIR"] = str(cached)
    if extra:
        values.update(extra)
    return clean_env(values)


# Termination handling and host lock


def _terminate(signum, _frame):
    for each in TERMINATION_SIGNALS:
        signal.signal(each, signal.SIG_IGN)
    raise SystemExit(128 + signum)


@contextlib.contextmanager
def unwind_on_termination():
    """Convert SIGTERM and SIGHUP into SystemExit so peers, containers, and locks unwind cleanly."""
    previous = {signum: signal.getsignal(signum) for signum in TERMINATION_SIGNALS}
    if _terminate in previous.values():
        yield
        return
    try:
        for signum, handler in previous.items():
            if handler != signal.SIG_IGN:
                signal.signal(signum, _terminate)
        yield
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def _open_lock():
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    while True:
        with contextlib.suppress(FileNotFoundError):
            return os.open(LOCK_PATH, flags)
        with contextlib.suppress(FileExistsError):
            return os.open(LOCK_PATH, flags | os.O_CREAT | os.O_EXCL, 0o644)


@contextlib.contextmanager
def heavy_lock():
    """Serialize heavy qualification runs on this host via /run/lock/cares-qual.lock."""
    prev_qual = os.environ.get("QUAL_LOCK_HELD")
    prev_cares = os.environ.get("CARES_QUAL_LOCK_HELD")
    inherited = prev_qual == "1" or prev_cares == "1"
    descriptor = _open_lock()
    try:
        with contextlib.suppress(BlockingIOError):
            fcntl.flock(descriptor, fcntl.LOCK_EX | (fcntl.LOCK_NB if inherited else 0))
        os.environ["QUAL_LOCK_HELD"] = "1"
        os.environ["CARES_QUAL_LOCK_HELD"] = "1"
        try:
            yield
        finally:
            if prev_qual is None:
                os.environ.pop("QUAL_LOCK_HELD", None)
            else:
                os.environ["QUAL_LOCK_HELD"] = prev_qual
            if prev_cares is None:
                os.environ.pop("CARES_QUAL_LOCK_HELD", None)
            else:
                os.environ["CARES_QUAL_LOCK_HELD"] = prev_cares
    finally:
        os.close(descriptor)


# Host network protection

_DOCKER_INTERFACE = re.compile(r"docker[0-9a-zA-Z_-]*|br-[0-9a-f]+|veth[0-9a-f]+")


def _ip(*arguments):
    out = subprocess.run(
        ["ip", "-j", *arguments],
        env=clean_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    ).stdout
    return json.loads(out or "[]")


def _routes(entries):
    routes = []
    for entry in entries:
        if not _DOCKER_INTERFACE.fullmatch(entry.get("dev", "")):
            stable = {key: value for key, value in entry.items() if key != "expires"}
            stable["flags"] = [
                flag for flag in entry.get("flags", []) if flag not in ("linkdown", "dead")
            ]
            routes.append(json.dumps(stable, sort_keys=True))
    return sorted(routes)


class HostNetGuard:
    """Restrict Python sockets to loopback and verify host routes/rules stay unchanged."""

    depth = 0

    @staticmethod
    def require_loopback(host):
        try:
            if isinstance(host, str) and "%" not in host and ipaddress.ip_address(host).is_loopback:
                return host
        except ValueError:
            pass
        raise HostNetworkError(f"expected a loopback IP literal, got {host!r}")

    @classmethod
    def audit(cls, event, args):
        if not cls.depth:
            return
        if event in ("socket.bind", "socket.connect", "socket.sendto", "socket.sendmsg"):
            sock, address = args
            if sock.family in (socket.AF_INET, socket.AF_INET6) and address is not None:
                cls.require_loopback(address[0])
        elif event in ("socket.getaddrinfo", "socket.gethostbyname"):
            cls.require_loopback(args[0])

    @staticmethod
    def snapshot():
        try:
            loopback = _ip("addr", "show", "lo")
            has_v4 = any(
                addr.get("local") == "127.0.0.1"
                for link in loopback
                for addr in link.get("addr_info", [])
            )
            if not has_v4:
                raise HostNetworkError("loopback interface is missing 127.0.0.1")
            return {
                "loopback interface": loopback,
                "IPv4 routes": _routes(_ip("route", "show")),
                "IPv6 routes": _routes(_ip("-6", "route", "show")),
                "IPv4 rules": _ip("rule", "show"),
                "IPv6 rules": _ip("-6", "rule", "show"),
            }
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise HostNetworkError(f"cannot read host network state: {error}") from error

    def __enter__(self):
        self.before = self.snapshot()
        HostNetGuard.depth += 1
        return self

    def __exit__(self, kind, *_):
        HostNetGuard.depth -= 1
        if kind is not None:
            return
        after = self.snapshot()
        changed = [name for name, value in self.before.items() if after[name] != value]
        if changed:
            raise HostNetworkError(f"host network changed: {', '.join(changed)}")


sys.addaudithook(HostNetGuard.audit)


# Frozen specifications


def _unique_fields(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError("duplicate JSON key")
    return result


def _read_json(name):
    return json.loads((ROOT / "spec" / name).read_text(encoding="utf-8"), object_pairs_hook=_unique_fields)


def _check_sums():
    expected = {SCHEMA, CORPUS, *MATRICES}
    present = {path.name for path in (ROOT / "spec").glob("*.json")}
    listed = {}
    for line in (ROOT / "spec/SHA256SUMS").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        if name in listed or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise SpecError(f"invalid checksum line for {name!r}")
        listed[name] = digest
    if not expected == present == listed.keys():
        raise SpecError("SHA256SUMS does not list exactly the frozen spec files")
    for name, digest in listed.items():
        if hashlib.sha256((ROOT / "spec" / name).read_bytes()).hexdigest() != digest:
            raise SpecError(f"checksum mismatch for {name}")


def rule_for(rule, mode):
    """Return the threshold rule applicable to one mode."""
    return rule[mode] if isinstance(rule, dict) and rule.keys() == set(MODES) else rule


def _is_number(value):
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _valid_rule(rule):
    if isinstance(rule, dict):
        return bool(rule) and rule.keys() <= {"min", "max"} and all(map(_is_number, rule.values()))
    return type(rule) is int


def _requires_work(rules):
    return any((rule.get("min", 0) if isinstance(rule, dict) else rule) > 0 for rule in rules)


def _check_suite(suite, spec):
    if spec.keys() != {"tools", "parameters", "cases", "negative_controls"}:
        raise SpecError(f"unexpected sections for {suite}")
    controls = spec["negative_controls"]
    if not spec["cases"] or len(controls) != SUITES[suite] or spec["cases"].keys() & controls.keys():
        raise SpecError(f"invalid cases or control count for {suite}")
    if not all(
        control.keys() == {"violation", "metrics"} and bool(control["violation"])
        for control in controls.values()
    ):
        raise SpecError(f"invalid negative controls for {suite}")
    for pattern in spec["tools"].values():
        re.compile(pattern)
    metrics = {**spec["cases"], **{case: ctrl["metrics"] for case, ctrl in controls.items()}}
    for case, rules in metrics.items():
        if not re.fullmatch(rf"{suite}\.[a-z0-9_]+", case):
            raise SpecError(f"invalid case name {case}")
        for mode in MODES:
            selected = [rule_for(rule, mode) for rule in rules.values()]
            if not all(map(_valid_rule, selected)) or not _requires_work(selected):
                raise SpecError(f"invalid metric rules for {case} in {mode} mode")


def check_specs():
    """Verify SHA256SUMS and consistency across all frozen specs, returning suite specs in order."""
    try:
        _check_sums()
        specs = {}
        for name in MATRICES:
            data = _read_json(name)
            if specs.keys() & data.keys():
                raise SpecError(f"{name} repeats a suite")
            specs.update(data)
        fields = _read_json(SCHEMA)["properties"]
        if (
            fields["repo"]["const"] != "cares-rs"
            or fields["schema_version"]["const"] != 1
            or fields["status"]["enum"] != ["PASS", "FAIL", "NEG_CAUGHT"]
        ):
            raise SpecError("invalid ledger identity or status vocabulary")
        if (
            specs.keys() != SUITES.keys()
            or fields["suite"]["enum"] != list(SUITES)
            or fields["mode"]["enum"] != list(MODES)
        ):
            raise SpecError("specifications do not match the six canonical suites")
        for suite, spec in specs.items():
            _check_suite(suite, spec)
        return {suite: specs[suite] for suite in SUITES}
    except SpecError:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError, re.error) as error:
        raise SpecError(f"unreadable specification: {error!r}") from error


# Ledger records


_JSON_TYPES = {
    "integer": lambda value: type(value) is int,
    "number": _is_number,
    "string": lambda value: isinstance(value, str),
    "object": lambda value: isinstance(value, dict),
    "null": lambda value: value is None,
}


def validate_record(row):
    """Raise ValueError unless row conforms strictly to result_schema.json."""
    schema = _read_json(SCHEMA)
    if not isinstance(row, dict) or row.keys() != set(schema["required"]):
        raise ValueError("a record must have exactly the required schema fields")
    for name, rule in schema["properties"].items():
        value = row[name]
        types = [rule["type"]] if isinstance(rule["type"], str) else rule["type"]
        if (
            not any(_JSON_TYPES[kind](value) for kind in types)
            or value != rule.get("const", value)
            or value not in rule.get("enum", [value])
            or ("minLength" in rule and len(value) < rule["minLength"])
            or ("minimum" in rule and value < rule["minimum"])
        ):
            raise ValueError(f"invalid {name}: {value!r}")
    json.dumps(row, allow_nan=False)


def record(case_id, mode, status, duration_ms=0, metrics=None, error=None):
    row = {
        "schema_version": 1,
        "repo": "cares-rs",
        "suite": case_id.partition(".")[0],
        "case_id": case_id,
        "mode": mode,
        "status": status,
        "duration_ms": duration_ms,
        "metrics": {} if metrics is None else metrics,
        "error": error,
    }
    validate_record(row)
    return row


def failed_rows(suite, mode, reason):
    """Emit one FAIL row for every required case and control of suite."""
    spec = check_specs()[suite]
    return [record(case, mode, "FAIL", error=reason) for case in (*spec["cases"], *spec["negative_controls"])]


def read_ledger(path):
    rows = []
    with Path(path).open(encoding="utf-8", newline="\n") as lines:
        for number, line in enumerate(lines, 1):
            try:
                row = json.loads(line, object_pairs_hook=_unique_fields)
                validate_record(row)
            except ValueError as error:
                raise ValueError(f"{path}:{number}: {error}") from error
            rows.append(row)
    if not rows:
        raise ValueError(f"{path}: empty ledger")
    return rows


def write_text(path, text):
    """Atomically write text to path via rename."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as stream:
        staged = Path(stream.name)
        try:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
            staged.chmod(0o644)
            staged.replace(path)
        finally:
            staged.unlink(missing_ok=True)


def write_ledger(path, rows):
    rows = list(rows)
    for row in rows:
        validate_record(row)
    write_text(path, "".join(json.dumps(row, allow_nan=False) + "\n" for row in rows))


# Reconciliation


def _meets(value, rule):
    if not _is_number(value):
        return False
    if isinstance(rule, dict):
        return rule.get("min", value) <= value <= rule.get("max", value)
    return value == rule


def _case_problems(spec, case, mode, status, metrics):
    control = spec["negative_controls"].get(case)
    expected = "PASS" if control is None else "NEG_CAUGHT"
    if status != expected:
        return [f"expected {expected}, got {status}"]
    problems = []
    if control is not None and metrics.get("violation") != control["violation"]:
        problems.append(f"expected violation {control['violation']}, got {metrics.get('violation')}")
    rules = spec["cases"][case] if control is None else control["metrics"]
    for name, rule in rules.items():
        if not _meets(metrics.get(name), rule_for(rule, mode)):
            problems.append(f"metric {name} is {metrics.get(name)!r}, required {rule_for(rule, mode)}")
    return problems


def reconcile_ledger(rows, suite, mode, spec):
    """Compare suite rows with frozen specification and return every discrepancy."""
    required = [*spec["cases"], *spec["negative_controls"]]
    problems, seen = [], set()
    for row in rows:
        try:
            validate_record(row)
        except ValueError as error:
            problems.append(f"{suite}: invalid record: {error}")
            continue
        case = row["case_id"]
        if row["status"] != "FAIL" and row["error"] is not None:
            problems.append(f"{case}: unexpected error on non-FAIL status")
        if (row["suite"], row["mode"]) != (suite, mode) or case not in required:
            problems.append(f"{case}: not a {mode} case of {suite}")
            continue
        if case in seen:
            problems.append(f"{case}: repeated")
        seen.add(case)
        reported = f" ({row['error']})" if row["error"] else ""
        problems += [
            f"{case}: {problem}{reported}"
            for problem in _case_problems(spec, case, mode, row["status"], row["metrics"])
        ]
    problems += [f"{case}: missing" for case in required if case not in seen]
    return problems


reconcile = reconcile_ledger


# Suite entrypoint & targeted builds


def _run_case(ctx, spec, case, function):
    started = time.monotonic()
    metrics, error = {}, None
    status = "NEG_CAUGHT" if case in spec["negative_controls"] else "PASS"
    try:
        metrics = function(ctx)
        json.dumps(metrics, allow_nan=False)
        problems = _case_problems(spec, case, ctx.mode, status, metrics)
        error = "; ".join(problems) or None
    except HostNetworkError:
        raise
    except Exception as failure:
        metrics, error = {}, f"case aborted: {failure!r}"
    duration = round((time.monotonic() - started) * 1000, 3)
    return record(case, ctx.mode, "FAIL" if error else status, duration, metrics, error)


def suite_main(suite, functions, argv=None):
    """Standard CLI runner for every qualification pillar script."""
    parser = argparse.ArgumentParser(description=f"Run the {suite} qualification suite.")
    parser.add_argument("--mode", choices=MODES, default="quick")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--strict-tools", action="store_true")
    args = parser.parse_args(argv)
    spec = check_specs()[suite]
    out = args.out_dir.resolve()
    ctx = RunContext(args.mode, out, args.strict_tools, spec["parameters"])
    rows = []
    with unwind_on_termination(), heavy_lock():
        out.mkdir(parents=True, exist_ok=True)
        (out / RESULTS).unlink(missing_ok=True)
        try:
            with HostNetGuard():
                for case, function in functions.items():
                    rows.append(_run_case(ctx, spec, case, function))
                    write_ledger(out / RESULTS, rows)
        except HostNetworkError as error:
            rows = failed_rows(suite, args.mode, str(error))
            write_ledger(out / RESULTS, rows)
    problems = reconcile_ledger(rows, suite, args.mode, spec)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


def build_driver(
    *bins,
    profile="release",
    target_subdir="drivers",
    features=None,
    extra_env=None,
    extra_args=None,
):
    """Build named qualification driver binaries in qualification/target/<subdir>."""
    if not bins or any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]*", name) for name in bins):
        raise ValueError("name individual qualification binaries")
    if profile not in ("debug", "release", "unwind"):
        raise ValueError(f"unsupported profile {profile}")
    directory = ROOT / "target" / target_subdir
    command = [
        "cargo",
        "build",
        "--manifest-path",
        str(ROOT / "Cargo.toml"),
        "-p",
        "cares-qualification",
        "--locked",
        "--target-dir",
        str(directory),
    ]
    if profile == "release":
        command.append("--release")
    elif profile == "unwind":
        command += ["--profile", "unwind"]
    if features:
        command += ["--features", ",".join(features)]
    if extra_args:
        command += list(extra_args)
    for binary in bins:
        command += ["--bin", binary]
    stable = bool(features and "stable" in features)
    subprocess.run(
        command,
        cwd=ROOT,
        env=build_env(directory, extra_env, stable=stable),
        stdin=subprocess.DEVNULL,
        check=True,
    )
    return directory / profile
