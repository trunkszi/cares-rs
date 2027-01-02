"""Suite 3: proactor_fd_timer_chaos - EventDriven+SqPoll, high-FD/EMFILE/ABA, timer/backpressure, shared-ring, and 2 negative controls."""

import json
import subprocess
import sys

import dns_peers
import ledger

SUITE = "proactor_fd_timer_chaos"
_BIN_CACHE = {}


def _responder_bin():
    if "responder" not in _BIN_CACHE:
        bin_dir = ledger.build_driver("fast_dns_responder", profile="release", target_subdir="drivers")
        _BIN_CACHE["responder"] = bin_dir / "fast_dns_responder"
    return _BIN_CACHE["responder"]


def _chaos_bin():
    if "chaos" not in _BIN_CACHE:
        # Built with unwind profile so callback and readiness-sink panic-poisoning isolation runs catch_unwind.
        bin_dir = ledger.build_driver("chaos_driver", profile="unwind", target_subdir="drivers_unwind")
        _BIN_CACHE["chaos"] = bin_dir / "chaos_driver"
    return _BIN_CACHE["chaos"]


def _run_chaos(*args, timeout=120):
    done = subprocess.run(
        [str(_chaos_bin()), *args],
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )
    return json.loads(done.stdout.strip().splitlines()[-1])


def case_ring_modes_event_and_sqpoll(ctx):
    queries = ledger.rule_for(ctx.parameters["ring_queries"], ctx.mode)
    with dns_peers.fast_responder_peer(_responder_bin(), mode="normal", work_dir=ctx.out_dir) as peer:
        data = _run_chaos(
            "--mode",
            "ring-modes",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
            "--queries",
            str(queries),
        )
    return {
        "event_driven_queries": data["event_driven_queries"],
        "sqpoll_queries": data["sqpoll_queries"],
        "sqpoll_wait_calls": data["sqpoll_wait_calls"],
        "fd_delta": data["fd_delta"],
        "failures": data["failures"],
    }


def case_fd_high_aba_and_quarantine(ctx):
    high_fd = ledger.rule_for(ctx.parameters["high_fd_count"], ctx.mode)
    aba = ledger.rule_for(ctx.parameters["aba_cycles"], ctx.mode)
    with dns_peers.fast_responder_peer(_responder_bin(), mode="normal", work_dir=ctx.out_dir) as peer:
        data = _run_chaos(
            "--mode",
            "fd-aba",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
            "--high-fd-count",
            str(high_fd),
            "--aba-cycles",
            str(aba),
        )
    return {
        "high_fd_checked": data["high_fd_checked"],
        "aba_cycles_passed": data["aba_cycles_passed"],
        "emfile_rollback_passed": data["emfile_rollback_passed"],
        "forged_cqe_rejected": data["forged_cqe_rejected"],
        "fd_delta": data["fd_delta"],
        "failures": data["failures"],
    }


def case_timer_reconcile_and_backpressure(ctx):
    with dns_peers.fast_responder_peer(_responder_bin(), mode="tc-fallback", work_dir=ctx.out_dir) as peer:
        data = _run_chaos(
            "--mode",
            "timer-backpressure",
            "--host",
            peer["host"],
            "--tc-port",
            str(peer["port"]),
        )
    return {
        "blackhole_timeout_ms": data["blackhole_timeout_ms"],
        "tiny_ring_backpressure_passed": data["tiny_ring_backpressure_passed"],
        "fd_delta": data["fd_delta"],
        "failures": data["failures"],
    }


def case_shared_proactor_and_reentrancy(ctx):
    with dns_peers.fast_responder_peer(_responder_bin(), mode="normal", work_dir=ctx.out_dir) as peer:
        data = _run_chaos(
            "--mode",
            "shared-reentrancy",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
        )
    return {
        "shared_resolvers_passed": data["shared_resolvers_passed"],
        "reentrant_submit_passed": data["reentrant_submit_passed"],
        "reentrant_drive_rejected": data["reentrant_drive_rejected"],
        "panic_poison_isolated": data["panic_poison_isolated"],
        "fd_delta": data["fd_delta"],
        "failures": data["failures"],
    }


def neg_fd_or_timer_leak_injected(ctx):
    data = _run_chaos("--neg-fd-leak")
    return {
        "violation": data["violation"],
        "caught": data["caught"],
        "fd_delta": data["fd_delta"],
    }


def neg_stale_cqe_or_reentrant_drive_accepted(ctx):
    with dns_peers.fast_responder_peer(_responder_bin(), mode="normal", work_dir=ctx.out_dir) as peer:
        data = _run_chaos(
            "--neg-stale-cqe",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
        )
    return {
        "violation": data["violation"],
        "caught": data["caught"],
        "baseline_accepted": data["baseline_accepted"],
        "forged_cqe_rejected": data["forged_cqe_rejected"],
        "reentrant_rejected": data["reentrant_rejected"],
        "mutants_rejected": data["mutants_rejected"],
    }


CASES = {
    f"{SUITE}.ring_modes_event_and_sqpoll": case_ring_modes_event_and_sqpoll,
    f"{SUITE}.fd_high_aba_and_quarantine": case_fd_high_aba_and_quarantine,
    f"{SUITE}.timer_reconcile_and_backpressure": case_timer_reconcile_and_backpressure,
    f"{SUITE}.shared_proactor_and_reentrancy": case_shared_proactor_and_reentrancy,
    f"{SUITE}.neg_fd_or_timer_leak_injected": neg_fd_or_timer_leak_injected,
    f"{SUITE}.neg_stale_cqe_or_reentrant_drive_accepted": neg_stale_cqe_or_reentrant_drive_accepted,
}


def main(argv=None):
    return ledger.suite_main(SUITE, CASES, argv)


if __name__ == "__main__":
    sys.exit(main())
