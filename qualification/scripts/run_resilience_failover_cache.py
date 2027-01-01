"""Suite 5: resilience_failover_cache - multi-upstream failover, 10k cache TTL & /etc/hosts, dual-stack/cancel storm, and 1 negative control."""

import json
import subprocess
import sys

import dns_peers
import ledger

SUITE = "resilience_failover_cache"
_BIN_CACHE = {}


def _bins():
    if "driver" not in _BIN_CACHE:
        bin_dir = ledger.build_driver(
            "fast_dns_responder", "resilience_driver", profile="release", target_subdir="drivers"
        )
        _BIN_CACHE["responder"] = bin_dir / "fast_dns_responder"
        _BIN_CACHE["driver"] = bin_dir / "resilience_driver"
    return _BIN_CACHE["responder"], _BIN_CACHE["driver"]


def _run_driver(*args, timeout=120):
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


def case_multi_upstream_failover(ctx):
    responder, _ = _bins()
    with (
        dns_peers.fast_responder_peer(responder, mode="normal", work_dir=ctx.out_dir) as healthy,
        dns_peers.fast_responder_peer(responder, mode="servfail", work_dir=ctx.out_dir) as servfail,
    ):
        data = _run_driver(
            "--mode",
            "failover",
            "--healthy-port",
            str(healthy["port"]),
            "--servfail-port",
            str(servfail["port"]),
        )
    return {
        "failover_queries_passed": data["failover_queries_passed"],
        "server_state_fail_events": data["server_state_fail_events"],
        "server_state_ok_events": data["server_state_ok_events"],
        "reinit_passed": data["reinit_passed"],
        "failures": data["failures"],
    }


def case_cache_ttl_and_neg_contract(ctx):
    hits = ledger.rule_for(ctx.parameters["cache_hit_queries"], ctx.mode)
    data = _run_driver(
        "--mode",
        "cache",
        "--cache-hits",
        str(hits),
        "--work-dir",
        str(ctx.out_dir),
    )
    return {
        "cache_hits_passed": data["cache_hits_passed"],
        "wire_queries_during_cache": data["wire_queries_during_cache"],
        "hosts_lookup_passed": data["hosts_lookup_passed"],
        "active_slots_after": data["active_slots_after"],
        "failures": data["failures"],
    }


def case_dual_stack_and_cancel_storm(ctx):
    responder, _ = _bins()
    storm = ledger.rule_for(ctx.parameters["cancel_storm_queries"], ctx.mode)
    with dns_peers.fast_responder_peer(responder, mode="normal", work_dir=ctx.out_dir) as healthy:
        data = _run_driver(
            "--mode",
            "dual-stack-cancel",
            "--healthy-port",
            str(healthy["port"]),
            "--cancel-storm",
            str(storm),
        )
    return {
        "dual_stack_partial_passed": data["dual_stack_partial_passed"],
        "cancel_storm_submitted": data["cancel_storm_submitted"],
        "post_storm_queries_passed": data["post_storm_queries_passed"],
        "fd_delta": data["fd_delta"],
        "failures": data["failures"],
    }


def neg_cache_servfail_or_slot_exhaustion(ctx):
    responder, _ = _bins()
    with (
        dns_peers.fast_responder_peer(responder, mode="normal", work_dir=ctx.out_dir) as healthy,
        dns_peers.fast_responder_peer(responder, mode="servfail", work_dir=ctx.out_dir) as servfail,
    ):
        data = _run_driver(
            "--neg-slot-exhaustion",
            "--healthy-port",
            str(healthy["port"]),
            "--servfail-port",
            str(servfail["port"]),
        )
    return {
        "violation": data["violation"],
        "caught": data["caught"],
    }


CASES = {
    f"{SUITE}.multi_upstream_failover": case_multi_upstream_failover,
    f"{SUITE}.cache_ttl_and_neg_contract": case_cache_ttl_and_neg_contract,
    f"{SUITE}.dual_stack_and_cancel_storm": case_dual_stack_and_cancel_storm,
    f"{SUITE}.neg_cache_servfail_or_slot_exhaustion": neg_cache_servfail_or_slot_exhaustion,
}


def main(argv=None):
    return ledger.suite_main(SUITE, CASES, argv)


if __name__ == "__main__":
    sys.exit(main())
