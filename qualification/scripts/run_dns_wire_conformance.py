"""Suite 1: dns_wire_conformance - golden corpus, live dnsmasq/CoreDNS interop, adversarial wire, and 2 negative controls."""

import json
import subprocess
import sys

import dns_peers
import ledger

SUITE = "dns_wire_conformance"
_BIN_CACHE = {}


def _driver():
    if "wire" not in _BIN_CACHE:
        bin_dir = ledger.build_driver("wire_conformance_driver", profile="release", target_subdir="drivers")
        _BIN_CACHE["wire"] = bin_dir / "wire_conformance_driver"
    return _BIN_CACHE["wire"]


def _run_driver(*args, timeout=60):
    done = subprocess.run(
        [str(_driver()), *args],
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )
    return json.loads(done.stdout.strip().splitlines()[-1])


def case_golden_corpus_wire(ctx):
    corpus = ledger.ROOT / "spec" / ctx.parameters["corpus_file"]
    out_json = ctx.out_dir / "golden_corpus_wire.json"
    data = _run_driver("--mode", "corpus", "--corpus", str(corpus), "--out-json", str(out_json))
    return {
        "valid_passed": data["valid_passed"],
        "malformed_rejected": data["malformed_rejected"],
        "roundtrip_passed": data["roundtrip_passed"],
        "failures": data["failures"],
    }


def case_live_dnsmasq_interop(ctx):
    with dns_peers.dnsmasq_peer(ctx.out_dir / "dnsmasq") as peer:
        data = _run_driver(
            "--mode",
            "dnsmasq",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
            "--ipv6-port",
            str(peer["ipv6_port"]),
        )
    return {
        "queries_passed": data["queries_passed"],
        "ipv6_passed": data["ipv6_passed"],
        "tcp_passed": data["tcp_passed"],
        "failures": data["failures"],
    }


def case_live_coredns_interop(ctx):
    with dns_peers.coredns_peer(
        ctx.out_dir / "coredns",
        image=ctx.parameters["coredns_image"],
        expected_digest=ctx.parameters["coredns_digest"],
    ) as peer:
        data = _run_driver(
            "--mode",
            "coredns",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
        )
    return {
        "queries_passed": data["queries_passed"],
        "edns0_passed": data["edns0_passed"],
        "tc_fallback_passed": data["tc_fallback_passed"],
        "stayopen_passed": data["stayopen_passed"],
        "failures": data["failures"],
    }


def case_adversarial_wire_and_tcp_framing(ctx):
    with dns_peers.adversarial_peer() as peer:
        data = _run_driver(
            "--mode",
            "adversarial",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
        )
    return {
        "cases_passed": data["cases_passed"],
        "failures": data["failures"],
    }


def neg_txid_or_qname_spoof_accepted(ctx):
    with dns_peers.adversarial_peer() as peer:
        data = _run_driver(
            "--neg-spoof",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
        )
    return {
        "violation": data["violation"],
        "caught": data["caught"],
    }


def neg_dnssec_mixed_or_truncated_ignored(ctx):
    with dns_peers.adversarial_peer() as peer:
        data = _run_driver(
            "--neg-ignore-tc",
            "--host",
            peer["host"],
            "--port",
            str(peer["port"]),
        )
    return {
        "violation": data["violation"],
        "caught": data["caught"],
    }


CASES = {
    f"{SUITE}.golden_corpus_wire": case_golden_corpus_wire,
    f"{SUITE}.live_dnsmasq_interop": case_live_dnsmasq_interop,
    f"{SUITE}.live_coredns_interop": case_live_coredns_interop,
    f"{SUITE}.adversarial_wire_and_tcp_framing": case_adversarial_wire_and_tcp_framing,
    f"{SUITE}.neg_txid_or_qname_spoof_accepted": neg_txid_or_qname_spoof_accepted,
    f"{SUITE}.neg_dnssec_mixed_or_truncated_ignored": neg_dnssec_mixed_or_truncated_ignored,
}


def main(argv=None):
    return ledger.suite_main(SUITE, CASES, argv)


if __name__ == "__main__":
    sys.exit(main())
