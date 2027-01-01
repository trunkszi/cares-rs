"""Offline tests for dns_peers, run_dns_wire_conformance, and run_compile_abi_dualtrack (mocking subprocess.run)."""

import contextlib
import json
import socket
import struct
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import dns_peers  # noqa: E402
import ledger  # noqa: E402
import prepare_host  # noqa: E402
import run_compile_abi_dualtrack as abi_runner  # noqa: E402
import run_dns_wire_conformance as wire_runner  # noqa: E402


def _make_query(txid, name, qtype=1):
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = dns_peers._encode_name(name)
    return header + qname + struct.pack("!HH", qtype, 1)


def _ok(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(args=["mock"], returncode=returncode, stdout=stdout, stderr=stderr)


def test_pick_loopback_port_ipv6_probe_fallback(monkeypatch):
    monkeypatch.setattr(dns_peers, "has_ipv6_loopback", lambda: False)
    port = dns_peers.pick_loopback_port("127.0.0.1", check_ipv6=True)
    assert isinstance(port, int) and port > 0


def test_adversarial_peer_udp_and_tcp_fault_injection():
    with dns_peers.adversarial_peer() as peer:
        host, port = peer["host"], peer["port"]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2.0)
            sock.sendto(_make_query(0x1111, "txid-spoof.adv.test"), (host, port))
            p1, _ = sock.recvfrom(512)
            p2, _ = sock.recvfrom(512)
            assert struct.unpack("!H", p1[:2])[0] != 0x1111
            assert struct.unpack("!H", p2[:2])[0] == 0x1111

            sock.sendto(_make_query(0x2222, "comp-loop.adv.test"), (host, port))
            loop_pkt, _ = sock.recvfrom(512)
            assert loop_pkt[12:14] == b"\xc0\x0c"

            sock.sendto(_make_query(0x3333, "servfail.adv.test"), (host, port))
            sf, _ = sock.recvfrom(512)
            assert (sf[3] & 0x0F) == 2

            sock.sendto(_make_query(0x4444, "nxdomain.adv.test"), (host, port))
            nx, _ = sock.recvfrom(512)
            assert (nx[3] & 0x0F) == 3

            sock.sendto(_make_query(0x5555, "CaSe0X20.AdV.tEsT"), (host, port))
            c0x20, _ = sock.recvfrom(512)
            assert b"CaSe0X20" in c0x20

            sock.sendto(_make_query(0x6666, "tc-only.adv.test"), (host, port))
            tc, _ = sock.recvfrom(512)
            assert (tc[2] & 0x02) != 0

        with socket.create_connection((host, port), timeout=2.0) as tcp:
            q = _make_query(0x7777, "tcp-frag.adv.test")
            tcp.sendall(struct.pack("!H", len(q)) + q)
            hdr = dns_peers.AdversarialDnsPeer._recv_exact(tcp, 2)
            assert hdr is not None
            length = struct.unpack("!H", hdr)[0]
            body = dns_peers.AdversarialDnsPeer._recv_exact(tcp, length)
            assert body is not None and struct.unpack("!H", body[:2])[0] == 0x7777


def test_wire_conformance_runner_via_subprocess_mock(tmp_path, monkeypatch):
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "qual.lock")
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: {}))
    monkeypatch.setattr(wire_runner, "_driver", lambda: tmp_path / "wire_conformance_driver")

    @contextlib.contextmanager
    def fake_peer(*_a, **_kw):
        yield {"host": "127.0.0.1", "port": 15353, "ipv6_port": 15353}

    monkeypatch.setattr(dns_peers, "dnsmasq_peer", fake_peer)
    monkeypatch.setattr(dns_peers, "coredns_peer", fake_peer)
    monkeypatch.setattr(dns_peers, "adversarial_peer", fake_peer)

    spoof_caught = 1

    def fake_subproc(cmd, **_kw):
        if "--neg-spoof" in cmd:
            return _ok(json.dumps({"violation": "spoof_response_accepted", "caught": spoof_caught}))
        if "--neg-ignore-tc" in cmd:
            return _ok(json.dumps({"violation": "truncated_or_dnssec_mishandled", "caught": 1}))
        mode = cmd[cmd.index("--mode") + 1]
        payload = {
            "corpus": {"valid_passed": 14, "malformed_rejected": 3, "roundtrip_passed": 14, "failures": 0},
            "dnsmasq": {"queries_passed": 10, "ipv6_passed": 1, "tcp_passed": 1, "failures": 0},
            "coredns": {"queries_passed": 12, "edns0_passed": 1, "tc_fallback_passed": 1, "stayopen_passed": 1, "failures": 0},
            "adversarial": {"cases_passed": 9, "failures": 0},
        }[mode]
        return _ok(json.dumps(payload))

    monkeypatch.setattr(wire_runner.subprocess, "run", fake_subproc)
    out = tmp_path / "wire_ok"
    assert wire_runner.main(["--mode", "quick", "--out-dir", str(out)]) == 0
    rows = ledger.read_ledger(out / "results.jsonl")
    assert sum(1 for r in rows if r["status"] == "NEG_CAUGHT") == 2

    spoof_caught = 0
    assert wire_runner.main(["--mode", "quick", "--out-dir", str(tmp_path / "wire_fail")]) == 1


def test_compile_abi_separated_layout_audit_and_subprocess_mock(tmp_path, monkeypatch):
    # Verify shared audit helper catches both #define CARES_THREADS and pthread_create and abi_probe.
    clean = abi_runner.audit_threadless_and_symbols("/* #undef CARES_THREADS */\n", "T ares_init\n", "T cares_fn\n")
    assert clean["passed"] is True
    bad_hdr = abi_runner.audit_threadless_and_symbols("#define CARES_THREADS 1\n", "", "")
    assert bad_hdr["passed"] is False and bad_hdr["ares_config_threadless"] == 0
    bad_pt = abi_runner.audit_threadless_and_symbols("", "                 U pthread_create\n", "")
    assert bad_pt["passed"] is False and bad_pt["pthread_refs_in_libcares"] == 1
    bad_probe = abi_runner.audit_threadless_and_symbols("", "", "T abi_probe_symbol\n")
    assert bad_probe["passed"] is False and bad_probe["abi_probe_symbols_in_release"] == 1

    # Populate a fake Cargo 1.103 separated build/ layout under tmp_path/target.
    fake_root = tmp_path / "qual_root"
    (fake_root / "spec").mkdir(parents=True)
    for src in (ledger.ROOT / "spec").iterdir():
        (fake_root / "spec" / src.name).write_bytes(src.read_bytes())
    (fake_root / "consumers/hygiene_check").mkdir(parents=True)
    (fake_root / "consumers/hygiene_check/Cargo.toml").write_text("[package]\n", encoding="utf-8")

    rel_sys_out = fake_root / "target/abi_release/release/build/cares-sys/abc123/out"
    (rel_sys_out / "build").mkdir(parents=True)
    (rel_sys_out / "lib").mkdir(parents=True)
    (rel_sys_out / "build/ares_config.h").write_text("/* #undef CARES_THREADS */\n", encoding="utf-8")
    (rel_sys_out / "lib/libcares.a").write_bytes(b"!<arch>\n")
    (rel_sys_out / "libcares_sys-abc123.rlib").write_bytes(b"rlib")

    dbg_cares_out = fake_root / "target/contracts/debug/build/cares/def456/out"
    dbg_cares_out.mkdir(parents=True)
    (dbg_cares_out / "libcares-def456.rmeta").write_bytes(b"rmeta")

    arts = abi_runner.discover_cares_artifacts(fake_root / "target/abi_release/release")
    assert len(arts["configs"]) == 1 and len(arts["archives"]) == 1 and len(arts["rlibs"]) == 1

    monkeypatch.setattr(ledger, "ROOT", fake_root)
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "qual.lock")
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: {}))
    monkeypatch.setattr(ledger, "build_driver", lambda *_a, **_kw: fake_root / "target/drivers/release")
    monkeypatch.setattr(prepare_host, "find_tool", lambda name, _pat: (Path(f"/usr/bin/{name}"), "LLVM version 23.0.0"))

    rustc_stderr = "error: lifetime may not live long enough"
    seen_rustc_cmds = []

    def fake_subproc(cmd, **_kw):
        prog = Path(cmd[0]).name
        if prog == "ldd":
            return _ok("libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6\n")
        if prog == "llvm-nm":
            return _ok("0000000000000000 T ares_init\n")
        if prog == "rustc":
            seen_rustc_cmds.append(cmd)
            return _ok(stderr=rustc_stderr, returncode=1)
        return _ok("ok\n")

    monkeypatch.setattr(abi_runner.subprocess, "run", fake_subproc)
    out = tmp_path / "abi_ok"
    assert abi_runner.main(["--mode", "quick", "--out-dir", str(out)]) == 0
    rows = ledger.read_ledger(out / "results.jsonl")
    assert sum(1 for r in rows if r["status"] == "NEG_CAUGHT") == 1
    assert any(f"dependency={dbg_cares_out}" in arg for arg in seen_rustc_cmds[0])

    # Missing crate E0463 must NOT count as catching lifetime escape in the negative control.
    rustc_stderr = "error[E0463]: can't find crate for `cares`"
    assert abi_runner.main(["--mode", "quick", "--out-dir", str(tmp_path / "abi_e0463")]) == 1
