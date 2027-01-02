"""Reusable loopback DNS peer managers: dnsmasq, pinned Docker CoreDNS, adversarial fault peer, and fast_dns_responder."""

import contextlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import threading
import time
import uuid
from pathlib import Path

import ledger


def has_ipv6_loopback():
    """Return True if the host loopback interface can bind ::1."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


def pick_loopback_port(host="127.0.0.1", *, check_ipv6=False):
    """Reserve a free unprivileged port that can bind UDP and TCP on loopback (optionally IPv6 too)."""
    ledger.HostNetGuard.require_loopback(host)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    probe_ipv6 = check_ipv6 and host == "127.0.0.1" and has_ipv6_loopback()
    for _ in range(64):
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp.bind((host, 0))
            port = udp.getsockname()[1]
            try:
                with socket.socket(family, socket.SOCK_STREAM) as tcp:
                    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    tcp.bind((host, port))
                    if probe_ipv6:
                        with (
                            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp6,
                            socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as tcp6,
                        ):
                            udp6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                            udp6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                            tcp6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                            tcp6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                            udp6.bind(("::1", port))
                            tcp6.bind(("::1", port))
                    return port
            except OSError:
                continue
    raise RuntimeError(f"could not allocate dual UDP+TCP loopback port on {host}")


def _wait_tcp_ready(host, port, timeout=10.0):
    ledger.HostNetGuard.require_loopback(host)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.2)
                sock.connect((host, port))
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"DNS peer {host}:{port} did not become ready within {timeout}s")


def _stop_process(proc, timeout=5.0):
    if proc.poll() is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        proc.terminate()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        proc.wait(timeout=5.0)


@contextlib.contextmanager
def dnsmasq_peer(work_dir):
    """Run native dnsmasq bound strictly to 127.0.0.1 and ::1 on an unprivileged port."""
    binary = shutil.which("dnsmasq") or "/usr/sbin/dnsmasq"
    if not Path(binary).is_file():
        raise FileNotFoundError("dnsmasq binary not found")
    work = Path(work_dir)
    work.mkdir(parents=True, exist_ok=True)
    ipv6_available = has_ipv6_loopback()
    port = pick_loopback_port("127.0.0.1", check_ipv6=ipv6_available)
    conf = work / f"dnsmasq-{port}.conf"
    hosts = work / f"dnsmasq-{port}.hosts"
    hosts.write_text(
        "192.0.2.10 a.dnsmasq.test\n"
        "2001:db8::1 v6.dnsmasq.test\n"
        "192.0.2.20 target.dnsmasq.test\n",
        encoding="utf-8",
    )
    listen_v6 = "listen-address=::1\n" if ipv6_available else ""
    conf.write_text(
        f"port={port}\n"
        "listen-address=127.0.0.1\n"
        f"{listen_v6}"
        "bind-interfaces\n"
        "no-resolv\n"
        "no-hosts\n"
        "no-poll\n"
        "keep-in-foreground\n"
        f"addn-hosts={hosts}\n"
        "local=/dnsmasq.test/\n"
        "txt-record=txt.dnsmasq.test,\"dnsmasq-live-ok\"\n"
        "mx-host=mx.dnsmasq.test,mail.dnsmasq.test,10\n"
        "srv-host=srv.dnsmasq.test,node1.dnsmasq.test,8443,10,20\n"
        "cname=alias.dnsmasq.test,target.dnsmasq.test\n"
        "ptr-record=10.2.0.192.in-addr.arpa,a.dnsmasq.test\n",
        encoding="utf-8",
    )
    argv = [binary, f"--conf-file={conf}", "--pid-file="]
    if os.geteuid() == 0:
        argv.append("--user=root")
    proc = subprocess.Popen(
        argv,
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_tcp_ready("127.0.0.1", port, timeout=8.0)
        yield {"host": "127.0.0.1", "port": port, "ipv6_port": port if ipv6_available else 0}
    finally:
        _stop_process(proc)


def _coredns_zone_text():
    big_chunk = "A" * 200
    return (
        "$ORIGIN example.test.\n"
        "$TTL 300\n"
        "@ IN SOA ns1.example.test. hostmaster.example.test. 2026010101 3600 600 86400 60\n"
        "@ IN NS ns1.example.test.\n"
        "ns1 IN A 192.0.2.1\n"
        "a IN A 192.0.2.10\n"
        "v6 IN AAAA 2001:db8::1\n"
        "target IN A 192.0.2.20\n"
        "alias IN CNAME target.example.test.\n"
        "mx IN MX 10 mail.example.test.\n"
        "mail IN A 192.0.2.25\n"
        "txt IN TXT \"coredns-live-ok\"\n"
        f"bigtxt IN TXT \"{big_chunk}\" \"{big_chunk}\" \"{big_chunk}\" \"{big_chunk}\"\n"
        "svc IN SRV 10 20 8443 node1.example.test.\n"
        "node1 IN A 192.0.2.30\n"
        "caa IN CAA 0 issue \"ca.example.test\"\n"
        "_443._tcp.tlsa IN TLSA 3 1 1 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n"
    )


@contextlib.contextmanager
def coredns_peer(work_dir, image, expected_digest):
    """Run pinned Docker CoreDNS (--network host, bound to 127.0.0.1) with guaranteed rm -f cleanup."""
    docker = shutil.which("docker")
    if not docker:
        raise FileNotFoundError("docker binary not found")
    inspect = subprocess.run(
        [docker, "image", "inspect", image, "--format", "{{range .RepoDigests}}{{.}}\n{{end}}"],
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    if expected_digest not in inspect.stdout:
        raise RuntimeError(f"Docker image {image} does not match pinned digest {expected_digest}")
    work = Path(work_dir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    port = pick_loopback_port("127.0.0.1")
    zone_file = work / f"db.example.test.{port}"
    corefile = work / f"Corefile.{port}"
    zone_file.write_text(_coredns_zone_text(), encoding="utf-8")
    corefile.write_text(
        f"example.test:{port} {{\n"
        "    bind 127.0.0.1\n"
        f"    file /etc/coredns/{zone_file.name}\n"
        "}\n",
        encoding="utf-8",
    )
    name = f"cares-qual-coredns-{uuid.uuid4().hex[:12]}"
    opts = dict(env=ledger.clean_env(), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    with ledger.unwind_on_termination():
        try:
            subprocess.run(
                [
                    docker,
                    "run",
                    "--detach",
                    "--pull=never",
                    "--name",
                    name,
                    "--network",
                    "host",
                    "--volume",
                    f"{work}:/etc/coredns:ro",
                    image,
                    "-conf",
                    f"/etc/coredns/{corefile.name}",
                ],
                check=True,
                **opts,
            )
            _wait_tcp_ready("127.0.0.1", port, timeout=10.0)
            yield {"host": "127.0.0.1", "port": port, "container": name}
        finally:
            removed = subprocess.run([docker, "rm", "-f", name], **opts)
            if removed.returncode and "No such container" not in removed.stderr:
                removed.check_returncode()


# Adversarial Python loopback fault-injection DNS peer


def _encode_name(name):
    out = bytearray()
    for label in name.strip(".").split("."):
        if label:
            raw = label.encode("ascii")
            out.append(len(raw))
            out.extend(raw)
    out.append(0)
    return bytes(out)


def _parse_dns_question(packet):
    if len(packet) < 16:
        return None
    txid = struct.unpack("!H", packet[0:2])[0]
    pos = 12
    labels = []
    raw_name_start = pos
    while pos < len(packet):
        length = packet[pos]
        pos += 1
        if length == 0:
            break
        if length >= 64 or pos + length > len(packet):
            return None
        labels.append(packet[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    if pos + 4 > len(packet):
        return None
    raw_qname = packet[raw_name_start:pos]
    qtype, qclass = struct.unpack("!HH", packet[pos : pos + 4])
    return txid, ".".join(labels), raw_qname, qtype, qclass


def _build_a_reply(txid, raw_qname, ip_bytes, *, flags=0x8180, rcode=0):
    hdr_flags = (flags & 0xFFF0) | (rcode & 0x0F)
    ancount = 1 if (rcode == 0 and not (flags & 0x0200)) else 0
    header = struct.pack("!HHHHHH", txid, hdr_flags, 1, ancount, 0, 0)
    question = raw_qname + struct.pack("!HH", 1, 1)
    if ancount == 0:
        return header + question
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip_bytes
    return header + question + answer


def _build_dnssec_mixed_reply(txid, raw_qname):
    header = struct.pack("!HHHHHH", txid, 0x81A0, 1, 2, 1, 2)
    question = raw_qname + struct.pack("!HH", 1, 1)
    a_rr = raw_qname + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([192, 0, 2, 99])
    signer = _encode_name("adv.test")
    rrsig_rdata = (
        struct.pack("!HBBIIIH", 1, 13, 2, 300, 1_900_000_000, 1_700_000_000, 12345)
        + signer
        + b"\xaa" * 64
    )
    rrsig_rr = raw_qname + struct.pack("!HHIH", 46, 1, 300, len(rrsig_rdata)) + rrsig_rdata
    nsec_rdata = _encode_name("z.adv.test") + bytes([0x00, 0x06, 0x40, 0x00, 0x00, 0x00, 0x00, 0x03])
    nsec_rr = raw_qname + struct.pack("!HHIH", 47, 1, 300, len(nsec_rdata)) + nsec_rdata
    dnskey_rdata = struct.pack("!HBB", 257, 3, 13) + b"\x55" * 64
    dnskey_rr = signer + struct.pack("!HHIH", 48, 1, 3600, len(dnskey_rdata)) + dnskey_rdata
    opt_rr = b"\x00" + struct.pack("!HHIH", 41, 4096, 0x00008000, 0)
    return header + question + a_rr + rrsig_rr + nsec_rr + dnskey_rr + opt_rr


def _build_caa_empty_reply(txid, raw_qname):
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    question = raw_qname + struct.pack("!HH", 257, 1)
    rdata = b"\x00\x05issue"
    answer = raw_qname + struct.pack("!HHIH", 257, 1, 300, len(rdata)) + rdata
    return header + question + answer


class AdversarialDnsPeer:
    """Loopback UDP+TCP fault-injection DNS server for wire conformance and negative controls."""

    def __init__(self, host="127.0.0.1"):
        ledger.HostNetGuard.require_loopback(host)
        self.host = host
        self.port = pick_loopback_port(host)
        self._stop = threading.Event()
        self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp.bind((host, self.port))
        self._udp.settimeout(0.05)
        self._tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._tcp.bind((host, self.port))
        self._tcp.listen(16)
        self._tcp.settimeout(0.05)
        self._threads = [
            threading.Thread(target=self._udp_loop, daemon=True),
            threading.Thread(target=self._tcp_loop, daemon=True),
        ]

    def start(self):
        for thread in self._threads:
            thread.start()
        return self

    def stop(self):
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=2.0)
        with contextlib.suppress(OSError):
            self._udp.close()
        with contextlib.suppress(OSError):
            self._tcp.close()

    def _udp_loop(self):
        while not self._stop.is_set():
            try:
                data, peer = self._udp.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            parsed = _parse_dns_question(data)
            if parsed is None:
                continue
            txid, qname, raw_qname, _qtype, _qclass = parsed
            key = qname.lower()
            if key == "txid-spoof.adv.test":
                self._udp.sendto(_build_a_reply(txid ^ 0x5555, raw_qname, bytes([198, 51, 100, 66])), peer)
                time.sleep(0.005)
                self._udp.sendto(_build_a_reply(txid, raw_qname, bytes([192, 0, 2, 101])), peer)
            elif key == "qname-spoof.adv.test":
                self._udp.sendto(
                    _build_a_reply(txid, _encode_name("evil.adv.test"), bytes([198, 51, 100, 66])), peer
                )
                time.sleep(0.005)
                self._udp.sendto(_build_a_reply(txid, raw_qname, bytes([192, 0, 2, 102])), peer)
            elif key == "spoof-only.adv.test":
                self._udp.sendto(_build_a_reply(txid ^ 0x1234, raw_qname, bytes([198, 51, 100, 66])), peer)
                self._udp.sendto(
                    _build_a_reply(txid, _encode_name("spoofed.adv.test"), bytes([198, 51, 100, 66])), peer
                )
            elif key == "comp-loop.adv.test":
                bad = struct.pack("!HHHHHH", txid, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
                self._udp.sendto(bad, peer)
            elif key == "dnssec.adv.test":
                self._udp.sendto(_build_dnssec_mixed_reply(txid, raw_qname), peer)
            elif key == "caa-empty.adv.test":
                self._udp.sendto(_build_caa_empty_reply(txid, raw_qname), peer)
            elif key == "servfail.adv.test":
                self._udp.sendto(_build_a_reply(txid, raw_qname, b"", rcode=2), peer)
            elif key == "nxdomain.adv.test":
                self._udp.sendto(_build_a_reply(txid, raw_qname, b"", rcode=3), peer)
            elif key == "case0x20.adv.test":
                self._udp.sendto(_build_a_reply(txid, raw_qname, bytes([192, 0, 2, 109])), peer)
            elif key == "tc-only.adv.test":
                self._udp.sendto(_build_a_reply(txid, raw_qname, b"", flags=0x8380), peer)
            else:
                self._udp.sendto(_build_a_reply(txid, raw_qname, bytes([192, 0, 2, 200])), peer)

    def _tcp_loop(self):
        while not self._stop.is_set():
            try:
                conn, _peer = self._tcp.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_tcp, args=(conn,), daemon=True).start()

    def _handle_tcp(self, conn):
        with conn:
            conn.settimeout(1.0)
            hdr = self._recv_exact(conn, 2)
            if not hdr:
                return
            length = struct.unpack("!H", hdr)[0]
            body = self._recv_exact(conn, length)
            if not body:
                return
            parsed = _parse_dns_question(body)
            if parsed is None:
                return
            txid, qname, raw_qname, _qtype, _qclass = parsed
            key = qname.lower()
            if key == "tcp-frag.adv.test":
                reply = _build_a_reply(txid, raw_qname, bytes([192, 0, 2, 103]))
                frame = struct.pack("!H", len(reply)) + reply
                for idx in range(len(frame)):
                    conn.sendall(frame[idx : idx + 1])
                    time.sleep(0.001)
            elif key == "tcp-eof.adv.test":
                conn.sendall(struct.pack("!H", 40) + struct.pack("!H", txid) + b"\x81\x80")
                with contextlib.suppress(OSError):
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            elif key == "tc-only.adv.test":
                reply = _build_a_reply(txid, raw_qname, bytes([192, 0, 2, 110]))
                conn.sendall(struct.pack("!H", len(reply)) + reply)
            else:
                reply = _build_a_reply(txid, raw_qname, bytes([192, 0, 2, 200]))
                conn.sendall(struct.pack("!H", len(reply)) + reply)

    @staticmethod
    def _recv_exact(conn, size):
        buf = bytearray()
        while len(buf) < size:
            chunk = conn.recv(size - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)


@contextlib.contextmanager
def adversarial_peer(host="127.0.0.1"):
    """Context manager for the Python adversarial fault-injection DNS peer."""
    peer = AdversarialDnsPeer(host).start()
    try:
        yield {"host": peer.host, "port": peer.port}
    finally:
        peer.stop()


@contextlib.contextmanager
def fast_responder_peer(
    bin_path, *, mode="normal", host="127.0.0.1", work_dir=None, addr="192.0.2.55", ttl=None
):
    """Context manager wrapping the native fast_dns_responder binary."""
    ledger.HostNetGuard.require_loopback(host)
    work = Path(work_dir or (ledger.ROOT / "out")).resolve()
    work.mkdir(parents=True, exist_ok=True)
    ready_file = work / f"fast-dns-{mode}-{uuid.uuid4().hex[:8]}.json"
    ready_file.unlink(missing_ok=True)
    cmd = [
        str(bin_path),
        "--host",
        host,
        "--port",
        "0",
        "--mode",
        mode,
        "--addr",
        addr,
        "--ready-file",
        str(ready_file),
    ]
    if ttl is not None:
        cmd.extend(["--ttl", str(ttl)])
    proc = subprocess.Popen(
        cmd,
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    info = {}
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                stderr = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"fast_dns_responder exited early ({proc.returncode}): {stderr}")
            if ready_file.is_file() and ready_file.stat().st_size > 0:
                info = json.loads(ready_file.read_text(encoding="utf-8"))
                break
            time.sleep(0.02)
        if "port" not in info:
            raise TimeoutError("fast_dns_responder did not write ready file in time")
        yield info
    finally:
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                proc.send_signal(signal.SIGTERM)
        try:
            stdout, _ = proc.communicate(timeout=5.0)
            if stdout.strip():
                with contextlib.suppress(ValueError):
                    info.update(json.loads(stdout.strip().splitlines()[-1]))
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            proc.communicate(timeout=5.0)
        ready_file.unlink(missing_ok=True)
