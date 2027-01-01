//! Wire conformance, live dnsmasq/CoreDNS interop, and adversarial fault-injection driver.

#[cfg(not(feature = "no-mimalloc"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::{
    fs,
    net::{Ipv4Addr, Ipv6Addr, UdpSocket},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use cares::{
    AresStatus, DnsRecord, DnsRecordType, DnsSection, Resolver, ResolverOptions,
    options::ResolverFlags,
    record_rr::{ARecord, AaaaRecord, CaaRecord},
    types::{DnsFlags, DnsRcode},
};
use cares_qualification::{evaluate_golden_corpus, make_proactor};
use clap::{Parser, ValueEnum};
use liburing::SubsystemId;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Mode {
    Corpus,
    Dnsmasq,
    Coredns,
    Adversarial,
    NegSpoof,
    NegIgnoreTc,
}

#[derive(Parser, Debug)]
#[command(name = "wire_conformance_driver")]
struct Args {
    #[arg(long, value_enum, default_value_t = Mode::Corpus)]
    mode: Mode,
    #[arg(long)]
    corpus: Option<PathBuf>,
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value_t = 0)]
    port: u16,
    #[arg(long, default_value_t = 0)]
    tcp_port: u16,
    #[arg(long, default_value_t = 0)]
    ipv6_port: u16,
    #[arg(long)]
    out_json: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    neg_spoof: bool,
    #[arg(long, default_value_t = false)]
    neg_ignore_tc: bool,
}

fn subsystem(id: u8) -> Result<SubsystemId, String> {
    SubsystemId::new(id).ok_or_else(|| format!("invalid subsystem id {id}"))
}

fn servers_csv(host: &str, udp_port: u16, tcp_port: u16) -> String {
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if tcp_port != 0 && tcp_port != udp_port {
        format!("dns://{formatted_host}:{udp_port}?tcpport={tcp_port}")
    } else {
        format!("{formatted_host}:{udp_port}")
    }
}

/// Shared response-authenticity gate used by both positive conformance checks and negative
/// controls.
fn validate_dns_response(
    expected_txid: Option<u16>,
    expected_qname: &str,
    expected_ip: Ipv4Addr,
    wire: &[u8],
) -> Result<(), &'static str> {
    let rec = DnsRecord::parse_wire(wire).map_err(|_| "parse_error")?;
    if let Some(txid) = expected_txid
        && rec.id() != txid
    {
        return Err("txid_mismatch");
    }
    if rec.rcode().ok() != Some(DnsRcode::NoError) {
        return Err("rcode_error");
    }
    let q = rec.question(0).map_err(|_| "missing_question")?;
    if !q
        .name
        .trim_end_matches('.')
        .eq_ignore_ascii_case(expected_qname.trim_end_matches('.'))
    {
        return Err("qname_mismatch");
    }
    let addrs = rec
        .records::<ARecord>(DnsSection::Answer)
        .map_err(|_| "a_extract_error")?;
    if !addrs.iter().any(|item| item.address == expected_ip) {
        return Err("ip_mismatch");
    }
    Ok(())
}

fn encode_a_query_wire(txid: u16, qname: &str) -> Vec<u8> {
    let mut wire = Vec::with_capacity(64);
    wire.extend_from_slice(&txid.to_be_bytes());
    wire.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in qname.trim_end_matches('.').split('.') {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    wire
}

fn emit_json<T: Serialize>(value: &T) -> Result<(), String> {
    println!(
        "{}",
        sonic_rs::to_string(value).map_err(|err| format!("json: {err}"))?
    );
    Ok(())
}

fn opts_with(timeout_ms: u64, tcp: bool, dns0x20: bool) -> Result<ResolverOptions, String> {
    let mut b = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_millis(timeout_ms))
        .query_cache_ttl(Duration::ZERO);
    if tcp {
        b = b.use_tcp(true);
    }
    if dns0x20 {
        b = b.dns0x20(true);
    }
    b.build().map_err(|err| format!("opts: {err}"))
}

fn query_once(
    servers: &str,
    options: ResolverOptions,
    name: &str,
    rr_type: DnsRecordType,
    timeout: Duration,
) -> Result<DnsRecord, cares::AresError> {
    let Ok(mut proactor) = make_proactor(64, false) else {
        return Err(cares::AresError::invalid_input("proactor init failed"));
    };
    let Ok(id) = subsystem(1) else {
        return Err(cares::AresError::invalid_input("subsystem id"));
    };
    let mut resolver = Resolver::new(id, options, servers, 4)?;
    let result = resolver.resolve(&mut proactor, name, rr_type, timeout);
    let _ = proactor.shutdown_with(&mut resolver).ok();
    result
}

#[derive(Serialize)]
struct CorpusDriverMetrics {
    valid_passed: usize,
    malformed_rejected: usize,
    roundtrip_passed: usize,
    failures: usize,
    cases_total: usize,
    cares_version: String,
    cares_track: &'static str,
}

fn run_corpus(args: &Args) -> Result<(), String> {
    let path = args
        .corpus
        .as_ref()
        .ok_or_else(|| String::from("--corpus is required for corpus mode"))?;
    let summary = evaluate_golden_corpus(path)?;
    if let Some(out) = &args.out_json {
        let full = sonic_rs::to_string(&summary).map_err(|err| format!("json encode: {err}"))?;
        fs::write(out, &full).map_err(|err| format!("write {}: {err}", out.display()))?;
    }
    let metrics = CorpusDriverMetrics {
        valid_passed: summary.valid_parsed,
        malformed_rejected: summary.malformed_rejected,
        roundtrip_passed: summary.roundtrip_passed,
        failures: summary.mismatches,
        cases_total: summary.cases_total,
        cares_version: summary.cares_version,
        cares_track: summary.cares_track,
    };
    emit_json(&metrics)?;
    if metrics.failures > 0 {
        return Err(format!("corpus had {} failures", metrics.failures));
    }
    Ok(())
}

#[derive(Serialize)]
struct DnsmasqMetrics {
    queries_passed: usize,
    ipv6_passed: usize,
    tcp_passed: usize,
    failures: usize,
    errors: Vec<String>,
}

fn run_dnsmasq(args: &Args) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from("--port must be non-zero for dnsmasq mode"));
    }
    let v4_csv = servers_csv(&args.host, args.port, args.tcp_port);
    let mut metrics = DnsmasqMetrics {
        queries_passed: 0,
        ipv6_passed: 0,
        tcp_passed: 0,
        failures: 0,
        errors: Vec::new(),
    };
    let checks: [(&str, DnsRecordType); 7] = [
        ("a.dnsmasq.test", DnsRecordType::A),
        ("v6.dnsmasq.test", DnsRecordType::AAAA),
        ("txt.dnsmasq.test", DnsRecordType::TXT),
        ("mx.dnsmasq.test", DnsRecordType::MX),
        ("srv.dnsmasq.test", DnsRecordType::SRV),
        ("alias.dnsmasq.test", DnsRecordType::CNAME),
        ("10.2.0.192.in-addr.arpa", DnsRecordType::PTR),
    ];
    for (name, ty) in checks {
        let opts = opts_with(2000, false, false)?;
        match query_once(&v4_csv, opts, name, ty, Duration::from_secs(3)) {
            Ok(rec) if rec.rr_count(DnsSection::Answer) >= 1 => metrics.queries_passed += 1,
            other => {
                metrics.failures += 1;
                metrics.errors.push(format!("{name} {ty:?}: {other:?}"));
            }
        }
    }
    match query_once(
        &v4_csv,
        opts_with(2000, false, false)?,
        "missing.dnsmasq.test",
        DnsRecordType::A,
        Duration::from_secs(3),
    ) {
        Err(err) if err.status() == Some(AresStatus::NotFound) => metrics.queries_passed += 1,
        other => {
            metrics.failures += 1;
            metrics.errors.push(format!("nxdomain: {other:?}"));
        }
    }
    match query_once(
        &v4_csv,
        opts_with(2000, true, false)?,
        "a.dnsmasq.test",
        DnsRecordType::A,
        Duration::from_secs(3),
    ) {
        Ok(rec)
            if rec.write_wire().is_ok_and(|w| {
                validate_dns_response(None, "a.dnsmasq.test", Ipv4Addr::new(192, 0, 2, 10), &w)
                    .is_ok()
            }) =>
        {
            metrics.tcp_passed += 1;
            metrics.queries_passed += 1;
        }
        other => {
            metrics.failures += 1;
            metrics.errors.push(format!("dnsmasq tcp: {other:?}"));
        }
    }
    let v6_csv = if args.ipv6_port != 0 {
        format!("[::1]:{}", args.ipv6_port)
    } else {
        v4_csv
    };
    match query_once(
        &v6_csv,
        opts_with(2000, false, false)?,
        "v6.dnsmasq.test",
        DnsRecordType::AAAA,
        Duration::from_secs(3),
    ) {
        Ok(rec)
            if rec
                .records::<AaaaRecord>(DnsSection::Answer)
                .is_ok_and(|addrs| {
                    addrs
                        .iter()
                        .any(|r| r.address == Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))
                }) =>
        {
            metrics.ipv6_passed += 1;
            metrics.queries_passed += 1;
        }
        other => {
            metrics.failures += 1;
            metrics.errors.push(format!("dnsmasq ipv6: {other:?}"));
        }
    }
    emit_json(&metrics)?;
    if metrics.failures > 0 {
        return Err(format!("dnsmasq interop had {} failures", metrics.failures));
    }
    Ok(())
}

#[derive(Serialize)]
struct CorednsMetrics {
    queries_passed: usize,
    edns0_passed: usize,
    tc_fallback_passed: usize,
    stayopen_passed: usize,
    failures: usize,
    errors: Vec<String>,
}

fn run_coredns(args: &Args) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from("--port must be non-zero for coredns mode"));
    }
    let csv = servers_csv(&args.host, args.port, args.tcp_port);
    let mut metrics = CorednsMetrics {
        queries_passed: 0,
        edns0_passed: 0,
        tc_fallback_passed: 0,
        stayopen_passed: 0,
        failures: 0,
        errors: Vec::new(),
    };
    let checks: [(&str, DnsRecordType); 10] = [
        ("a.example.test", DnsRecordType::A),
        ("v6.example.test", DnsRecordType::AAAA),
        ("alias.example.test", DnsRecordType::CNAME),
        ("mx.example.test", DnsRecordType::MX),
        ("txt.example.test", DnsRecordType::TXT),
        ("svc.example.test", DnsRecordType::SRV),
        ("example.test", DnsRecordType::SOA),
        ("caa.example.test", DnsRecordType::CAA),
        ("_443._tcp.tlsa.example.test", DnsRecordType::TLSA),
        ("example.test", DnsRecordType::NS),
    ];
    for (name, ty) in checks {
        let opts = opts_with(2000, false, false)?;
        match query_once(&csv, opts, name, ty, Duration::from_secs(3)) {
            Ok(rec) if rec.rr_count(DnsSection::Answer) >= 1 => metrics.queries_passed += 1,
            other => {
                metrics.failures += 1;
                metrics
                    .errors
                    .push(format!("coredns {name} {ty:?}: {other:?}"));
            }
        }
    }
    let edns_opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_secs(2))
        .edns0_payload_size(4096)
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("edns opts: {err}"))?;
    match query_once(
        &csv,
        edns_opts,
        "bigtxt.example.test",
        DnsRecordType::TXT,
        Duration::from_secs(3),
    ) {
        Ok(rec) if rec.rr_count(DnsSection::Answer) >= 1 => {
            metrics.edns0_passed += 1;
            metrics.queries_passed += 1;
        }
        other => {
            metrics.failures += 1;
            metrics
                .errors
                .push(format!("coredns edns0 failed: {other:?}"));
        }
    }
    let tc_opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_secs(2))
        .edns0(false)
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("tc opts: {err}"))?;
    match query_once(
        &csv,
        tc_opts,
        "bigtxt.example.test",
        DnsRecordType::TXT,
        Duration::from_secs(3),
    ) {
        Ok(rec) if !rec.flags().contains(DnsFlags::TC) && rec.rr_count(DnsSection::Answer) >= 1 => {
            metrics.tc_fallback_passed += 1;
            metrics.queries_passed += 1;
        }
        other => {
            metrics.failures += 1;
            metrics
                .errors
                .push(format!("coredns tc fallback failed: {other:?}"));
        }
    }
    let stay_opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_secs(2))
        .flags(ResolverFlags::USE_TCP | ResolverFlags::STAY_OPEN | ResolverFlags::EDNS)
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("stayopen opts: {err}"))?;
    let mut proactor = make_proactor(64, false)?;
    let mut resolver = Resolver::new(subsystem(2)?, stay_opts, &csv, 4)
        .map_err(|err| format!("stayopen resolver: {err}"))?;
    let mut stay_ok = 0usize;
    for _ in 0..4 {
        match resolver.resolve(
            &mut proactor,
            "a.example.test",
            DnsRecordType::A,
            Duration::from_secs(3),
        ) {
            Ok(rec) if rec.rr_count(DnsSection::Answer) >= 1 => stay_ok += 1,
            other => {
                metrics.failures += 1;
                metrics
                    .errors
                    .push(format!("stayopen query failed: {other:?}"));
            }
        }
    }
    let _ = proactor.shutdown_with(&mut resolver).ok();
    if stay_ok == 4 {
        metrics.stayopen_passed = 1;
    }
    emit_json(&metrics)?;
    if metrics.failures > 0 {
        return Err(format!("coredns interop had {} failures", metrics.failures));
    }
    Ok(())
}

#[derive(Serialize)]
struct AdversarialMetrics {
    cases_passed: usize,
    failures: usize,
    errors: Vec<String>,
}

fn check_adv_a(
    csv: &str,
    opts: ResolverOptions,
    qname: &str,
    expected_ip: Ipv4Addr,
    metrics: &mut AdversarialMetrics,
    label: &str,
) {
    match query_once(csv, opts, qname, DnsRecordType::A, Duration::from_secs(3)) {
        Ok(rec)
            if rec
                .write_wire()
                .is_ok_and(|w| validate_dns_response(None, qname, expected_ip, &w).is_ok()) =>
        {
            metrics.cases_passed += 1;
        }
        other => {
            metrics.failures += 1;
            metrics.errors.push(format!("{label} failed: {other:?}"));
        }
    }
}

fn run_adversarial(args: &Args) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from("--port must be non-zero for adversarial mode"));
    }
    let csv = servers_csv(&args.host, args.port, args.tcp_port);
    let mut metrics = AdversarialMetrics {
        cases_passed: 0,
        failures: 0,
        errors: Vec::new(),
    };
    // 1-2. TXID spoof & QNAME spoof followed by genuine response.
    check_adv_a(
        &csv,
        opts_with(800, false, false)?,
        "txid-spoof.adv.test",
        Ipv4Addr::new(192, 0, 2, 101),
        &mut metrics,
        "txid-spoof",
    );
    check_adv_a(
        &csv,
        opts_with(800, false, false)?,
        "qname-spoof.adv.test",
        Ipv4Addr::new(192, 0, 2, 102),
        &mut metrics,
        "qname-spoof",
    );
    // 3. 1-byte TCP fragmentation.
    check_adv_a(
        &csv,
        opts_with(2000, true, false)?,
        "tcp-frag.adv.test",
        Ipv4Addr::new(192, 0, 2, 103),
        &mut metrics,
        "tcp-frag",
    );
    // 4-5. Mid-frame TCP EOF / RST and compression pointer loop must fail cleanly.
    for (name, timeout_ms, tcp) in [
        ("tcp-eof.adv.test", 500, true),
        ("comp-loop.adv.test", 350, false),
    ] {
        match query_once(
            &csv,
            opts_with(timeout_ms, tcp, false)?,
            name,
            DnsRecordType::A,
            Duration::from_secs(2),
        ) {
            Err(_) => metrics.cases_passed += 1,
            Ok(_) => {
                metrics.failures += 1;
                metrics
                    .errors
                    .push(format!("{name} unexpectedly succeeded"));
            }
        }
    }
    // 6. DNSSEC mixed A + RRSIG + NSEC + DNSKEY live wire response.
    check_adv_a(
        &csv,
        opts_with(800, false, false)?,
        "dnssec.adv.test",
        Ipv4Addr::new(192, 0, 2, 99),
        &mut metrics,
        "dnssec",
    );
    // 7. RFC 8659 empty CAA value over live wire.
    match query_once(
        &csv,
        opts_with(800, false, false)?,
        "caa-empty.adv.test",
        DnsRecordType::CAA,
        Duration::from_secs(3),
    ) {
        Ok(rec)
            if rec
                .records::<CaaRecord>(DnsSection::Answer)
                .is_ok_and(|v| v.len() == 1 && v[0].tag == "issue" && v[0].value.is_empty()) =>
        {
            metrics.cases_passed += 1;
        }
        other => {
            metrics.failures += 1;
            metrics.errors.push(format!("caa-empty failed: {other:?}"));
        }
    }
    // 8. SERVFAIL and NXDOMAIN classification.
    let sf_ok = matches!(
        query_once(&csv, opts_with(800, false, false)?, "servfail.adv.test", DnsRecordType::A, Duration::from_secs(2)),
        Err(err) if err.status() == Some(AresStatus::ServFail)
    );
    let nx_ok = matches!(
        query_once(&csv, opts_with(800, false, false)?, "nxdomain.adv.test", DnsRecordType::A, Duration::from_secs(2)),
        Err(err) if err.status() == Some(AresStatus::NotFound)
    );
    if sf_ok && nx_ok {
        metrics.cases_passed += 1;
    } else {
        metrics.failures += 1;
        metrics
            .errors
            .push(format!("rcode check failed: sf={sf_ok} nx={nx_ok}"));
    }
    // 9. DNS 0x20 case preservation.
    check_adv_a(
        &csv,
        opts_with(800, false, true)?,
        "case0x20.adv.test",
        Ipv4Addr::new(192, 0, 2, 109),
        &mut metrics,
        "dns0x20",
    );

    emit_json(&metrics)?;
    if metrics.failures > 0 {
        return Err(format!(
            "adversarial peer had {} failures",
            metrics.failures
        ));
    }
    Ok(())
}

#[derive(Serialize)]
struct NegControlMetrics {
    caught: usize,
    violation: &'static str,
    detail: String,
}

fn run_neg_spoof(args: &Args) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from("--port must be non-zero for neg-spoof mode"));
    }
    let csv = servers_csv(&args.host, args.port, args.tcp_port);
    // 1. Live resolver must specifically time out (rejecting spoofed TXID/QNAME packets, not
    //    failing early).
    let opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_millis(300))
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("opts: {err}"))?;
    let live_res = query_once(
        &csv,
        opts,
        "spoof-only.adv.test",
        DnsRecordType::A,
        Duration::from_secs(2),
    );
    let live_timed_out =
        matches!(live_res, Err(ref err) if err.status() == Some(AresStatus::Timeout));
    if !live_timed_out {
        return Err(format!(
            "expected AresStatus::Timeout on spoof-only peer, got {live_res:?}"
        ));
    }

    // 2. Capture the actual spoofed TXID and QNAME wire packets directly from AdversarialDnsPeer
    //    and feed them through the shared `validate_dns_response` gate.
    let probe_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|err| format!("spoof probe bind: {err}"))?;
    probe_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|err| format!("spoof probe timeout: {err}"))?;
    let sent_txid: u16 = 0x4242;
    let query_wire = encode_a_query_wire(sent_txid, "spoof-only.adv.test");
    probe_sock
        .send_to(&query_wire, format!("{}:{}", args.host, args.port))
        .map_err(|err| format!("spoof probe send: {err}"))?;

    let mut pkt1 = [0u8; 512];
    let (n1, _) = probe_sock
        .recv_from(&mut pkt1)
        .map_err(|err| format!("spoof packet 1 missing: {err}"))?;
    let mut pkt2 = [0u8; 512];
    let (n2, _) = probe_sock
        .recv_from(&mut pkt2)
        .map_err(|err| format!("spoof packet 2 missing: {err}"))?;

    let err1 = validate_dns_response(
        Some(sent_txid),
        "spoof-only.adv.test",
        Ipv4Addr::new(192, 0, 2, 101),
        &pkt1[..n1],
    );
    let err2 = validate_dns_response(
        Some(sent_txid),
        "spoof-only.adv.test",
        Ipv4Addr::new(192, 0, 2, 101),
        &pkt2[..n2],
    );
    let txid_rejected = err1 == Err("txid_mismatch");
    let qname_rejected = err2 == Err("qname_mismatch");
    let caught = usize::from(live_timed_out && txid_rejected && qname_rejected);
    let payload = NegControlMetrics {
        caught,
        violation: "spoof_response_accepted",
        detail: format!("live_timeout={live_timed_out} pkt1={err1:?} pkt2={err2:?}"),
    };
    emit_json(&payload)?;
    if caught == 0 {
        return Err(format!(
            "neg-spoof failed to catch spoof packets: {err1:?}, {err2:?}"
        ));
    }
    Ok(())
}

fn run_neg_ignore_tc(args: &Args) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from("--port must be non-zero for neg-ignore-tc"));
    }
    let csv = servers_csv(&args.host, args.port, args.tcp_port);
    // 1. Baseline query WITHOUT IGNORE_TRUNCATION must succeed via TCP fallback.
    let baseline = query_once(
        &csv,
        opts_with(2000, false, false)?,
        "tc-only.adv.test",
        DnsRecordType::A,
        Duration::from_secs(3),
    )
    .map_err(|err| format!("baseline tc fallback failed: {err}"))?;
    let baseline_wire = baseline
        .write_wire()
        .map_err(|err| format!("baseline write_wire: {err}"))?;
    validate_dns_response(
        None,
        "tc-only.adv.test",
        Ipv4Addr::new(192, 0, 2, 110),
        &baseline_wire,
    )
    .map_err(|reason| format!("baseline tc fallback invalid response: {reason}"))?;

    // 2. Mutant query WITH IGNORE_TRUNCATION suppresses TCP fallback on TC=1, ANCOUNT=0: either
    //    c-ares returns AresStatus::NoData or an empty TC=1 record (never an answer RR).
    let mutant_opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_secs(2))
        .flags(ResolverFlags::IGNORE_TRUNCATION | ResolverFlags::EDNS)
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("opts: {err}"))?;
    let (caught, detail) = match query_once(
        &csv,
        mutant_opts,
        "tc-only.adv.test",
        DnsRecordType::A,
        Duration::from_secs(3),
    ) {
        Ok(rec) => {
            let tc_set = rec.flags().contains(DnsFlags::TC);
            let empty = rec.rr_count(DnsSection::Answer) == 0;
            (
                usize::from(tc_set && empty),
                format!("baseline=ok mutant=Ok(tc={tc_set},empty={empty})"),
            )
        }
        Err(err) if err.status() == Some(AresStatus::NoData) => (
            1usize,
            String::from("baseline=ok mutant=Err(NoData: tc fallback suppressed)"),
        ),
        Err(err) => (0usize, format!("baseline=ok mutant=unexpected_err({err})")),
    };
    let payload = NegControlMetrics {
        caught,
        violation: "truncated_or_dnssec_mishandled",
        detail,
    };
    emit_json(&payload)?;
    if caught == 0 {
        return Err(String::from("neg-ignore-tc failed to trigger violation"));
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = Args::parse();
    let mode = if args.neg_spoof {
        Mode::NegSpoof
    } else if args.neg_ignore_tc {
        Mode::NegIgnoreTc
    } else {
        args.mode
    };
    let result = match mode {
        Mode::Corpus => run_corpus(&args),
        Mode::Dnsmasq => run_dnsmasq(&args),
        Mode::Coredns => run_coredns(&args),
        Mode::Adversarial => run_adversarial(&args),
        Mode::NegSpoof => run_neg_spoof(&args),
        Mode::NegIgnoreTc => run_neg_ignore_tc(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("wire_conformance_driver error: {err}");
            ExitCode::from(1)
        }
    }
}
