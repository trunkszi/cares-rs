//! Reusable wire-conformance helpers shared by `wire_conformance_driver`.

use std::{net::Ipv4Addr, time::Duration};

use cares::{
    DnsRecord, DnsRecordType, DnsSection, Resolver, ResolverOptions, record_rr::ARecord,
    types::DnsRcode,
};
use liburing::SubsystemId;

use crate::make_proactor;

/// Formats a c-ares servers CSV string for IPv4/IPv6 with optional split TCP port.
pub fn servers_csv(host: &str, udp_port: u16, tcp_port: u16) -> String {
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
pub fn validate_dns_response(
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

/// Encodes a minimal standard DNS `A` query wire message with the given TXID and QNAME.
pub fn encode_a_query_wire(txid: u16, qname: &str) -> Vec<u8> {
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

/// Builds single-try zero-cache resolver options with configurable timeout, TCP, and DNS 0x20.
pub fn opts_with(timeout_ms: u64, tcp: bool, dns0x20: bool) -> Result<ResolverOptions, String> {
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

/// Executes one isolated DNS query against `servers` using a fresh `Proactor` and `Resolver`.
pub fn query_once(
    servers: &str,
    options: ResolverOptions,
    name: &str,
    rr_type: DnsRecordType,
    timeout: Duration,
) -> Result<DnsRecord, cares::AresError> {
    let Ok(mut proactor) = make_proactor(64, false) else {
        return Err(cares::AresError::invalid_input("proactor init failed"));
    };
    let Some(id) = SubsystemId::new(1) else {
        return Err(cares::AresError::invalid_input("subsystem id"));
    };
    let mut resolver = Resolver::new(id, options, servers, 4)?;
    let result = resolver.resolve(&mut proactor, name, rr_type, timeout);
    let _ = proactor.shutdown_with(&mut resolver).ok();
    result
}
