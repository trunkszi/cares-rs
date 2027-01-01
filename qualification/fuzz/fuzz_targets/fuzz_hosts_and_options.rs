#![no_main]

use std::{net::Ipv4Addr, time::Duration};

use arbitrary::Arbitrary;
use cares::{
    DnsRecord, DnsRecordType, Resolver, ResolverOptions,
    options::{LookupStrategy, ResolverFlags},
    types::{DnsClass, SocketAddress},
};
use libfuzzer_sys::fuzz_target;
use liburing::SubsystemId;

#[derive(Arbitrary, Debug)]
struct OptionsInput<'a> {
    flags_bits: i32,
    timeout_ms: u32,
    max_timeout_ms: u32,
    tries: u32,
    ndots: u32,
    udp_port: u16,
    tcp_port: u16,
    edns_size: u32,
    cache_secs: u32,
    retry_chance: u16,
    retry_delay_ms: u32,
    strategy: u8,
    rotate: bool,
    domain: &'a str,
    servers_csv: &'a str,
    endpoint: &'a str,
}

fuzz_target!(|input: OptionsInput<'_>| {
    let strat = match input.strategy % 4 {
        0 => LookupStrategy::DnsOnly,
        1 => LookupStrategy::FilesOnly,
        2 => LookupStrategy::DnsThenFiles,
        _ => LookupStrategy::FilesThenDns,
    };
    let flags = ResolverFlags::from_bits_truncate(input.flags_bits);
    let _ = input.endpoint.parse::<SocketAddress>();
    let _ = DnsRecord::builder()
        .question(input.domain, DnsRecordType::A, DnsClass::IN)
        .build();

    let built = ResolverOptions::builder()
        .flags(flags)
        .timeout(Duration::from_millis(u64::from(input.timeout_ms)))
        .max_timeout(Duration::from_millis(u64::from(input.max_timeout_ms)))
        .tries(input.tries)
        .ndots(input.ndots)
        .udp_port(input.udp_port)
        .tcp_port(input.tcp_port)
        .edns0_payload_size(input.edns_size)
        .query_cache_ttl(Duration::from_secs(u64::from(input.cache_secs)))
        .server_failover(
            input.retry_chance,
            Duration::from_millis(u64::from(input.retry_delay_ms)),
        )
        .lookup_strategy(strat)
        .rotate(input.rotate)
        .servers([Ipv4Addr::LOCALHOST])
        .search_domains([input.domain])
        .build();

    if let Ok(opts) = built
        && let Some(sub) = SubsystemId::new(1)
        && let Ok(mut resolver) = Resolver::new(sub, opts, "127.0.0.1:5353", 2)
    {
        let _ = resolver.set_servers_csv(input.servers_csv);
        let _ = resolver.servers_csv();
    }
});
