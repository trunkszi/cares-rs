//! Wire-parsing tests for DNSSEC records, unknown RR types, and query tables.

use std::net::Ipv4Addr;

use cares::{
    DnsClass, DnsRecord, DnsRecordExtract, DnsRecordType, DnsSection, record::FromDnsRecord,
    record_rr::ARecord,
};

#[derive(Debug, PartialEq, Eq, DnsRecordExtract)]
#[dns(rr_type = "A", section = "Answer")]
struct SignedHost {
    address: Ipv4Addr,
    owner: String,
    ttl: u32,
}

cares::cares_query_table! {
    enum DnssecQueries {
        ds { name: "example.test", rr_type: DS, class: IN },
        sshfp { name: "host.example.test", rr_type: SSHFP, class: IN },
        rrsig { name: "example.test", rr_type: RRSIG, class: IN },
        nsec { name: "example.test", rr_type: NSEC, class: IN },
        dnskey { name: "example.test", rr_type: DNSKEY, class: IN },
        nsec3 { name: "example.test", rr_type: NSEC3, class: IN },
        nsec3param { name: "example.test", rr_type: NSEC3PARAM, class: IN },
    }
}

fn push_name(buf: &mut Vec<u8>, labels: &[&[u8]]) {
    for label in labels {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label);
    }
    buf.push(0);
}

fn push_rr(buf: &mut Vec<u8>, owner: &[&[u8]], rr_type: u16, ttl: u32, rdata: &[u8]) {
    push_name(buf, owner);
    buf.extend_from_slice(&rr_type.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    buf.extend_from_slice(&ttl.to_be_bytes());
    buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    buf.extend_from_slice(rdata);
}

/// Builds a synthetic RFC 4034 DNSSEC-signed response containing A + RRSIG + NSEC + DNSKEY
/// plus an unknown future RR type (65001).
fn synthetic_dnssec_response_wire() -> Vec<u8> {
    let mut wire = Vec::new();
    // Header: id=0x4242, flags=QR|AA|RD|RA|AD (0x85a0), QD=1, AN=2, NS=1, AR=2
    wire.extend_from_slice(&[
        0x42, 0x42, 0x85, 0xa0, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02,
    ]);
    // Question: signed.example. IN A
    push_name(&mut wire, &[b"signed", b"example"]);
    wire.extend_from_slice(&1u16.to_be_bytes()); // A
    wire.extend_from_slice(&1u16.to_be_bytes()); // IN

    // Answer 0: signed.example. 300 IN A 192.0.2.55
    push_rr(
        &mut wire,
        &[b"signed", b"example"],
        1,
        300,
        &[192, 0, 2, 55],
    );

    // Answer 1: signed.example. 300 IN RRSIG (type 46)
    let mut rrsig = Vec::new();
    rrsig.extend_from_slice(&1u16.to_be_bytes()); // type covered = A
    rrsig.push(13); // ECDSAP256SHA256
    rrsig.push(2); // labels
    rrsig.extend_from_slice(&300u32.to_be_bytes()); // original TTL
    rrsig.extend_from_slice(&1_900_000_000u32.to_be_bytes()); // expiration
    rrsig.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // inception
    rrsig.extend_from_slice(&12345u16.to_be_bytes()); // key tag
    push_name(&mut rrsig, &[b"example"]); // signer's name
    rrsig.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // signature
    push_rr(&mut wire, &[b"signed", b"example"], 46, 300, &rrsig);

    // Authority 0: signed.example. 300 IN NSEC (type 47)
    let mut nsec = Vec::new();
    push_name(&mut nsec, &[b"z", b"example"]); // next domain name
    nsec.extend_from_slice(&[0x00, 0x06, 0x40, 0x00, 0x00, 0x00, 0x00, 0x03]); // A + RRSIG + NSEC
    push_rr(&mut wire, &[b"signed", b"example"], 47, 300, &nsec);

    // Additional 0: example. 300 IN DNSKEY (type 48)
    let mut dnskey = Vec::new();
    dnskey.extend_from_slice(&257u16.to_be_bytes()); // flags (KSK)
    dnskey.push(3); // protocol
    dnskey.push(13); // ECDSAP256SHA256
    dnskey.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]); // public key
    push_rr(&mut wire, &[b"example"], 48, 300, &dnskey);

    // Additional 1: signed.example. 300 IN TYPE65001 (unknown future wire RR)
    push_rr(
        &mut wire,
        &[b"signed", b"example"],
        65001,
        300,
        &[0xaa, 0xbb],
    );

    wire
}

/// Regression: DNSSEC-signed responses containing A + RRSIG + NSEC + DNSKEY must never fail
/// DnsRecord::records::<ARecord>(Answer) or #[derive(DnsRecordExtract)] on pre-release or stable.
#[test]
fn dnssec_signed_response_extracts_a_records_across_tracks() -> cares::Result<()> {
    let wire = synthetic_dnssec_response_wire();
    let parsed = DnsRecord::parse_wire(&wire)?;

    let addresses = parsed.records::<ARecord>(DnsSection::Answer)?;
    assert_eq!(
        addresses,
        vec![ARecord {
            address: Ipv4Addr::new(192, 0, 2, 55),
        }]
    );

    let extracted = SignedHost::extract_from_record(parsed.as_ref())?;
    assert_eq!(
        extracted,
        vec![SignedHost {
            address: Ipv4Addr::new(192, 0, 2, 55),
            owner: "signed.example".to_owned(),
            ttl: 300,
        }]
    );
    let single = SignedHost::from_dns_record(parsed.as_ref())?;
    assert_eq!(single, extracted[0]);

    let rrsig_ty = parsed.rr(DnsSection::Answer, 1)?.record_type()?;
    let nsec_ty = parsed.rr(DnsSection::Authority, 0)?.record_type()?;
    let dnskey_ty = parsed.rr(DnsSection::Additional, 0)?.record_type()?;
    let future_ty = parsed.rr(DnsSection::Additional, 1)?.record_type()?;
    assert_eq!(future_ty, DnsRecordType::RawRr);

    #[cfg(not(feature = "stable"))]
    {
        assert_eq!(rrsig_ty, DnsRecordType::RRSIG);
        assert_eq!(nsec_ty, DnsRecordType::NSEC);
        assert_eq!(dnskey_ty, DnsRecordType::DNSKEY);
    }
    #[cfg(feature = "stable")]
    {
        assert_eq!(rrsig_ty, DnsRecordType::RawRr);
        assert_eq!(nsec_ty, DnsRecordType::RawRr);
        assert_eq!(dnskey_ty, DnsRecordType::RawRr);
    }
    Ok(())
}

#[test]
fn dnssec_constants_open_domain_and_query_table_codes_match() {
    assert_eq!(DnsRecordType::DS.as_raw(), 43);
    assert_eq!(DnsRecordType::SSHFP.as_raw(), 44);
    assert_eq!(DnsRecordType::RRSIG.as_raw(), 46);
    assert_eq!(DnsRecordType::NSEC.as_raw(), 47);
    assert_eq!(DnsRecordType::DNSKEY.as_raw(), 48);
    assert_eq!(DnsRecordType::NSEC3.as_raw(), 50);
    assert_eq!(DnsRecordType::NSEC3PARAM.as_raw(), 51);
    assert_eq!(DnsRecordType::from_raw(99_999).as_raw(), 99_999);
    assert_eq!(DnsRecordType::from(65001u16), DnsRecordType::new(65001));
    assert_eq!(DnsRecordType::from(DnsClass::IN.as_raw()), DnsRecordType::A);
    assert_eq!(DnssecQueries::Ds.rr_type(), 43);
    assert_eq!(DnssecQueries::Sshfp.rr_type(), 44);
    assert_eq!(DnssecQueries::Rrsig.rr_type(), 46);
    assert_eq!(DnssecQueries::Nsec.rr_type(), 47);
    assert_eq!(DnssecQueries::Dnskey.rr_type(), 48);
    assert_eq!(DnssecQueries::Nsec3.rr_type(), 50);
    assert_eq!(DnssecQueries::Nsec3param.rr_type(), 51);
    assert_eq!(format!("{:?}", DnsRecordType::RRSIG), "RRSIG");
    assert_eq!(format!("{:?}", DnsRecordType::DS), "DS");
    assert_eq!(format!("{:?}", DnsRecordType::NSEC3PARAM), "NSEC3PARAM");
    assert_eq!(
        format!("{:?}", DnsRecordType::new(65001)),
        "DnsRecordType(65001)"
    );
}
