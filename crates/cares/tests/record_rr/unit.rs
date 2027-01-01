use super::*;
use crate::types::{DnsClass, DnsRecordType, DnsSection};

#[test]
fn binary_pointer_validation_precedes_slice_construction() -> Result<()> {
    assert!(copy_binary(ptr::null(), 0)?.is_empty());
    assert!(copy_binary(ptr::null(), 1).is_err());
    assert!(copy_binary(NonNull::<u8>::dangling().as_ptr(), isize::MAX as usize + 1).is_err());
    Ok(())
}

#[test]
fn empty_parameters_are_valid_and_missing_binary_data_is_rejected() -> Result<()> {
    let mut record = DnsRecord::builder()
        .question("empty.test", DnsRecordType::HTTPS, DnsClass::IN)
        .build()?;
    let https = HttpsRecord {
        priority: 1,
        target: "svc.test".into(),
        params: vec![],
    };
    let svcb = SvcbRecord {
        priority: 1,
        target: "svc.test".into(),
        params: vec![],
    };
    record.add_record(DnsSection::Answer, "empty.test", DnsClass::IN, 0, &https)?;
    record.add_record(DnsSection::Answer, "empty.test", DnsClass::IN, 0, &svcb)?;
    let tls = record.rr_add(
        DnsSection::Additional,
        "empty.test",
        DnsRecordType::TLSA,
        DnsClass::IN,
        0,
    )?;
    assert!(tls.as_ref().as_tlsa().is_err());
    record.rr_del(DnsSection::Additional, 0)?;
    let empty_tls = TlsaRecord {
        cert_usage: 3,
        selector: 1,
        matching_type: 1,
        data: vec![],
    };
    assert!(
        record
            .add_record(
                DnsSection::Additional,
                "empty.test",
                DnsClass::IN,
                0,
                &empty_tls
            )
            .is_err()
    );
    assert_eq!(record.rr_count(DnsSection::Additional), 0);
    let parsed = DnsRecord::parse_wire(&record.write_wire()?)?;
    assert_eq!(parsed.rr(DnsSection::Answer, 0)?.as_https()?, https);
    assert_eq!(parsed.rr(DnsSection::Answer, 1)?.as_svcb()?, svcb);
    Ok(())
}

#[test]
fn unordered_service_parameters_are_rejected_on_write_and_read() -> Result<()> {
    let mut record = DnsRecord::builder()
        .question("order.test", DnsRecordType::HTTPS, DnsClass::IN)
        .build()?;
    let bad = SvcbRecord {
        priority: 1,
        target: "svc.test".into(),
        params: vec![(65401, vec![1]), (65400, vec![2])],
    };
    assert!(
        record
            .add_record(DnsSection::Answer, "order.test", DnsClass::IN, 0, &bad)
            .is_err()
    );
    assert_eq!(record.rr_count(DnsSection::Answer), 0);
    let mut rr = record.rr_add(
        DnsSection::Answer,
        "order.test",
        DnsRecordType::HTTPS,
        DnsClass::IN,
        0,
    )?;
    rr.set_u16(sys::ARES_RR_HTTPS_PRIORITY, 1)?;
    rr.set_string(sys::ARES_RR_HTTPS_TARGET, "svc.test")?;
    for id in [65401, 65400] {
        // SAFETY: the RR is exclusively borrowed, the key matches HTTPS,
        // and c-ares copies this one-byte value during the call. Ordering
        // is deliberately malformed to exercise typed extraction rejection
        // when c-ares retains insertion order, or canonical ordering when
        // newer c-ares sorts SVCB/HTTPS keys on insertion per RFC 9460.
        AresError::check(unsafe {
            sys::ares_dns_rr_set_opt(
                rr.raw.as_ptr(),
                sys::ARES_RR_HTTPS_PARAMS,
                id,
                b"v".as_ptr(),
                1,
            )
        })?;
    }
    let mut raw_ptr = std::ptr::null();
    let mut raw_len = 0;
    // SAFETY: the RR is exclusively borrowed and holds two options added above.
    let first_id = unsafe {
        sys::ares_dns_rr_get_opt(
            rr.raw.as_ptr(),
            sys::ARES_RR_HTTPS_PARAMS,
            0,
            &mut raw_ptr,
            &mut raw_len,
        )
    };
    // SAFETY: the RR is exclusively borrowed and holds two options added above.
    let second_id = unsafe {
        sys::ares_dns_rr_get_opt(
            rr.raw.as_ptr(),
            sys::ARES_RR_HTTPS_PARAMS,
            1,
            &mut raw_ptr,
            &mut raw_len,
        )
    };
    if first_id > second_id {
        assert!(rr.as_ref().as_https().is_err());
        let parsed = DnsRecord::parse_wire(&record.write_wire()?)?;
        assert!(parsed.records::<HttpsRecord>(DnsSection::Answer).is_err());
    } else {
        assert_eq!((first_id, second_id), (65400, 65401));
        let expected = HttpsRecord {
            priority: 1,
            target: "svc.test".into(),
            params: vec![(65400, b"v".to_vec()), (65401, b"v".to_vec())],
        };
        assert_eq!(rr.as_ref().as_https()?, expected);
        let parsed = DnsRecord::parse_wire(&record.write_wire()?)?;
        assert_eq!(
            parsed.records::<HttpsRecord>(DnsSection::Answer)?,
            vec![expected]
        );
    }
    Ok(())
}

/// Regression: RFC 8659 empty-value CAA records must round-trip cleanly while unset
/// CAA records and empty TLSA records stay rejected.
#[test]
fn rfc8659_empty_caa_value_round_trips() -> Result<()> {
    let mut record = DnsRecord::builder()
        .question("caa-empty.test", DnsRecordType::CAA, DnsClass::IN)
        .build()?;
    let unset = record.rr_add(
        DnsSection::Answer,
        "caa-empty.test",
        DnsRecordType::CAA,
        DnsClass::IN,
        60,
    )?;
    assert!(unset.as_ref().as_caa().is_err());
    record.rr_del(DnsSection::Answer, 0)?;

    let empty_caa = CaaRecord {
        critical: 0,
        tag: "issue".into(),
        value: Vec::new(),
    };
    record.add_record(
        DnsSection::Answer,
        "caa-empty.test",
        DnsClass::IN,
        60,
        &empty_caa,
    )?;
    assert_eq!(record.rr(DnsSection::Answer, 0)?.as_caa()?, empty_caa);

    #[cfg(not(feature = "stable"))]
    {
        let wire = record.write_wire()?;
        let parsed = DnsRecord::parse_wire(&wire)?;
        assert_eq!(parsed.rr(DnsSection::Answer, 0)?.as_caa()?, empty_caa);
    }
    #[cfg(feature = "stable")]
    {
        // c-ares v1.34.9 rejects zero-length CAA values during wire serialization.
        assert_eq!(
            record.write_wire().err().and_then(|e| e.status()),
            Some(crate::error::AresStatus::FormErr)
        );
    }
    Ok(())
}
