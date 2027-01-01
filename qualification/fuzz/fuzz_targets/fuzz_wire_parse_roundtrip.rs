#![no_main]

use cares::{
    ARecord, AaaaRecord, CaaRecord, CnameRecord, DnsRecord, DnsRecordType, DnsSection, HttpsRecord,
    MxRecord, NaptrRecord, NsRecord, OptRecord, PtrRecord, SoaRecord, SrvRecord, SvcbRecord,
    TlsaRecord, TxtRecord, UriRecord,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(record) = DnsRecord::parse_wire(data) else {
        return;
    };
    let _ = record.id();
    let _ = record.flags();
    let _ = record.opcode();
    let _ = record.rcode();
    for q in 0..record.query_count() {
        let _ = record.question(q);
    }
    for section in [
        DnsSection::Answer,
        DnsSection::Authority,
        DnsSection::Additional,
    ] {
        let _ = record.records::<ARecord>(section);
        let _ = record.records::<AaaaRecord>(section);
        let _ = record.records::<CnameRecord>(section);
        let _ = record.records::<NsRecord>(section);
        let _ = record.records::<PtrRecord>(section);
        let _ = record.records::<MxRecord>(section);
        let _ = record.records::<TxtRecord>(section);
        let _ = record.records::<SrvRecord>(section);
        let _ = record.records::<SoaRecord>(section);
        let _ = record.records::<NaptrRecord>(section);
        let _ = record.records::<UriRecord>(section);
        let _ = record.records::<CaaRecord>(section);
        let _ = record.records::<TlsaRecord>(section);
        let _ = record.records::<HttpsRecord>(section);
        let _ = record.records::<SvcbRecord>(section);
        let _ = record.records::<OptRecord>(section);
        for idx in 0..record.rr_count(section) {
            if let Ok(rr) = record.rr(section, idx) {
                let _ = rr.name();
                let _ = rr.class();
                let _ = rr.ttl();
                if let Ok(ty) = rr.record_type() {
                    let _ = ty == DnsRecordType::RawRr;
                }
            }
        }
    }
    if let Ok(rewritten) = record.write_wire()
        && let Ok(reparsed) = DnsRecord::parse_wire(&rewritten)
    {
        let _ = reparsed.rr_count(DnsSection::Answer);
    }
});
