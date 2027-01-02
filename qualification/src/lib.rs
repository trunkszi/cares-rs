//! Shared runtime helpers and canonical golden-corpus evaluator for qualification drivers.

pub mod chaos_helpers;
pub mod wire_helpers;

use std::{
    collections::BTreeMap,
    ffi::CStr,
    fs,
    num::NonZeroU32,
    path::Path,
    ptr,
    time::{Duration, Instant},
};

use cares::{
    AresStatus, DnsRecord, DnsRecordType, DnsSection, Resolver,
    record_rr::{ARecord, AaaaRecord, CaaRecord, CnameRecord, HttpsRecord, MxRecord, SrvRecord},
    types::DnsFlags,
};
use liburing::{Proactor, ProactorConfig, ProactorMode, SqPollConfig};
use serde::{Deserialize, Serialize};

/// Returns the linked static c-ares version string from `ares_version()`.
pub fn cares_version() -> String {
    // SAFETY: `ares_version(NULL)` returns a static NUL-terminated version string.
    let raw = unsafe { cares_sys::ares_version(ptr::null_mut()) };
    if raw.is_null() {
        return String::from("unknown");
    }
    // SAFETY: `raw` is non-null and points to static NUL-terminated ASCII text.
    unsafe { CStr::from_ptr(raw) }
        .to_string_lossy()
        .into_owned()
}

/// Returns the canonical upstream c-ares track name compiled into this driver.
pub const fn cares_track() -> &'static str {
    if cfg!(feature = "stable") {
        "c-ares-1.34.x"
    } else {
        "c-ares-main"
    }
}

/// Maps `AresStatus` to its canonical upstream `ARES_*` macro name.
pub const fn ares_status_name(status: AresStatus) -> &'static str {
    match status {
        AresStatus::Success => "ARES_SUCCESS",
        AresStatus::NoData => "ARES_ENODATA",
        AresStatus::FormErr => "ARES_EFORMERR",
        AresStatus::ServFail => "ARES_ESERVFAIL",
        AresStatus::NotFound => "ARES_ENOTFOUND",
        AresStatus::NotImplemented => "ARES_ENOTIMP",
        AresStatus::Refused => "ARES_EREFUSED",
        AresStatus::BadQuery => "ARES_EBADQUERY",
        AresStatus::BadName => "ARES_EBADNAME",
        AresStatus::BadFamily => "ARES_EBADFAMILY",
        AresStatus::BadResponse => "ARES_EBADRESP",
        AresStatus::ConnectionRefused => "ARES_ECONNREFUSED",
        AresStatus::Timeout => "ARES_ETIMEOUT",
        AresStatus::EndOfFile => "ARES_EOF",
        AresStatus::File => "ARES_EFILE",
        AresStatus::OutOfMemory => "ARES_ENOMEM",
        AresStatus::Destruction => "ARES_EDESTRUCTION",
        AresStatus::BadString => "ARES_EBADSTR",
        AresStatus::BadFlags => "ARES_EBADFLAGS",
        AresStatus::NoName => "ARES_ENONAME",
        AresStatus::BadHints => "ARES_EBADHINTS",
        AresStatus::NotInitialized => "ARES_ENOTINITIALIZED",
        AresStatus::LoadIpHelper => "ARES_ELOADIPHLPAPI",
        AresStatus::AddressGetNetworkParams => "ARES_EADDRGETNETWORKPARAMS",
        AresStatus::Cancelled => "ARES_ECANCELLED",
        AresStatus::Service => "ARES_ESERVICE",
        AresStatus::NoServer => "ARES_ENOSERVER",
        AresStatus::Unknown(_) => "ARES_UNKNOWN",
    }
}

/// Decodes an even-length ASCII hex string into raw bytes.
pub fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {}", bytes.len()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex byte: {byte}")),
    }
}

/// Counts open file descriptors in `/proc/self/fd`.
pub fn open_fd_count() -> Result<usize, String> {
    let entries = fs::read_dir("/proc/self/fd")
        .map_err(|err| format!("failed to read /proc/self/fd: {err}"))?;
    let mut count = 0usize;
    for entry in entries {
        if entry.is_ok() {
            count += 1;
        }
    }
    // Subtract 1 for the directory stream opened by `read_dir` itself.
    Ok(count.saturating_sub(1))
}

/// Reads current process `VmRSS` in KiB from `/proc/self/status`.
pub fn rss_kb() -> Result<u64, String> {
    let text = fs::read_to_string("/proc/self/status")
        .map_err(|err| format!("failed to read /proc/self/status: {err}"))?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let token = rest
                .split_whitespace()
                .next()
                .ok_or_else(|| String::from("malformed VmRSS line"))?;
            return token
                .parse::<u64>()
                .map_err(|err| format!("invalid VmRSS integer: {err}"));
        }
    }
    Err(String::from("VmRSS not found in /proc/self/status"))
}

/// Selects the highest CPU allowed by the current thread affinity mask for SQPOLL.
pub fn select_sqpoll_cpu() -> Result<u32, String> {
    // SAFETY: A zeroed `cpu_set_t` is a valid empty CPU affinity mask.
    let mut allowed = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
    // SAFETY: `allowed` is writable for its full size; pid 0 selects the calling thread.
    let rc = unsafe { libc::sched_getaffinity(0, std::mem::size_of_val(&allowed), &mut allowed) };
    if rc != 0 {
        return Err(format!(
            "sched_getaffinity failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let cpu = (0..libc::CPU_SETSIZE as usize)
        .rev()
        .find(|&cpu| {
            // SAFETY: `cpu` is within `CPU_SETSIZE` and `allowed` is initialized.
            unsafe { libc::CPU_ISSET(cpu, &allowed) }
        })
        .ok_or_else(|| String::from("no allowed CPU for SQPOLL"))?;
    u32::try_from(cpu).map_err(|err| format!("CPU index overflow: {err}"))
}

/// Constructs an `EventDriven` or `SqPoll` proactor with explicit ring sizing.
pub fn make_proactor(entries: u32, sqpoll: bool) -> Result<Proactor, String> {
    let mode = if sqpoll {
        let cpu = select_sqpoll_cpu()?;
        let idle = NonZeroU32::new(1).ok_or_else(|| String::from("non-zero SQPOLL idle"))?;
        ProactorMode::SqPoll(SqPollConfig::pinned(cpu).with_idle_ms(idle))
    } else {
        ProactorConfig::default().mode
    };
    let staged = usize::try_from(entries).unwrap_or(64).saturating_mul(4);
    let config = ProactorConfig {
        mode,
        entries,
        staged_capacity: staged.max(64),
        operation_capacity: staged.max(64),
        max_cqe_batch: usize::try_from(entries).unwrap_or(64).min(64),
        ..ProactorConfig::default()
    };
    Proactor::new(config).map_err(|err| format!("proactor init failed: {err}"))
}

/// Drives `resolver` on `proactor` until `done()` returns true or `deadline` expires.
pub fn drive_until(
    proactor: &mut Proactor,
    resolver: &mut Resolver,
    deadline: Instant,
    mut done: impl FnMut() -> bool,
) -> Result<(), String> {
    while !done() {
        if Instant::now() >= deadline {
            return Err(String::from("drive_until deadline elapsed"));
        }
        resolver
            .flush(proactor)
            .map_err(|err| format!("resolver flush failed: {err}"))?;
        if done() {
            break;
        }
        if proactor.mode().allows_blocking_wait() {
            proactor
                .wait_completions(1, Some(Duration::from_millis(10)), resolver)
                .map_err(|err| format!("wait_completions failed: {err}"))?;
        } else {
            proactor
                .tick(resolver)
                .map_err(|err| format!("proactor tick failed: {err}"))?;
            std::hint::spin_loop();
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct CorpusFile {
    cases: Vec<CorpusCase>,
}

#[derive(Deserialize)]
struct CorpusCase {
    id: String,
    kind: String,
    wire_hex: String,
    expected: CorpusExpected,
    #[serde(default)]
    cares_track_compat: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct CorpusExpected {
    answer_count: Option<usize>,
    authority_count: Option<usize>,
    additional_count: Option<usize>,
    a_addrs: Option<Vec<String>>,
    aaaa_addrs: Option<Vec<String>>,
    ttl: Option<u32>,
    cname: Option<String>,
    srv_port: Option<u16>,
    srv_target: Option<String>,
    txt_len: Option<usize>,
    caa_tag: Option<String>,
    caa_value_len: Option<usize>,
    tlsa_len: Option<usize>,
    https_priority: Option<u16>,
    https_target: Option<String>,
    mx_pref: Option<u16>,
    has_dnssec: Option<bool>,
    rcode: Option<u32>,
    truncated: Option<bool>,
    must_reject: Option<bool>,
}

/// Canonical per-case semantic summary matching the unified cross-language parity contract.
#[derive(Clone, Debug, Serialize)]
pub struct CorpusCaseSummary {
    pub kind: String,
    pub parsed: bool,
    pub ares_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcode: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additional_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_dnssec: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub a_addrs: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aaaa_addrs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub srv_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub srv_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txt_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caa_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caa_value_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tlsa_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub https_priority: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub https_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mx_pref: Option<u16>,
}

impl CorpusCaseSummary {
    fn unparsed(kind: &str, ares_status: &str) -> Self {
        Self {
            kind: kind.to_owned(),
            parsed: false,
            ares_status: ares_status.to_owned(),
            rcode: None,
            answer_count: None,
            authority_count: None,
            additional_count: None,
            truncated: None,
            has_dnssec: None,
            ttl: None,
            a_addrs: Vec::new(),
            aaaa_addrs: Vec::new(),
            cname: None,
            srv_port: None,
            srv_target: None,
            txt_len: None,
            caa_tag: None,
            caa_value_len: None,
            tlsa_len: None,
            https_priority: None,
            https_target: None,
            mx_pref: None,
        }
    }
}

/// Aggregated golden corpus evaluation output.
#[derive(Clone, Debug, Serialize)]
pub struct CorpusSummary {
    pub cares_version: String,
    pub cares_track: &'static str,
    pub cases_total: usize,
    pub valid_parsed: usize,
    pub upstream_134_delta: usize,
    pub malformed_rejected: usize,
    pub roundtrip_passed: usize,
    pub mismatches: usize,
    pub errors: Vec<String>,
    pub semantic_summary: BTreeMap<String, CorpusCaseSummary>,
}

fn normalize_domain(raw: String) -> String {
    if raw == "." {
        raw
    } else {
        raw.trim_end_matches('.').to_owned()
    }
}

fn is_dnssec_rr(rr_ptr: *const cares_sys::ares_dns_rr_t, ty: DnsRecordType) -> bool {
    let wire_type = if ty == DnsRecordType::RawRr {
        // SAFETY: `rr_ptr` points to a live `ARES_REC_TYPE_RAW_RR` record whose
        // `ARES_RR_RAW_RR_TYPE` holds the u16 wire type.
        u32::from(unsafe {
            cares_sys::ares_dns_rr_get_u16(
                rr_ptr,
                cares_sys::ares_dns_rr_key_t::ARES_RR_RAW_RR_TYPE,
            )
        })
    } else {
        ty.as_raw()
    };
    matches!(wire_type, 43 | 46 | 47 | 48 | 50 | 51)
}

fn summarize_valid_record(kind: &str, record: &DnsRecord) -> Result<CorpusCaseSummary, String> {
    let rcode = record
        .rcode()
        .map_err(|err| format!("rcode decode failed: {err}"))?
        .as_raw();
    let truncated = record.flags().contains(DnsFlags::TC);
    let answer_count = record.rr_count(DnsSection::Answer);
    let authority_count = record.rr_count(DnsSection::Authority);
    let additional_count = record.rr_count(DnsSection::Additional);
    let a_addrs: Vec<String> = record
        .records::<ARecord>(DnsSection::Answer)
        .map_err(|err| format!("A extract failed: {err}"))?
        .into_iter()
        .map(|item| item.address.to_string())
        .collect();
    let aaaa_addrs: Vec<String> = record
        .records::<AaaaRecord>(DnsSection::Answer)
        .map_err(|err| format!("AAAA extract failed: {err}"))?
        .into_iter()
        .map(|item| item.address.to_string())
        .collect();
    let cname = record
        .records::<CnameRecord>(DnsSection::Answer)
        .map_err(|err| format!("CNAME extract failed: {err}"))?
        .into_iter()
        .next()
        .map(|item| normalize_domain(item.cname));
    let ttl = if answer_count > 0 {
        Some(
            record
                .rr(DnsSection::Answer, 0)
                .map_err(|err| format!("answer rr 0: {err}"))?
                .ttl(),
        )
    } else {
        None
    };
    let srv = record
        .records::<SrvRecord>(DnsSection::Answer)
        .map_err(|err| format!("SRV extract failed: {err}"))?
        .into_iter()
        .next();
    let txt_len = record
        .records::<cares::TxtRecord>(DnsSection::Answer)
        .map_err(|err| format!("TXT extract failed: {err}"))?
        .into_iter()
        .next()
        .map(|item| item.chunks.iter().map(Vec::len).sum());
    let caa = record
        .records::<CaaRecord>(DnsSection::Answer)
        .map_err(|err| format!("CAA extract failed: {err}"))?
        .into_iter()
        .next();
    let tlsa_len = record
        .records::<cares::TlsaRecord>(DnsSection::Answer)
        .map_err(|err| format!("TLSA extract failed: {err}"))?
        .into_iter()
        .next()
        .map(|item| item.data.len());
    let https = record
        .records::<HttpsRecord>(DnsSection::Answer)
        .map_err(|err| format!("HTTPS extract failed: {err}"))?
        .into_iter()
        .next();
    let mx_pref = record
        .records::<MxRecord>(DnsSection::Answer)
        .map_err(|err| format!("MX extract failed: {err}"))?
        .into_iter()
        .next()
        .map(|item| item.preference);

    let mut has_dnssec = false;
    for section in [
        DnsSection::Answer,
        DnsSection::Authority,
        DnsSection::Additional,
    ] {
        for idx in 0..record.rr_count(section) {
            let rr = record
                .rr(section, idx)
                .map_err(|err| format!("rr read failed: {err}"))?;
            let ty = rr
                .record_type()
                .map_err(|err| format!("rr type failed: {err}"))?;
            if is_dnssec_rr(rr.as_ptr(), ty) {
                has_dnssec = true;
            }
        }
    }

    Ok(CorpusCaseSummary {
        kind: kind.to_owned(),
        parsed: true,
        ares_status: String::from("ARES_SUCCESS"),
        rcode: Some(rcode),
        answer_count: Some(answer_count),
        authority_count: Some(authority_count),
        additional_count: Some(additional_count),
        truncated: Some(truncated),
        has_dnssec: Some(has_dnssec),
        ttl,
        a_addrs,
        aaaa_addrs,
        cname,
        srv_port: srv.as_ref().map(|item| item.port),
        srv_target: srv.map(|item| normalize_domain(item.target)),
        txt_len,
        caa_tag: caa.as_ref().map(|item| item.tag.clone()),
        caa_value_len: caa.map(|item| item.value.len()),
        tlsa_len,
        https_priority: https.as_ref().map(|item| item.priority),
        https_target: https.map(|item| normalize_domain(item.target)),
        mx_pref,
    })
}

fn check_expected(id: &str, got: &CorpusCaseSummary, exp: &CorpusExpected) -> Result<(), String> {
    if let Some(want) = exp.answer_count
        && got.answer_count != Some(want)
    {
        return Err(format!(
            "{id}: answer_count {:?} != {want}",
            got.answer_count
        ));
    }
    if let Some(want) = exp.authority_count
        && got.authority_count != Some(want)
    {
        return Err(format!(
            "{id}: authority_count {:?} != {want}",
            got.authority_count
        ));
    }
    if let Some(want) = exp.additional_count
        && got.additional_count != Some(want)
    {
        return Err(format!(
            "{id}: additional_count {:?} != {want}",
            got.additional_count
        ));
    }
    if let Some(want) = &exp.a_addrs
        && &got.a_addrs != want
    {
        return Err(format!("{id}: a_addrs {:?} != {want:?}", got.a_addrs));
    }
    if let Some(want) = &exp.aaaa_addrs
        && &got.aaaa_addrs != want
    {
        return Err(format!("{id}: aaaa_addrs {:?} != {want:?}", got.aaaa_addrs));
    }
    if let Some(want) = exp.ttl
        && got.ttl != Some(want)
    {
        return Err(format!("{id}: ttl {:?} != {want}", got.ttl));
    }
    if let Some(want) = &exp.cname
        && got.cname.as_deref() != Some(want.as_str())
    {
        return Err(format!("{id}: cname {:?} != {want}", got.cname));
    }
    if let Some(want) = exp.srv_port
        && got.srv_port != Some(want)
    {
        return Err(format!("{id}: srv_port {:?} != {want}", got.srv_port));
    }
    if let Some(want) = &exp.srv_target
        && got.srv_target.as_deref() != Some(want.as_str())
    {
        return Err(format!("{id}: srv_target {:?} != {want}", got.srv_target));
    }
    if let Some(want) = exp.txt_len
        && got.txt_len != Some(want)
    {
        return Err(format!("{id}: txt_len {:?} != {want}", got.txt_len));
    }
    if let Some(want) = &exp.caa_tag
        && got.caa_tag.as_deref() != Some(want.as_str())
    {
        return Err(format!("{id}: caa_tag {:?} != {want}", got.caa_tag));
    }
    if let Some(want) = exp.caa_value_len
        && got.caa_value_len != Some(want)
    {
        return Err(format!(
            "{id}: caa_value_len {:?} != {want}",
            got.caa_value_len
        ));
    }
    if let Some(want) = exp.tlsa_len
        && got.tlsa_len != Some(want)
    {
        return Err(format!("{id}: tlsa_len {:?} != {want}", got.tlsa_len));
    }
    if let Some(want) = exp.https_priority
        && got.https_priority != Some(want)
    {
        return Err(format!(
            "{id}: https_priority {:?} != {want}",
            got.https_priority
        ));
    }
    if let Some(want) = &exp.https_target
        && got.https_target.as_deref() != Some(want.as_str())
    {
        return Err(format!(
            "{id}: https_target {:?} != {want}",
            got.https_target
        ));
    }
    if let Some(want) = exp.mx_pref
        && got.mx_pref != Some(want)
    {
        return Err(format!("{id}: mx_pref {:?} != {want}", got.mx_pref));
    }
    if let Some(want) = exp.has_dnssec
        && got.has_dnssec != Some(want)
    {
        return Err(format!("{id}: has_dnssec {:?} != {want}", got.has_dnssec));
    }
    if let Some(want) = exp.rcode
        && got.rcode != Some(want)
    {
        return Err(format!("{id}: rcode {:?} != {want}", got.rcode));
    }
    if let Some(want) = exp.truncated
        && got.truncated != Some(want)
    {
        return Err(format!("{id}: truncated {:?} != {want}", got.truncated));
    }
    Ok(())
}

/// Evaluates every case in `dns_golden_corpus.json` and returns canonical parity summaries.
pub fn evaluate_golden_corpus(path: &Path) -> Result<CorpusSummary, String> {
    let text = fs::read_to_string(path)
        .map_err(|err| format!("failed to read corpus {}: {err}", path.display()))?;
    let corpus: CorpusFile =
        sonic_rs::from_str(&text).map_err(|err| format!("failed to parse corpus JSON: {err}"))?;
    let track = cares_track();
    let mut summary = CorpusSummary {
        cares_version: cares_version(),
        cares_track: track,
        cases_total: corpus.cases.len(),
        valid_parsed: 0,
        upstream_134_delta: 0,
        malformed_rejected: 0,
        roundtrip_passed: 0,
        mismatches: 0,
        errors: Vec::new(),
        semantic_summary: BTreeMap::new(),
    };
    for case in corpus.cases {
        let wire = match hex_decode(&case.wire_hex) {
            Ok(bytes) => bytes,
            Err(err) => {
                summary.mismatches += 1;
                summary.errors.push(format!("{}: {err}", case.id));
                summary.semantic_summary.insert(
                    case.id,
                    CorpusCaseSummary::unparsed(&case.kind, "ARES_EBADRESP"),
                );
                continue;
            }
        };
        if case.kind == "malformed" || case.expected.must_reject == Some(true) {
            match DnsRecord::parse_wire(&wire) {
                Ok(_) => {
                    summary.mismatches += 1;
                    summary
                        .errors
                        .push(format!("{}: malformed packet unexpectedly parsed", case.id));
                    summary.semantic_summary.insert(
                        case.id,
                        CorpusCaseSummary {
                            parsed: true,
                            ares_status: String::from("ARES_SUCCESS"),
                            ..CorpusCaseSummary::unparsed("malformed", "ARES_SUCCESS")
                        },
                    );
                }
                Err(err) => {
                    let st = err
                        .status()
                        .map(ares_status_name)
                        .unwrap_or("ARES_EBADRESP");
                    summary.malformed_rejected += 1;
                    summary
                        .semantic_summary
                        .insert(case.id, CorpusCaseSummary::unparsed("malformed", st));
                }
            }
            continue;
        }
        let parsed = match DnsRecord::parse_wire(&wire) {
            Ok(rec) => rec,
            Err(err) => {
                let st = err
                    .status()
                    .map(ares_status_name)
                    .unwrap_or("ARES_EBADRESP");
                summary
                    .semantic_summary
                    .insert(case.id.clone(), CorpusCaseSummary::unparsed("valid", st));
                let expected_134_delta = case
                    .cares_track_compat
                    .get(track)
                    .is_some_and(|v| v == "ebadresp_upstream_bug")
                    && st == "ARES_EBADRESP";
                if expected_134_delta {
                    summary.upstream_134_delta += 1;
                } else {
                    summary.mismatches += 1;
                    summary
                        .errors
                        .push(format!("{}: valid packet failed to parse: {err}", case.id));
                }
                continue;
            }
        };
        let roundtrip_ok = match parsed
            .write_wire()
            .and_then(|rewritten| DnsRecord::parse_wire(&rewritten))
        {
            Ok(reparsed) => {
                reparsed.rr_count(DnsSection::Answer) == parsed.rr_count(DnsSection::Answer)
                    && reparsed.rcode().ok() == parsed.rcode().ok()
            }
            Err(_) => false,
        };
        if roundtrip_ok {
            summary.roundtrip_passed += 1;
        } else {
            summary.mismatches += 1;
            summary
                .errors
                .push(format!("{}: write_wire roundtrip failed", case.id));
        }
        match summarize_valid_record("valid", &parsed) {
            Ok(case_summary) => {
                if let Err(err) = check_expected(&case.id, &case_summary, &case.expected) {
                    summary.mismatches += 1;
                    summary.errors.push(err);
                } else {
                    summary.valid_parsed += 1;
                }
                summary.semantic_summary.insert(case.id, case_summary);
            }
            Err(err) => {
                summary.mismatches += 1;
                summary.errors.push(format!("{}: {err}", case.id));
                summary.semantic_summary.insert(
                    case.id,
                    CorpusCaseSummary::unparsed("valid", "ARES_EBADRESP"),
                );
            }
        }
    }
    Ok(summary)
}

/// Parses and summarizes one hex-encoded DNS wire packet using the canonical parity schema.
pub fn summarize_wire_packet(kind: &str, wire_hex: &str) -> CorpusCaseSummary {
    let Ok(wire) = hex_decode(wire_hex) else {
        return CorpusCaseSummary::unparsed(kind, "ARES_EBADRESP");
    };
    match DnsRecord::parse_wire(&wire) {
        Ok(parsed) => summarize_valid_record(kind, &parsed)
            .unwrap_or_else(|_| CorpusCaseSummary::unparsed(kind, "ARES_EBADRESP")),
        Err(err) => {
            let st = err
                .status()
                .map(ares_status_name)
                .unwrap_or("ARES_EBADRESP");
            CorpusCaseSummary::unparsed(kind, st)
        }
    }
}

/// Serializes `value` as a single-line JSON object to stdout.
pub fn emit_json<T: Serialize>(value: &T) -> Result<(), String> {
    println!(
        "{}",
        sonic_rs::to_string(value).map_err(|err| format!("json: {err}"))?
    );
    Ok(())
}
