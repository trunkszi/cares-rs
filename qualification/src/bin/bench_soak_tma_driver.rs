//! Hot-path zero-alloc / 3-point TMA harness, open-loop CO-free E2E latency/QPS, mixed soak &
//! corpus parity driver.

use std::{
    alloc::{GlobalAlloc, Layout},
    cell::{Cell, RefCell},
    fs,
    hint::black_box,
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    process::ExitCode,
    rc::Rc,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use cares::{
    ARecord, AaaaRecord, AresStatus, DnsClass, DnsRecord, DnsRecordType, DnsSection, Resolver,
    ResolverOptions, types::DnsFlags,
};
use cares_qualification::{
    CorpusCaseSummary, drive_until, evaluate_golden_corpus, make_proactor, open_fd_count, rss_kb,
};
use clap::{Parser, ValueEnum};
use hdrhistogram::Histogram;
use liburing::SubsystemId;
use serde::Serialize;

#[cfg(not(feature = "no-mimalloc"))]
type BackingAlloc = mimalloc::MiMalloc;
#[cfg(feature = "no-mimalloc")]
type BackingAlloc = std::alloc::System;

#[cfg(not(feature = "no-mimalloc"))]
const BACKING: BackingAlloc = mimalloc::MiMalloc;
#[cfg(feature = "no-mimalloc")]
const BACKING: BackingAlloc = std::alloc::System;

struct CountingMiMalloc {
    tracking: AtomicBool,
    allocs: AtomicUsize,
}

// SAFETY: Forwards every allocation request directly to the backing allocator
// (`mimalloc::MiMalloc` or `std::alloc::System`) with identical pointer and
// layout invariants, only updating atomic counters when tracking is enabled.
unsafe impl GlobalAlloc for CountingMiMalloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if self.tracking.load(Ordering::Relaxed) {
            self.allocs.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: caller upholds `GlobalAlloc::alloc` layout requirements.
        unsafe { BACKING.alloc(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if self.tracking.load(Ordering::Relaxed) {
            self.allocs.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: caller upholds `GlobalAlloc::realloc` pointer and layout requirements.
        unsafe { BACKING.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: caller upholds `GlobalAlloc::dealloc` pointer and layout requirements.
        unsafe { BACKING.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingMiMalloc = CountingMiMalloc {
    tracking: AtomicBool::new(false),
    allocs: AtomicUsize::new(0),
};

fn measure_allocs(body: impl FnOnce()) -> usize {
    ALLOCATOR.allocs.store(0, Ordering::SeqCst);
    ALLOCATOR.tracking.store(true, Ordering::SeqCst);
    body();
    ALLOCATOR.tracking.store(false, Ordering::SeqCst);
    ALLOCATOR.allocs.load(Ordering::SeqCst)
}

cares::cares_query_table! {
    enum HotQueries {
        host_a { name: "a.bench.test", rr_type: A, class: IN },
        host_aaaa { name: "v6.bench.test", rr_type: AAAA, class: IN },
        host_srv { name: "srv.bench.test", rr_type: SRV, class: IN },
        host_txt { name: "txt.bench.test", rr_type: TXT, class: IN },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Mode {
    Micro,
    TmaKernel,
    E2eUdp,
    E2eSqpoll,
    E2eTcp,
    Soak,
    CorpusParity,
    NegAlloc,
}

#[derive(Parser, Debug)]
#[command(name = "bench_soak_tma_driver")]
struct Args {
    #[arg(long, value_enum, default_value_t = Mode::Micro)]
    mode: Mode,
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value_t = 0)]
    port: u16,
    #[arg(long, default_value_t = 4000)]
    queries: usize,
    #[arg(long, default_value_t = 4000)]
    target_qps: u64,
    #[arg(long, default_value_t = 15)]
    duration_sec: u64,
    #[arg(long, default_value_t = 200_000)]
    iters: usize,
    #[arg(long, default_value_t = 1)]
    scale: usize,
    #[arg(long)]
    corpus: Option<PathBuf>,
    #[arg(long)]
    out_json: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    neg_alloc: bool,
}

fn sub(id: u8) -> Result<SubsystemId, String> {
    SubsystemId::new(id).ok_or_else(|| format!("invalid subsystem {id}"))
}

fn sample_hot_record() -> Result<DnsRecord, String> {
    let mut rec = DnsRecord::builder()
        .id(0x1234)
        .flags(DnsFlags::QR | DnsFlags::RD | DnsFlags::RA)
        .question("a.bench.test", DnsRecordType::A, DnsClass::IN)
        .build()
        .map_err(|err| format!("build record: {err}"))?;
    rec.add_record(
        DnsSection::Answer,
        "a.bench.test",
        DnsClass::IN,
        60,
        &ARecord {
            address: Ipv4Addr::new(192, 0, 2, 10),
        },
    )
    .map_err(|err| format!("add A: {err}"))?;
    rec.add_record(
        DnsSection::Answer,
        "a.bench.test",
        DnsClass::IN,
        60,
        &AaaaRecord {
            address: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 10),
        },
    )
    .map_err(|err| format!("add AAAA: {err}"))?;
    Ok(rec)
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn cares_qual_hot_kernel(record: &DnsRecord, iters: usize) -> u64 {
    let mut packet = [0u8; 96];
    let Ok(qlen) = HotQueries::HostA.encode(0x1234, &mut packet) else {
        return 0;
    };
    let wire = &packet[..qlen];
    let mut checksum = 0u64;
    for _ in 0..iters {
        if let Ok(decoded) = HotQueries::decode(black_box(wire)) {
            checksum = checksum.wrapping_add(u64::from(decoded.rr_type()));
        }
        if let Ok(rr0) = black_box(record).rr(DnsSection::Answer, 0)
            && let Ok(a) = rr0.as_a()
        {
            checksum = checksum.wrapping_add(u64::from(u32::from(a.address)));
        }
    }
    black_box(checksum)
}

#[derive(Serialize)]
struct MicroMetrics {
    operations: usize,
    hotpath_allocs: usize,
    query_table_ns_per_op: f64,
    record_extract_ns_per_op: f64,
    flush_unchanged_ns_per_op: f64,
    three_point_linearity_pct: f64,
    checksum: u64,
}

fn run_micro(args: &Args) -> Result<(), String> {
    let record = sample_hot_record()?;
    let mut packet = [0u8; 96];
    let qlen = HotQueries::HostA
        .encode(0x1234, &mut packet)
        .map_err(|err| format!("pre-encode query: {err}"))?;
    let encoded_query = &packet[..qlen];
    let mut proactor = make_proactor(64, false)?;
    let mut resolver = Resolver::new(sub(1)?, ResolverOptions::default(), "127.0.0.1:53", 4)
        .map_err(|err| format!("micro resolver: {err}"))?;
    resolver
        .flush(&mut proactor)
        .map_err(|err| format!("initial flush: {err}"))?;

    let allocs_qt = measure_allocs(|| {
        let _ = black_box(HotQueries::decode(black_box(encoded_query))).ok();
    });
    let allocs_rr = measure_allocs(|| {
        if let Ok(rr0) = black_box(&record).rr(DnsSection::Answer, 0) {
            let _ = black_box(rr0.as_a()).ok();
        }
    });
    let allocs_flush = measure_allocs(|| {
        let _ = black_box(resolver.flush(&mut proactor)).ok();
    });
    let total_allocs = allocs_qt + allocs_rr + allocs_flush;

    let warmup = 2_000usize;
    let qt_iters = args.iters.max(50_000);
    for _ in 0..warmup {
        let _ = black_box(HotQueries::decode(black_box(encoded_query))).ok();
    }
    let t_qt = Instant::now();
    for _ in 0..qt_iters {
        let _ = black_box(HotQueries::decode(black_box(encoded_query))).ok();
    }
    let qt_ns = t_qt.elapsed().as_nanos() as f64 / qt_iters as f64;

    let rr_iters = args.iters.max(50_000);
    for _ in 0..warmup {
        if let Ok(rr0) = black_box(&record).rr(DnsSection::Answer, 0) {
            let _ = black_box(rr0.as_a()).ok();
        }
    }
    let t_rr = Instant::now();
    for _ in 0..rr_iters {
        if let Ok(rr0) = black_box(&record).rr(DnsSection::Answer, 0) {
            let _ = black_box(rr0.as_a()).ok();
        }
    }
    let rr_ns = t_rr.elapsed().as_nanos() as f64 / rr_iters as f64;

    let fl_iters = 50_000usize;
    for _ in 0..warmup {
        let _ = black_box(resolver.flush(&mut proactor)).ok();
    }
    let t_fl = Instant::now();
    for _ in 0..fl_iters {
        let _ = black_box(resolver.flush(&mut proactor)).ok();
    }
    let fl_ns = t_fl.elapsed().as_nanos() as f64 / fl_iters as f64;
    let _ = proactor.shutdown_with(&mut resolver).ok();

    let base = args.iters.max(50_000);
    let _ = cares_qual_hot_kernel(&record, base / 4);
    let mut point_ns = [0.0f64; 3];
    let mut last_checksum = 0u64;
    for (idx, scale) in [1usize, 5, 9].into_iter().enumerate() {
        let n = base * scale;
        let start = Instant::now();
        last_checksum = cares_qual_hot_kernel(&record, n);
        point_ns[idx] = start.elapsed().as_nanos() as f64;
    }
    let d1 = (point_ns[1] - point_ns[0]) / (4.0 * base as f64);
    let d2 = (point_ns[2] - point_ns[1]) / (4.0 * base as f64);
    if d1 <= 0.0 || d2 <= 0.0 {
        return Err(format!("non-positive 3-point slopes: d1={d1} d2={d2}"));
    }
    let avg = (d1 + d2) * 0.5;
    let deviation_pct = ((d1 - d2).abs() / avg) * 100.0;

    let metrics = MicroMetrics {
        operations: base * 9,
        hotpath_allocs: total_allocs,
        query_table_ns_per_op: qt_ns,
        record_extract_ns_per_op: rr_ns,
        flush_unchanged_ns_per_op: fl_ns,
        three_point_linearity_pct: deviation_pct,
        checksum: last_checksum,
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    Ok(())
}

#[derive(Serialize)]
struct TmaKernelMetrics {
    scale: usize,
    iters: usize,
    elapsed_ns: u64,
    ns_per_op: f64,
    checksum: u64,
}

fn run_tma_kernel(args: &Args) -> Result<(), String> {
    let record = sample_hot_record()?;
    let n = args.iters.saturating_mul(args.scale.max(1));
    let start = Instant::now();
    let checksum = cares_qual_hot_kernel(&record, n);
    let elapsed_ns = start.elapsed().as_nanos() as u64;
    let metrics = TmaKernelMetrics {
        scale: args.scale.max(1),
        iters: n,
        elapsed_ns,
        ns_per_op: elapsed_ns as f64 / n.max(1) as f64,
        checksum,
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    Ok(())
}

#[derive(Serialize)]
struct E2eMetrics {
    samples: usize,
    elapsed_sec: f64,
    throughput_qps: f64,
    p50_us: f64,
    p90_us: f64,
    p99_us: f64,
    p999_us: f64,
    wait_calls: u64,
    errors: usize,
}

struct E2eState {
    lats_ns: RefCell<Vec<u64>>,
    completed: Cell<usize>,
    errors: Cell<usize>,
}

fn percentile_ns(sorted: &[u64], q: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let max_idx = sorted.len() - 1;
    let idx = ((max_idx as f64) * q).round() as usize;
    sorted[idx.min(max_idx)]
}

fn run_e2e(args: &Args, sqpoll: bool, tcp_fallback: bool) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from("--port must be non-zero for e2e mode"));
    }
    let csv = format!("{}:{}", args.host, args.port);
    let opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_secs(3))
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("e2e opts: {err}"))?;
    let mut proactor = make_proactor(256, sqpoll)?;
    let mut resolver =
        Resolver::new(sub(1)?, opts, &csv, 16).map_err(|err| format!("e2e resolver: {err}"))?;

    let total = args.queries.max(1);
    let state = Rc::new(E2eState {
        lats_ns: RefCell::new(Vec::with_capacity(total)),
        completed: Cell::new(0),
        errors: Cell::new(0),
    });
    let max_inflight = if tcp_fallback { 16usize } else { 64usize };
    let target_qps = args.target_qps.max(1);
    let interval_ns = 1_000_000_000u64 / target_qps;

    // Warmup before timing.
    for _ in 0..32usize.min(total) {
        let _ = resolver
            .resolve(
                &mut proactor,
                "warm.bench.test",
                DnsRecordType::A,
                Duration::from_secs(3),
            )
            .ok();
    }

    // True paced open-loop submission schedule for Coordinated-Omission-free tail latency.
    let start = Instant::now();
    let mut submitted = 0usize;
    while submitted < total {
        let sched = start + Duration::from_nanos((submitted as u64).saturating_mul(interval_ns));
        loop {
            let inflight = submitted.saturating_sub(state.completed.get() + state.errors.get());
            let now = Instant::now();
            if now >= sched && inflight < max_inflight {
                break;
            }
            resolver
                .flush(&mut proactor)
                .map_err(|err| format!("e2e flush: {err}"))?;
            if sqpoll {
                proactor
                    .tick(&mut resolver)
                    .map_err(|err| format!("e2e sqpoll tick: {err}"))?;
                std::hint::spin_loop();
            } else if inflight > 0 {
                let wait_budget = if now < sched {
                    sched
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(1))
                } else {
                    Duration::from_millis(1)
                };
                proactor
                    .wait_completions(1, Some(wait_budget), &mut resolver)
                    .map_err(|err| format!("e2e wait: {err}"))?;
            } else {
                let rem = sched.saturating_duration_since(now);
                if rem > Duration::from_micros(200) {
                    std::thread::sleep(rem - Duration::from_micros(100));
                } else {
                    std::hint::spin_loop();
                }
            }
        }

        let st = Rc::clone(&state);
        resolver
            .submit_query("a.bench.test", DnsRecordType::A, move |_, outcome| {
                let lat_ns = Instant::now().saturating_duration_since(sched).as_nanos() as u64;
                st.lats_ns.borrow_mut().push(lat_ns);
                if outcome.status == AresStatus::Success {
                    st.completed.set(st.completed.get() + 1);
                } else {
                    st.errors.set(st.errors.get() + 1);
                }
            })
            .map_err(|err| format!("e2e submit: {err}"))?;
        submitted += 1;
        resolver
            .flush(&mut proactor)
            .map_err(|err| format!("e2e post-submit flush: {err}"))?;
    }

    drive_until(
        &mut proactor,
        &mut resolver,
        Instant::now() + Duration::from_secs(15),
        || state.completed.get() + state.errors.get() >= total,
    )?;

    let elapsed_sec = start.elapsed().as_secs_f64().max(1e-9);
    let wait_calls = proactor.stats().wait_calls;
    resolver
        .shutdown_within(&mut proactor, Duration::from_secs(5))
        .map_err(|err| format!("e2e shutdown: {err}"))?;
    proactor
        .shutdown()
        .map_err(|err| format!("e2e ring shutdown: {err}"))?;

    let mut lats = state.lats_ns.borrow_mut();
    lats.sort_unstable();
    let p50 = percentile_ns(&lats, 0.50) as f64 / 1000.0;
    let p90 = percentile_ns(&lats, 0.90) as f64 / 1000.0;
    let p99 = percentile_ns(&lats, 0.99) as f64 / 1000.0;
    let p999 = percentile_ns(&lats, 0.999) as f64 / 1000.0;
    if !(p50 <= p99 && p99 <= p999) {
        return Err(format!(
            "non-monotonic percentiles: p50={p50} p99={p99} p999={p999}"
        ));
    }
    let metrics = E2eMetrics {
        samples: state.completed.get(),
        elapsed_sec,
        throughput_qps: state.completed.get() as f64 / elapsed_sec,
        p50_us: p50,
        p90_us: p90,
        p99_us: p99,
        p999_us: p999,
        wait_calls,
        errors: state.errors.get(),
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    Ok(())
}

#[derive(Serialize)]
struct SoakMetrics {
    duration_sec: f64,
    queries_completed: usize,
    throughput_qps: f64,
    p50_us: f64,
    p99_us: f64,
    fd_delta: isize,
    rss_before_kb: u64,
    rss_after_kb: u64,
    rss_delta_kb: i64,
    errors: usize,
}

fn run_soak(args: &Args) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from("--port must be non-zero for soak mode"));
    }
    let csv = format!("{}:{}", args.host, args.port);
    let fd_before = open_fd_count()?;
    let rss_before = rss_kb()?;
    let opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_secs(3))
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("soak opts: {err}"))?;
    let mut proactor = make_proactor(128, false)?;
    let mut resolver =
        Resolver::new(sub(1)?, opts, &csv, 16).map_err(|err| format!("soak resolver: {err}"))?;
    let mut hist = Histogram::<u64>::new_with_bounds(1, 60_000_000_000, 3)
        .map_err(|err| format!("soak hist: {err}"))?;

    let rr_types = [
        DnsRecordType::A,
        DnsRecordType::AAAA,
        DnsRecordType::TXT,
        DnsRecordType::SRV,
        DnsRecordType::HTTPS,
    ];
    let start = Instant::now();
    let end = start + Duration::from_secs(args.duration_sec.max(1));
    let mut queries = 0usize;
    let mut errors = 0usize;

    while Instant::now() < end {
        let ty = rr_types[queries % rr_types.len()];
        let q_start = Instant::now();
        match resolver.resolve(&mut proactor, "mix.soak.test", ty, Duration::from_secs(3)) {
            Ok(rec) if rec.rr_count(DnsSection::Answer) >= 1 => {
                queries += 1;
                let ns = (q_start.elapsed().as_nanos() as u64).clamp(1, 60_000_000_000);
                let _ = hist.record(ns).ok();
            }
            _ => errors += 1,
        }
    }
    resolver
        .shutdown_within(&mut proactor, Duration::from_secs(5))
        .map_err(|err| format!("soak shutdown: {err}"))?;
    proactor
        .shutdown()
        .map_err(|err| format!("soak ring shutdown: {err}"))?;
    drop(resolver);
    drop(proactor);

    let elapsed = start.elapsed().as_secs_f64().max(1e-9);
    let fd_after = open_fd_count()?;
    let rss_after = rss_kb()?;
    let metrics = SoakMetrics {
        duration_sec: elapsed,
        queries_completed: queries,
        throughput_qps: queries as f64 / elapsed,
        p50_us: hist.value_at_quantile(0.50) as f64 / 1000.0,
        p99_us: hist.value_at_quantile(0.99) as f64 / 1000.0,
        fd_delta: fd_after as isize - fd_before as isize,
        rss_before_kb: rss_before,
        rss_after_kb: rss_after,
        rss_delta_kb: rss_after as i64 - rss_before as i64,
        errors,
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    Ok(())
}

#[derive(Serialize)]
struct CorpusParityOutput {
    cares_version: String,
    cares_track: &'static str,
    cases_total: usize,
    valid_parsed: usize,
    upstream_134_delta: usize,
    malformed_rejected: usize,
    mismatches: usize,
    semantic_summary: std::collections::BTreeMap<String, CorpusCaseSummary>,
}

fn run_corpus_parity(args: &Args) -> Result<(), String> {
    let path = args
        .corpus
        .as_ref()
        .ok_or_else(|| String::from("--corpus is required for corpus-parity"))?;
    let summary = evaluate_golden_corpus(path)?;
    let out = CorpusParityOutput {
        cares_version: summary.cares_version,
        cares_track: summary.cares_track,
        cases_total: summary.cases_total,
        valid_parsed: summary.valid_parsed,
        upstream_134_delta: summary.upstream_134_delta,
        malformed_rejected: summary.malformed_rejected,
        mismatches: summary.mismatches,
        semantic_summary: summary.semantic_summary,
    };
    let text = sonic_rs::to_string(&out).map_err(|err| format!("json: {err}"))?;
    if let Some(dest) = &args.out_json {
        fs::write(dest, &text).map_err(|err| format!("write {}: {err}", dest.display()))?;
    }
    println!("{text}");
    if out.mismatches > 0 {
        return Err(format!("corpus parity had {} mismatches", out.mismatches));
    }
    Ok(())
}

#[derive(Serialize)]
struct NegAllocMetrics {
    caught: usize,
    hotpath_allocs: usize,
    violation: &'static str,
}

fn run_neg_alloc() -> Result<(), String> {
    let allocs = measure_allocs(|| {
        let boxed = black_box(Box::new(black_box(42u64)));
        let raw_ptr = boxed.as_ref() as *const u64;
        black_box(raw_ptr);
        drop(black_box(boxed));
    });
    if allocs == 0 {
        return Err(String::from(
            "neg-alloc failed to observe a real heap allocation (possible allocation elision)",
        ));
    }
    let metrics = NegAllocMetrics {
        caught: usize::from(allocs >= 1),
        hotpath_allocs: allocs,
        violation: "hotpath_allocation_detected",
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    Ok(())
}

fn main() -> ExitCode {
    let args = Args::parse();
    let mode = if args.neg_alloc {
        Mode::NegAlloc
    } else {
        args.mode
    };
    let result = match mode {
        Mode::Micro => run_micro(&args),
        Mode::TmaKernel => run_tma_kernel(&args),
        Mode::E2eUdp => run_e2e(&args, false, false),
        Mode::E2eSqpoll => run_e2e(&args, true, false),
        Mode::E2eTcp => run_e2e(&args, false, true),
        Mode::Soak => run_soak(&args),
        Mode::CorpusParity => run_corpus_parity(&args),
        Mode::NegAlloc => run_neg_alloc(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("bench_soak_tma_driver error: {err}");
            ExitCode::from(1)
        }
    }
}
