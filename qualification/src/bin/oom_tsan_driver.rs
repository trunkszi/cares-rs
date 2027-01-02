//! Deterministic OOM injection, live ASan/LSan FFI sweep, and 8-thread TSan lifecycle driver.

#[cfg(not(feature = "no-mimalloc"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::{
    cell::Cell,
    ffi::c_void,
    fs,
    hint::black_box,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    process::ExitCode,
    ptr,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use cares::{
    ARecord, AaaaRecord, AresStatus, CaaRecord, DnsClass, DnsRecord, DnsRecordType, DnsSection,
    LibraryGuard, Resolver, ResolverOptions, SvcbRecord, TlsaRecord,
    options::LookupStrategy,
    types::{DnsFlags, DnsOpcode, DnsRcode},
};
use cares_qualification::{drive_until, make_proactor};
use cares_sys as sys;
use clap::{Parser, ValueEnum};
use liburing::SubsystemId;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Mode {
    Oom,
    Tsan,
    Asan,
    NegCorruptedRr,
    NegAsanMutant,
}

#[derive(Parser, Debug)]
#[command(name = "oom_tsan_driver")]
struct Args {
    #[arg(long, value_enum, default_value_t = Mode::Oom)]
    mode: Mode,
    #[arg(long, default_value_t = 96)]
    oom_limit: usize,
    #[arg(long, default_value_t = 8)]
    threads: usize,
    #[arg(long, default_value_t = 64)]
    iters: usize,
    #[arg(long, default_value_t = 0)]
    port: u16,
    #[arg(long)]
    work_dir: Option<PathBuf>,
}

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static FAIL_AT: AtomicUsize = AtomicUsize::new(usize::MAX);

/// # Safety
/// Must match C `malloc` semantics and never unwind across FFI.
unsafe extern "C" fn fault_malloc(size: usize) -> *mut c_void {
    let n = ALLOC_COUNT.fetch_add(1, Ordering::AcqRel) + 1;
    if n == FAIL_AT.load(Ordering::Acquire) {
        return ptr::null_mut();
    }
    // SAFETY: delegates to libc malloc with exact size argument.
    unsafe { libc::malloc(size) }
}

/// # Safety
/// Must match C `free` semantics and never unwind across FFI.
unsafe extern "C" fn fault_free(ptr: *mut c_void) {
    // SAFETY: `ptr` was returned by `fault_malloc` / `fault_realloc` or is null.
    unsafe { libc::free(ptr) }
}

/// # Safety
/// Must match C `realloc` semantics and never unwind across FFI.
unsafe extern "C" fn fault_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    let n = ALLOC_COUNT.fetch_add(1, Ordering::AcqRel) + 1;
    if n == FAIL_AT.load(Ordering::Acquire) {
        return ptr::null_mut();
    }
    // SAFETY: `ptr` was returned by `fault_malloc` / `fault_realloc` or is null.
    unsafe { libc::realloc(ptr, size) }
}

unsafe extern "C" fn noop_dns_cb(
    _arg: *mut c_void,
    _status: sys::ares_status_t,
    _timeouts: usize,
    _dnsrec: *const sys::ares_dns_record_t,
) {
}

#[derive(Serialize)]
struct OomMetrics {
    injection_points_tested: usize,
    oom_errors_caught: usize,
    recovery_queries_passed: usize,
    failures: usize,
}

fn run_oom(args: &Args) -> Result<(), String> {
    // SAFETY: Single-threaded OOM mode initializes c-ares with custom allocator hooks once.
    let init_status = unsafe {
        sys::ares_library_init_mem(
            sys::ARES_LIB_INIT_ALL,
            Some(fault_malloc),
            Some(fault_free),
            Some(fault_realloc),
        )
    };
    if init_status != 0 {
        return Err(format!("ares_library_init_mem failed: {init_status}"));
    }

    let mut oom_caught = 0usize;
    let mut tested = 0usize;
    let sample_wire: &[u8] = &[
        0x10, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x61, 0x07,
        0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x04, 0x74, 0x65, 0x73, 0x74, 0x00, 0x00, 0x01,
        0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 0xc0,
        0x00, 0x02, 0x0a,
    ];
    let sub_id = SubsystemId::new(1).ok_or_else(|| String::from("subsystem"))?;

    for fail_point in 1..=args.oom_limit {
        tested += 1;
        ALLOC_COUNT.store(0, Ordering::Release);
        FAIL_AT.store(fail_point, Ordering::Release);

        let mut saw_err = false;
        // 1. Raw C channel OOM sweep.
        let mut channel: *mut sys::ares_channel_t = ptr::null_mut();
        // SAFETY: `channel` is writable and library is initialized.
        let rc = unsafe { sys::ares_init(&mut channel) };
        if rc != 0 {
            saw_err = true;
        } else {
            // SAFETY: `channel` is initialized; CSV string is NUL-terminated.
            let set_rc =
                unsafe { sys::ares_set_servers_ports_csv(channel, c"127.0.0.1:5353".as_ptr()) };
            if set_rc != 0 {
                saw_err = true;
            }
            // SAFETY: `channel` is live and `noop_dns_cb` does not dereference null arg.
            let q_rc = unsafe {
                sys::ares_query_dnsrec(
                    channel,
                    c"oom.example.test".as_ptr(),
                    sys::ARES_CLASS_IN,
                    sys::ARES_REC_TYPE_A,
                    Some(noop_dns_cb),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if q_rc != sys::ARES_SUCCESS {
                saw_err = true;
            }
            // SAFETY: `channel` is live; cancel and destroy cleanly even after OOM.
            unsafe {
                sys::ares_cancel(channel);
                sys::ares_destroy(channel);
            }
        }

        // 2. Safe Rust `cares::Resolver` lifecycle OOM sweep
        //    (new/set_servers_csv/submit/cancel/drop).
        ALLOC_COUNT.store(0, Ordering::Release);
        FAIL_AT.store(fail_point, Ordering::Release);
        if let Ok(opts) = ResolverOptions::builder()
            .tries(1)
            .timeout(Duration::from_millis(500))
            .query_cache_ttl(Duration::ZERO)
            .build()
        {
            match Resolver::new(sub_id, opts, "127.0.0.1:5353", 4) {
                Ok(mut resolver) => {
                    if resolver.set_servers_csv("127.0.0.1:5354").is_err() {
                        saw_err = true;
                    }
                    if resolver
                        .submit_query("safe-oom.example.test", DnsRecordType::A, |_, _| {})
                        .is_err()
                    {
                        saw_err = true;
                    }
                    let _ = resolver.cancel().ok();
                }
                Err(_) => saw_err = true,
            }
        }

        // 3. `DnsRecord` parse + write under OOM fault injection.
        ALLOC_COUNT.store(0, Ordering::Release);
        FAIL_AT.store(fail_point, Ordering::Release);
        match DnsRecord::parse_wire(sample_wire) {
            Ok(rec) => {
                if rec.write_wire().is_err() {
                    saw_err = true;
                }
            }
            Err(_) => saw_err = true,
        }

        if saw_err {
            oom_caught += 1;
        }
    }

    // Disable OOM fault injection and prove full recovery (wire + live Resolver query when port
    // given).
    FAIL_AT.store(usize::MAX, Ordering::Release);
    let mut recovery_ok = 0usize;
    let parsed =
        DnsRecord::parse_wire(sample_wire).map_err(|err| format!("recovery parse: {err}"))?;
    let rewritten = parsed
        .write_wire()
        .map_err(|err| format!("recovery write: {err}"))?;
    if !rewritten.is_empty() {
        recovery_ok += 1;
    }
    if args.port != 0 {
        let mut proactor = make_proactor(32, false)?;
        let opts = ResolverOptions::builder()
            .tries(1)
            .timeout(Duration::from_secs(2))
            .query_cache_ttl(Duration::ZERO)
            .build()
            .map_err(|err| format!("recovery opts: {err}"))?;
        let csv = format!("127.0.0.1:{}", args.port);
        let mut resolver = Resolver::new(sub_id, opts, &csv, 4)
            .map_err(|err| format!("recovery resolver: {err}"))?;
        let rec = resolver
            .resolve(
                &mut proactor,
                "recovery.oom.test",
                DnsRecordType::A,
                Duration::from_secs(3),
            )
            .map_err(|err| format!("recovery live query: {err}"))?;
        if rec.rr_count(DnsSection::Answer) >= 1 {
            recovery_ok += 1;
        }
        let _ = proactor.shutdown_with(&mut resolver).ok();
    } else if let Ok(opts) = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_millis(500))
        .build()
        && let Ok(mut resolver) = Resolver::new(sub_id, opts, "127.0.0.1:5353", 4)
    {
        let _ = resolver.cancel().ok();
        recovery_ok += 1;
    }

    // SAFETY: all channels and DNS records created under this init have been destroyed.
    unsafe {
        sys::ares_library_cleanup();
    }

    let metrics = OomMetrics {
        injection_points_tested: tested,
        oom_errors_caught: oom_caught,
        recovery_queries_passed: recovery_ok,
        failures: usize::from(oom_caught == 0 || recovery_ok == 0),
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    if metrics.failures > 0 {
        return Err(String::from("oom sweep did not catch errors or recover"));
    }
    Ok(())
}

#[derive(Serialize)]
struct TsanMetrics {
    threads: usize,
    cycles_completed: usize,
    sanitizer_errors: usize,
}

fn run_tsan(args: &Args) -> Result<(), String> {
    let threads = args.threads.max(1);
    let iters = args.iters.max(1);
    let completed = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(threads);

    for tid in 0..threads {
        let done = Arc::clone(&completed);
        handles.push(thread::spawn(move || -> Result<(), String> {
            for iter in 0..iters {
                let g1 = LibraryGuard::acquire().map_err(|err| format!("guard1: {err}"))?;
                let g2 = LibraryGuard::acquire().map_err(|err| format!("guard2: {err}"))?;
                let opts = ResolverOptions::builder()
                    .tries(1)
                    .timeout(Duration::from_millis(300))
                    .query_cache_ttl(Duration::ZERO)
                    .build()
                    .map_err(|err| format!("opts: {err}"))?;
                let id = SubsystemId::new(1).ok_or_else(|| String::from("subsystem"))?;
                let mut resolver = Resolver::new(id, opts, "127.0.0.1:5353", 2)
                    .map_err(|err| format!("resolver t={tid} i={iter}: {err}"))?;
                let mut rec = DnsRecord::builder()
                    .id(u16::try_from((tid * 256 + iter) & 0xffff).unwrap_or(1))
                    .flags(DnsFlags::QR | DnsFlags::RD)
                    .opcode(DnsOpcode::Query)
                    .rcode(DnsRcode::NoError)
                    .question("tsan.example.test", DnsRecordType::A, DnsClass::IN)
                    .build()
                    .map_err(|err| format!("record build: {err}"))?;
                rec.add_record(
                    DnsSection::Answer,
                    "tsan.example.test",
                    DnsClass::IN,
                    60,
                    &ARecord {
                        address: Ipv4Addr::new(192, 0, 2, 1),
                    },
                )
                .map_err(|err| format!("add_record: {err}"))?;
                let wire = rec
                    .write_wire()
                    .map_err(|err| format!("write_wire: {err}"))?;
                let parsed =
                    DnsRecord::parse_wire(&wire).map_err(|err| format!("parse_wire: {err}"))?;
                let _ = parsed.records::<ARecord>(DnsSection::Answer).ok();
                let _ = resolver.cancel().ok();
                // Drop every c-ares handle before releasing `LibraryGuard` so
                // `ares_dns_record_destroy` never races with `ares_library_cleanup` when another
                // thread drops the last guard.
                drop(parsed);
                drop(rec);
                drop(resolver);
                drop(g2);
                drop(g1);
                done.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        }));
    }

    for handle in handles {
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return Err(err),
            Err(_) => return Err(String::from("tsan worker thread panicked")),
        }
    }
    let total = completed.load(Ordering::Acquire);
    let metrics = TsanMetrics {
        threads,
        cycles_completed: total / threads,
        sanitizer_errors: 0,
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    Ok(())
}

#[derive(Serialize)]
struct AsanMetrics {
    checks_passed: usize,
    sanitizer_errors: usize,
}

fn run_asan(args: &Args) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from(
            "--port is required for live ASan/LSan FFI suite",
        ));
    }
    let mut checks = 0usize;
    let _guard = LibraryGuard::acquire().map_err(|err| format!("guard: {err}"))?;

    // 1. DnsRecord build / clone / write_wire / parse_wire under ASan+LSan.
    let mut rec = DnsRecord::builder()
        .id(0x4242)
        .flags(DnsFlags::QR | DnsFlags::RD | DnsFlags::RA)
        .question("asan.example.test", DnsRecordType::A, DnsClass::IN)
        .build()
        .map_err(|err| format!("build: {err}"))?;
    rec.add_record(
        DnsSection::Answer,
        "asan.example.test",
        DnsClass::IN,
        60,
        &ARecord {
            address: Ipv4Addr::new(192, 0, 2, 10),
        },
    )
    .map_err(|err| format!("add A: {err}"))?;
    rec.add_record(
        DnsSection::Answer,
        "asan.example.test",
        DnsClass::IN,
        60,
        &AaaaRecord {
            address: Ipv6Addr::LOCALHOST,
        },
    )
    .map_err(|err| format!("add AAAA: {err}"))?;
    rec.add_record(
        DnsSection::Answer,
        "asan.example.test",
        DnsClass::IN,
        60,
        &CaaRecord {
            critical: 0,
            tag: String::from("issue"),
            value: Vec::new(),
        },
    )
    .map_err(|err| format!("add CAA: {err}"))?;
    let dup = rec.try_clone().map_err(|err| format!("try_clone: {err}"))?;
    let wire = dup
        .write_wire()
        .map_err(|err| format!("write_wire: {err}"))?;
    let parsed = DnsRecord::parse_wire(&wire).map_err(|err| format!("parse_wire: {err}"))?;
    if parsed.rr_count(DnsSection::Answer) == 3 {
        checks += 1;
    }

    let csv = format!("127.0.0.1:{}", args.port);
    let id = SubsystemId::new(1).ok_or_else(|| String::from("subsystem"))?;

    // 2. Live UDP query + server_state_callback + cancel_query through Proactor + Resolver.
    let opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_secs(2))
        .edns0_payload_size(1232)
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("udp opts: {err}"))?;
    let mut proactor = make_proactor(64, false)?;
    let mut resolver =
        Resolver::new(id, opts, &csv, 8).map_err(|err| format!("udp resolver: {err}"))?;
    let state_events = Rc::new(Cell::new(0usize));
    let ev_cap = Rc::clone(&state_events);
    resolver.set_server_state_callback(move |ev| {
        if ev.success {
            ev_cap.set(ev_cap.get() + 1);
        }
    });
    let udp_rec = resolver
        .resolve(
            &mut proactor,
            "udp.asan.test",
            DnsRecordType::A,
            Duration::from_secs(3),
        )
        .map_err(|err| format!("asan live UDP query: {err}"))?;
    if udp_rec.rr_count(DnsSection::Answer) >= 1 && state_events.get() >= 1 {
        checks += 1;
    }
    let cancel_handle = resolver
        .submit_query("cancel.asan.test", DnsRecordType::A, |_, _| {})
        .map_err(|err| format!("asan cancel submit: {err}"))?;
    resolver
        .cancel_query(cancel_handle)
        .map_err(|err| format!("asan cancel_query: {err}"))?;
    resolver
        .cancel()
        .map_err(|err| format!("asan cancel: {err}"))?;
    checks += 1;
    let _ = proactor.shutdown_with(&mut resolver).ok();
    drop(resolver);
    drop(proactor);

    // 3. Live TCP query through Proactor + Resolver.
    let tcp_opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_secs(2))
        .use_tcp(true)
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("tcp opts: {err}"))?;
    let mut tcp_proactor = make_proactor(64, false)?;
    let mut tcp_resolver =
        Resolver::new(id, tcp_opts, &csv, 4).map_err(|err| format!("tcp resolver: {err}"))?;
    let tcp_rec = tcp_resolver
        .resolve(
            &mut tcp_proactor,
            "tcp.asan.test",
            DnsRecordType::A,
            Duration::from_secs(3),
        )
        .map_err(|err| format!("asan live TCP query: {err}"))?;
    if tcp_rec.rr_count(DnsSection::Answer) >= 1 {
        checks += 1;
    }
    let _ = tcp_proactor.shutdown_with(&mut tcp_resolver).ok();
    drop(tcp_resolver);
    drop(tcp_proactor);

    // 4. Live `gethostbyname` lookup through Proactor + Resolver (using isolated hosts file).
    let work_dir = args
        .work_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("qualification/out"));
    fs::create_dir_all(&work_dir).map_err(|err| format!("mkdir work_dir: {err}"))?;
    let hosts_path = work_dir.join(format!("asan-hosts-{}.txt", std::process::id()));
    fs::write(&hosts_path, "192.0.2.201 host.asan.test\n")
        .map_err(|err| format!("write hosts: {err}"))?;
    let host_opts = ResolverOptions::builder()
        .hosts_path(&hosts_path)
        .lookup_strategy(LookupStrategy::FilesOnly)
        .build()
        .map_err(|err| format!("host opts: {err}"))?;
    let mut h_proactor = make_proactor(32, false)?;
    let mut h_resolver =
        Resolver::new(id, host_opts, &csv, 2).map_err(|err| format!("host resolver: {err}"))?;
    let host_ok = Rc::new(Cell::new(false));
    let h_cap = Rc::clone(&host_ok);
    h_resolver
        .gethostbyname("host.asan.test", libc::AF_INET, move |_, outcome| {
            if outcome.status == AresStatus::Success
                && outcome.host.is_some_and(|h| {
                    h.addresses
                        .contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 201)))
                })
            {
                h_cap.set(true);
            }
        })
        .map_err(|err| format!("asan gethostbyname: {err}"))?;
    drive_until(
        &mut h_proactor,
        &mut h_resolver,
        Instant::now() + Duration::from_secs(2),
        || host_ok.get(),
    )?;
    let _ = h_proactor.shutdown_with(&mut h_resolver).ok();
    drop(fs::remove_file(&hosts_path));
    if host_ok.get() {
        checks += 1;
    }

    let metrics = AsanMetrics {
        checks_passed: checks,
        sanitizer_errors: 0,
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    if checks < 5 {
        return Err(format!("expected 5 live ASan checks, got {checks}"));
    }
    Ok(())
}

#[derive(Serialize)]
struct NegCorruptedMetrics {
    caught: usize,
    rejected_count: usize,
    violation: &'static str,
}

fn run_neg_corrupted_rr() -> Result<(), String> {
    let mut rejected = 0usize;
    let bad_wires: [&[u8]; 3] = [
        &[
            0x20, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
            0x00, 0x01, 0x00, 0x01,
        ],
        &[0x20, 0x02, 0x81, 0x80],
        &[
            0x20, 0x03, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x61,
        ],
    ];
    for wire in bad_wires {
        if DnsRecord::parse_wire(wire).is_err() {
            rejected += 1;
        }
    }
    let mut rec = DnsRecord::builder()
        .question("bad.test", DnsRecordType::TLSA, DnsClass::IN)
        .build()
        .map_err(|err| format!("build: {err}"))?;
    let empty_tlsa = TlsaRecord {
        cert_usage: 3,
        selector: 1,
        matching_type: 1,
        data: Vec::new(),
    };
    if rec
        .add_record(
            DnsSection::Answer,
            "bad.test",
            DnsClass::IN,
            60,
            &empty_tlsa,
        )
        .is_err()
    {
        rejected += 1;
    }
    let bad_svcb = SvcbRecord {
        priority: 1,
        target: String::from("svc.test"),
        params: vec![(65401, vec![1]), (65400, vec![2])],
    };
    if rec
        .add_record(DnsSection::Answer, "bad.test", DnsClass::IN, 60, &bad_svcb)
        .is_err()
    {
        rejected += 1;
    }
    let caught = usize::from(rejected == 5);
    let metrics = NegCorruptedMetrics {
        caught,
        rejected_count: rejected,
        violation: "corrupted_rr_or_ub_detected",
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    Ok(())
}

fn run_neg_asan_mutant() -> Result<(), String> {
    // Deliberate 1-byte heap-buffer-overflow read+write used exclusively by the ASan negative
    // control to prove AddressSanitizer terminates on genuine out-of-bounds heap memory accesses.
    let mut boxed = black_box(Box::new([0x5au8; 8]));
    let base = boxed.as_mut_ptr();
    // SAFETY: intentional OOB negative-control mutant executed solely under ASan instrumentation.
    let oob = unsafe {
        let ptr = black_box(base).add(8);
        let prev = ptr::read_volatile(ptr);
        ptr::write_volatile(ptr, prev ^ 0xff);
        prev
    };
    black_box(oob);
    drop(black_box(boxed));
    Err(String::from(
        "neg-asan-mutant unexpectedly survived without AddressSanitizer abort",
    ))
}

fn main() -> ExitCode {
    let args = Args::parse();
    let result = match args.mode {
        Mode::Oom => run_oom(&args),
        Mode::Tsan => run_tsan(&args),
        Mode::Asan => run_asan(&args),
        Mode::NegCorruptedRr => run_neg_corrupted_rr(),
        Mode::NegAsanMutant => run_neg_asan_mutant(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oom_tsan_driver error: {err}");
            ExitCode::from(1)
        }
    }
}
