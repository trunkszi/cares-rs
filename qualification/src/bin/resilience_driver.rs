//! Multi-upstream failover, query cache TTL, /etc/hosts, dual-stack partial failure, and cancel
//! storm driver.

#[cfg(not(feature = "no-mimalloc"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::{
    cell::{Cell, RefCell},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket},
    path::PathBuf,
    process::ExitCode,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use cares::{
    AresError, AresStatus, DnsRecordType, DnsSection, Resolver, ResolverOptions,
    options::LookupStrategy, record_rr::ARecord, resolver::ServerStateEvent,
};
use cares_qualification::{drive_until, make_proactor, open_fd_count};
use clap::{Parser, ValueEnum};
use liburing::SubsystemId;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Mode {
    Failover,
    Cache,
    DualStackCancel,
    NegSlotExhaustion,
}

#[derive(Parser, Debug)]
#[command(name = "resilience_driver")]
struct Args {
    #[arg(long, value_enum, default_value_t = Mode::Failover)]
    mode: Mode,
    #[arg(long, default_value_t = 0)]
    healthy_port: u16,
    #[arg(long, default_value_t = 0)]
    servfail_port: u16,
    #[arg(long, default_value_t = 10000)]
    cache_hits: usize,
    #[arg(long, default_value_t = 256)]
    cancel_storm: usize,
    #[arg(long)]
    work_dir: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    neg_slot_exhaustion: bool,
}

fn sub(id: u8) -> Result<SubsystemId, String> {
    SubsystemId::new(id).ok_or_else(|| format!("invalid subsystem {id}"))
}

struct MiniCountingResponder {
    port: u16,
    queries: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MiniCountingResponder {
    fn start(ip: [u8; 4], ttl: u32, servfail: bool) -> Result<Self, String> {
        let sock =
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|err| format!("bind mini: {err}"))?;
        sock.set_read_timeout(Some(Duration::from_millis(20)))
            .map_err(|err| format!("timeout mini: {err}"))?;
        let port = sock
            .local_addr()
            .map_err(|err| format!("addr: {err}"))?
            .port();
        let queries = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let q = Arc::clone(&queries);
        let s = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut req = [0u8; 512];
            let mut resp = [0u8; 512];
            while !s.load(Ordering::Acquire) {
                let Ok((len, peer)) = sock.recv_from(&mut req) else {
                    continue;
                };
                if len < 16 {
                    continue;
                }
                let mut pos = 12usize;
                while pos < len {
                    let l = req[pos] as usize;
                    pos += 1;
                    if l == 0 {
                        break;
                    }
                    pos = pos.saturating_add(l);
                }
                pos = pos.saturating_add(4);
                if pos > len || pos + 16 > resp.len() {
                    continue;
                }
                q.fetch_add(1, Ordering::Relaxed);
                resp[0..2].copy_from_slice(&req[0..2]);
                if servfail {
                    resp[2..12].copy_from_slice(&[0x81, 0x82, 0, 1, 0, 0, 0, 0, 0, 0]);
                    resp[12..pos].copy_from_slice(&req[12..pos]);
                    drop(sock.send_to(&resp[..pos], peer));
                } else {
                    resp[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                    resp[12..pos].copy_from_slice(&req[12..pos]);
                    resp[pos..pos + 6].copy_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                    resp[pos + 6..pos + 10].copy_from_slice(&ttl.to_be_bytes());
                    resp[pos + 10..pos + 12].copy_from_slice(&[0, 4]);
                    resp[pos + 12..pos + 16].copy_from_slice(&ip);
                    drop(sock.send_to(&resp[..pos + 16], peer));
                }
            }
        });
        Ok(Self {
            port,
            queries,
            stop,
            handle: Some(handle),
        })
    }

    fn queries(&self) -> usize {
        self.queries.load(Ordering::Acquire)
    }
}

impl Drop for MiniCountingResponder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            drop(h.join());
        }
    }
}

#[derive(Serialize)]
struct FailoverMetrics {
    failover_queries_passed: usize,
    server_state_fail_events: usize,
    server_state_ok_events: usize,
    reinit_passed: usize,
    failures: usize,
}

fn run_failover(args: &Args) -> Result<(), String> {
    if args.healthy_port == 0 || args.servfail_port == 0 {
        return Err(String::from(
            "--healthy-port and --servfail-port required for failover",
        ));
    }
    let blackhole =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|err| format!("blackhole: {err}"))?;
    let bh_port = blackhole
        .local_addr()
        .map_err(|err| format!("bh addr: {err}"))?
        .port();
    let refused_port = {
        let tmp =
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|err| format!("refused: {err}"))?;
        tmp.local_addr()
            .map_err(|err| format!("refused addr: {err}"))?
            .port()
    };
    let csv = format!(
        "127.0.0.1:{bh_port},127.0.0.1:{refused_port},127.0.0.1:{},127.0.0.1:{}",
        args.servfail_port, args.healthy_port
    );
    let opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_millis(250))
        .server_failover(1, Duration::from_millis(25))
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("opts: {err}"))?;
    let mut proactor = make_proactor(64, false)?;
    let mut resolver =
        Resolver::new(sub(1)?, opts, &csv, 8).map_err(|err| format!("resolver: {err}"))?;
    let events: Rc<RefCell<Vec<ServerStateEvent>>> = Rc::new(RefCell::new(Vec::new()));
    let ev_cap = Rc::clone(&events);
    resolver.set_server_state_callback(move |ev| ev_cap.borrow_mut().push(ev));

    let mut passed = 0usize;
    for i in 0..4 {
        let qname = format!("failover{i}.resilience.test");
        let rec = resolver
            .resolve(
                &mut proactor,
                &qname,
                DnsRecordType::A,
                Duration::from_secs(5),
            )
            .map_err(|err| format!("failover query {i}: {err}"))?;
        if rec
            .records::<ARecord>(DnsSection::Answer)
            .is_ok_and(|a| !a.is_empty())
        {
            passed += 1;
        }
    }

    let mut reinit_ok = 0usize;
    if resolver.reinit().is_ok() {
        let healthy_csv = format!("127.0.0.1:{}", args.healthy_port);
        resolver
            .set_servers_csv(&healthy_csv)
            .map_err(|err| format!("post-reinit set_servers_csv: {err}"))?;
        let post = resolver
            .resolve(
                &mut proactor,
                "post-reinit.resilience.test",
                DnsRecordType::A,
                Duration::from_secs(3),
            )
            .map_err(|err| format!("post-reinit resolve: {err}"))?;
        if post.rr_count(DnsSection::Answer) >= 1 {
            reinit_ok = 1;
        }
    }

    let fail_events = events.borrow().iter().filter(|ev| !ev.success).count();
    let ok_events = events.borrow().iter().filter(|ev| ev.success).count();
    let _ = proactor.shutdown_with(&mut resolver).ok();
    drop(blackhole);

    let metrics = FailoverMetrics {
        failover_queries_passed: passed,
        server_state_fail_events: fail_events,
        server_state_ok_events: ok_events,
        reinit_passed: reinit_ok,
        failures: usize::from(passed < 4 || fail_events == 0 || ok_events == 0 || reinit_ok == 0),
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    if metrics.failures > 0 {
        return Err(String::from("failover verification failed"));
    }
    Ok(())
}

#[derive(Serialize)]
struct CacheMetrics {
    cache_hits_passed: usize,
    wire_queries_during_cache: usize,
    hosts_lookup_passed: usize,
    active_slots_after: usize,
    failures: usize,
}

fn run_cache(args: &Args) -> Result<(), String> {
    let mini = MiniCountingResponder::start([192, 0, 2, 77], 300, false)?;
    let csv = format!("127.0.0.1:{}", mini.port);
    let opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_secs(2))
        .query_cache_ttl(Duration::from_secs(60))
        .build()
        .map_err(|err| format!("cache opts: {err}"))?;
    let mut proactor = make_proactor(64, false)?;
    let mut resolver =
        Resolver::new(sub(1)?, opts, &csv, 4).map_err(|err| format!("cache resolver: {err}"))?;

    let warm = resolver
        .resolve(
            &mut proactor,
            "cached.resilience.test",
            DnsRecordType::A,
            Duration::from_secs(3),
        )
        .map_err(|err| format!("cache warm: {err}"))?;
    if warm.rr_count(DnsSection::Answer) == 0 {
        return Err(String::from("cache warm returned no answer"));
    }
    let before_wire = mini.queries();

    let mut hits = 0usize;
    for _ in 0..args.cache_hits {
        let rec = resolver
            .resolve(
                &mut proactor,
                "cached.resilience.test",
                DnsRecordType::A,
                Duration::from_secs(2),
            )
            .map_err(|err| format!("cache hit failed: {err}"))?;
        if rec
            .records::<ARecord>(DnsSection::Answer)
            .is_ok_and(|a| a.len() == 1 && a[0].address == Ipv4Addr::new(192, 0, 2, 77))
        {
            hits += 1;
        }
    }
    let wire_during = mini.queries().saturating_sub(before_wire);
    let active_after = resolver.active_queries();
    let _ = proactor.shutdown_with(&mut resolver).ok();
    drop(resolver);
    drop(proactor);
    drop(mini);

    let hosts_dir = args
        .work_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("qualification/out"));
    fs::create_dir_all(&hosts_dir).map_err(|err| format!("mkdir hosts_dir: {err}"))?;
    let hosts_path = hosts_dir.join(format!("hosts-{}.txt", std::process::id()));
    fs::write(&hosts_path, "192.0.2.222 local-hosts-entry.test\n")
        .map_err(|err| format!("write hosts: {err}"))?;
    let hosts_opts = ResolverOptions::builder()
        .hosts_path(&hosts_path)
        .lookup_strategy(LookupStrategy::FilesOnly)
        .build()
        .map_err(|err| format!("hosts opts: {err}"))?;
    let mut h_proactor = make_proactor(32, false)?;
    let mut h_resolver = Resolver::new(sub(2)?, hosts_opts, "127.0.0.1:53", 2)
        .map_err(|err| format!("hosts resolver: {err}"))?;
    let hosts_ok = Rc::new(Cell::new(false));
    let cap = Rc::clone(&hosts_ok);
    h_resolver
        .gethostbyname(
            "local-hosts-entry.test",
            libc::AF_INET,
            move |_, outcome| {
                if outcome.status == AresStatus::Success
                    && outcome.host.is_some_and(|h| {
                        h.addresses
                            .contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 222)))
                    })
                {
                    cap.set(true);
                }
            },
        )
        .map_err(|err| format!("gethostbyname: {err}"))?;
    drive_until(
        &mut h_proactor,
        &mut h_resolver,
        Instant::now() + Duration::from_secs(2),
        || hosts_ok.get(),
    )?;
    let _ = h_proactor.shutdown_with(&mut h_resolver).ok();
    drop(fs::remove_file(&hosts_path));

    let metrics = CacheMetrics {
        cache_hits_passed: hits,
        wire_queries_during_cache: wire_during,
        hosts_lookup_passed: usize::from(hosts_ok.get()),
        active_slots_after: active_after,
        failures: usize::from(
            hits < args.cache_hits || wire_during > 4 || active_after != 0 || !hosts_ok.get(),
        ),
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    if metrics.failures > 0 {
        return Err(String::from("cache_ttl_and_neg_contract failed"));
    }
    Ok(())
}

#[derive(Serialize)]
struct DualStackCancelMetrics {
    dual_stack_partial_passed: usize,
    cancel_storm_submitted: usize,
    post_storm_queries_passed: usize,
    fd_delta: isize,
    failures: usize,
}

fn run_dual_stack_cancel(args: &Args) -> Result<(), String> {
    if args.healthy_port == 0 {
        return Err(String::from(
            "--healthy-port required for dual-stack-cancel",
        ));
    }
    let fd_before = open_fd_count()?;

    let dead_primary = match UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) {
        Ok(sock) => {
            let port = sock
                .local_addr()
                .map_err(|err| format!("v6 dead addr: {err}"))?
                .port();
            format!("[::1]:{port}")
        }
        Err(_) => {
            let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .map_err(|err| format!("v4 dead bind: {err}"))?;
            let port = sock
                .local_addr()
                .map_err(|err| format!("v4 dead addr: {err}"))?
                .port();
            format!("127.0.0.1:{port}")
        }
    };
    let dual_csv = format!("{dead_primary},127.0.0.1:{}", args.healthy_port);
    let dual_opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_millis(300))
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("dual opts: {err}"))?;
    let mut proactor = make_proactor(128, false)?;
    let mut resolver = Resolver::new(sub(1)?, dual_opts, &dual_csv, 8)
        .map_err(|err| format!("dual resolver: {err}"))?;
    let a_rec = resolver
        .resolve(
            &mut proactor,
            "dual.resilience.test",
            DnsRecordType::A,
            Duration::from_secs(4),
        )
        .map_err(|err| format!("dual A failed: {err}"))?;
    let aaaa_rec = resolver
        .resolve(
            &mut proactor,
            "dual.resilience.test",
            DnsRecordType::AAAA,
            Duration::from_secs(4),
        )
        .map_err(|err| format!("dual AAAA failed: {err}"))?;
    let dual_ok = usize::from(
        a_rec.rr_count(DnsSection::Answer) >= 1 && aaaa_rec.rr_count(DnsSection::Answer) >= 1,
    );

    let blackhole =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|err| format!("storm bh: {err}"))?;
    let bh_port = blackhole
        .local_addr()
        .map_err(|err| format!("storm bh addr: {err}"))?
        .port();
    resolver
        .set_servers_csv(&format!("127.0.0.1:{bh_port}"))
        .map_err(|err| format!("set storm bh: {err}"))?;

    let mut handles = Vec::with_capacity(args.cancel_storm);
    for i in 0..args.cancel_storm {
        let qname = format!("storm{i}.resilience.test");
        let h = resolver
            .submit_query(&qname, DnsRecordType::A, |_, _| {})
            .map_err(|err| format!("storm submit {i}: {err}"))?;
        handles.push(h);
    }
    for h in handles.iter().take(args.cancel_storm / 2) {
        resolver
            .cancel_query(*h)
            .map_err(|err| format!("storm cancel_query: {err}"))?;
    }
    resolver
        .cancel()
        .map_err(|err| format!("storm channel cancel: {err}"))?;
    if resolver.active_queries() != 0 {
        return Err(format!(
            "cancel storm left {} active queries",
            resolver.active_queries()
        ));
    }

    resolver
        .set_servers_csv(&format!("127.0.0.1:{}", args.healthy_port))
        .map_err(|err| format!("recover csv: {err}"))?;
    let mut post_ok = 0usize;
    for i in 0..4 {
        let rec = resolver
            .resolve(
                &mut proactor,
                &format!("recover{i}.resilience.test"),
                DnsRecordType::A,
                Duration::from_secs(3),
            )
            .map_err(|err| format!("post-storm query {i}: {err}"))?;
        if rec.rr_count(DnsSection::Answer) >= 1 {
            post_ok += 1;
        }
    }
    let _ = proactor.shutdown_with(&mut resolver).ok();
    drop(resolver);
    drop(proactor);
    drop(blackhole);

    let fd_after = open_fd_count()?;
    let fd_delta = fd_after as isize - fd_before as isize;
    let metrics = DualStackCancelMetrics {
        dual_stack_partial_passed: dual_ok,
        cancel_storm_submitted: args.cancel_storm,
        post_storm_queries_passed: post_ok,
        fd_delta,
        failures: usize::from(dual_ok == 0 || post_ok < 4 || fd_delta != 0),
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    if metrics.failures > 0 {
        return Err(String::from("dual_stack_and_cancel_storm failed"));
    }
    Ok(())
}

/// Shared cache/slot invariant validator exercised on both real observations and mutated inputs.
fn check_cache_slot_gate(
    servfail_wire_hits: usize,
    recovered_after_servfail: bool,
    stale_handle_rejected: bool,
) -> Result<(), &'static str> {
    if servfail_wire_hits < 2 || !recovered_after_servfail {
        return Err("servfail_cached_or_stuck");
    }
    if !stale_handle_rejected {
        return Err("stale_handle_accepted");
    }
    Ok(())
}

#[derive(Serialize)]
struct NegSlotMetrics {
    caught: usize,
    servfail_wire_hits: usize,
    recovered_after_servfail: usize,
    stale_handle_rejected: usize,
    violation: &'static str,
}

fn run_neg_slot_exhaustion(args: &Args) -> Result<(), String> {
    // 1. Falsifiable SERVFAIL non-caching proof using an atomic-counting SERVFAIL responder plus
    //    live switchover to a healthy responder (proving query 2 hits the wire AND query 3
    //    succeeds).
    let sf_peer = MiniCountingResponder::start([0, 0, 0, 0], 60, true)?;
    let healthy_peer = if args.healthy_port == 0 {
        Some(MiniCountingResponder::start([192, 0, 2, 88], 60, false)?)
    } else {
        None
    };
    let healthy_port = healthy_peer.as_ref().map_or(args.healthy_port, |p| p.port);

    let sf_csv = format!("127.0.0.1:{}", sf_peer.port);
    let opts = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_millis(500))
        .query_cache_ttl(Duration::from_secs(60))
        .build()
        .map_err(|err| format!("neg opts: {err}"))?;
    let mut proactor = make_proactor(32, false)?;
    let mut resolver =
        Resolver::new(sub(1)?, opts, &sf_csv, 4).map_err(|err| format!("neg resolver: {err}"))?;

    let first_sf = matches!(
        resolver.resolve(&mut proactor, "sf.neg.test", DnsRecordType::A, Duration::from_secs(2)),
        Err(err) if err.status() == Some(AresStatus::ServFail)
    );
    let second_sf = matches!(
        resolver.resolve(&mut proactor, "sf.neg.test", DnsRecordType::A, Duration::from_secs(2)),
        Err(err) if err.status() == Some(AresStatus::ServFail)
    );
    let sf_wire_hits = sf_peer.queries();

    // Switch upstream to healthy peer: if SERVFAIL had been cached, this query would fail.
    resolver
        .set_servers_csv(&format!("127.0.0.1:{healthy_port}"))
        .map_err(|err| format!("switch healthy: {err}"))?;
    let recovered = resolver
        .resolve(
            &mut proactor,
            "sf.neg.test",
            DnsRecordType::A,
            Duration::from_secs(2),
        )
        .is_ok_and(|rec| rec.rr_count(DnsSection::Answer) >= 1);

    // 2. Generational slot retirement proof: submit to blackhole, logically cancel, sweep via
    //    channel `cancel()` (which bumps generation), then assert stale handle is rejected with
    //    InvalidInput.
    let blackhole =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|err| format!("bh bind: {err}"))?;
    let bh_port = blackhole
        .local_addr()
        .map_err(|err| format!("bh addr: {err}"))?
        .port();
    resolver
        .set_servers_csv(&format!("127.0.0.1:{bh_port}"))
        .map_err(|err| format!("switch bh: {err}"))?;
    let handle = resolver
        .submit_query("stale-slot.neg.test", DnsRecordType::A, |_, _| {})
        .map_err(|err| format!("submit: {err}"))?;
    resolver
        .cancel_query(handle)
        .map_err(|err| format!("first cancel_query: {err}"))?;
    resolver
        .cancel()
        .map_err(|err| format!("channel cancel sweep: {err}"))?;
    let stale_rejected = matches!(
        resolver.cancel_query(handle),
        Err(AresError::InvalidInput(_))
    );
    let _ = proactor.shutdown_with(&mut resolver).ok();
    drop(blackhole);
    drop(sf_peer);
    drop(healthy_peer);

    // 3. Verify real state passes the gate AND mutated cached-SERVFAIL / stale-slot inputs are
    //    caught.
    let real_ok = first_sf
        && second_sf
        && check_cache_slot_gate(sf_wire_hits, recovered, stale_rejected).is_ok();
    let mutated_sf_caught = check_cache_slot_gate(1, false, true).is_err();
    let mutated_slot_caught = check_cache_slot_gate(2, true, false).is_err();
    let caught = usize::from(real_ok && mutated_sf_caught && mutated_slot_caught);

    let metrics = NegSlotMetrics {
        caught,
        servfail_wire_hits: sf_wire_hits,
        recovered_after_servfail: usize::from(recovered),
        stale_handle_rejected: usize::from(stale_rejected),
        violation: "slot_exhaustion_or_servfail_cached",
    };
    println!(
        "{}",
        sonic_rs::to_string(&metrics).map_err(|err| format!("json: {err}"))?
    );
    if caught == 0 {
        return Err(format!(
            "neg-slot-exhaustion failed: sf_hits={sf_wire_hits} recovered={recovered} \
             stale_rejected={stale_rejected}"
        ));
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = Args::parse();
    let mode = if args.neg_slot_exhaustion {
        Mode::NegSlotExhaustion
    } else {
        args.mode
    };
    let result = match mode {
        Mode::Failover => run_failover(&args),
        Mode::Cache => run_cache(&args),
        Mode::DualStackCancel => run_dual_stack_cancel(&args),
        Mode::NegSlotExhaustion => run_neg_slot_exhaustion(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("resilience_driver error: {err}");
            ExitCode::from(1)
        }
    }
}
