//! Proactor ring modes, high-FD/EMFILE/ABA, timer/backpressure, shared-ring & reentrancy chaos
//! driver.

#[cfg(not(feature = "no-mimalloc"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::{
    cell::{Cell, RefCell},
    net::{Ipv4Addr, UdpSocket},
    os::unix::net::UnixStream,
    process::ExitCode,
    rc::Rc,
    time::{Duration, Instant},
};

use cares::{
    AresError, AresStatus, DnsRecordType, DnsSection, Resolver, ResolverOptions,
    callbacks::CallbackState,
    error::ErrorKind,
    socket_bridge::{ReadinessSink, SharedChannelState, SocketInterest},
};
use cares_qualification::{drive_until, make_proactor, open_fd_count};
use clap::{Parser, ValueEnum};
use liburing::{
    Completion, CompletionDispatcher, Proactor, ProactorConfig, SubmissionContext, SubsystemId,
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Mode {
    RingModes,
    FdAba,
    TimerBackpressure,
    SharedReentrancy,
    NegFdLeak,
    NegStaleCqe,
}

#[derive(Parser, Debug)]
#[command(name = "chaos_driver")]
struct Args {
    #[arg(long, value_enum, default_value_t = Mode::RingModes)]
    mode: Mode,
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value_t = 0)]
    port: u16,
    #[arg(long, default_value_t = 0)]
    tc_port: u16,
    #[arg(long, default_value_t = 32)]
    queries: usize,
    #[arg(long, default_value_t = 64)]
    high_fd_count: usize,
    #[arg(long, default_value_t = 32)]
    aba_cycles: usize,
    #[arg(long, default_value_t = false)]
    neg_fd_leak: bool,
    #[arg(long, default_value_t = false)]
    neg_stale_cqe: bool,
}

fn emit_json<T: Serialize>(value: &T) -> Result<(), String> {
    println!(
        "{}",
        sonic_rs::to_string(value).map_err(|err| format!("json: {err}"))?
    );
    Ok(())
}

fn sub(id: u8) -> Result<SubsystemId, String> {
    SubsystemId::new(id).ok_or_else(|| format!("invalid subsystem {id}"))
}

fn base_options(timeout_ms: u64) -> Result<ResolverOptions, String> {
    ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_millis(timeout_ms))
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("options: {err}"))
}

#[derive(Serialize)]
struct RingModesMetrics {
    event_driven_queries: usize,
    sqpoll_queries: usize,
    sqpoll_wait_calls: u64,
    fd_delta: isize,
    failures: usize,
}

fn run_ring_modes(args: &Args) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from("--port must be non-zero for ring-modes"));
    }
    let csv = format!("{}:{}", args.host, args.port);
    let fd_before = open_fd_count()?;
    let mut ev_ok = 0usize;
    let mut sq_ok = 0usize;
    let mut sq_wait_calls = 0u64;

    for (sqpoll, counter) in [(false, &mut ev_ok), (true, &mut sq_ok)] {
        let mut proactor = make_proactor(64, sqpoll)?;
        let mut resolver = Resolver::new(sub(1)?, base_options(1000)?, &csv, 4)
            .map_err(|err| format!("resolver init: {err}"))?;
        let done = Rc::new(Cell::new(0usize));
        let failed = Rc::new(Cell::new(0usize));
        for i in 0..args.queries {
            let d = Rc::clone(&done);
            let f = Rc::clone(&failed);
            let qname = format!("q{i}.ring.test");
            resolver
                .submit_query(&qname, DnsRecordType::A, move |_ctx, outcome| {
                    if outcome.status == AresStatus::Success {
                        d.set(d.get() + 1);
                    } else {
                        f.set(f.get() + 1);
                    }
                })
                .map_err(|err| format!("submit_query: {err}"))?;
            if (i + 1) % 8 == 0 || i + 1 == args.queries {
                let target = i + 1;
                drive_until(
                    &mut proactor,
                    &mut resolver,
                    Instant::now() + Duration::from_secs(5),
                    || done.get() + failed.get() >= target,
                )?;
            }
        }
        if failed.get() > 0 {
            return Err(format!(
                "ring sqpoll={sqpoll} had {} failures",
                failed.get()
            ));
        }
        *counter = done.get();
        resolver
            .shutdown_within(&mut proactor, Duration::from_secs(5))
            .map_err(|err| format!("resolver shutdown: {err}"))?;
        if sqpoll {
            sq_wait_calls = proactor.stats().wait_calls;
        }
        proactor
            .shutdown()
            .map_err(|err| format!("proactor shutdown: {err}"))?;
    }

    let fd_after = open_fd_count()?;
    let fd_delta = fd_after as isize - fd_before as isize;
    let metrics = RingModesMetrics {
        event_driven_queries: ev_ok,
        sqpoll_queries: sq_ok,
        sqpoll_wait_calls: sq_wait_calls,
        fd_delta,
        failures: usize::from(fd_delta != 0 || sq_wait_calls != 0),
    };
    emit_json(&metrics)?;
    if metrics.failures > 0 {
        return Err(format!(
            "ring_modes failed: fd_delta={fd_delta} sq_wait_calls={sq_wait_calls}"
        ));
    }
    Ok(())
}

#[derive(Serialize)]
struct FdAbaMetrics {
    high_fd_checked: usize,
    aba_cycles_passed: usize,
    emfile_rollback_passed: usize,
    forged_cqe_rejected: usize,
    fd_delta: isize,
    failures: usize,
}

fn run_emfile_probe(csv: &str) -> Result<usize, String> {
    let mut old_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `old_limit` is writable storage for `getrlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut old_limit) } != 0 {
        return Err(format!(
            "getrlimit failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut proactor = make_proactor(64, false)?;
    let mut resolver = Resolver::new(sub(1)?, base_options(1000)?, csv, 4)
        .map_err(|err| format!("emfile resolver init: {err}"))?;
    // First query establishes a live socket before tightening RLIMIT_NOFILE.
    let first = resolver
        .resolve(
            &mut proactor,
            "pre.emfile.test",
            DnsRecordType::A,
            Duration::from_secs(3),
        )
        .map_err(|err| format!("pre-emfile resolve: {err}"))?;
    if first.rr_count(DnsSection::Answer) == 0 {
        return Err(String::from("pre-emfile empty answer"));
    }

    let current_fds = open_fd_count()? as libc::rlim_t;
    let tight_limit = libc::rlimit {
        rlim_cur: current_fds.saturating_add(2).min(old_limit.rlim_cur),
        rlim_max: old_limit.rlim_max,
    };
    // SAFETY: `tight_limit` lowers only `rlim_cur` while preserving `rlim_max`.
    let tightened = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &tight_limit) } == 0;
    let mut saw_emfile = false;
    if tightened {
        let mut fillers = Vec::new();
        for _ in 0..8 {
            match UnixStream::pair() {
                Ok(pair) => fillers.push(pair),
                Err(_) => {
                    saw_emfile = true;
                    break;
                }
            }
        }
        let state = SharedChannelState::new();
        if state
            .open_socket(libc::AF_INET, libc::SOCK_DGRAM, 0)
            .is_err()
        {
            saw_emfile = true;
        }
        drop(state);
        drop(fillers);
        // SAFETY: restoring the exact prior `rlim_cur <= rlim_max` always succeeds.
        unsafe {
            libc::setrlimit(libc::RLIMIT_NOFILE, &old_limit);
        }
    }
    // Verify existing resolver remains completely healthy after EMFILE pressure.
    let post = resolver
        .resolve(
            &mut proactor,
            "post.emfile.test",
            DnsRecordType::A,
            Duration::from_secs(3),
        )
        .map_err(|err| format!("post-emfile resolve: {err}"))?;
    let _ = proactor.shutdown_with(&mut resolver).ok();
    if post.rr_count(DnsSection::Answer) == 0 {
        return Err(String::from("post-emfile empty answer"));
    }
    Ok(usize::from(saw_emfile))
}

fn run_fd_aba(args: &Args) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from("--port must be non-zero for fd-aba"));
    }
    let csv = format!("{}:{}", args.host, args.port);
    let fd_before = open_fd_count()?;

    // 1. High socket count: occupy `high_fd_count` FDs before opening resolver sockets.
    let mut fillers = Vec::with_capacity(args.high_fd_count);
    for _ in 0..args.high_fd_count {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|err| format!("filler bind: {err}"))?;
        fillers.push(sock);
    }
    let mut proactor = make_proactor(64, false)?;
    let mut resolver = Resolver::new(sub(1)?, base_options(1000)?, &csv, 8)
        .map_err(|err| format!("high-fd resolver: {err}"))?;
    let mut forged_rejected = 0usize;
    let output = Rc::new(Cell::new(false));
    let cap = Rc::clone(&output);
    resolver
        .submit_query("highfd.aba.test", DnsRecordType::A, move |_, outcome| {
            if outcome.status == AresStatus::Success {
                cap.set(true);
            }
        })
        .map_err(|err| format!("high-fd submit: {err}"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !output.get() && Instant::now() < deadline {
        resolver
            .flush(&mut proactor)
            .map_err(|err| format!("flush: {err}"))?;
        let mut dispatch = |completion: Completion, submissions: &mut SubmissionContext<'_>| {
            if forged_rejected == 0 {
                let forged = Completion {
                    flags: completion.flags ^ 1,
                    ..completion
                };
                if resolver.dispatch(forged, submissions).is_err() {
                    forged_rejected += 1;
                }
            }
            resolver.dispatch(completion, submissions)
        };
        proactor
            .wait_completions(1, Some(Duration::from_millis(20)), &mut dispatch)
            .map_err(|err| format!("wait_completions: {err}"))?;
    }
    let _ = proactor.shutdown_with(&mut resolver).ok();
    drop(resolver);
    drop(proactor);
    drop(fillers);
    if !output.get() {
        return Err(String::from("high-fd query did not complete"));
    }

    // 2. Rapid FD close/reopen ABA cycles on SharedChannelState.
    let state = SharedChannelState::new();
    let mut aba_passed = 0usize;
    for _ in 0..args.aba_cycles {
        let fd1 = state
            .open_socket(libc::AF_INET, libc::SOCK_DGRAM, 0)
            .map_err(|err| format!("open_socket 1: {err}"))?;
        state.on_socket_state(fd1, true, false);
        state.on_ready(fd1, true, false);
        state
            .close_socket(fd1)
            .map_err(|err| format!("close_socket 1: {err}"))?;
        // Stale readiness on closed descriptor must be ignored.
        state.on_ready(fd1, true, true);
        let mut events = Vec::new();
        if state.drain_ready(&mut events) != 0 {
            return Err(String::from("stale readiness accepted after close_socket"));
        }
        let fd2 = state
            .open_socket(libc::AF_INET, libc::SOCK_DGRAM, 0)
            .map_err(|err| format!("open_socket 2: {err}"))?;
        state.on_socket_state(fd2, true, false);
        state
            .close_socket(fd2)
            .map_err(|err| format!("close_socket 2: {err}"))?;
        aba_passed += 1;
    }
    drop(state);

    // 3. Controlled EMFILE rollback probe.
    let emfile_ok = run_emfile_probe(&csv)?;

    let fd_after = open_fd_count()?;
    let fd_delta = fd_after as isize - fd_before as isize;
    let metrics = FdAbaMetrics {
        high_fd_checked: args.high_fd_count,
        aba_cycles_passed: aba_passed,
        emfile_rollback_passed: emfile_ok,
        forged_cqe_rejected: forged_rejected,
        fd_delta,
        failures: usize::from(fd_delta != 0 || forged_rejected == 0),
    };
    emit_json(&metrics)?;
    if metrics.failures > 0 {
        return Err(format!("fd_aba failed: fd_delta={fd_delta}"));
    }
    Ok(())
}

#[derive(Serialize)]
struct TimerBackpressureMetrics {
    blackhole_timeout_ms: u64,
    tiny_ring_backpressure_passed: usize,
    fd_delta: isize,
    failures: usize,
}

fn run_timer_backpressure(args: &Args) -> Result<(), String> {
    let target_port = if args.tc_port != 0 {
        args.tc_port
    } else {
        args.port
    };
    if target_port == 0 {
        return Err(String::from(
            "--port or --tc-port required for timer-backpressure",
        ));
    }
    let fd_before = open_fd_count()?;

    // 1. Blackhole timeout (>= 250ms per c-ares MIN_TIMEOUT_MS floor).
    let blackhole = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|err| format!("blackhole bind: {err}"))?;
    let bh_port = blackhole
        .local_addr()
        .map_err(|err| format!("blackhole addr: {err}"))?
        .port();
    let bh_csv = format!("127.0.0.1:{bh_port}");
    let mut bh_proactor = make_proactor(32, false)?;
    let mut bh_resolver = Resolver::new(sub(1)?, base_options(250)?, &bh_csv, 2)
        .map_err(|err| format!("bh resolver: {err}"))?;
    let t0 = Instant::now();
    let bh_res = bh_resolver.resolve(
        &mut bh_proactor,
        "blackhole.chaos.test",
        DnsRecordType::A,
        Duration::from_secs(2),
    );
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let _ = bh_proactor.shutdown_with(&mut bh_resolver).ok();
    drop(bh_resolver);
    drop(bh_proactor);
    drop(blackhole);
    match bh_res {
        Err(err) if err.status() == Some(AresStatus::Timeout) => {}
        other => return Err(format!("blackhole expected Timeout, got {other:?}")),
    }

    // 2. Tiny ring entries=2 forcing SqRingFull backpressure under TCP fallback / burst.
    let mut tiny_ring = Proactor::new(ProactorConfig {
        entries: 2,
        staged_capacity: 2,
        operation_capacity: 3,
        ..ProactorConfig::default()
    })
    .map_err(|err| format!("tiny ring init: {err}"))?;
    let csv = format!("{}:{target_port}", args.host);
    let mut tiny_resolver = Resolver::new(sub(1)?, base_options(2000)?, &csv, 1)
        .map_err(|err| format!("tiny resolver: {err}"))?;
    let completed = Rc::new(Cell::new(0usize));
    for i in 0..4 {
        let cap = Rc::clone(&completed);
        let qname = format!("bp{i}.tiny.test");
        tiny_resolver
            .submit_query(&qname, DnsRecordType::A, move |_, outcome| {
                if outcome.status == AresStatus::Success {
                    cap.set(cap.get() + 1);
                }
            })
            .map_err(|err| format!("tiny submit: {err}"))?;
    }
    drive_until(
        &mut tiny_ring,
        &mut tiny_resolver,
        Instant::now() + Duration::from_secs(5),
        || completed.get() >= 4,
    )?;
    tiny_ring
        .shutdown_with(&mut tiny_resolver)
        .map_err(|err| format!("tiny shutdown: {err}"))?;
    let op_after = tiny_ring.operation_count();
    drop(tiny_resolver);
    drop(tiny_ring);
    if op_after != 0 {
        return Err(format!("tiny ring leaked {op_after} operations"));
    }

    let fd_after = open_fd_count()?;
    let fd_delta = fd_after as isize - fd_before as isize;
    let metrics = TimerBackpressureMetrics {
        blackhole_timeout_ms: elapsed_ms,
        tiny_ring_backpressure_passed: 1,
        fd_delta,
        failures: usize::from(fd_delta != 0),
    };
    emit_json(&metrics)?;
    if metrics.failures > 0 {
        return Err(format!("timer_backpressure failed: fd_delta={fd_delta}"));
    }
    Ok(())
}

struct PanickingSink;

impl ReadinessSink for PanickingSink {
    fn update_interest(&self, _fd: libc::c_int, _interest: SocketInterest) {
        panic!("injected readiness sink panic");
    }

    fn remove_interest(&self, _fd: libc::c_int) {}
}

#[derive(Serialize)]
struct SharedReentrancyMetrics {
    shared_resolvers_passed: usize,
    reentrant_submit_passed: usize,
    reentrant_drive_rejected: usize,
    panic_poison_isolated: usize,
    fd_delta: isize,
    failures: usize,
}

fn run_shared_reentrancy(args: &Args) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from(
            "--port must be non-zero for shared-reentrancy",
        ));
    }
    let csv = format!("{}:{}", args.host, args.port);
    let fd_before = open_fd_count()?;

    // 1. Two live Resolvers sharing 1 Proactor + graceful begin_shutdown of Resolver 1 while
    //    Resolver 2 continues.
    let mut ring = make_proactor(64, false)?;
    let id1 = sub(1)?;
    let id2 = sub(2)?;
    let r1_cell = Rc::new(RefCell::new(
        Resolver::new(id1, base_options(2000)?, &csv, 4)
            .map_err(|err| format!("r1 init: {err}"))?,
    ));
    let mut r2 = Resolver::new(id2, base_options(2000)?, &csv, 4)
        .map_err(|err| format!("r2 init: {err}"))?;

    let r1_reentrant_ok = Rc::new(Cell::new(false));
    let r1_drive_blocked = Rc::new(Cell::new(false));
    let r2_ok = Rc::new(Cell::new(0usize));

    // Also prove reentrant ChannelCtx::submit_query + cancel + runtime borrow exclusion on R1.
    {
        let r1_ref = Rc::clone(&r1_cell);
        let reent_flag = Rc::clone(&r1_reentrant_ok);
        let drive_flag = Rc::clone(&r1_drive_blocked);
        r1_cell
            .borrow_mut()
            .submit_query(
                "chain1.shared.test",
                DnsRecordType::A,
                move |ctx, outcome| {
                    if outcome.status != AresStatus::Success {
                        return;
                    }
                    // Attempting to reentrantly borrow &mut Resolver while driving must fail
                    // cleanly.
                    if r1_ref.try_borrow_mut().is_err() {
                        drive_flag.set(true);
                    }
                    if let Ok(cancel_target) =
                        ctx.submit_query("cancel-me.shared.test", DnsRecordType::A, |_, _| {})
                    {
                        drop(ctx.cancel(cancel_target));
                    }
                    let flag2 = Rc::clone(&reent_flag);
                    drop(ctx.submit_query(
                        "chain2.shared.test",
                        DnsRecordType::A,
                        move |_, out2| {
                            if out2.status == AresStatus::Success {
                                flag2.set(true);
                            }
                        },
                    ));
                },
            )
            .map_err(|err| format!("r1 submit: {err}"))?;
    }
    {
        let cap = Rc::clone(&r2_ok);
        r2.submit_query("peer1.shared.test", DnsRecordType::A, move |_, outcome| {
            if outcome.status == AresStatus::Success {
                cap.set(cap.get() + 1);
            }
        })
        .map_err(|err| format!("r2 submit 1: {err}"))?;
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    while (!r1_reentrant_ok.get() || r2_ok.get() < 1) && Instant::now() < deadline {
        r1_cell
            .borrow_mut()
            .flush(&mut ring)
            .map_err(|err| format!("r1 flush: {err}"))?;
        r2.flush(&mut ring)
            .map_err(|err| format!("r2 flush: {err}"))?;
        let mut dispatch = |completion: Completion, submissions: &mut SubmissionContext<'_>| {
            if completion.operation_id.subsystem_id() == id1 {
                r1_cell.borrow_mut().dispatch(completion, submissions)
            } else {
                r2.dispatch(completion, submissions)
            }
        };
        ring.wait_completions(1, Some(Duration::from_millis(20)), &mut dispatch)
            .map_err(|err| format!("shared wait: {err}"))?;
    }

    // Gracefully shut down R1 while R2 submits and completes a follow-up query on the same ring.
    r1_cell
        .borrow_mut()
        .begin_shutdown(&mut ring)
        .map_err(|err| format!("r1 begin_shutdown: {err}"))?;
    {
        let cap = Rc::clone(&r2_ok);
        r2.submit_query("peer2.shared.test", DnsRecordType::A, move |_, outcome| {
            if outcome.status == AresStatus::Success {
                cap.set(cap.get() + 1);
            }
        })
        .map_err(|err| format!("r2 submit 2: {err}"))?;
    }
    let deadline2 = Instant::now() + Duration::from_secs(5);
    while (r1_cell.borrow().has_pending_io() || r2_ok.get() < 2) && Instant::now() < deadline2 {
        r1_cell
            .borrow_mut()
            .flush(&mut ring)
            .map_err(|err| format!("r1 drain flush: {err}"))?;
        r2.flush(&mut ring)
            .map_err(|err| format!("r2 flush 2: {err}"))?;
        let mut dispatch = |completion: Completion, submissions: &mut SubmissionContext<'_>| {
            if completion.operation_id.subsystem_id() == id1 {
                r1_cell.borrow_mut().dispatch(completion, submissions)
            } else {
                r2.dispatch(completion, submissions)
            }
        };
        ring.wait_completions(1, Some(Duration::from_millis(20)), &mut dispatch)
            .map_err(|err| format!("shared drain wait: {err}"))?;
    }
    r2.begin_shutdown(&mut ring)
        .map_err(|err| format!("r2 begin_shutdown: {err}"))?;
    let deadline3 = Instant::now() + Duration::from_secs(5);
    while r2.has_pending_io() && Instant::now() < deadline3 {
        r2.flush(&mut ring)
            .map_err(|err| format!("r2 drain: {err}"))?;
        ring.wait_completions(1, Some(Duration::from_millis(20)), &mut r2)
            .map_err(|err| format!("r2 wait: {err}"))?;
    }
    ring.shutdown()
        .map_err(|err| format!("ring shutdown: {err}"))?;
    drop(r1_cell);
    drop(r2);
    drop(ring);

    // Verify AresError::ReentrantDriveForbidden error classification and CallbackState nesting.
    let cb_state = CallbackState::new();
    cb_state.enter();
    let nesting_active = cb_state.in_callback();
    cb_state.leave();
    let reent_err_fatal = AresError::ReentrantDriveForbidden.kind() == ErrorKind::Fatal;
    let reentrant_drive_rejected =
        usize::from(r1_drive_blocked.get() && nesting_active && reent_err_fatal);

    // 2. Callback panic poisoning + readiness sink panic poisoning isolation.
    let mut panic_isolated = 0usize;
    {
        let mut p = make_proactor(32, false)?;
        let mut r = Resolver::new(sub(3)?, base_options(1000)?, &csv, 2)
            .map_err(|err| format!("panic resolver: {err}"))?;
        let fired = Rc::new(Cell::new(false));
        let f_cap = Rc::clone(&fired);
        r.submit_query("panic.chaos.test", DnsRecordType::A, move |_, _| {
            f_cap.set(true);
            panic!("injected callback panic");
        })
        .map_err(|err| format!("panic submit: {err}"))?;
        let p_deadline = Instant::now() + Duration::from_secs(3);
        while !fired.get() && Instant::now() < p_deadline {
            drop(r.flush(&mut p));
            let _ = p
                .wait_completions(1, Some(Duration::from_millis(20)), &mut r)
                .ok();
        }
        if r.is_poisoned()
            && matches!(
                r.submit_query("after.panic.test", DnsRecordType::A, |_, _| {}),
                Err(AresError::CallbackPanicked)
            )
        {
            panic_isolated += 1;
        }
        let _ = p.shutdown_with(&mut r).ok();
    }
    {
        let mut r = Resolver::new(sub(4)?, base_options(1000)?, &csv, 2)
            .map_err(|err| format!("sink resolver: {err}"))?;
        r.install_readiness_sink(Rc::new(PanickingSink))
            .map_err(|err| format!("install sink: {err}"))?;
        let submit_res = r.submit_query("sink.panic.test", DnsRecordType::A, |_, _| {});
        if r.is_poisoned() && matches!(submit_res, Err(AresError::CallbackPanicked)) {
            panic_isolated += 1;
        }
    }

    let fd_after = open_fd_count()?;
    let fd_delta = fd_after as isize - fd_before as isize;
    let shared_passed = usize::from(r1_reentrant_ok.get()) + usize::from(r2_ok.get() >= 2);
    let metrics = SharedReentrancyMetrics {
        shared_resolvers_passed: shared_passed,
        reentrant_submit_passed: usize::from(r1_reentrant_ok.get()),
        reentrant_drive_rejected,
        panic_poison_isolated: panic_isolated,
        fd_delta,
        failures: usize::from(
            fd_delta != 0
                || shared_passed != 2
                || reentrant_drive_rejected == 0
                || panic_isolated < 2,
        ),
    };
    emit_json(&metrics)?;
    if metrics.failures > 0 {
        return Err(format!("shared_reentrancy failed: fd_delta={fd_delta}"));
    }
    Ok(())
}

#[derive(Serialize)]
struct NegFdMetrics {
    caught: usize,
    fd_delta: isize,
    violation: &'static str,
}

fn run_neg_fd_leak() -> Result<(), String> {
    let fd_before = open_fd_count()?;
    // Deliberately leak one UDP socket descriptor to verify the FD-delta gate catches it.
    let leaked =
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|err| format!("leak bind: {err}"))?;
    std::mem::forget(leaked);
    let fd_after = open_fd_count()?;
    let fd_delta = fd_after as isize - fd_before as isize;
    let metrics = NegFdMetrics {
        caught: usize::from(fd_delta >= 1),
        fd_delta,
        violation: "fd_or_timer_leak_detected",
    };
    emit_json(&metrics)
}

#[derive(Serialize)]
struct NegStaleCqeMetrics {
    caught: usize,
    violation: &'static str,
}

fn run_neg_stale_cqe(args: &Args) -> Result<(), String> {
    if args.port == 0 {
        return Err(String::from("--port must be non-zero for neg-stale-cqe"));
    }
    let csv = format!("{}:{}", args.host, args.port);
    let mut ring = make_proactor(32, false)?;
    let mut resolver = Resolver::new(sub(1)?, base_options(1000)?, &csv, 2)
        .map_err(|err| format!("stale cqe resolver: {err}"))?;
    let done = Rc::new(Cell::new(false));
    let cap = Rc::clone(&done);
    resolver
        .submit_query("stale.cqe.test", DnsRecordType::A, move |_, outcome| {
            if outcome.status == AresStatus::Success {
                cap.set(true);
            }
        })
        .map_err(|err| format!("stale cqe submit: {err}"))?;
    let mut caught = 0usize;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !done.get() && Instant::now() < deadline {
        resolver
            .flush(&mut ring)
            .map_err(|err| format!("flush: {err}"))?;
        let mut dispatch = |completion: Completion, submissions: &mut SubmissionContext<'_>| {
            if caught == 0 {
                let wrong_sub =
                    liburing::OperationId::pack(SubsystemId(9), liburing::OperationPayload(1));
                let forged = Completion {
                    operation_id: wrong_sub,
                    ..completion
                };
                if resolver.dispatch(forged, submissions).is_err() {
                    caught = 1;
                }
            }
            resolver.dispatch(completion, submissions)
        };
        ring.wait_completions(1, Some(Duration::from_millis(20)), &mut dispatch)
            .map_err(|err| format!("wait: {err}"))?;
    }
    let _ = ring.shutdown_with(&mut resolver).ok();
    let metrics = NegStaleCqeMetrics {
        caught,
        violation: "stale_cqe_or_reentrant_drive_violation",
    };
    emit_json(&metrics)
}

fn main() -> ExitCode {
    let args = Args::parse();
    let mode = if args.neg_fd_leak {
        Mode::NegFdLeak
    } else if args.neg_stale_cqe {
        Mode::NegStaleCqe
    } else {
        args.mode
    };
    let result = match mode {
        Mode::RingModes => run_ring_modes(&args),
        Mode::FdAba => run_fd_aba(&args),
        Mode::TimerBackpressure => run_timer_backpressure(&args),
        Mode::SharedReentrancy => run_shared_reentrancy(&args),
        Mode::NegFdLeak => run_neg_fd_leak(),
        Mode::NegStaleCqe => run_neg_stale_cqe(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("chaos_driver error: {err}");
            ExitCode::from(1)
        }
    }
}
