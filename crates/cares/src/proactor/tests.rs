use std::{
    cell::Cell,
    net::{Ipv4Addr, UdpSocket},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use liburing::{Proactor, ProactorConfig, SubsystemId};

use super::*;
use crate::{
    DnsSection,
    socket_bridge::{ReadinessSink, SocketInterest},
};

struct LoopbackResponder {
    addr: String,
    queries: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackResponder {
    fn start(ip: [u8; 4], ttl: u32) -> std::io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_read_timeout(Some(Duration::from_millis(20)))?;
        let addr = socket.local_addr()?.to_string();
        let queries = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_queries = Arc::clone(&queries);
        let thread_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut packet = [0u8; 512];
            while !thread_stop.load(Ordering::Relaxed) {
                let Ok((len, peer)) = socket.recv_from(&mut packet) else {
                    continue;
                };
                if len < 12 {
                    continue;
                }
                let mut end = 12;
                while end < len {
                    let label = packet[end] as usize;
                    end += 1;
                    if label == 0 {
                        break;
                    }
                    end = end.saturating_add(label);
                }
                end = end.saturating_add(4);
                if end > len {
                    continue;
                }
                thread_queries.fetch_add(1, Ordering::Relaxed);
                let mut response = packet[..end].to_vec();
                response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
                response.extend_from_slice(&ttl.to_be_bytes());
                response.extend_from_slice(&[0, 4]);
                response.extend_from_slice(&ip);
                drop(socket.send_to(&response, peer));
            }
        });
        Ok(Self {
            addr,
            queries,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for LoopbackResponder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            drop(handle.join());
        }
    }
}

fn try_proactor() -> Option<Proactor> {
    match Proactor::new(ProactorConfig::default()) {
        Ok(proactor) => Some(proactor),
        Err(UringError::RingInit(errno))
            if matches!(errno.abs(), libc::EPERM | libc::EACCES | libc::ENOSYS) =>
        {
            None
        }
        Err(error) => panic!("proactor init failed: {error}"),
    }
}

/// Regression: synchronous qcache_max_ttl cache hits must reclaim CallbackTable slots in O(1).
#[test]
fn sync_qcache_resolve_reclaims_callback_slots_in_o1() -> Result<()> {
    let Some(mut proactor) = try_proactor() else {
        return Ok(());
    };
    let Ok(responder) = LoopbackResponder::start([192, 0, 2, 77], 300) else {
        panic!("bind loopback responder");
    };
    let options = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_secs(2))
        .query_cache_ttl(Duration::from_secs(60))
        .build()?;
    let Some(id) = SubsystemId::new(1) else {
        panic!("subsystem id");
    };
    let mut resolver = Resolver::new(id, options, &responder.addr, 4)?;
    let first = resolver.resolve(
        &mut proactor,
        "cached.test.",
        DnsRecordType::A,
        Duration::from_secs(5),
    )?;
    assert_eq!(
        first.rr(DnsSection::Answer, 0)?.as_a()?.address,
        Ipv4Addr::new(192, 0, 2, 77)
    );
    assert_eq!(responder.queries.load(Ordering::Relaxed), 1);

    for _ in 0..1_200 {
        let hit = resolver.resolve(
            &mut proactor,
            "cached.test.",
            DnsRecordType::A,
            Duration::from_secs(5),
        )?;
        assert_eq!(
            hit.rr(DnsSection::Answer, 0)?.as_a()?.address,
            Ipv4Addr::new(192, 0, 2, 77)
        );
    }
    assert_eq!(
        responder.queries.load(Ordering::Relaxed),
        1,
        "all 1200 repeat queries must hit c-ares synchronous qcache"
    );
    assert_eq!(resolver.active_queries(), 0);
    assert_eq!(resolver.channel.callback_table_occupied(), 0);
    assert!(
        resolver.channel.callback_table_len() <= 2,
        "CallbackTable leaked slots: len={}",
        resolver.channel.callback_table_len()
    );
    resolver.shutdown(&mut proactor)?;
    Ok(())
}

/// Regression: DriverPhase::Faulted must reject flush() symmetrically with resolve() without
/// staging I/O.
#[test]
fn faulted_driver_rejects_flush_and_resolve_without_staging() -> Result<()> {
    let Some(mut proactor) = try_proactor() else {
        return Ok(());
    };
    let Ok(blackhole) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) else {
        panic!("bind blackhole");
    };
    let Ok(addr) = blackhole.local_addr() else {
        panic!("local_addr");
    };
    let Some(id) = SubsystemId::new(1) else {
        panic!("subsystem id");
    };
    let mut resolver = Resolver::new(id, ResolverOptions::default(), &addr.to_string(), 4)?;
    resolver.submit_query("faulted.test.", DnsRecordType::A, |_, _| {})?;
    resolver.remember(AresError::from_status(AresStatus::OutOfMemory));
    assert_eq!(resolver.phase, DriverPhase::Faulted);

    let flush_err = resolver.flush(&mut proactor);
    assert_eq!(
        flush_err.err().and_then(|e| e.status()),
        Some(AresStatus::OutOfMemory)
    );
    assert_eq!(resolver.inflight_count(), 0);
    assert_eq!(proactor.operation_count(), 0);

    let resolve_err = resolver.resolve(
        &mut proactor,
        "faulted2.test.",
        DnsRecordType::A,
        Duration::from_secs(1),
    );
    assert_eq!(
        resolve_err.err().and_then(|e| e.status()),
        Some(AresStatus::OutOfMemory)
    );
    assert_eq!(resolver.inflight_count(), 0);
    assert_eq!(proactor.operation_count(), 0);

    resolver.shutdown(&mut proactor)?;
    Ok(())
}

struct CountingSink(Rc<Cell<usize>>);

impl ReadinessSink for CountingSink {
    fn update_interest(&self, _fd: libc::c_int, _interest: SocketInterest) {
        self.0.set(self.0.get() + 1);
    }

    fn remove_interest(&self, _fd: libc::c_int) {}
}

/// Regression: install_readiness_sink composes with SocketInterestTable without breaking flush().
#[test]
fn install_readiness_sink_observes_without_breaking_flush() -> Result<()> {
    let Some(mut proactor) = try_proactor() else {
        return Ok(());
    };
    let Ok(responder) = LoopbackResponder::start([192, 0, 2, 88], 60) else {
        panic!("bind loopback responder");
    };
    let Some(id) = SubsystemId::new(1) else {
        panic!("subsystem id");
    };
    let mut resolver = Resolver::new(
        id,
        ResolverOptions::builder()
            .tries(1)
            .timeout(Duration::from_secs(2))
            .query_cache_ttl(Duration::ZERO)
            .build()?,
        &responder.addr,
        4,
    )?;
    let updates = Rc::new(Cell::new(0));
    resolver.install_readiness_sink(Rc::new(CountingSink(Rc::clone(&updates))))?;
    let record = resolver.resolve(
        &mut proactor,
        "observed.test.",
        DnsRecordType::A,
        Duration::from_secs(5),
    )?;
    assert_eq!(
        record.rr(DnsSection::Answer, 0)?.as_a()?.address,
        Ipv4Addr::new(192, 0, 2, 88)
    );
    assert!(
        updates.get() > 0,
        "installed observer sink must receive interest updates"
    );
    resolver.shutdown(&mut proactor)?;
    Ok(())
}

/// Regression: server_state_callback uses hardened NotificationSlot trampoline and reinit respects
/// poison.
#[test]
fn server_state_panic_poisons_resolver_and_blocks_reinit() -> Result<()> {
    let Some(mut proactor) = try_proactor() else {
        return Ok(());
    };
    let Ok(responder) = LoopbackResponder::start([192, 0, 2, 99], 60) else {
        panic!("bind loopback responder");
    };
    let Some(id) = SubsystemId::new(1) else {
        panic!("subsystem id");
    };
    let mut resolver = Resolver::new(
        id,
        ResolverOptions::builder()
            .tries(1)
            .timeout(Duration::from_secs(2))
            .query_cache_ttl(Duration::ZERO)
            .build()?,
        &responder.addr,
        4,
    )?;
    resolver.set_server_state_callback(|_event| {
        panic!("server state callback failed");
    });
    let outcome = resolver.resolve(
        &mut proactor,
        "server-state-panic.test.",
        DnsRecordType::A,
        Duration::from_secs(5),
    );
    assert_eq!(outcome.err(), Some(AresError::CallbackPanicked));
    assert!(resolver.is_poisoned());
    assert_eq!(
        resolver.reinit(),
        Err(AresError::CallbackPanicked),
        "reinit must reject a poisoned channel"
    );
    assert_eq!(
        resolver.shutdown(&mut proactor),
        Err(AresError::CallbackPanicked),
        "shutdown on poisoned resolver must surface CallbackPanicked"
    );
    assert!(
        proactor.shutdown_with(&mut resolver).is_ok(),
        "proactor teardown must retire remaining registrations cleanly"
    );
    Ok(())
}
