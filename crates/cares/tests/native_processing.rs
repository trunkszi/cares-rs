//! Native allocator failure must reach the public completion driver.

use std::{
    cell::Cell,
    error::Error,
    net::UdpSocket,
    process::Command,
    rc::Rc,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use cares::{AresError, AresStatus, DnsRecordType, Resolver, ResolverOptions};
use liburing::{Proactor, ProactorConfig, SubsystemId};

static FAIL: AtomicBool = AtomicBool::new(false);
static REJECTED: AtomicUsize = AtomicUsize::new(0);
static ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
static FAIL_AT: AtomicUsize = AtomicUsize::new(0);
static FAIL_FROM: AtomicUsize = AtomicUsize::new(0);

fn reject_allocation() -> bool {
    let attempt = ATTEMPTS.fetch_add(1, Ordering::Relaxed) + 1;
    let fail_from = FAIL_FROM.load(Ordering::Relaxed);
    FAIL.load(Ordering::Relaxed)
        || attempt == FAIL_AT.load(Ordering::Relaxed)
        || (fail_from != 0 && attempt >= fail_from)
}

unsafe extern "C" fn allocate(size: usize) -> *mut libc::c_void {
    if reject_allocation() {
        REJECTED.fetch_add(1, Ordering::Relaxed);
        std::ptr::null_mut()
    } else {
        // SAFETY: This forwards the C allocator's requested byte count unchanged.
        unsafe { libc::malloc(size) }
    }
}

unsafe extern "C" fn resize(pointer: *mut libc::c_void, size: usize) -> *mut libc::c_void {
    if size != 0 && reject_allocation() {
        REJECTED.fetch_add(1, Ordering::Relaxed);
        std::ptr::null_mut()
    } else {
        // SAFETY: c-ares owns this pointer from the matching malloc-compatible callback.
        unsafe { libc::realloc(pointer, size) }
    }
}

unsafe extern "C" fn release(pointer: *mut libc::c_void) {
    // SAFETY: c-ares releases each pointer from the malloc-compatible callbacks once.
    unsafe { libc::free(pointer) };
}

#[test]
fn native_allocation_error_reaches_driver() -> Result<(), Box<dyn Error>> {
    if std::env::var_os("CARES_NATIVE_ALLOC_CHILD").is_none() {
        let result = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "native_allocation_error_reaches_driver",
                "--nocapture",
            ])
            .env("CARES_NATIVE_ALLOC_CHILD", "1")
            .status()?;
        assert!(
            result.success(),
            "isolated native allocation scenario failed"
        );
        return Ok(());
    }
    // SAFETY: This isolated process has no initialized c-ares users; callbacks never unwind.
    let initialized =
        unsafe { cares_sys::ares_library_init_mem(0, Some(allocate), Some(release), Some(resize)) };
    assert_eq!(initialized, 0);
    let mut proactor = Proactor::new(ProactorConfig::default())?;
    let dns_id = SubsystemId::new(1).ok_or("subsystem")?;
    let server = UdpSocket::bind("127.0.0.1:0")?;
    server.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut resolver = Resolver::new(
        dns_id,
        ResolverOptions::default(),
        &server.local_addr()?.to_string(),
        4,
    )?;
    resolver.submit_query("oom.example.", DnsRecordType::A, |_, _| {})?;
    resolver.flush(&mut proactor)?;
    let mut packet = [0u8; 512];
    let (length, peer) = server.recv_from(&mut packet)?;
    let mut end = 12;
    loop {
        let label = *packet.get(end).ok_or("missing label")? as usize;
        end += 1;
        if label == 0 {
            break;
        }
        end += label;
    }
    end += 4;
    assert!(end <= length);
    let mut response = packet[..end].to_vec();
    response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, 1]);
    server.send_to(&response, peer)?;
    FAIL.store(true, Ordering::Relaxed);
    let wait_res = proactor.wait_completions(1, Some(Duration::from_secs(1)), &mut resolver);
    FAIL.store(false, Ordering::Relaxed);
    let result = match resolver.failure().cloned() {
        Some(err) => Err(err),
        None => wait_res
            .map(|_| ())
            .map_err(|err| AresError::invalid_input(err.to_string())),
    };
    assert!(REJECTED.load(Ordering::Relaxed) > 0);
    assert_eq!(
        result.err().and_then(|error| error.status()),
        Some(AresStatus::OutOfMemory)
    );
    assert!(!resolver.is_poisoned());
    resolver.cancel()?;
    assert_eq!(resolver.active_queries(), 0);
    proactor.shutdown_with(&mut resolver)?;
    drop(resolver);
    drop(proactor);
    // SAFETY: Resolver destruction balanced its own reference; this releases the isolated setup.
    unsafe { cares_sys::ares_library_cleanup() };
    Ok(())
}

fn response_failure(
    offset: usize,
    panicking: bool,
) -> Result<(Option<AresError>, bool, bool), Box<dyn Error>> {
    let mut proactor = Proactor::new(ProactorConfig::default())?;
    let dns_id = SubsystemId::new(1).ok_or("subsystem")?;
    let server = UdpSocket::bind("127.0.0.1:0")?;
    server.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut resolver = Resolver::new(
        dns_id,
        ResolverOptions::builder()
            .tries(1)
            .query_cache_ttl(Duration::ZERO)
            .build()?,
        &server.local_addr()?.to_string(),
        4,
    )?;
    let called = Rc::new(Cell::new(false));
    let callback_called = Rc::clone(&called);
    resolver.submit_query("priority.example.", DnsRecordType::A, move |_, _| {
        callback_called.set(true);
        assert!(!panicking, "completion callback failed");
    })?;
    resolver.flush(&mut proactor)?;
    let mut packet = [0u8; 512];
    let (length, peer) = server.recv_from(&mut packet)?;
    let mut end = 12;
    loop {
        let label = *packet.get(end).ok_or("missing label")? as usize;
        end += 1;
        if label == 0 {
            break;
        }
        end += label;
    }
    end += 4;
    assert!(end <= length);
    let mut response = packet[..end].to_vec();
    response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, 1]);
    server.send_to(&response, peer)?;
    let rejected = REJECTED.load(Ordering::Relaxed);
    FAIL_AT.store(ATTEMPTS.load(Ordering::Relaxed) + offset, Ordering::Relaxed);
    let wait_res = proactor.wait_completions(1, Some(Duration::from_secs(1)), &mut resolver);
    FAIL_AT.store(0, Ordering::Relaxed);
    let error = match resolver.failure().cloned() {
        Some(err) => Some(err),
        None => wait_res
            .err()
            .map(|err| AresError::invalid_input(err.to_string())),
    };
    let observed = (
        error,
        called.get(),
        REJECTED.load(Ordering::Relaxed) > rejected,
    );
    proactor.shutdown_with(&mut resolver)?;
    drop(resolver);
    drop(proactor);
    Ok(observed)
}

#[test]
fn callback_panic_precedes_native_error() -> Result<(), Box<dyn Error>> {
    if std::env::var_os("CARES_PANIC_NATIVE_CHILD").is_none() {
        let result = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "callback_panic_precedes_native_error",
                "--nocapture",
            ])
            .env("CARES_PANIC_NATIVE_CHILD", "1")
            .status()?;
        assert!(
            result.success(),
            "isolated callback priority scenario failed"
        );
        return Ok(());
    }
    // SAFETY: The isolated process has no c-ares users; the allocator callbacks never unwind.
    let initialized =
        unsafe { cares_sys::ares_library_init_mem(0, Some(allocate), Some(release), Some(resize)) };
    assert_eq!(initialized, 0);
    let mut verified = false;
    // Allocation ordinals vary by c-ares build; a control proves the same failure reaches C.
    for offset in 1..=64 {
        let (error, called, rejected) = response_failure(offset, false)?;
        if rejected
            && called
            && error.as_ref().and_then(AresError::status) == Some(AresStatus::OutOfMemory)
        {
            let (error, called, rejected) = response_failure(offset, true)?;
            assert!(called && rejected);
            assert_eq!(error, Some(AresError::CallbackPanicked));
            verified = true;
            break;
        }
    }
    assert!(
        verified,
        "no native ENOMEM with callback delivery was exercised"
    );
    // SAFETY: Each scenario dropped its resolver, leaving only the isolated setup reference.
    unsafe { cares_sys::ares_library_cleanup() };
    Ok(())
}

/// Regression (B1): OOM injected across every allocation ordinal inside `submit_query`
/// (including post-enqueue `ares_send_query` OOM where `ares_query_dnsrec` returns
/// `ARES_ENOMEM` with `!completed` while the query stays linked in `channel->all_queries`)
/// must never double-reclaim `arg` or trigger UAF during `Resolver::drop` (`ares_destroy`).
#[test]
fn oom_during_submit_never_double_reclaims_on_destroy() -> Result<(), Box<dyn Error>> {
    if std::env::var_os("CARES_OOM_SUBMIT_CHILD").is_none() {
        let result = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "oom_during_submit_never_double_reclaims_on_destroy",
                "--nocapture",
            ])
            .env("CARES_OOM_SUBMIT_CHILD", "1")
            .status()?;
        assert!(result.success(), "isolated submit OOM scenario failed");
        return Ok(());
    }
    // SAFETY: This isolated process has no initialized c-ares users; callbacks never unwind.
    let initialized =
        unsafe { cares_sys::ares_library_init_mem(0, Some(allocate), Some(release), Some(resize)) };
    assert_eq!(initialized, 0);
    let dns_id = SubsystemId::new(1).ok_or("subsystem")?;
    let blackhole = UdpSocket::bind("127.0.0.1:0")?;
    let server_csv = blackhole.local_addr()?.to_string();
    let mut saw_sync_oom = false;
    let mut saw_post_enqueue_oom = false;
    struct DropFlag(Rc<Cell<usize>>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    for offset in 1..=96 {
        let mut resolver = Resolver::new(
            dns_id,
            ResolverOptions::builder()
                .tries(1)
                .query_cache_ttl(Duration::ZERO)
                .build()?,
            &server_csv,
            4,
        )?;
        let callback_status: Rc<Cell<Option<AresStatus>>> = Rc::new(Cell::new(None));
        let closure_drops: Rc<Cell<usize>> = Rc::new(Cell::new(0));
        let captured = Rc::clone(&callback_status);
        let guard = DropFlag(Rc::clone(&closure_drops));
        let rejected_before = REJECTED.load(Ordering::Relaxed);
        // Sustained OOM (`FAIL_FROM`) causes both a post-enqueue failure inside
        // `ares_send_query_int` and the subsequent `ares_append_endqueue` array
        // allocation to fail, leaving `query` linked in `channel->all_queries`
        // with `!completed` when `ares_query_dnsrec` returns `ARES_ENOMEM`.
        FAIL_FROM.store(ATTEMPTS.load(Ordering::Relaxed) + offset, Ordering::Relaxed);
        let submitted = resolver.submit_query(
            "oom-submit.example.",
            DnsRecordType::A,
            move |_, outcome| {
                let _keep = &guard;
                captured.set(Some(outcome.status));
            },
        );
        FAIL_FROM.store(0, Ordering::Relaxed);
        let did_reject = REJECTED.load(Ordering::Relaxed) > rejected_before;
        match submitted {
            Err(error) => {
                assert_eq!(error.status(), Some(AresStatus::OutOfMemory));
                assert!(
                    callback_status.get().is_none(),
                    "failed post-enqueue submit must tombstone user callback"
                );
                assert_eq!(
                    closure_drops.get(),
                    1,
                    "tombstone must drop user closure immediately"
                );
                saw_post_enqueue_oom = true;
                // Drop runs `ares_destroy`, which calls `ares_finish_query` on the still-linked
                // query; double-reclaiming `arg` in `dispatch()` would UAF/abort right here.
                drop(resolver);
                assert!(
                    callback_status.get().is_none(),
                    "tombstoned callback must remain suppressed through ares_destroy"
                );
                assert_eq!(closure_drops.get(), 1);
            }
            Ok(_) => {
                if callback_status.get() == Some(AresStatus::OutOfMemory) {
                    saw_sync_oom = true;
                    assert_eq!(resolver.active_queries(), 0);
                }
                drop(resolver);
                assert_eq!(closure_drops.get(), 1);
            }
        }
        if !did_reject && offset > 64 {
            break;
        }
    }
    assert!(
        saw_sync_oom,
        "expected at least one pre-enqueue synchronous OOM callback"
    );
    assert!(
        saw_post_enqueue_oom,
        "expected at least one post-enqueue ares_send_query OOM return"
    );
    // SAFETY: Each scenario dropped its resolver, leaving only the isolated setup reference.
    unsafe { cares_sys::ares_library_cleanup() };
    Ok(())
}
