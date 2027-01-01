//! Socket ownership and panic isolation across reentrant lifecycle boundaries.

use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Weak,
};

use super::*;

fn isolated_case(name: &str, mode: &str) -> bool {
    if let Ok(child_mode) = std::env::var("CARES_BRIDGE_TEST_CHILD") {
        return child_mode != mode;
    }
    let executable =
        std::env::current_exe().unwrap_or_else(|error| panic!("test executable: {error}"));
    let status = std::process::Command::new(executable)
        .args(["--exact", name, "--nocapture"])
        .env("CARES_BRIDGE_TEST_CHILD", mode)
        .status()
        .unwrap_or_else(|error| panic!("start isolated callback case: {error}"));
    assert!(status.success(), "callback case {mode} failed: {status}");
    true
}

struct ReentrantSink {
    state: Weak<SharedChannelState>,
    entered: Cell<bool>,
    removals: RefCell<Vec<ares_socket_t>>,
    replacement: RefCell<Option<std::net::UdpSocket>>,
}
impl ReadinessSink for ReentrantSink {
    fn update_interest(&self, _fd: ares_socket_t, _interest: SocketInterest) {}
    fn remove_interest(&self, fd: ares_socket_t) {
        self.removals.borrow_mut().push(fd);
        if self.entered.replace(true) {
            return;
        }
        let state = self
            .state
            .upgrade()
            .unwrap_or_else(|| panic!("state remains live"));
        state.shutdown();
        if get_status_flags(fd) < 0 {
            use std::os::fd::AsRawFd;
            let replacement = std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap_or_else(|error| panic!("replacement socket: {error}"));
            assert_eq!(replacement.as_raw_fd(), fd, "isolated fd must be reusable");
            *self.replacement.borrow_mut() = Some(replacement);
        }
    }
}

#[test]
fn lifecycle_scenario_reentrant_shutdown_closes_each_descriptor_once() {
    let name = "lifecycle::lifecycle_scenario_reentrant_shutdown_closes_each_descriptor_once";
    if isolated_case(name, "reentrant") {
        return;
    }
    let state = Rc::new(SharedChannelState::new());
    let sink = Rc::new(ReentrantSink {
        state: Rc::downgrade(&state),
        entered: Cell::new(false),
        removals: RefCell::new(Vec::new()),
        replacement: RefCell::new(None),
    });
    state.set_readiness_sink(sink.clone());
    let fd = open_datagram(&state);
    state.shutdown();
    if let Some(replacement) = sink.replacement.borrow().as_ref() {
        use std::os::fd::AsRawFd;
        assert!(
            get_status_flags(replacement.as_raw_fd()) >= 0,
            "reused fd was closed twice"
        );
    }
    assert_eq!(*sink.removals.borrow(), [fd]);
    assert_eq!(state.socket_count(), 0);
    state.shutdown();
    assert_eq!(*sink.removals.borrow(), [fd]);
}

struct PanickingSink {
    state: Weak<SharedChannelState>,
    panic_on_drop: bool,
}
impl Drop for PanickingSink {
    fn drop(&mut self) {
        assert!(!self.panic_on_drop, "user sink destructor failed");
    }
}
impl ReadinessSink for PanickingSink {
    fn update_interest(&self, _fd: ares_socket_t, _interest: SocketInterest) {
        if self.panic_on_drop {
            let state = self.state.upgrade().unwrap_or_else(|| panic!("live state"));
            state.set_readiness_sink(Rc::new(RecordingSink::default()));
        }
        panic!("user update callback failed");
    }
    fn remove_interest(&self, _fd: ares_socket_t) {
        panic!("user removal callback failed");
    }
}

#[test]
fn scenario_extern_callbacks_contain_sink_panics_and_fail_closed() {
    let name = "lifecycle::scenario_extern_callbacks_contain_sink_panics_and_fail_closed";
    for mode in ["update-panic", "close-panic", "drop-panic"] {
        if isolated_case(name, mode) {
            continue;
        }
        let state = Rc::new(SharedChannelState::new());
        state.set_readiness_sink(Rc::new(PanickingSink {
            state: Rc::downgrade(&state),
            panic_on_drop: mode == "drop-panic",
        }));
        let fd = open_datagram(&state);
        let (callback, data) = state.sock_state_binding();
        if mode != "close-panic" {
            let callback = callback.unwrap_or_else(|| panic!("socket state callback"));
            // SAFETY: data comes from this live stable state; fd is owned by it.
            unsafe { callback(data, fd, 1, 0) };
            // Mid-C-call sink panic must NOT close live FDs out from under c-ares;
            // FDs stay owned until ordered aclose / shutdown / drop.
            assert!(state.readiness_sink_failed());
            assert_eq!(state.socket_count(), 1);
            assert!(
                get_descriptor_flags(fd) >= 0,
                "sink panic closed fd mid-callback"
            );
            assert!(!state.has_pending());
            assert!(
                state
                    .open_socket(libc::AF_INET, libc::SOCK_DGRAM, 0)
                    .is_err()
            );
            let close = SOCKET_FUNCTIONS
                .aclose
                .unwrap_or_else(|| panic!("close callback"));
            // SAFETY: data comes from this live stable state; fd is still owned by it.
            assert_eq!(unsafe { close(fd, data) }, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EIO));
            assert_eq!(get_descriptor_flags(fd), -1);
        } else {
            let close = SOCKET_FUNCTIONS
                .aclose
                .unwrap_or_else(|| panic!("close callback"));
            // SAFETY: data comes from this live stable state; fd is owned by it.
            assert_eq!(unsafe { close(fd, data) }, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EIO));
        }
        assert_eq!(state.socket_count(), 0);
        assert!(!state.has_pending());
        assert!(
            state
                .open_socket(libc::AF_INET, libc::SOCK_DGRAM, 0)
                .is_err()
        );
    }
}

struct ShutdownOnDrop(Weak<SharedChannelState>);
impl ReadinessSink for ShutdownOnDrop {
    fn update_interest(&self, _fd: ares_socket_t, _interest: SocketInterest) {}
    fn remove_interest(&self, _fd: ares_socket_t) {}
}
impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        self.0
            .upgrade()
            .unwrap_or_else(|| panic!("live replacement owner"))
            .shutdown();
    }
}

#[test]
fn replacing_sole_owned_sink_allows_destructor_shutdown_reentry() {
    let name = "lifecycle::replacing_sole_owned_sink_allows_destructor_shutdown_reentry";
    if isolated_case(name, "replace-reentry") {
        return;
    }
    let state = Rc::new(SharedChannelState::new());
    state.set_readiness_sink(Rc::new(ShutdownOnDrop(Rc::downgrade(&state))));
    let fds = [open_datagram(&state), open_stream(&state)];
    let replacement = Rc::new(RecordingSink::default());
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            state.set_readiness_sink(replacement.clone());
        }))
        .is_ok()
    );
    assert!(!state.readiness_sink_failed());
    assert_eq!(state.socket_count(), 0);
    assert_eq!(replacement.removals.borrow().len(), fds.len());
    for fd in fds {
        assert_eq!(get_descriptor_flags(fd), -1, "reentrant shutdown leaked fd");
    }
    let fd = open_datagram(&state);
    close_ok(&state, fd);
}

#[test]
fn final_owner_drop_closes_every_descriptor_even_when_removal_panics() {
    let name = "lifecycle::final_owner_drop_closes_every_descriptor_even_when_removal_panics";
    for mode in ["drop-plain", "drop-remove-panic", "shutdown-remove-panic"] {
        if isolated_case(name, mode) {
            continue;
        }
        let state = Rc::new(SharedChannelState::new());
        if mode != "drop-plain" {
            state.set_readiness_sink(Rc::new(PanickingSink {
                state: Rc::downgrade(&state),
                panic_on_drop: false,
            }));
        }
        let fds = [
            open_datagram(&state),
            open_stream(&state),
            open_datagram(&state),
        ];
        if mode == "shutdown-remove-panic" {
            state.shutdown();
            assert!(state.readiness_sink_failed());
            assert_eq!(state.socket_count(), 0);
            state.shutdown();
        }
        assert!(catch_unwind(AssertUnwindSafe(|| drop(state))).is_ok());
        for fd in fds {
            assert_eq!(get_descriptor_flags(fd), -1, "final owner leaked fd");
        }
    }
}

struct ExplosivePayload(std::sync::Arc<std::sync::atomic::AtomicUsize>);
impl Drop for ExplosivePayload {
    fn drop(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::panic::panic_any(Self(self.0.clone()));
    }
}
struct PayloadSink(std::sync::Arc<std::sync::atomic::AtomicUsize>);
impl ReadinessSink for PayloadSink {
    fn update_interest(&self, _fd: ares_socket_t, _interest: SocketInterest) {
        std::panic::panic_any(ExplosivePayload(self.0.clone()));
    }
    fn remove_interest(&self, _fd: ares_socket_t) {}
}

#[test]
fn final_owner_isolates_retained_payload_destructor_and_its_panic_payload() {
    let name = "lifecycle::final_owner_isolates_retained_payload_destructor_and_its_panic_payload";
    for mode in ["payload-drop", "payload-unwinding"] {
        if isolated_case(name, mode) {
            continue;
        }
        let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let state = SharedChannelState::new();
        state.set_readiness_sink(Rc::new(PayloadSink(drops.clone())));
        let fd = open_datagram(&state);
        state.on_socket_state(fd, true, false);
        assert!(state.readiness_sink_failed());
        assert!(
            get_descriptor_flags(fd) >= 0,
            "sink panic must defer fd close until aclose or drop"
        );
        assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 0);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _state = state;
            if mode == "payload-unwinding" {
                panic!("outer unwind");
            }
        }));
        assert_eq!(result.is_err(), mode == "payload-unwinding");
        assert_eq!(get_descriptor_flags(fd), -1, "drop must close owned fd");
        assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

/// Regression: every socket hook must reject unowned, closed, and sink-failed FDs with EBADF
/// without issuing raw syscalls on foreign descriptors, and drop still closes owned FDs cleanly.
#[test]
fn hooks_reject_unowned_closed_and_sink_failed_fds_without_syscalls() {
    let name = "lifecycle::hooks_reject_unowned_closed_and_sink_failed_fds_without_syscalls";
    if isolated_case(name, "hooks-ebadf") {
        return;
    }
    use std::os::fd::AsRawFd;

    let funcs = &SOCKET_FUNCTIONS;
    let (asetsockopt, aconnect, arecvfrom, asendto, agetsockname, abind) = match (
        funcs.asetsockopt,
        funcs.aconnect,
        funcs.arecvfrom,
        funcs.asendto,
        funcs.agetsockname,
        funcs.abind,
    ) {
        (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)) => (a, b, c, d, e, f),
        _ => panic!("vtable missing required hooks"),
    };

    let foreign = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap_or_else(|error| panic!("bind foreign socket: {error}"));
    let foreign_addr = foreign
        .local_addr()
        .unwrap_or_else(|error| panic!("foreign addr: {error}"));
    let sender = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap_or_else(|error| panic!("bind sender: {error}"));
    assert!(sender.send_to(b"untouched", foreign_addr).is_ok());

    let state = Rc::new(SharedChannelState::new());
    let data = hook_user_data(&state);
    let closed_fd = open_datagram(&state);
    close_ok(&state, closed_fd);

    let assert_all_ebadf = |fd: ares_socket_t, user_data: *mut libc::c_void| {
        let size: libc::c_int = 4096;
        let addr = to_sockaddr_in(foreign_addr);
        let addr_len = core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let mut rx = [0u8; 32];
        let mut out_addr = addr;
        let mut out_len = addr_len;
        // SAFETY: buffers and pointers are live; hooks must reject `fd` before issuing syscalls.
        unsafe {
            assert_eq!(
                asetsockopt(
                    fd,
                    cares_sys::ARES_SOCKET_OPT_RECVBUF_SIZE,
                    (&raw const size).cast(),
                    core::mem::size_of::<libc::c_int>() as cares_sys::ares_socklen_t,
                    user_data,
                ),
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));

            assert_eq!(
                aconnect(
                    fd,
                    (&raw const addr).cast::<libc::sockaddr>(),
                    addr_len,
                    0,
                    user_data,
                ),
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));

            assert_eq!(
                arecvfrom(
                    fd,
                    rx.as_mut_ptr().cast(),
                    rx.len(),
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    user_data,
                ),
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));

            assert_eq!(
                asendto(
                    fd,
                    b"probe".as_ptr().cast(),
                    5,
                    0,
                    (&raw const addr).cast::<libc::sockaddr>(),
                    addr_len,
                    user_data,
                ),
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));

            assert_eq!(
                agetsockname(
                    fd,
                    (&raw mut out_addr).cast::<libc::sockaddr>(),
                    &mut out_len,
                    user_data,
                ),
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));

            assert_eq!(
                abind(
                    fd,
                    0,
                    (&raw const addr).cast::<libc::sockaddr>(),
                    addr_len,
                    user_data,
                ),
                -1
            );
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
        }
    };

    // 1. Foreign FD and already-closed FD must never trigger syscalls.
    assert_all_ebadf(foreign.as_raw_fd(), data);
    assert_all_ebadf(closed_fd, data);

    // Foreign socket's queued datagram must still be intact.
    let mut check = [0u8; 32];
    let (n, _) = foreign
        .recv_from(&mut check)
        .unwrap_or_else(|error| panic!("foreign datagram was stolen: {error}"));
    assert_eq!(&check[..n], b"untouched");

    // 2. Sink panic leaves owned FD open (no mid-C-call close) but rejects all I/O hooks,
    // and dropping SharedChannelState closes the FD cleanly.
    state.set_readiness_sink(Rc::new(PanickingSink {
        state: Rc::downgrade(&state),
        panic_on_drop: false,
    }));
    let owned_fd = open_datagram(&state);
    state.on_socket_state(owned_fd, true, false);
    assert!(state.readiness_sink_failed());
    assert!(get_descriptor_flags(owned_fd) >= 0);
    assert_all_ebadf(owned_fd, data);
    drop(state);
    assert_eq!(get_descriptor_flags(owned_fd), -1);
}

/// Regression: SOCK_NONBLOCK | SOCK_CLOEXEC bits in socket_type must be masked before
/// matching SOCK_STREAM (TCP_NODELAY) and SOCK_DGRAM (UDP peer caching).
#[test]
fn socket_type_flags_masked_for_nodelay_and_udp_peer_cache() {
    let state = new_state();
    let user_data = hook_user_data(&state);
    let stream_fd = match state.open_socket(
        libc::AF_INET,
        libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        0,
    ) {
        Ok(fd) => fd,
        Err(error) => panic!("open stream with flags: {error}"),
    };
    let mut nodelay: libc::c_int = 0;
    let mut opt_len = core::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: stream_fd is live and nodelay/opt_len are valid writable locals.
    let rc = unsafe {
        libc::getsockopt(
            stream_fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&raw mut nodelay).cast(),
            &mut opt_len,
        )
    };
    assert_eq!(rc, 0);
    assert_ne!(
        nodelay, 0,
        "TCP_NODELAY was not applied when flags were set"
    );
    close_ok(&state, stream_fd);

    let peer = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap_or_else(|error| panic!("bind peer: {error}"));
    let peer_addr = peer
        .local_addr()
        .unwrap_or_else(|error| panic!("peer addr: {error}"));
    assert!(peer.set_read_timeout(Some(Duration::from_secs(2))).is_ok());

    let dgram_fd = match state.open_socket(
        libc::AF_INET,
        libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        0,
    ) {
        Ok(fd) => fd,
        Err(error) => panic!("open dgram with flags: {error}"),
    };
    let aconnect = SOCKET_FUNCTIONS
        .aconnect
        .unwrap_or_else(|| panic!("aconnect"));
    let asendto = SOCKET_FUNCTIONS
        .asendto
        .unwrap_or_else(|| panic!("asendto"));
    let addr = to_sockaddr_in(peer_addr);
    let addr_len = core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: addr is live and dgram_fd is owned by state.
    let connected = unsafe {
        aconnect(
            dgram_fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            addr_len,
            0,
            user_data,
        )
    };
    assert_eq!(connected, 0);
    // SAFETY: null destination uses cached peer stored by aconnect for SOCK_DGRAM.
    let sent = unsafe {
        asendto(
            dgram_fd,
            b"masked".as_ptr().cast(),
            6,
            0,
            core::ptr::null(),
            0,
            user_data,
        )
    };
    assert_eq!(sent, 6);
    let mut buf = [0u8; 16];
    let (n, _) = peer
        .recv_from(&mut buf)
        .unwrap_or_else(|error| panic!("peer recv: {error}"));
    assert_eq!(&buf[..n], b"masked");
    close_ok(&state, dgram_fd);
}
