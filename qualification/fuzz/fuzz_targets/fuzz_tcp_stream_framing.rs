#![no_main]

use std::{cell::RefCell, ffi::c_void, ptr, sync::Once};

use cares_sys as sys;
use libc::{c_char, c_int, c_uint, sockaddr};
use libfuzzer_sys::fuzz_target;

static LIB_INIT: Once = Once::new();

struct MockTcpState {
    next_fd: i32,
    active_fd: Option<i32>,
    chunks: Vec<Vec<u8>>,
    chunk_idx: usize,
    chunk_off: usize,
    yield_eagain: bool,
    sent_txid: Option<[u8; 2]>,
}

impl MockTcpState {
    fn from_fuzz(data: &[u8]) -> Self {
        let mut chunks = Vec::new();
        let mut cursor = 0usize;
        while cursor < data.len() && chunks.len() < 32 {
            let step = usize::from(data[cursor] & 0x1f).max(1);
            cursor += 1;
            let end = cursor.saturating_add(step).min(data.len());
            if cursor < end {
                chunks.push(data[cursor..end].to_vec());
            }
            cursor = end;
        }
        Self {
            next_fd: 100,
            active_fd: None,
            chunks,
            chunk_idx: 0,
            chunk_off: 0,
            yield_eagain: false,
            sent_txid: None,
        }
    }
}

unsafe fn set_errno(val: c_int) {
    // SAFETY: `__errno_location` returns a valid thread-local writable pointer on Linux.
    unsafe {
        *libc::__errno_location() = val;
    }
}

unsafe extern "C" fn mock_asocket(
    _domain: c_int,
    _ty: c_int,
    _proto: c_int,
    user_data: *mut c_void,
) -> sys::ares_socket_t {
    // SAFETY: `user_data` points to the live `RefCell<MockTcpState>` on this thread.
    let state = unsafe { &*user_data.cast::<RefCell<MockTcpState>>() };
    let mut s = state.borrow_mut();
    let fd = s.next_fd;
    s.next_fd += 1;
    s.active_fd = Some(fd);
    fd
}

unsafe extern "C" fn mock_aclose(sock: sys::ares_socket_t, user_data: *mut c_void) -> c_int {
    // SAFETY: `user_data` points to the live `RefCell<MockTcpState>` on this thread.
    let state = unsafe { &*user_data.cast::<RefCell<MockTcpState>>() };
    let mut s = state.borrow_mut();
    if s.active_fd == Some(sock) {
        s.active_fd = None;
    }
    0
}

unsafe extern "C" fn mock_asetsockopt(
    _sock: sys::ares_socket_t,
    _opt: sys::ares_socket_opt_t,
    _val: *const c_void,
    _val_size: sys::ares_socklen_t,
    _user_data: *mut c_void,
) -> c_int {
    0
}

unsafe extern "C" fn mock_aconnect(
    _sock: sys::ares_socket_t,
    _addr: *const sockaddr,
    _addrlen: sys::ares_socklen_t,
    _flags: c_uint,
    _user_data: *mut c_void,
) -> c_int {
    0
}

unsafe extern "C" fn mock_asendto(
    _sock: sys::ares_socket_t,
    buffer: *const c_void,
    length: usize,
    _flags: c_int,
    _addr: *const sockaddr,
    _addrlen: sys::ares_socklen_t,
    user_data: *mut c_void,
) -> sys::ares_ssize_t {
    // SAFETY: `user_data` points to the live `RefCell<MockTcpState>` on this thread.
    let state = unsafe { &*user_data.cast::<RefCell<MockTcpState>>() };
    if !buffer.is_null() && length >= 4 {
        // SAFETY: c-ares supplies `length` readable bytes; bytes 2..4 hold the TCP DNS TXID.
        let slice = unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), length) };
        state.borrow_mut().sent_txid = Some([slice[2], slice[3]]);
    }
    length as sys::ares_ssize_t
}

unsafe extern "C" fn mock_arecvfrom(
    _sock: sys::ares_socket_t,
    buffer: *mut c_void,
    length: usize,
    _flags: c_int,
    _addr: *mut sockaddr,
    _addrlen: *mut sys::ares_socklen_t,
    user_data: *mut c_void,
) -> sys::ares_ssize_t {
    if buffer.is_null() || length == 0 {
        return 0;
    }
    // SAFETY: `user_data` points to the live `RefCell<MockTcpState>` on this thread.
    let state = unsafe { &*user_data.cast::<RefCell<MockTcpState>>() };
    let mut s = state.borrow_mut();
    if s.yield_eagain {
        s.yield_eagain = false;
        // SAFETY: sets thread-local errno to EAGAIN to exercise partial-read preservation.
        unsafe { set_errno(libc::EAGAIN) };
        return -1;
    }
    if s.chunk_idx >= s.chunks.len() {
        // EOF after delivering all fuzzed TCP chunks.
        return 0;
    }
    let chunk_len = s.chunks[s.chunk_idx].len();
    let avail = &s.chunks[s.chunk_idx][s.chunk_off..];
    let to_copy = avail.len().min(length);
    // SAFETY: `buffer` is writable for `length >= to_copy` bytes and disjoint from `avail`.
    unsafe {
        ptr::copy_nonoverlapping(avail.as_ptr(), buffer.cast::<u8>(), to_copy);
    }
    // Patch TXID on the very first chunk when it begins a framed DNS message so c-ares parses
    // deeper.
    if s.chunk_idx == 0
        && s.chunk_off == 0
        && to_copy >= 4
        && let Some(txid) = s.sent_txid
    {
        // SAFETY: `buffer` holds at least 4 writable bytes just copied above.
        let out = unsafe { std::slice::from_raw_parts_mut(buffer.cast::<u8>(), to_copy) };
        out[2] = txid[0];
        out[3] = txid[1];
    }
    s.chunk_off += to_copy;
    if s.chunk_off >= chunk_len {
        s.chunk_idx += 1;
        s.chunk_off = 0;
        s.yield_eagain = true;
    }
    to_copy as sys::ares_ssize_t
}

unsafe extern "C" fn mock_agetsockname(
    _sock: sys::ares_socket_t,
    _addr: *mut sockaddr,
    _addrlen: *mut sys::ares_socklen_t,
    _user_data: *mut c_void,
) -> c_int {
    // SAFETY: sets thread-local errno to ENOSYS.
    unsafe { set_errno(libc::ENOSYS) };
    -1
}

unsafe extern "C" fn mock_abind(
    _sock: sys::ares_socket_t,
    _flags: c_uint,
    _addr: *const sockaddr,
    _addrlen: sys::ares_socklen_t,
    _user_data: *mut c_void,
) -> c_int {
    0
}

unsafe extern "C" fn mock_aif_nametoindex(_name: *const c_char, _user_data: *mut c_void) -> c_uint {
    0
}

unsafe extern "C" fn mock_aif_indextoname(
    _index: c_uint,
    _buf: *mut c_char,
    _len: usize,
    _user_data: *mut c_void,
) -> *const c_char {
    ptr::null()
}

unsafe extern "C" fn noop_cb(
    _arg: *mut c_void,
    _status: sys::ares_status_t,
    _timeouts: usize,
    _rec: *const sys::ares_dns_record_t,
) {
}

static MOCK_TCP_FUNCS: sys::ares_socket_functions_ex = sys::ares_socket_functions_ex {
    version: 1,
    flags: sys::ARES_SOCKFUNC_FLAG_NONBLOCKING.0,
    asocket: Some(mock_asocket),
    aclose: Some(mock_aclose),
    asetsockopt: Some(mock_asetsockopt),
    aconnect: Some(mock_aconnect),
    arecvfrom: Some(mock_arecvfrom),
    asendto: Some(mock_asendto),
    agetsockname: Some(mock_agetsockname),
    abind: Some(mock_abind),
    aif_nametoindex: Some(mock_aif_nametoindex),
    aif_indextoname: Some(mock_aif_indextoname),
};

fuzz_target!(|data: &[u8]| {
    LIB_INIT.call_once(|| {
        // SAFETY: one-time process-wide threadless c-ares initialization.
        unsafe {
            let _ = sys::ares_library_init(sys::ARES_LIB_INIT_ALL);
        }
    });
    let state = RefCell::new(MockTcpState::from_fuzz(data));
    // SAFETY: zero-initialized `ares_options` is valid when selecting only `ARES_OPT_FLAGS`.
    let mut opts: sys::ares_options = unsafe { std::mem::zeroed() };
    opts.flags = sys::ARES_FLAG_USEVC | sys::ARES_FLAG_STAYOPEN;
    opts.tries = 1;
    let optmask = sys::ARES_OPT_FLAGS | sys::ARES_OPT_TRIES;
    let mut channel: *mut sys::ares_channel_t = ptr::null_mut();
    // SAFETY: `opts` and `channel` are valid local storage; library is initialized.
    if unsafe { sys::ares_init_options(&mut channel, &opts, optmask) } != 0 || channel.is_null() {
        return;
    }
    // SAFETY: `channel` is live; `state` outlives `ares_destroy(channel)` below.
    unsafe {
        let _ = sys::ares_set_socket_functions_ex(
            channel,
            &MOCK_TCP_FUNCS,
            ptr::from_ref(&state).cast_mut().cast(),
        );
        let _ = sys::ares_set_servers_ports_csv(channel, c"127.0.0.1:5353".as_ptr());
        let _ = sys::ares_query_dnsrec(
            channel,
            c"tcp.fuzz.test".as_ptr(),
            sys::ARES_CLASS_IN,
            sys::ARES_REC_TYPE_A,
            Some(noop_cb),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        for _ in 0..72 {
            let Some(fd) = state.borrow().active_fd else {
                break;
            };
            let ev = sys::ares_fd_events_t {
                fd,
                events: sys::ARES_FD_EVENT_READ.0 | sys::ARES_FD_EVENT_WRITE.0,
            };
            let _ = sys::ares_process_fds(channel, &ev, 1, sys::ARES_PROCESS_FLAG_SKIP_NON_FD.0);
        }
        sys::ares_destroy(channel);
    }
});
