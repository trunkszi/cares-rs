//! Channel lifecycle, completion dispatch, and per-query callback bookkeeping.
//!
//! A [`crate::Resolver`] is `!Send + !Sync` and owns one channel built with
//! `CARES_THREADS=OFF`. Every FFI call that can deliver a completion runs under
//! DrivingGuard. Trampolines reach resolver state only through
//! `Weak<ResolverHost>` or the server-state `data` pointer, and no `RefCell` borrow is
//! held across an FFI call or user code.

pub(crate) mod completion;
mod context;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    ffi::CString,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
};

use cares_sys as sys;
pub use context::ChannelCtx;
use libc::c_int;

pub use crate::{LibraryGuard, QueryHandle, callbacks::ServerStateEvent};
use crate::{
    callbacks::{CallbackState, NotificationSlot, server_state_trampoline},
    error::{AresError, AresStatus, Result},
    options::ResolverOptions,
    record::{DnsRecord, DnsRecordRef},
    socket_bridge::{ReadinessSink, SharedChannelState, SocketInterest},
    support::{
        CallbackTable, DrivingGuard, ResolverHost, Submission, dispatch, host_slot, nameinfo_slot,
        query_slot, submit_query_on,
    },
    timer::{TimerDeadline, TimerState},
    types::{DnsRecordType, HostEntry, NameInfo},
};

type ServerStateHandler = Box<dyn FnMut(ServerStateEvent)>;

static NEXT_RESOLVER_ID: AtomicU64 = AtomicU64::new(1);

/// Result delivered to a DNS query callback.
pub struct QueryOutcome<'cb> {
    pub status: AresStatus,
    pub timeouts: usize,
    pub record: Option<DnsRecordRef<'cb>>,
}

/// Result delivered to a host lookup callback.
pub struct HostOutcome {
    pub status: AresStatus,
    pub timeouts: usize,
    pub host: Option<HostEntry>,
}

/// Result delivered to a name-info callback.
pub struct NameInfoOutcome {
    pub status: AresStatus,
    pub timeouts: usize,
    pub nameinfo: Option<NameInfo>,
}

/// One completion delivered by an external proactor.
#[derive(Clone, Copy, Debug)]
pub enum ResolverCqe {
    /// A channel socket became readable, writable, or reported an error.
    Socket {
        fd: sys::ares_socket_t,
        readable: bool,
        writable: bool,
    },
    /// The proactor timer armed from the most recent deadline fired.
    Timer { generation: u64 },
}

/// Summary of one completion-driving pass.
#[derive(Clone, Copy, Debug, Default)]
pub struct PollOutcome {
    pub advanced: bool,
    pub pending: usize,
}

/// Tracks the descriptors c-ares currently wants polled by the proactor driver
/// while forwarding updates to an optional caller-installed observer sink.
#[derive(Default)]
struct SocketInterestTable {
    interests: RefCell<HashMap<sys::ares_socket_t, SocketInterest>>,
    observer: RefCell<Option<Rc<dyn ReadinessSink>>>,
}

impl SocketInterestTable {
    fn set_observer(&self, observer: Rc<dyn ReadinessSink>) {
        let previous = self.observer.borrow_mut().replace(observer);
        drop(previous);
    }

    fn clear_observer(&self) {
        let previous = self.observer.borrow_mut().take();
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| drop(previous))) {
            std::mem::forget(payload);
        }
    }
}

impl ReadinessSink for SocketInterestTable {
    fn update_interest(&self, fd: sys::ares_socket_t, interest: SocketInterest) {
        self.interests.borrow_mut().insert(fd, interest);
        let observer = self.observer.borrow().clone();
        if let Some(observer) = observer {
            observer.update_interest(fd, interest);
        }
    }
    fn remove_interest(&self, fd: sys::ares_socket_t) {
        self.interests.borrow_mut().remove(&fd);
        let observer = self.observer.borrow().clone();
        if let Some(observer) = observer {
            observer.remove_interest(fd);
        }
    }
}

/// A threadless `c-ares` resolver channel owned by [`crate::Resolver`].
///
/// The value owns the channel, the socket bridge, the timer state, and the callback
/// table. Drop destroys c-ares state before releasing the library reference.
pub(crate) struct Channel {
    host: Rc<ResolverHost>,
    sockets: Rc<SharedChannelState>,
    interest: Rc<SocketInterestTable>,
    server_state_slot: Option<Rc<NotificationSlot<ServerStateHandler, ServerStateEvent>>>,
    timer: TimerState,
    /// Kept alive because c-ares may retain pointers into these options.
    _options: ResolverOptions,
    /// Declared last so `ares_library_cleanup` is the final c-ares call.
    _guard: LibraryGuard,
}

impl Channel {
    /// Creates a channel from validated options.
    ///
    /// # Errors
    /// Returns a library-initialization status, the `ares_init_options` status, or the
    /// socket-bridge installation error. A partial channel is destroyed first.
    pub(crate) fn new(options: ResolverOptions) -> Result<Self> {
        let guard = LibraryGuard::acquire()?;
        let sockets = Rc::new(SharedChannelState::new());
        let interest = Rc::new(SocketInterestTable::default());
        let (sock_state_cb, sock_state_data) = sockets.sock_state_binding();
        let options = options.with_sock_state_cb(sock_state_cb, sock_state_data);
        let resolver_id = NEXT_RESOLVER_ID.fetch_add(1, Ordering::Relaxed);
        let host = Rc::new_cyclic(|weak| ResolverHost {
            channel: std::cell::Cell::new(ptr::null_mut()),
            resolver_id,
            state: Rc::new(CallbackState::new()),
            sockets: Rc::clone(&sockets),
            table: RefCell::new(CallbackTable::default()),
            driving: std::cell::Cell::new(false),
            stopping: Cell::new(false),
            self_weak: weak.clone(),
        });
        let timer = TimerState::new();
        let (raw_options, optmask) = options.as_raw();
        let mut channel: *mut sys::ares_channel_t = ptr::null_mut();
        // SAFETY: `raw_options` points into `options`, which outlives the call, and
        // c-ares copies every referenced allocation during initialization. The
        // socket-state data pointer names `sockets`, which stays alive in its `Rc`
        // allocation until after `ares_destroy`. On failure c-ares destroys its own
        // partial channel and leaves the output untouched.
        let status = unsafe { sys::ares_init_options(&mut channel, raw_options, optmask) };
        if !AresStatus::from(status).is_success() {
            return Err(AresError::from_status(status));
        }
        host.channel.set(channel);
        // SAFETY: Initialization configured this stable socket state on the owned live channel.
        if let Err(error) = unsafe { sockets.install(channel) } {
            // SAFETY: `channel` is a live initialized channel with no queries.
            unsafe { sys::ares_destroy(channel) };
            host.channel.set(ptr::null_mut());
            return Err(error);
        }
        sockets.set_readiness_sink(Rc::clone(&interest) as Rc<dyn ReadinessSink>);
        // SAFETY: The freshly initialized channel remains owned by this resolver.
        let _deadline = unsafe { timer.refresh(channel) };
        Ok(Self {
            host,
            sockets,
            interest,
            server_state_slot: None,
            timer,
            _options: options,
            _guard: guard,
        })
    }

    /// Submits a DNS query with a completion callback.
    ///
    /// # Errors
    /// Returns a poisoned-resolver, name-input, or c-ares submission error.
    pub(crate) fn submit_query<F>(
        &mut self,
        name: &str,
        record_type: DnsRecordType,
        callback: F,
    ) -> Result<QueryHandle>
    where
        F: for<'cb> FnOnce(&ChannelCtx<'cb>, QueryOutcome<'cb>) + 'static,
    {
        submit_query_on(&self.host, name, record_type, callback)
    }

    /// Sends a pre-built DNS message with a completion callback.
    ///
    /// # Errors
    /// Returns a poisoned-resolver, message-cloning, or c-ares submission error.
    pub(crate) fn submit_record<F>(
        &mut self,
        record: &DnsRecord,
        callback: F,
    ) -> Result<QueryHandle>
    where
        F: for<'cb> FnOnce(&ChannelCtx<'cb>, QueryOutcome<'cb>) + 'static,
    {
        let owned = record.try_clone()?;
        let raw = owned.as_ref().as_ptr();
        dispatch(
            &self.host,
            query_slot(&self.host, callback),
            Some(owned),
            Submission::Record { raw },
        )
    }

    /// Looks up a host name through the c-ares host API.
    ///
    /// # Errors
    /// Returns a poisoned-resolver, name-input, or channel-liveness error.
    pub(crate) fn gethostbyname<F>(
        &mut self,
        name: &str,
        family: c_int,
        callback: F,
    ) -> Result<QueryHandle>
    where
        F: FnOnce(&ChannelCtx<'_>, HostOutcome) + 'static,
    {
        if name.is_empty() {
            return Err(AresError::invalid_input("host name must not be empty"));
        }
        dispatch(
            &self.host,
            host_slot(&self.host, callback),
            None,
            Submission::HostName {
                name: CString::new(name)?,
                family,
            },
        )
    }

    /// Looks up a host name from raw address bytes and an address family.
    ///
    /// # Errors
    /// Returns a poisoned-resolver, address-input, or channel-liveness error.
    pub(crate) fn gethostbyaddr<F>(
        &mut self,
        address: &[u8],
        family: c_int,
        callback: F,
    ) -> Result<QueryHandle>
    where
        F: FnOnce(&ChannelCtx<'_>, HostOutcome) + 'static,
    {
        if family != libc::AF_INET && family != libc::AF_INET6 {
            return Err(AresError::invalid_input("unsupported address family"));
        }
        if address.is_empty() || c_int::try_from(address.len()).is_err() {
            return Err(AresError::invalid_input("address length is invalid"));
        }
        dispatch(
            &self.host,
            host_slot(&self.host, callback),
            None,
            Submission::HostAddress { address, family },
        )
    }

    /// Resolves a socket address to a node name and service.
    ///
    /// # Errors
    /// Returns a poisoned-resolver, sockaddr-input, or channel-liveness error.
    pub(crate) fn getnameinfo<F>(
        &mut self,
        sockaddr: &[u8],
        flags: c_int,
        callback: F,
    ) -> Result<QueryHandle>
    where
        F: FnOnce(&ChannelCtx<'_>, NameInfoOutcome) + 'static,
    {
        if !(2..=core::mem::size_of::<libc::sockaddr_storage>()).contains(&sockaddr.len()) {
            return Err(AresError::invalid_input(
                "socket address length is outside the sockaddr bounds",
            ));
        }
        dispatch(
            &self.host,
            nameinfo_slot(&self.host, callback),
            None,
            Submission::NameInfo { sockaddr, flags },
        )
    }

    /// Cancels every query pending at entry.
    ///
    /// c-ares delivers [`AresStatus::Cancelled`] to each affected callback
    /// synchronously; the channel stays usable.
    ///
    /// # Errors
    /// Returns [`AresError::CallbackPanicked`] when a callback panicked, or the
    /// channel-liveness error.
    pub(crate) fn cancel(&mut self) -> Result<()> {
        let channel = self.host.ready()?;
        {
            let _driving = DrivingGuard::enter(&self.host);
            self.sockets.with_process_scope(|| {
                // SAFETY: `channel` is live and remains usable after cancellation.
                unsafe { sys::ares_cancel(channel) };
            });
        }
        self.host.table.borrow_mut().sweep();
        if self.is_poisoned() {
            return Err(AresError::CallbackPanicked);
        }
        self.advance()?;
        // SAFETY: ready() validated this resolver-owned channel, retained across the native call.
        let _deadline = unsafe { self.timer.refresh(channel) };
        Ok(())
    }

    /// Cancels one query without disturbing the rest of the channel.
    ///
    /// # Errors
    /// Returns [`AresError::CallbackPanicked`] for a poisoned resolver or
    /// [`AresError::InvalidInput`] for a stale handle.
    pub(crate) fn cancel_query(&mut self, handle: QueryHandle) -> Result<()> {
        cancel_query_on(&self.host, handle)
    }

    /// Re-reads system resolver configuration into the live channel.
    ///
    /// # Errors
    /// Returns [`AresError::CallbackPanicked`] when poisoned, the `ares_reinit`
    /// status, or the channel-liveness error.
    pub(crate) fn reinit(&mut self) -> Result<()> {
        let channel = self.host.ready()?;
        let status = {
            let _driving = DrivingGuard::enter(&self.host);
            self.sockets.with_process_scope(|| {
                // SAFETY: `channel` is live; reinit replaces configuration in place.
                unsafe { sys::ares_reinit(channel) }
            })
        };
        self.host.table.borrow_mut().sweep();
        if self.is_poisoned() {
            return Err(AresError::CallbackPanicked);
        }
        AresError::check(status)?;
        // SAFETY: ready() validated this resolver-owned channel, retained across the native call.
        let _deadline = unsafe { self.timer.refresh(channel) };
        Ok(())
    }

    /// Replaces the server list with a `host[:port][,host[:port]...]` string.
    ///
    /// # Errors
    /// Returns an input error for an interior NUL, the `ares_set_servers_ports_csv`
    /// status, or the channel-liveness error.
    pub(crate) fn set_servers_csv(&mut self, csv: &str) -> Result<()> {
        let channel = self.host.ready()?;
        let csv = CString::new(csv)?;
        let status = {
            let _driving = DrivingGuard::enter(&self.host);
            self.sockets.with_process_scope(|| {
                // SAFETY: `channel` is live and `csv` is NUL-terminated; c-ares copies the
                // string before returning.
                unsafe { sys::ares_set_servers_ports_csv(channel, csv.as_ptr()) }
            })
        };
        self.host.table.borrow_mut().sweep();
        if self.is_poisoned() {
            return Err(AresError::CallbackPanicked);
        }
        AresError::check(status)?;
        // SAFETY: ready() validated this resolver-owned channel, retained across the native call.
        let _deadline = unsafe { self.timer.refresh(channel) };
        Ok(())
    }

    /// Returns the configured servers in c-ares' CSV form.
    ///
    /// # Errors
    /// Returns [`AresError::AllocationFailed`] when c-ares cannot allocate the result,
    /// or the channel-liveness error.
    pub(crate) fn servers_csv(&self) -> Result<String> {
        let channel = self.host.ready()?;
        // SAFETY: `channel` is live; the result is a newly allocated NUL-terminated
        // string owned by the caller, or null on allocation failure.
        let raw = unsafe { sys::ares_get_servers_csv(channel) };
        if raw.is_null() {
            return Err(AresError::AllocationFailed);
        }
        // SAFETY: the pointer is non-null and NUL-terminated until it is freed below.
        let text = unsafe { std::ffi::CStr::from_ptr(raw) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: a successful ares_get_servers_csv transfers this allocation to us.
        unsafe { sys::ares_free_string(raw.cast()) };
        Ok(text)
    }

    /// Installs a callback for server health transitions, replacing any previous one.
    pub(crate) fn set_server_state_callback<F>(&mut self, callback: F)
    where
        F: Fn(ServerStateEvent) + 'static,
    {
        let channel = self.host.channel.get();
        if channel.is_null() {
            return;
        }
        let slot = NotificationSlot::new(
            Rc::clone(&self.host.state),
            Box::new(callback) as ServerStateHandler,
        );
        // SAFETY: `channel` is live on this owner thread, `slot` matches the exact
        // `NotificationSlot<ServerStateHandler, ServerStateEvent>` type expected by
        // `server_state_trampoline`, and `self.server_state_slot` retains it until
        // replaced outside C or after `ares_destroy` in `Drop`.
        unsafe {
            sys::ares_set_server_state_callback(
                channel,
                Some(server_state_trampoline::<ServerStateHandler>),
                Rc::as_ptr(&slot).cast_mut().cast(),
            );
        }
        self.server_state_slot = Some(slot);
    }

    /// Reports whether a completion callback or readiness sink panicked.
    pub(crate) fn is_poisoned(&self) -> bool {
        self.host.state.is_poisoned() || self.sockets.readiness_sink_failed()
    }

    /// Reports whether the channel is currently inside a callback or FFI drive scope.
    pub(crate) fn is_driving(&self) -> bool {
        self.host.driving.get()
    }

    /// Returns the next c-ares deadline for the caller's proactor timer.
    ///
    /// Shared-ring callers arm their timeout operation from this deadline and
    /// pass the returned generation back in [`ResolverCqe::Timer`]. Re-read it
    /// after every submission and completion so the armed deadline follows
    /// c-ares' retry schedule.
    ///
    /// # Errors
    /// Returns [`AresError::CallbackPanicked`] for a poisoned resolver, or the
    /// channel-liveness error after destruction, or an input error on generation exhaustion.
    pub(crate) fn timer_deadline(&mut self) -> Result<Option<TimerDeadline>> {
        self.ensure_healthy()?;
        let channel = self.host.ready()?;
        // SAFETY: ready() validated the live channel retained by this resolver.
        let deadline = unsafe { self.timer.refresh(channel) };
        if self.timer.exhausted() {
            return Err(AresError::invalid_input("DNS timer generation exhausted"));
        }
        Ok(deadline)
    }

    fn ensure_healthy(&self) -> Result<()> {
        if self.is_poisoned() {
            Err(AresError::CallbackPanicked)
        } else {
            Ok(())
        }
    }

    pub(crate) fn stop_submissions(&mut self) -> Result<()> {
        if self.host.stopping.replace(true) {
            return Ok(());
        }
        self.cancel()
    }

    pub(crate) fn poll_interests(&self, output: &mut Vec<(i32, u64, SocketInterest)>) {
        output.clear();
        let interests = self.interest.interests.borrow();
        output.extend(interests.iter().filter_map(|(&fd, &interest)| {
            self.sockets
                .socket_generation(fd)
                .map(|generation| (fd, generation, interest))
        }));
    }

    pub(crate) fn owns_socket(&self, fd: i32, generation: u64) -> bool {
        self.sockets.socket_generation(fd) == Some(generation)
    }

    /// Installs a secondary readiness observer while preserving internal proactor tracking.
    ///
    /// # Errors
    /// Returns [`AresError::CallbackPanicked`] when poisoned or the channel-liveness
    /// error after the resolver is destroyed.
    pub(crate) fn install_readiness_sink(&mut self, sink: Rc<dyn ReadinessSink>) -> Result<()> {
        self.host.ready()?;
        self.interest.set_observer(sink);
        Ok(())
    }

    /// Delivers one proactor completion to the channel.
    ///
    /// # Errors
    /// Returns [`AresError::ReentrantDriveForbidden`] when called from a callback,
    /// [`AresError::CallbackPanicked`] for a poisoned resolver, or the channel-liveness
    /// error.
    #[inline]
    pub(crate) fn on_cqe(&mut self, cqe: ResolverCqe) -> Result<()> {
        self.on_cqe_words(cqe.into())
    }

    #[inline]
    pub(crate) fn on_cqe_words(&mut self, cqe: completion::ResolverCqeWords) -> Result<()> {
        if self.host.driving.get() {
            return Err(AresError::ReentrantDriveForbidden);
        }
        self.host.ready()?;
        if let Some(generation) = cqe.generation() {
            let _expired = self.timer.on_timer(generation);
        } else {
            let (fd, readable, writable) = cqe.readiness();
            self.sockets.on_ready(fd, readable, writable);
        }
        self.advance()?;
        Ok(())
    }

    /// Processes buffered events without blocking.
    ///
    /// # Errors
    /// Returns [`AresError::ReentrantDriveForbidden`] when called from a callback,
    /// [`AresError::CallbackPanicked`] for a poisoned resolver, or the channel-liveness
    /// error.
    pub(crate) fn poll_completions(&mut self) -> Result<PollOutcome> {
        if self.host.driving.get() {
            return Err(AresError::ReentrantDriveForbidden);
        }
        let advanced = self.advance()?;
        Ok(PollOutcome {
            advanced,
            pending: self.active_queries(),
        })
    }

    /// Returns the number of queries that have not yet been retired in `O(1)`.
    pub(crate) fn active_queries(&self) -> usize {
        self.host.state.active_count()
    }

    #[cfg(test)]
    pub(crate) fn callback_table_len(&self) -> usize {
        self.host.table.borrow().slot_capacity()
    }

    #[cfg(test)]
    pub(crate) fn callback_table_occupied(&self) -> usize {
        self.host.table.borrow().occupied_count()
    }

    /// Hands buffered socket events and one expired timer deadline to c-ares.
    ///
    /// Callbacks reach the resolver only through `Weak<ResolverHost>` or
    /// `ChannelCtx`; no `RefCell` borrow is held across the FFI calls, so a callback
    /// may submit follow-up queries while an outer slice of the table is processed.
    fn advance(&mut self) -> Result<bool> {
        let channel = self.host.ready()?;
        let mut events: Vec<sys::ares_fd_events_t> = Vec::new();
        self.sockets.drain_ready(&mut events);
        let mut advanced = false;
        let mut failed_status: Option<sys::ares_status_t> = None;
        {
            let _driving = DrivingGuard::enter(&self.host);
            if !events.is_empty() {
                // SAFETY: The owned channel and initialized event slice outlive native processing.
                let status = unsafe {
                    self.sockets.process_fds(
                        channel,
                        events.as_ptr(),
                        events.len(),
                        sys::ARES_PROCESS_FLAG_SKIP_NON_FD.0,
                    )
                };
                if !AresStatus::from(status).is_success() {
                    failed_status = Some(status);
                } else {
                    advanced = true;
                }
            }
            if failed_status.is_none() && !self.is_poisoned() && self.timer.take_expired() {
                // SAFETY: The channel is live; null and zero mean timeout-only processing.
                let status = unsafe {
                    self.sockets
                        .process_fds(channel, ptr::null(), 0, sys::ARES_PROCESS_FLAG_NONE.0)
                };
                if !AresStatus::from(status).is_success() {
                    failed_status = Some(status);
                } else {
                    advanced = true;
                }
            }
        }
        self.host.table.borrow_mut().sweep();
        if self.is_poisoned() {
            return Err(AresError::CallbackPanicked);
        }
        if let Some(status) = failed_status {
            return Err(AresError::from_status(status));
        }
        // SAFETY: ready() validated this resolver-owned channel, retained across the native call.
        let _deadline = unsafe { self.timer.refresh(channel) };
        Ok(advanced)
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        let channel = self.host.channel.replace(ptr::null_mut());
        if !channel.is_null() {
            let _driving = DrivingGuard::enter(&self.host);
            self.sockets.with_process_scope(|| {
                // SAFETY: the channel is live, and the host, callback slots, server-state
                // slot, and socket state stay valid while ares_destroy delivers
                // ARES_EDESTRUCTION to every pending query. New submissions are refused
                // because the stored channel pointer is already null.
                unsafe { sys::ares_destroy(channel) };
            });
        }
        self.sockets.shutdown();
        self.interest.clear_observer();
        self.timer.disarm();
    }
}

fn cancel_query_on(host: &ResolverHost, handle: QueryHandle) -> Result<()> {
    if host.is_poisoned() {
        return Err(AresError::CallbackPanicked);
    }
    if handle.resolver_id != host.resolver_id {
        return Err(context::query_handle_error(
            "query handle belongs to another resolver",
        ));
    }
    if host.table.borrow_mut().take_slot(handle) {
        Ok(())
    } else {
        Err(context::query_handle_error("query handle is stale"))
    }
}

/// Copies a validated socket-address slice into an aligned C structure.
pub(crate) fn aligned_sockaddr(bytes: &[u8]) -> libc::sockaddr_storage {
    let mut storage = core::mem::MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let destination = storage.as_mut_ptr().cast::<u8>();
    // SAFETY: `getnameinfo` rejects slices longer than the storage, so the copy stays
    // inside the allocation.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), destination, bytes.len()) };
    // SAFETY: `storage` was zeroed and the copy only initialized bytes inside it.
    unsafe { storage.assume_init() }
}
