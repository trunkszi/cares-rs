use super::*;

#[test]
fn exhausted_generation_rejects_stale_query() -> Result<()> {
    let state = Rc::new(CallbackState::new());
    let slot = || {
        let callback: QueryFn = Box::new(|_, _| {});
        CallbackSlot::new(Rc::clone(&state), callback)
    };
    let mut table = CallbackTable::default();
    let first = slot();
    let stale = table.insert(SlotKind::Query(Rc::clone(&first)), None, 1)?;
    let entry = table.entries[stale.index as usize]
        .as_mut()
        .ok_or_else(|| AresError::invalid_input("missing query"))?;
    entry.generation = u32::MAX;
    first.mark_completed();
    table.sweep();
    let next = slot();
    table.insert(SlotKind::Query(Rc::clone(&next)), None, 1)?;
    next.mark_completed();
    table.sweep();
    let current = table.insert(SlotKind::Query(slot()), None, 1)?;
    assert!(
        !table.take_slot(stale),
        "stale query must not cancel a new callback"
    );
    assert!(table.get(current).is_some());
    assert_ne!(current.index, stale.index);
    Ok(())
}

/// Regression: dispatch() must avoid pre-FFI leaks, retire synchronously completed slots,
/// and tombstone post-enqueue errors/poison so c-ares `ares_destroy` reclaims `arg` once.
#[test]
fn dispatch_reclaims_arg_and_slot_on_sync_panic_and_failed_submit() -> Result<()> {
    let _guard = crate::LibraryGuard::acquire()?;
    let sockets = Rc::new(SharedChannelState::new());
    let (sock_cb, sock_data) = sockets.sock_state_binding();
    let options = crate::options::ResolverOptions::default().with_sock_state_cb(sock_cb, sock_data);
    let (raw_options, optmask) = options.as_raw();
    let mut channel = ptr::null_mut();
    // SAFETY: options outlive ares_init_options and channel is a writable out-pointer.
    AresError::check(unsafe { sys::ares_init_options(&mut channel, raw_options, optmask) })?;
    // SAFETY: channel is live and sockets stays alive until ares_destroy below.
    unsafe { sockets.install(channel) }?;

    struct DestroyGuard(*mut sys::ares_channel_t);
    impl Drop for DestroyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: guard uniquely owns channel.
                unsafe { sys::ares_destroy(self.0) };
            }
        }
    }
    let _destroy = DestroyGuard(channel);

    let host = Rc::new_cyclic(|weak| ResolverHost {
        channel: Cell::new(channel),
        resolver_id: 99,
        state: Rc::new(CallbackState::new()),
        sockets: Rc::clone(&sockets),
        table: RefCell::new(CallbackTable::default()),
        driving: Cell::new(false),
        stopping: Cell::new(false),
        self_weak: weak.clone(),
    });

    // 1. Validation failure in dispatch() must never leak raw Rc arg or CallbackTable slot.
    let invalid_slot = CallbackSlot::new(
        Rc::clone(&host.state),
        Box::new(|_: Result<NameInfo>, _| {}) as NameInfoFn,
    );
    let invalid_weak = Rc::downgrade(&invalid_slot);
    let invalid_err = dispatch(
        &host,
        SlotKind::NameInfo(invalid_slot),
        None,
        Submission::NameInfo {
            sockaddr: &[0u8; 256],
            flags: 0,
        },
    );
    assert!(matches!(invalid_err, Err(AresError::InvalidInput(_))));
    assert!(
        invalid_weak.upgrade().is_none(),
        "raw Rc arg leaked on validation error"
    );
    assert_eq!(host.table.borrow().occupied_count(), 0);
    assert_eq!(host.state.active_count(), 0);

    // 2. Synchronous error completion (64-byte label -> ARES_EBADNAME delivered via callback):
    // trampoline consumes raw arg and dispatch() immediately retires the completed slot.
    let bad_label = "a".repeat(64);
    let observed = Rc::new(Cell::new(None));
    let observed_capture = Rc::clone(&observed);
    let bad_slot = CallbackSlot::new(
        Rc::clone(&host.state),
        Box::new(move |result: Result<DnsRecordRef<'_>>, _| {
            observed_capture.set(result.err().and_then(|err| err.status()));
        }) as QueryFn,
    );
    let bad_weak = Rc::downgrade(&bad_slot);
    let sync_res = dispatch(
        &host,
        SlotKind::Query(bad_slot),
        None,
        Submission::Query {
            name: CString::new(bad_label)?,
            record_type: DnsRecordType::A,
        },
    );
    assert!(sync_res.is_ok());
    assert_eq!(observed.get(), Some(AresStatus::BadName));
    assert!(
        bad_weak.upgrade().is_none(),
        "raw Rc arg or slot leaked on sync error completion"
    );
    assert_eq!(host.table.borrow().occupied_count(), 0);
    assert_eq!(host.state.active_count(), 0);

    // 3. Synchronous completion whose callback panics (.onion completes synchronously):
    // must retire slot immediately and never leak raw Rc arg.
    let panic_fn: QueryFn = Box::new(|_, _| {
        panic!("sync callback boom");
    });
    let panic_slot = CallbackSlot::new(Rc::clone(&host.state), panic_fn);
    let panic_weak = Rc::downgrade(&panic_slot);
    let err = dispatch(
        &host,
        SlotKind::Query(panic_slot),
        None,
        Submission::Query {
            name: CString::new("boom.onion")?,
            record_type: DnsRecordType::A,
        },
    );
    assert_eq!(err, Err(AresError::CallbackPanicked));
    assert!(
        panic_weak.upgrade().is_none(),
        "raw Rc arg leaked on sync panic"
    );
    assert_eq!(host.table.borrow().occupied_count(), 0);
    assert_eq!(host.state.active_count(), 0);

    // 4. Post-enqueue failure/poison with `!completed`: c-ares keeps `query` in `all_queries`,
    // so dispatch() must tombstone the user closure without double-reclaiming `arg`, and
    // `ares_destroy` + `sweep()` must reclaim it cleanly with zero callback execution.
    struct PanickingSink;
    impl crate::socket_bridge::ReadinessSink for PanickingSink {
        fn update_interest(&self, _: sys::ares_socket_t, _: crate::socket_bridge::SocketInterest) {
            panic!("sink panic after enqueue");
        }
        fn remove_interest(&self, _: sys::ares_socket_t) {}
    }
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0")
        .map_err(|e| AresError::invalid_input(e.to_string()))?;
    let server_csv = CString::new(format!(
        "127.0.0.1:{}",
        blackhole
            .local_addr()
            .map_err(|e| AresError::invalid_input(e.to_string()))?
            .port()
    ))?;
    let sockets2 = Rc::new(SharedChannelState::new());
    let (sock_cb2, sock_data2) = sockets2.sock_state_binding();
    let opts2 = crate::options::ResolverOptions::default().with_sock_state_cb(sock_cb2, sock_data2);
    let (raw_opts2, mask2) = opts2.as_raw();
    let mut ch2 = ptr::null_mut();
    // SAFETY: opts2 outlives ares_init_options and ch2 is a writable out-pointer.
    AresError::check(unsafe { sys::ares_init_options(&mut ch2, raw_opts2, mask2) })?;
    // SAFETY: ch2 is live and sockets2 outlives ares_destroy below.
    unsafe { sockets2.install(ch2) }?;
    // SAFETY: ch2 is live and server_csv is NUL-terminated.
    AresError::check(unsafe { sys::ares_set_servers_ports_csv(ch2, server_csv.as_ptr()) })?;
    sockets2.set_readiness_sink(Rc::new(PanickingSink));

    let host2 = Rc::new_cyclic(|weak| ResolverHost {
        channel: Cell::new(ch2),
        resolver_id: 100,
        state: Rc::new(CallbackState::new()),
        sockets: Rc::clone(&sockets2),
        table: RefCell::new(CallbackTable::default()),
        driving: Cell::new(false),
        stopping: Cell::new(false),
        self_weak: weak.clone(),
    });
    let invoked = Rc::new(Cell::new(false));
    let invoked_capture = Rc::clone(&invoked);
    let enqueued_slot = CallbackSlot::new(
        Rc::clone(&host2.state),
        Box::new(move |_: Result<DnsRecordRef<'_>>, _| invoked_capture.set(true)) as QueryFn,
    );
    let enqueued_weak = Rc::downgrade(&enqueued_slot);
    let res = dispatch(
        &host2,
        SlotKind::Query(enqueued_slot),
        None,
        Submission::Query {
            name: CString::new("post-enqueue.test.")?,
            record_type: DnsRecordType::A,
        },
    );
    assert_eq!(res, Err(AresError::CallbackPanicked));
    assert!(
        enqueued_weak.upgrade().is_some(),
        "slot must remain live while c-ares still holds arg in all_queries"
    );
    assert_eq!(host2.state.active_count(), 1);
    host2.channel.set(ptr::null_mut());
    // SAFETY: ch2 is live; ares_destroy delivers ARES_EDESTRUCTION and consumes arg once.
    unsafe { sys::ares_destroy(ch2) };
    host2.table.borrow_mut().sweep();
    assert!(!invoked.get(), "tombstoned closure must never execute");
    assert!(
        enqueued_weak.upgrade().is_none(),
        "ares_destroy + sweep must reclaim arg and slot cleanly"
    );
    assert_eq!(host2.table.borrow().occupied_count(), 0);
    assert_eq!(host2.state.active_count(), 0);
    Ok(())
}
