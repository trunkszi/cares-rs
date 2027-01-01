use std::os::fd::AsRawFd;

use liburing::ops::Timeout;

use super::*;
use crate::options::ResolverOptions;

struct CancelGate {
    polls: u8,
    full: bool,
}

impl Submit for CancelGate {
    fn poll(&mut self, _: OperationId, _: Rc<OwnedFd>, _: u32) -> liburing::Result<()> {
        self.polls += 1;
        Ok(())
    }

    fn timeout(&mut self, _: OperationId, _: &Timeout) -> liburing::Result<()> {
        Ok(())
    }

    fn cancel(&mut self, _: OperationId, _: OperationId) -> liburing::Result<()> {
        if self.full {
            Err(UringError::SqRingFull)
        } else {
            Ok(())
        }
    }
}

fn must(result: liburing::Result<()>) {
    if let Err(error) = result {
        panic!("dns poll regression: {error}");
    }
}

#[test]
fn rearm_after_sq_full_drops_slot() {
    // SAFETY: socket(2) returns a new descriptor or -1 and reads only its arguments.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(raw >= 0, "regression socket");
    // SAFETY: `raw` is a newly created descriptor owned exclusively by this test.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let fd = socket.as_raw_fd();
    let Some(subsystem) = SubsystemId::new(3) else {
        panic!("regression subsystem was rejected");
    };
    let mut polls = Polls::new(1);
    let mut ids = Identities::new(subsystem);
    let mut gate = CancelGate {
        polls: 0,
        full: false,
    };
    let readable = SocketInterest {
        readable: true,
        writable: false,
    };
    polls.interests.push((fd, 1, readable));
    must(polls.reconcile_ready(&mut gate, &mut ids));
    must(polls.arm(&mut gate, &mut ids));
    assert_eq!(gate.polls, 1);
    let Some(operation_id) = polls.states[0].active else {
        panic!("regression poll was not armed");
    };
    polls.interests.clear();
    gate.full = true;
    must(polls.reconcile_ready(&mut gate, &mut ids));
    assert!(polls.snapshot.iter().any(|item| item.0 == fd));
    let Ok(channel) = Channel::new(ResolverOptions::default()) else {
        panic!("regression resolver failed");
    };
    let completion = Completion {
        operation_id,
        result: 0,
        flags: 0,
    };
    assert!(polls.complete(completion, &channel).is_none());
    assert!(polls.states.is_empty() && polls.snapshot.is_empty());
    polls.interests.push((fd, 1, readable));
    gate.full = false;
    must(polls.reconcile_ready(&mut gate, &mut ids));
    must(polls.arm(&mut gate, &mut ids));
    assert_eq!(gate.polls, 2);
}

#[test]
fn emfile_dup_failure_preserves_live_slots_and_rolls_back() {
    use std::os::unix::net::UnixStream;
    let mut pairs = Vec::new();
    for _ in 0..4 {
        let Ok(pair) = UnixStream::pair() else {
            panic!("test socket pair");
        };
        pairs.push(pair);
    }
    let readable = SocketInterest {
        readable: true,
        writable: false,
    };
    let mut polls = Polls::new(4);
    let mut ids = Identities::new(SubsystemId(3));
    let mut gate = CancelGate {
        polls: 0,
        full: false,
    };
    polls.interests.push((pairs[0].0.as_raw_fd(), 1, readable));
    polls.interests.push((pairs[1].0.as_raw_fd(), 2, readable));
    must(polls.reconcile_ready(&mut gate, &mut ids));
    must(polls.arm(&mut gate, &mut ids));
    assert_eq!(polls.states.len(), 2);
    assert_eq!(polls.pending, 2);
    assert_eq!(polls.inflight_count(), 2);
    assert!(
        polls
            .states
            .iter()
            .all(|s| s.phase() == PollSlotPhase::Synced)
    );

    // Add two new descriptors; return an owned UnixStream end on call 1 (keeping its peer
    // to prove rollback closure via deterministic EOF without racing parallel raw FDs) and
    // fail on call 2 with EMFILE.
    use std::io::Read;
    polls.interests.push((pairs[2].0.as_raw_fd(), 3, readable));
    polls.interests.push((pairs[3].0.as_raw_fd(), 4, readable));
    let mut dup_calls = 0usize;
    let mut rollback_peer: Option<UnixStream> = None;
    let result = polls.reconcile_ready_with(&mut gate, &mut ids, |_fd| {
        dup_calls += 1;
        if dup_calls == 1 {
            let (owned_end, peer) = UnixStream::pair()?;
            peer.set_nonblocking(true)?;
            rollback_peer = Some(peer);
            Ok(owned_end.into())
        } else {
            Err(std::io::Error::from_raw_os_error(libc::EMFILE))
        }
    });
    assert!(result.is_err(), "expected EMFILE dup failure");
    assert_eq!(dup_calls, 2);
    let Some(mut peer) = rollback_peer else {
        panic!("expected first dup call to supply peer");
    };
    let mut probe = [0u8; 1];
    match peer.read(&mut probe) {
        Ok(0) => {}
        other => panic!("partial duplicate OwnedFd leaked on EMFILE: {other:?}"),
    }
    // Existing live slots must remain completely untouched (Synced & wanted, NOT PendingRemove).
    assert_eq!(polls.states.len(), 2);
    assert_eq!(polls.pending, 2);
    assert_eq!(polls.inflight_count(), 2);
    for state in &polls.states {
        assert_eq!(state.phase(), PollSlotPhase::Synced);
        assert!(state.wanted());
        assert!(!state.canceling());
        assert!(state.active.is_some());
    }
}

#[test]
fn packed_poll_state_preserves_interest_cancel_and_phase_fields() {
    use std::os::unix::net::UnixStream;
    let Ok((socket, _peer)) = UnixStream::pair() else {
        panic!("test socket pair");
    };
    let socket: OwnedFd = socket.into();
    let mut state = PollState {
        fd: socket.as_raw_fd(),
        generation: 1,
        socket: Rc::new(socket),
        word: PollSlotWord::new(0),
        active: None,
    };
    for (readable, writable) in [(false, false), (true, false), (false, true), (true, true)] {
        let interest = SocketInterest { readable, writable };
        state.apply_interest(interest);
        assert_eq!(state.desired(), interest);
        assert_eq!(
            state.mask(),
            if readable { libc::POLLIN as u32 } else { 0 }
                | if writable { libc::POLLOUT as u32 } else { 0 }
        );
        for phase in [
            PollSlotPhase::Synced,
            PollSlotPhase::PendingAdd,
            PollSlotPhase::PendingModify,
            PollSlotPhase::PendingRemove,
        ] {
            for canceling in [false, true] {
                state.set(phase, canceling);
                assert_eq!(state.phase(), phase);
                assert_eq!(state.canceling(), canceling);
                assert_eq!(state.desired(), interest);
                assert_eq!(
                    state.stable(),
                    !canceling
                        && matches!(phase, PollSlotPhase::Synced | PollSlotPhase::PendingAdd)
                );
                assert_eq!(
                    state.word.raw() & 0x13,
                    u64::from(readable) | (u64::from(writable) << 1) | (u64::from(canceling) << 4)
                );
            }
        }
        state.submitted();
        assert_eq!(state.desired(), state.submitted_interest());
        assert!(state.interest_matches());
    }
}

#[test]
fn packed_poll_modify_keeps_cancel_until_terminal_completion() {
    use std::os::unix::net::UnixStream;
    let Ok((socket, _peer)) = UnixStream::pair() else {
        panic!("test socket pair");
    };
    let socket: OwnedFd = socket.into();
    let mut state = PollState {
        fd: socket.as_raw_fd(),
        generation: 1,
        socket: Rc::new(socket),
        word: PollSlotWord::new(0),
        active: None,
    };
    state.apply_interest(SocketInterest {
        readable: true,
        writable: false,
    });
    state.submitted();
    state.active = Some(OperationId::pack(SubsystemId(3), OperationPayload(1)));
    state.apply_interest(SocketInterest {
        readable: false,
        writable: true,
    });
    assert_eq!(state.phase(), PollSlotPhase::PendingModify);
    state.set(state.phase(), true);
    state.apply_interest(SocketInterest {
        readable: true,
        writable: false,
    });
    assert!(state.canceling());
    assert_eq!(state.phase(), PollSlotPhase::PendingModify);
    state.disarm();
    assert!(state.canceling());
    assert_eq!(state.phase(), PollSlotPhase::PendingRemove);
}

#[test]
fn readiness_values_have_proven_compact_register_layouts() {
    fn no_padding<T: uarch::layout::NoPadding>() {}
    no_padding::<SocketInterest>();
    assert_eq!(std::mem::size_of::<SocketInterest>(), 2);
    assert_eq!(std::mem::align_of::<SocketInterest>(), 1);
    assert_eq!(
        std::mem::size_of::<crate::resolver::completion::ResolverCqeWords>(),
        16
    );
    no_padding::<crate::resolver::completion::ResolverCqeWords>();
}

#[test]
fn active_bitmap_tracks_dense_slot_movement_after_terminal_removal() {
    use std::os::unix::net::UnixStream;
    let mut sockets = Vec::new();
    let mut polls = Polls::new(1);
    for index in 0..70 {
        let Ok((socket, peer)) = UnixStream::pair() else {
            panic!("test socket pair");
        };
        polls.interests.push((
            socket.as_raw_fd(),
            index + 1,
            SocketInterest {
                readable: true,
                writable: false,
            },
        ));
        sockets.push((socket, peer));
    }
    let mut ids = Identities::new(SubsystemId(3));
    let mut gate = CancelGate {
        polls: 0,
        full: false,
    };
    must(polls.reconcile_ready(&mut gate, &mut ids));
    must(polls.arm(&mut gate, &mut ids));
    assert_eq!(polls.inflight_count(), 70);
    let keys: Vec<_> = polls
        .states
        .iter()
        .filter_map(|state| state.active)
        .collect();
    polls.interests.remove(0);
    must(polls.reconcile_ready(&mut gate, &mut ids));
    let Ok(channel) = Channel::new(ResolverOptions::default()) else {
        panic!("test resolver");
    };
    for index in [0, 69].into_iter().chain(1..69) {
        assert!(
            polls
                .complete(
                    Completion {
                        operation_id: keys[index],
                        result: -libc::ECANCELED,
                        flags: 0
                    },
                    &channel
                )
                .is_none()
        );
    }
    assert_eq!(polls.inflight_count(), 0);
    assert_eq!(polls.states.len(), 69);
    must(polls.arm(&mut gate, &mut ids));
    assert_eq!(polls.inflight_count(), 69);
    assert_eq!(gate.polls, 139);
    assert_eq!(
        polls.active.indices().collect::<Vec<_>>(),
        (0..69).collect::<Vec<_>>()
    );
}

#[test]
fn every_raw_poll_phase_has_consistent_admission_and_total_decoding() -> std::io::Result<()> {
    let (socket, _peer) = std::os::unix::net::UnixStream::pair()?;
    let socket: OwnedFd = socket.into();
    let mut state = PollState {
        fd: socket.as_raw_fd(),
        generation: 1,
        socket: Rc::new(socket),
        word: PollSlotWord::new(0),
        active: None,
    };
    for raw in 0..2048 {
        state.word = PollSlotWord::new(raw);
        let phase = (raw >> 8) & 7;
        let canceling = raw & 16 != 0;
        assert_eq!(state.canceling(), canceling);
        assert_eq!(
            state.wanted(),
            state.phase() != PollSlotPhase::PendingRemove
        );
        assert_eq!(state.stable(), !canceling && phase < 2);
        assert_eq!(state.interest_matches(), (raw & 3) == ((raw >> 2) & 3));
        assert_eq!(
            state.mask(),
            (u32::from(raw & 1 != 0) * libc::POLLIN as u32)
                | (u32::from(raw & 2 != 0) * libc::POLLOUT as u32)
        );
    }
    Ok(())
}
