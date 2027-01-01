//! Socket readiness slots and operation identities owned by the DNS driver.
//!
//! Each live c-ares descriptor is duplicated for `POLL_ADD`. Removing a slot
//! clears the interest snapshot so the same mask is submitted again.

use std::{
    os::fd::{FromRawFd, OwnedFd},
    rc::Rc,
};

use liburing::{Completion, OperationId, OperationPayload, SubsystemId, UringError};
use uarch::prelude::*;

mod active;
#[cfg(test)]
mod tests;
use active::ActiveSlots;

use super::Submit;
use crate::{resolver::Channel, socket_bridge::SocketInterest};

/// Lifecycle of one socket readiness slot. Cancellation is tracked independently.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PollSlotPhase {
    /// The submitted mask matches the desired mask and a poll is active.
    Synced = 0,
    /// The slot is wanted and still needs `POLL_ADD`.
    PendingAdd = 1,
    /// An active poll must be canceled before the new mask is armed.
    PendingModify = 2,
    /// The slot is no longer wanted and must drain or leave the table.
    PendingRemove = 3,
}

bitword! {
    struct PollSlotWord(u64) {
        [0] DESIRED_READ,
        [1] DESIRED_WRITE,
        [2] SUBMITTED_READ,
        [3] SUBMITTED_WRITE,
        [4] CANCELING,
        [8..=10] PHASE: u8,
    }
}

pub(super) struct Identities {
    subsystem: SubsystemId,
    next: u64,
    controls: Vec<OperationId>,
}

impl Identities {
    pub(super) fn new(subsystem: SubsystemId) -> Self {
        Self {
            subsystem,
            next: 1,
            controls: Vec::new(),
        }
    }

    pub(super) fn next(&mut self) -> liburing::Result<OperationId> {
        let payload =
            OperationPayload::new(self.next).ok_or(UringError::PayloadOverflow(self.next))?;
        self.next = self
            .next
            .checked_add(1)
            .ok_or(UringError::PayloadOverflow(self.next))?;
        Ok(OperationId::pack(self.subsystem, payload))
    }

    pub(super) fn cancel(
        &mut self,
        submit: &mut impl Submit,
        target: OperationId,
    ) -> liburing::Result<()> {
        let id = self.next()?;
        submit.cancel(id, target)?;
        self.controls.push(id);
        Ok(())
    }

    #[inline]
    pub(super) fn complete(&mut self, id: OperationId) -> bool {
        let Some(index) = self.controls.iter().position(|&control| control == id) else {
            return false;
        };
        self.controls.swap_remove(index);
        true
    }

    #[hot_inline]
    pub(super) fn inflight_count(&self) -> usize {
        self.controls.len()
    }

    #[hot_inline]
    pub(super) fn has_pending(&self) -> bool {
        !self.controls.is_empty()
    }
}

struct PollState {
    fd: i32,
    generation: u64,
    socket: Rc<OwnedFd>,
    word: PollSlotWord,
    active: Option<OperationId>,
}

impl PollState {
    #[hot_inline]
    fn phase(&self) -> PollSlotPhase {
        match self.word.get(PollSlotWord::PHASE) {
            0 => PollSlotPhase::Synced,
            1 => PollSlotPhase::PendingAdd,
            2 => PollSlotPhase::PendingModify,
            _ => PollSlotPhase::PendingRemove,
        }
    }

    #[hot_inline]
    fn canceling(&self) -> bool {
        self.word.matches(pattern!(PollSlotWord { CANCELING }))
    }

    #[hot_inline]
    fn wanted(&self) -> bool {
        self.word.get(PollSlotWord::PHASE) < 3
    }

    #[hot_inline]
    fn set(&mut self, phase: PollSlotPhase, canceling: bool) {
        self.word = self.word.patch(
            uarch::bits::BitPatch::EMPTY
                .with_field(PollSlotWord::PHASE, (phase as u64) & 0x7)
                .with_flag(PollSlotWord::CANCELING, canceling),
        );
    }

    #[hot_inline]
    fn disarm(&mut self) {
        self.word = self.word.patch(patch!(PollSlotWord { PHASE: 3 }));
    }

    #[inline]
    fn apply_interest(&mut self, interest: SocketInterest) {
        self.word = self.word.patch(
            uarch::bits::BitPatch::EMPTY
                .with_flag(PollSlotWord::DESIRED_READ, interest.readable)
                .with_flag(PollSlotWord::DESIRED_WRITE, interest.writable),
        );
        if self.active.is_some() && (!self.interest_matches() || self.canceling()) {
            self.set(PollSlotPhase::PendingModify, self.canceling());
        } else if self.active.is_some() {
            self.set(PollSlotPhase::Synced, false);
        } else {
            self.set(PollSlotPhase::PendingAdd, false);
        }
    }

    #[hot_inline]
    fn desired(&self) -> SocketInterest {
        SocketInterest {
            readable: self.word.test(PollSlotWord::DESIRED_READ),
            writable: self.word.test(PollSlotWord::DESIRED_WRITE),
        }
    }

    #[hot_inline]
    fn submitted_interest(&self) -> SocketInterest {
        SocketInterest {
            readable: self.word.test(PollSlotWord::SUBMITTED_READ),
            writable: self.word.test(PollSlotWord::SUBMITTED_WRITE),
        }
    }

    #[hot_inline]
    fn interest_matches(&self) -> bool {
        self.desired() == self.submitted_interest()
    }

    #[hot_inline]
    fn submitted(&mut self) {
        let desired = self.desired();
        self.word = self.word.patch(
            uarch::bits::BitPatch::EMPTY
                .with_flag(PollSlotWord::SUBMITTED_READ, desired.readable)
                .with_flag(PollSlotWord::SUBMITTED_WRITE, desired.writable),
        );
    }

    #[hot_inline]
    fn mask(&self) -> u32 {
        (predicate(self.word.test(PollSlotWord::DESIRED_READ)) * libc::POLLIN as u32)
            | (predicate(self.word.test(PollSlotWord::DESIRED_WRITE)) * libc::POLLOUT as u32)
    }

    #[hot_inline]
    fn stable(&self) -> bool {
        self.word
            .matches(pattern!(PollSlotWord { !CANCELING & PHASE == 0 }))
            | self
                .word
                .matches(pattern!(PollSlotWord { !CANCELING & PHASE == 1 }))
    }
}

pub(super) struct Polls {
    active: ActiveSlots,
    states: Vec<PollState>,
    interests: Vec<(i32, u64, SocketInterest)>,
    snapshot: Vec<(i32, u64, SocketInterest)>,
    /// Slots that are wanted or still have an in-flight poll. Maintained without a rescan.
    pub(super) pending: usize,
}

impl Polls {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            active: ActiveSlots::new(capacity),
            states: Vec::with_capacity(capacity),
            interests: Vec::with_capacity(capacity),
            snapshot: Vec::with_capacity(capacity),
            pending: 0,
        }
    }

    pub(super) fn reconcile(
        &mut self,
        channel: &Channel,
        submit: &mut impl Submit,
        ids: &mut Identities,
    ) -> liburing::Result<()> {
        channel.poll_interests(&mut self.interests);
        self.reconcile_ready(submit, ids)
    }

    fn reconcile_ready(
        &mut self,
        submit: &mut impl Submit,
        ids: &mut Identities,
    ) -> liburing::Result<()> {
        self.reconcile_ready_with(submit, ids, dup_cloexec)
    }

    fn reconcile_ready_with(
        &mut self,
        submit: &mut impl Submit,
        ids: &mut Identities,
        mut duplicate_fd: impl FnMut(i32) -> std::io::Result<OwnedFd>,
    ) -> liburing::Result<()> {
        // Same masks and settled slots: skip the linear dup/cancel scan.
        if self.interests == self.snapshot && self.states.iter().all(PollState::stable) {
            return Ok(());
        }
        // Phase 1: duplicate all newly observed FDs before touching any existing live slot.
        // If `fcntl` fails (e.g. EMFILE), newly duplicated `OwnedFd`s drop on return while
        // every existing slot in `self.states` stays completely intact.
        let mut additions: Vec<PollState> = Vec::new();
        for &(fd, generation, interest) in &self.interests {
            if !interest.readable && !interest.writable {
                continue;
            }
            let exists = self
                .states
                .iter()
                .any(|state| state.fd == fd && state.generation == generation)
                || additions
                    .iter()
                    .any(|state| state.fd == fd && state.generation == generation);
            if !exists {
                let socket = Rc::new(duplicate_fd(fd)?);
                additions.push(PollState {
                    fd,
                    generation,
                    socket,
                    word: PollSlotWord::new(0)
                        .patch(patch!(PollSlotWord { PHASE: 1 }))
                        .patch(
                            uarch::bits::BitPatch::EMPTY
                                .with_flag(PollSlotWord::DESIRED_READ, interest.readable)
                                .with_flag(PollSlotWord::DESIRED_WRITE, interest.writable),
                        ),
                    active: None,
                });
            }
        }
        // Phase 2: commit phase transitions infallibly now that all FDs are prepared.
        for state in &mut self.states {
            state.disarm();
        }
        for &(fd, generation, interest) in &self.interests {
            if !interest.readable && !interest.writable {
                continue;
            }
            if let Some(state) = self
                .states
                .iter_mut()
                .find(|state| state.fd == fd && state.generation == generation)
            {
                state.apply_interest(interest);
            }
        }
        self.states.extend(additions);
        if self.cancel_changed(submit, ids)? {
            self.snapshot.clone_from(&self.interests);
        }
        Ok(())
    }

    #[cold_sink]
    pub(super) fn stop(
        &mut self,
        submit: &mut impl Submit,
        ids: &mut Identities,
    ) -> liburing::Result<()> {
        for state in &mut self.states {
            state.disarm();
        }
        self.cancel_changed(submit, ids).map(|_| ())
    }

    #[inline]
    fn recount(&mut self) {
        self.pending = self
            .states
            .iter()
            .filter(|state| state.wanted() || state.active.is_some())
            .count();
    }

    /// Returns whether every required cancel was submitted.
    ///
    /// `SqRingFull` leaves the remaining slots unmarked so a later flush can
    /// retry. The readiness snapshot must stay stale in that case. A slot that
    /// `retain` drops clears the snapshot.
    fn cancel_changed(
        &mut self,
        submit: &mut impl Submit,
        ids: &mut Identities,
    ) -> liburing::Result<bool> {
        let mut next = self.active.next(0);
        while let Some(index) = next {
            next = self.active.next(index + 1);
            self.prefetch(next);
            let Some(state) = self.states.get_mut(index) else {
                return Err(UringError::InvalidConfig(
                    "poll bitmap index is out of bounds",
                ));
            };
            if let Some(id) = state.active
                && (!state.wanted() || !state.interest_matches())
                && !state.canceling()
            {
                match ids.cancel(submit, id) {
                    Ok(()) => state.set(state.phase(), true),
                    Err(UringError::SqRingFull) => {
                        self.recount();
                        return Ok(false);
                    }
                    Err(error) => {
                        self.recount();
                        return Err(error);
                    }
                }
            }
        }
        let before = self.states.len();
        self.states
            .retain(|state| state.wanted() || state.active.is_some());
        if self.states.len() != before {
            self.snapshot.clear();
            self.active
                .rebuild(self.states.iter().map(|state| state.active.is_some()));
        }
        self.recount();
        Ok(true)
    }

    #[hot_inline]
    pub(super) fn inflight_count(&self) -> usize {
        self.active.len()
    }

    #[inline]
    pub(super) fn arm(
        &mut self,
        submit: &mut impl Submit,
        ids: &mut Identities,
    ) -> liburing::Result<()> {
        for (index, state) in self.states.iter_mut().enumerate() {
            if !state.wanted() || state.active.is_some() {
                continue;
            }
            let mask = state.mask();
            let id = ids.next()?;
            match submit.poll(id, Rc::clone(&state.socket), mask) {
                Ok(()) => {
                    state.active = Some(id);
                    self.active.insert(index);
                    state.submitted();
                    state.set(PollSlotPhase::Synced, false);
                }
                Err(UringError::SqRingFull) => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    #[hot_inline]
    fn prefetch(&self, next: Option<usize>) {
        if let Some(state) = next.and_then(|index| self.states.get(index)) {
            prefetch_read::<L1, _>(state as *const PollState);
        }
    }

    #[inline]
    pub(super) fn complete(
        &mut self,
        completion: Completion,
        channel: &Channel,
    ) -> Option<(i32, bool, bool)> {
        let index = self.active.indices().find(|&index| {
            self.prefetch(self.active.next(index + 1));
            self.states
                .get(index)
                .is_some_and(|state| state.active == Some(completion.operation_id))
        })?;
        self.active.remove(index);
        let state = self.states.get_mut(index)?;
        let fd = state.fd;
        let generation = state.generation;
        let retiring = state.phase() == PollSlotPhase::PendingRemove;
        state.active = None;
        let next = if retiring {
            PollSlotPhase::PendingRemove
        } else {
            PollSlotPhase::PendingAdd
        };
        state.set(next, false);
        let event = if !channel.owns_socket(fd, generation) || completion.result < 0 {
            None
        } else {
            let flags = completion.result;
            let errors = i32::from(libc::POLLERR | libc::POLLHUP | libc::POLLNVAL);
            Some((
                fd,
                flags & (i32::from(libc::POLLIN) | errors) != 0,
                flags & (i32::from(libc::POLLOUT) | errors) != 0,
            ))
        };
        // A finished removal must not keep the unchanged-mask fast path closed.
        if retiring {
            self.active.swap_remove(index, self.states.len() - 1);
            self.states.swap_remove(index);
            self.pending = self.pending.saturating_sub(1);
            self.snapshot.clear();
        }
        event
    }
}

fn dup_cloexec(fd: i32) -> std::io::Result<OwnedFd> {
    // SAFETY: c-ares still owns this live descriptor on the caller thread.
    // The duplicate retains this socket across original-fd closure, reuse,
    // and staged or canceling poll operations.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fcntl returned a new descriptor owned exclusively by this call.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

assert_layout!(PollSlotWord, size = 8, align = 8);
const _: () = uarch::layout::assert_register_leaf::<PollSlotWord>();
