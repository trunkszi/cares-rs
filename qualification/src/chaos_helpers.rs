//! Reusable chaos-testing helpers shared by `chaos_driver`.

use std::{
    cell::RefCell,
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

use cares::{
    DnsRecordType, DnsSection, Resolver, ResolverOptions,
    socket_bridge::{ReadinessSink, SharedChannelState, SocketInterest},
};
use liburing::{Completion, CompletionDispatcher, Proactor, SubmissionContext, SubsystemId};

use crate::{make_proactor, open_fd_count};

/// Constructs a validated `SubsystemId` or returns a descriptive error.
pub fn sub_id(id: u8) -> Result<SubsystemId, String> {
    SubsystemId::new(id).ok_or_else(|| format!("invalid subsystem {id}"))
}

/// Builds zero-cache single-try resolver options with the requested timeout in milliseconds.
pub fn base_options(timeout_ms: u64) -> Result<ResolverOptions, String> {
    ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_millis(timeout_ms))
        .query_cache_ttl(Duration::ZERO)
        .build()
        .map_err(|err| format!("options: {err}"))
}

/// Readiness sink that deliberately panics to verify callback/sink panic poisoning isolation.
pub struct PanickingSink;

impl ReadinessSink for PanickingSink {
    fn update_interest(&self, _fd: libc::c_int, _interest: SocketInterest) {
        panic!("injected readiness sink panic");
    }

    fn remove_interest(&self, _fd: libc::c_int) {}
}

/// Drives two resolvers sharing one `Proactor` until `done()` returns true or `deadline` expires.
pub fn drive_shared_pair(
    ring: &mut Proactor,
    id1: SubsystemId,
    r1_cell: &RefCell<Resolver>,
    r2: &mut Resolver,
    deadline: Instant,
    mut done: impl FnMut() -> bool,
) -> Result<(), String> {
    while !done() && Instant::now() < deadline {
        r1_cell
            .borrow_mut()
            .flush(ring)
            .map_err(|err| format!("r1 flush: {err}"))?;
        r2.flush(ring).map_err(|err| format!("r2 flush: {err}"))?;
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
    Ok(())
}

/// Shared invariant gate verifying baseline acceptance and rejection of stale CQEs / reentrancy.
pub fn verify_cqe_reentrancy_gate(
    baseline_accepted: bool,
    stale_cqe_accepted: bool,
    reentrant_drive_accepted: bool,
) -> Result<(), &'static str> {
    if !baseline_accepted {
        return Err("baseline_query_failed");
    }
    if stale_cqe_accepted {
        return Err("stale_cqe_accepted");
    }
    if reentrant_drive_accepted {
        return Err("reentrant_drive_accepted");
    }
    Ok(())
}

/// Executes a controlled `RLIMIT_NOFILE` EMFILE pressure probe and verifies clean recovery.
pub fn run_emfile_probe(csv: &str) -> Result<usize, String> {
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
    let mut resolver = Resolver::new(sub_id(1)?, base_options(1000)?, csv, 4)
        .map_err(|err| format!("emfile resolver init: {err}"))?;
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
