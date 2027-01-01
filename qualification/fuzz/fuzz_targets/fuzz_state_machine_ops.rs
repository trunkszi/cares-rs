#![no_main]

use std::time::{Duration, Instant};

use arbitrary::Arbitrary;
use cares::{
    DnsRecordType, Resolver, ResolverCqe, ResolverOptions, callbacks::CallbackState,
    socket_bridge::SharedChannelState, timer::TimerState,
};
use libfuzzer_sys::fuzz_target;
use liburing::SubsystemId;

#[derive(Arbitrary, Debug)]
enum Op {
    SubmitQuery(u8),
    CancelQuery(u8),
    CancelAll,
    PollCompletions,
    SocketCqe {
        fd: i16,
        readable: bool,
        writable: bool,
    },
    TimerCqe(u64),
    TimerRefresh(Option<u16>),
    TimerDisarm,
    BridgeOpenClose,
    BridgeReady {
        readable: bool,
        writable: bool,
    },
    CallbackNest(bool),
}

fuzz_target!(|ops: Vec<Op>| {
    let Ok(opts) = ResolverOptions::builder()
        .tries(1)
        .timeout(Duration::from_millis(500))
        .query_cache_ttl(Duration::ZERO)
        .build()
    else {
        return;
    };
    let Some(sub) = SubsystemId::new(1) else {
        return;
    };
    let Ok(mut resolver) = Resolver::new(sub, opts, "127.0.0.1:5353", 4) else {
        return;
    };
    let timer = TimerState::new();
    let bridge = SharedChannelState::new();
    let cb_state = CallbackState::new();
    let mut handles = Vec::new();
    let mut open_fds = Vec::new();

    for op in ops.into_iter().take(64) {
        match op {
            Op::SubmitQuery(tag) => {
                if handles.len() < 16 {
                    let name = format!("q{tag}.fuzz.test");
                    if let Ok(h) = resolver.submit_query(&name, DnsRecordType::A, |_, _| {}) {
                        handles.push(h);
                    }
                }
            }
            Op::CancelQuery(idx) => {
                if !handles.is_empty() {
                    let pos = usize::from(idx) % handles.len();
                    let h = handles.swap_remove(pos);
                    let _ = resolver.cancel_query(h);
                }
            }
            Op::CancelAll => {
                let _ = resolver.cancel();
                handles.clear();
            }
            Op::PollCompletions => {
                let _ = resolver.poll_completions();
            }
            Op::SocketCqe {
                fd,
                readable,
                writable,
            } => {
                let _ = resolver.on_cqe(ResolverCqe::Socket {
                    fd: i32::from(fd),
                    readable,
                    writable,
                });
            }
            Op::TimerCqe(generation) => {
                let _ = timer.on_timer(generation);
                let _ = timer.take_expired();
                let _ = resolver.on_cqe(ResolverCqe::Timer { generation });
            }
            Op::TimerRefresh(delta_ms) => {
                let target =
                    delta_ms.map(|ms| Instant::now() + Duration::from_millis(u64::from(ms)));
                let _ = timer.refresh_from_deadline(target);
            }
            Op::TimerDisarm => {
                timer.disarm();
            }
            Op::BridgeOpenClose => {
                if open_fds.len() < 4 {
                    if let Ok(fd) = bridge.open_socket(libc::AF_INET, libc::SOCK_DGRAM, 0) {
                        bridge.on_socket_state(fd, true, false);
                        open_fds.push(fd);
                    }
                } else if let Some(fd) = open_fds.pop() {
                    let _ = bridge.close_socket(fd);
                }
            }
            Op::BridgeReady { readable, writable } => {
                if let Some(&fd) = open_fds.last() {
                    bridge.on_ready(fd, readable, writable);
                    let mut drained = Vec::new();
                    let _ = bridge.drain_ready(&mut drained);
                }
            }
            Op::CallbackNest(enter) => {
                if enter {
                    cb_state.enter();
                } else {
                    cb_state.leave();
                }
            }
        }
    }
    let _ = resolver.cancel();
    for fd in open_fds {
        let _ = bridge.close_socket(fd);
    }
    bridge.shutdown();
});
