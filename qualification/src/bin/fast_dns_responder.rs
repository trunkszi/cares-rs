//! Standalone zero-allocation loopback UDP and TCP DNS responder (>200k QPS).

#[cfg(not(feature = "no-mimalloc"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::{
    fs,
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::fd::AsRawFd,
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use clap::{Parser, ValueEnum};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP.store(true, Ordering::Release);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Mode {
    Normal,
    TcFallback,
    Mixed,
    Servfail,
}

#[derive(Parser, Debug)]
#[command(name = "fast_dns_responder")]
struct Args {
    #[arg(long, default_value = "127.0.0.1")]
    host: IpAddr,
    #[arg(long, default_value_t = 0)]
    port: u16,
    #[arg(long, value_enum, default_value_t = Mode::Normal)]
    mode: Mode,
    #[arg(long, default_value = "192.0.2.55")]
    addr: Ipv4Addr,
    #[arg(long, default_value_t = 60)]
    ttl: u32,
    #[arg(long)]
    ready_file: Option<PathBuf>,
}

struct Counters {
    udp_queries: AtomicU64,
    tcp_queries: AtomicU64,
}

fn install_signal_handlers() {
    // SAFETY: `handle_signal` is async-signal-safe (only performs an atomic store).
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
}

fn bind_dual(host: IpAddr, requested_port: u16) -> io::Result<(UdpSocket, TcpListener, u16)> {
    if requested_port != 0 {
        let addr = SocketAddr::new(host, requested_port);
        let udp = UdpSocket::bind(addr)?;
        let tcp = TcpListener::bind(addr)?;
        return Ok((udp, tcp, requested_port));
    }
    for _ in 0..64 {
        let udp = UdpSocket::bind(SocketAddr::new(host, 0))?;
        let port = udp.local_addr()?.port();
        if let Ok(tcp) = TcpListener::bind(SocketAddr::new(host, port)) {
            return Ok((udp, tcp, port));
        }
    }
    Err(io::Error::other(
        "failed to bind matching UDP and TCP loopback ports",
    ))
}

/// Parses question bounds `(question_end, qtype, qclass)` with zero heap allocations.
#[inline]
fn parse_question(req: &[u8]) -> Option<(usize, u16, u16)> {
    if req.len() < 16 {
        return None;
    }
    let qdcount = u16::from_be_bytes([req[4], req[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    while pos < req.len() {
        let label_len = req[pos] as usize;
        pos += 1;
        if label_len == 0 {
            break;
        }
        if label_len >= 64 || pos + label_len > req.len() {
            return None;
        }
        pos += label_len;
    }
    if pos + 4 > req.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([req[pos], req[pos + 1]]);
    let qclass = u16::from_be_bytes([req[pos + 2], req[pos + 3]]);
    Some((pos + 4, qtype, qclass))
}

/// Writes a complete DNS reply into `out` without allocating.
#[inline]
fn build_reply(
    req: &[u8],
    out: &mut [u8; 512],
    addr: Ipv4Addr,
    ttl: u32,
    truncated: bool,
    servfail: bool,
) -> Option<usize> {
    let (q_end, qtype, qclass) = parse_question(req)?;
    if q_end + 64 > out.len() {
        return None;
    }
    out[0] = req[0];
    out[1] = req[1];
    if servfail {
        out[2] = 0x81;
        out[3] = 0x82;
        out[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        out[12..q_end].copy_from_slice(&req[12..q_end]);
        return Some(q_end);
    }
    if truncated {
        out[2] = 0x83;
        out[3] = 0x80;
        out[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        out[12..q_end].copy_from_slice(&req[12..q_end]);
        return Some(q_end);
    }
    out[2] = 0x81;
    out[3] = 0x80;
    out[4..12].copy_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
    out[12..q_end].copy_from_slice(&req[12..q_end]);

    let mut pos = q_end;
    // Compression pointer to question name at offset 12.
    out[pos] = 0xc0;
    out[pos + 1] = 0x0c;
    out[pos + 2..pos + 4].copy_from_slice(&qtype.to_be_bytes());
    out[pos + 4..pos + 6].copy_from_slice(&qclass.to_be_bytes());
    out[pos + 6..pos + 10].copy_from_slice(&ttl.to_be_bytes());
    pos += 10;

    match qtype {
        1 => {
            out[pos..pos + 2].copy_from_slice(&4u16.to_be_bytes());
            out[pos + 2..pos + 6].copy_from_slice(&addr.octets());
            pos += 6;
        }
        28 => {
            let v6: [u8; 16] = [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x55,
            ];
            out[pos..pos + 2].copy_from_slice(&16u16.to_be_bytes());
            out[pos + 2..pos + 18].copy_from_slice(&v6);
            pos += 18;
        }
        16 => {
            let text = b"fast-responder-ok";
            let rdata_len = 1 + text.len();
            out[pos..pos + 2].copy_from_slice(&(rdata_len as u16).to_be_bytes());
            out[pos + 2] = text.len() as u8;
            out[pos + 3..pos + 3 + text.len()].copy_from_slice(text);
            pos += 2 + rdata_len;
        }
        33 => {
            // SRV: priority=10, weight=20, port=8443, target=node.test.
            let target = b"\x04node\x04test\x00";
            let rdata_len = 6 + target.len();
            out[pos..pos + 2].copy_from_slice(&(rdata_len as u16).to_be_bytes());
            out[pos + 2..pos + 4].copy_from_slice(&10u16.to_be_bytes());
            out[pos + 4..pos + 6].copy_from_slice(&20u16.to_be_bytes());
            out[pos + 6..pos + 8].copy_from_slice(&8443u16.to_be_bytes());
            out[pos + 8..pos + 8 + target.len()].copy_from_slice(target);
            pos += 2 + rdata_len;
        }
        65 => {
            // HTTPS: priority=1, target=".", no params.
            out[pos..pos + 2].copy_from_slice(&3u16.to_be_bytes());
            out[pos + 2..pos + 4].copy_from_slice(&1u16.to_be_bytes());
            out[pos + 4] = 0;
            pos += 5;
        }
        _ => {
            // NODATA response for unhandled RR types.
            out[6] = 0;
            out[7] = 0;
            return Some(q_end);
        }
    }
    Some(pos)
}

fn udp_loop(socket: UdpSocket, mode: Mode, addr: Ipv4Addr, ttl: u32, counters: Arc<Counters>) {
    drop(socket.set_read_timeout(Some(Duration::from_millis(50))));
    let mut req = [0u8; 512];
    let mut resp = [0u8; 512];
    let mut seq = 0u64;
    while !STOP.load(Ordering::Acquire) {
        let (len, peer) = match socket.recv_from(&mut req) {
            Ok(pair) => pair,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                continue;
            }
            Err(_) => break,
        };
        seq += 1;
        counters.udp_queries.fetch_add(1, Ordering::Relaxed);
        let truncated = match mode {
            Mode::Normal | Mode::Servfail => false,
            Mode::TcFallback => true,
            Mode::Mixed => seq.is_multiple_of(8),
        };
        let servfail = mode == Mode::Servfail;
        if let Some(reply_len) = build_reply(&req[..len], &mut resp, addr, ttl, truncated, servfail)
        {
            drop(socket.send_to(&resp[..reply_len], peer));
        }
    }
}

fn serve_tcp_client(
    mut stream: TcpStream,
    mode: Mode,
    addr: Ipv4Addr,
    ttl: u32,
    counters: &Counters,
) {
    drop(stream.set_nodelay(true));
    drop(stream.set_read_timeout(Some(Duration::from_millis(50))));
    let mut req = [0u8; 512];
    let mut resp = [0u8; 512];
    let mut frame = [0u8; 514];
    while !STOP.load(Ordering::Acquire) {
        let mut len_buf = [0u8; 2];
        match stream.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                continue;
            }
            Err(_) => break,
        }
        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        if msg_len == 0 || msg_len > req.len() {
            break;
        }
        if stream.read_exact(&mut req[..msg_len]).is_err() {
            break;
        }
        counters.tcp_queries.fetch_add(1, Ordering::Relaxed);
        let servfail = mode == Mode::Servfail;
        if let Some(reply_len) = build_reply(&req[..msg_len], &mut resp, addr, ttl, false, servfail)
        {
            frame[0..2].copy_from_slice(&(reply_len as u16).to_be_bytes());
            frame[2..2 + reply_len].copy_from_slice(&resp[..reply_len]);
            if stream.write_all(&frame[..2 + reply_len]).is_err() {
                break;
            }
        }
    }
}

fn tcp_loop(listener: TcpListener, mode: Mode, addr: Ipv4Addr, ttl: u32, counters: Arc<Counters>) {
    drop(listener.set_nonblocking(true));
    let mut pfd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    while !STOP.load(Ordering::Acquire) {
        // SAFETY: `pfd` points to one initialized `pollfd` entry for the synchronous poll call.
        let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
        if rc <= 0 {
            continue;
        }
        match listener.accept() {
            Ok((stream, _peer)) => {
                let c = Arc::clone(&counters);
                drop(thread::spawn(move || {
                    serve_tcp_client(stream, mode, addr, ttl, &c)
                }));
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    if !args.host.is_loopback() {
        eprintln!("refusing to bind non-loopback host {}", args.host);
        return ExitCode::from(2);
    }
    install_signal_handlers();
    let (udp, tcp, port) = match bind_dual(args.host, args.port) {
        Ok(bound) => bound,
        Err(err) => {
            eprintln!("bind failed: {err}");
            return ExitCode::from(1);
        }
    };
    if let Some(path) = &args.ready_file {
        let payload = format!(
            "{{\"host\":\"{}\",\"port\":{},\"pid\":{}}}\n",
            args.host,
            port,
            std::process::id()
        );
        if let Err(err) = fs::write(path, payload) {
            eprintln!("failed to write ready file: {err}");
            return ExitCode::from(1);
        }
    }
    let counters = Arc::new(Counters {
        udp_queries: AtomicU64::new(0),
        tcp_queries: AtomicU64::new(0),
    });
    let udp_counters = Arc::clone(&counters);
    let tcp_counters = Arc::clone(&counters);
    let mode = args.mode;
    let addr = args.addr;
    let ttl = args.ttl;
    let udp_handle = thread::spawn(move || udp_loop(udp, mode, addr, ttl, udp_counters));
    let tcp_handle = thread::spawn(move || tcp_loop(tcp, mode, addr, ttl, tcp_counters));
    drop(udp_handle.join());
    drop(tcp_handle.join());
    println!(
        "{{\"host\":\"{}\",\"port\":{},\"udp_queries\":{},\"tcp_queries\":{}}}",
        args.host,
        port,
        counters.udp_queries.load(Ordering::Acquire),
        counters.tcp_queries.load(Ordering::Acquire)
    );
    ExitCode::SUCCESS
}
