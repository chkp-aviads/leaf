use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::os::fd::{FromRawFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use futures::{Sink, Stream};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpListener, UnixDatagram};
use tokio_smoltcp::smoltcp::phy::{DeviceCapabilities, Medium};
use tokio_smoltcp::smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio_smoltcp::{BufferSize, Net, NetConfig};

const ORIGIN: &str = "93.184.216.34:80";
const KIB: f64 = 1024.0;
const MIB: f64 = 1024.0 * 1024.0;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("ext") {
        return extension(args[2].parse().unwrap(), args[3].parse().unwrap());
    }
    let sizes: Vec<usize> = args[1..].iter().map(|a| a.parse().unwrap()).collect();
    let rt = tokio::runtime::Runtime::new().unwrap();
    println!("| buffers | 1 flow Mbit/s | 6 flows Mbit/s | idle KiB/flow | active KiB/flow | after burst KiB/flow | live of 64 after close +1/5/11/20/40 s | churn req/s | churn peak MiB | churn live +0/11/40 s |");
    println!("|---|---|---|---|---|---|---|---|---|---|");
    for kib in sizes {
        let bytes = if kib == 320 { 0x3FFF * 20 } else { kib * 1024 };
        rt.block_on(run(kib, bytes));
    }
}

// ---------------------------------------------------------------------------
// Extension process: leaf exactly as Picard starts it, minus the FFI.
// ---------------------------------------------------------------------------

fn extension(fd: RawFd, port: u16) {
    let json = format!(
        r#"{{"log":{{"level":"warn"}},
            "inbounds":[{{"tag":"tun","protocol":"tun","settings":{{"fd":{fd},"tun2socks":"smoltcp"}}}}],
            "outbounds":[{{"tag":"picard","protocol":"socks","settings":{{"address":"127.0.0.1","port":{port}}}}}]}}"#
    );
    let config = leaf::config::json::json_from_string(&json).unwrap();
    let opts = leaf::StartOptions {
        config: leaf::Config::Internal(leaf::config::json::to_internal(config).unwrap()),
        #[cfg(feature = "auto-reload")]
        auto_reload: false,
        runtime_opt: leaf::RuntimeOption::SingleThread,
    };
    leaf::start(0, opts).unwrap();
}

// ---------------------------------------------------------------------------
// Driver: one extension per buffer size, every scenario against it.
// ---------------------------------------------------------------------------

async fn run(kib: usize, bytes: usize) {
    let live = Arc::new(AtomicUsize::new(0));
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    tokio::spawn(serve_proxy(proxy, live.clone()));

    let (ours, theirs) = socketpair();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["ext", &theirs.to_string(), &port.to_string()])
        .env("NETSTACK_TCP_BUFFER_SIZE", bytes.to_string())
        .spawn()
        .unwrap();
    unsafe { libc::close(theirs) };
    let pid = child.id() as i32;
    let net = Arc::new(device(ours));

    // Up once one request round-trips; then let start-up allocations settle.
    let up = Instant::now();
    loop {
        if tokio::time::timeout(Duration::from_secs(1), request(&net, 1))
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            up.elapsed() < Duration::from_secs(20),
            "extension never came up"
        );
    }
    eprintln!("[{kib} KiB] up");
    tokio::time::sleep(Duration::from_secs(12)).await;

    let total: usize = env_or("BENCH_BYTES", 64 << 20);

    // Single flow, three runs, median.
    let mut one = Vec::new();
    for _ in 0..3 {
        one.push(request(&net, total).await);
    }
    one.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let single = one[1];
    eprintln!("[{kib} KiB] single {one:?}");

    // Six concurrent flows, aggregate; peak footprint while they run.
    tokio::time::sleep(Duration::from_secs(12)).await;
    let base = footprint(pid);
    let peak = Peak::start(pid);
    let t = Instant::now();
    let jobs: Vec<_> = (0..6)
        .map(|_| {
            let net = net.clone();
            tokio::spawn(async move { request(&net, total / 2).await })
        })
        .collect();
    for j in jobs {
        j.await.unwrap();
    }
    let aggregate = (6 * (total / 2)) as f64 * 8.0 / t.elapsed().as_secs_f64() / 1e6;
    let active = (peak.stop() as f64 - base as f64) / 6.0 / KIB;
    eprintln!("[{kib} KiB] aggregate {aggregate:.0}");

    if std::env::var("BENCH_THROUGHPUT_ONLY").is_ok() {
        println!("| {kib:>3} KiB | {single:.0} | {aggregate:.0} | {active:.0} |");
        let _ = child.kill();
        let _ = child.wait();
        return;
    }

    // 64 idle flows, then a 1 MiB burst on each, then a server-side close.
    tokio::time::sleep(Duration::from_secs(12)).await;
    let base = footprint(pid);
    let before = live.load(Ordering::SeqCst);
    let mut flows = Vec::new();
    for _ in 0..64 {
        flows.push(net.tcp_connect(ORIGIN.parse().unwrap()).await.unwrap());
    }
    while live.load(Ordering::SeqCst) < before + 64 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let idle = per_flow(footprint(pid), base, 64);
    eprintln!("[{kib} KiB] idle {idle:.1}");

    // Eight at a time: 64 windows in flight at once would overrun the
    // socketpair's queue, which is not what is being measured.
    let mut done = Vec::new();
    while !flows.is_empty() {
        let jobs: Vec<_> = flows
            .drain(..8)
            .map(|mut s| {
                tokio::spawn(async move {
                    s.write_all(b"1048576\n").await.unwrap();
                    drain(&mut s, 1 << 20).await;
                    s
                })
            })
            .collect();
        for j in jobs {
            done.push(j.await.unwrap());
        }
    }
    let mut flows = done;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let burst = per_flow(footprint(pid), base, 64);
    eprintln!("[{kib} KiB] burst {burst:.1}");

    for s in flows.iter_mut() {
        s.write_all(b"bye\n").await.unwrap();
    }
    for s in flows.iter_mut() {
        close(s).await;
    }
    drop(flows);
    let closed = Instant::now();
    let mut after_close = Vec::new();
    for at in [1, 5, 11, 20, 40] {
        tokio::time::sleep_until((closed + Duration::from_secs(at)).into()).await;
        after_close.push(live_flows(pid, bytes));
    }
    eprintln!("[{kib} KiB] live of 64 at +1/5/11/20/40 s: {after_close:?}");

    // Churn: a page load's worth of Connection: close requests, paced at
    // BENCH_CHURN_RATE (default 50/s) for 12 s over six connections, 32 KiB
    // each, the server closing every one.
    let per_sec: u64 = env_or("BENCH_CHURN_RATE", 50);
    let n = per_sec * 12 / 6;
    let gap = Duration::from_micros(6_000_000 / per_sec);
    let base = footprint(pid);
    let peak = Peak::start(pid);
    let t = Instant::now();
    let jobs: Vec<_> = (0..6)
        .map(|_| {
            let net = net.clone();
            tokio::spawn(async move {
                for k in 0..n as u32 {
                    tokio::time::sleep_until((t + gap * k).into()).await;
                    request(&net, 32 << 10).await;
                }
            })
        })
        .collect();
    for j in jobs {
        j.await.unwrap();
    }
    let rate = (6 * n) as f64 / t.elapsed().as_secs_f64();
    let churn_peak = (peak.stop() as f64 - base as f64) / MIB;
    let ended = Instant::now();
    let mut after_churn = Vec::new();
    for at in [0, 11, 40] {
        tokio::time::sleep_until((ended + Duration::from_secs(at)).into()).await;
        after_churn.push(live_flows(pid, bytes));
    }
    eprintln!("[{kib} KiB] churn live at +0/11/40 s: {after_churn:?}");

    let series = |v: &[usize]| v.iter().map(usize::to_string).collect::<Vec<_>>().join("/");
    println!(
        "| {kib:>3} KiB | {single:.0} | {aggregate:.0} | {idle:.1} | {active:.0} | {burst:.0} | {} | {rate:.0} | {churn_peak:.1} | {} |",
        series(&after_close),
        series(&after_churn),
    );
    let _ = child.kill();
    let _ = child.wait();
}

/// Flows whose netstack buffers are still allocated: blocks of the buffer's
/// size in the extension's heap, four per flow.
fn live_flows(pid: i32, bytes: usize) -> usize {
    let out = std::process::Command::new("heap")
        .arg(pid.to_string())
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&out.stdout);
    let sizes = out
        .lines()
        .find_map(|l| l.split_once("Sizes: "))
        .map(|(_, s)| s.to_string())
        .unwrap_or_default();
    let blocks: usize = sizes
        .split_whitespace()
        .filter_map(|e| {
            let (size, n) = e.trim_end_matches(']').split_once('[')?;
            let b = match size.strip_suffix("KB") {
                Some(k) => k.parse::<f64>().ok()? * 1024.0,
                None => size.parse::<f64>().ok()?,
            };
            ((b - bytes as f64).abs() < bytes as f64 * 0.01).then(|| n.parse::<usize>().ok())?
        })
        .sum();
    blocks / 4
}

fn env_or<T: std::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn per_flow(now: u64, base: u64, n: usize) -> f64 {
    (now as f64 - base as f64) / n as f64 / KIB
}

/// One request on a new flow; the server closes it. Returns Mbit/s.
async fn request(net: &Net, n: usize) -> f64 {
    let mut s = net.tcp_connect(ORIGIN.parse().unwrap()).await.unwrap();
    let t = Instant::now();
    s.write_all(format!("{n}\n").as_bytes()).await.unwrap();
    drain(&mut s, n).await;
    let mbps = n as f64 * 8.0 / t.elapsed().as_secs_f64() / 1e6;
    s.write_all(b"bye\n").await.unwrap();
    close(&mut s).await;
    mbps
}

/// Wait for the server's FIN, then close as an app's close() would. Dropping a
/// tokio-smoltcp stream just forgets the socket, sending no FIN, which would
/// leave the netstack side in FIN-WAIT-2 until its keep-alive.
async fn close(s: &mut tokio_smoltcp::TcpStream) {
    let mut b = [0u8; 16];
    while s.read(&mut b).await.unwrap() > 0 {}
    tokio::time::timeout(Duration::from_secs(5), s.shutdown())
        .await
        .expect("device-side close stalled")
        .unwrap();
}

async fn drain(s: &mut tokio_smoltcp::TcpStream, mut n: usize) {
    let mut buf = vec![0u8; 64 << 10];
    while n > 0 {
        let k = tokio::time::timeout(Duration::from_secs(30), s.read(&mut buf))
            .await
            .expect("flow stalled for 30 s; did the extension's TUN loop exit?")
            .unwrap();
        assert!(k > 0, "flow closed with {n} bytes outstanding");
        n -= k.min(n);
    }
}

// ---------------------------------------------------------------------------
// Footprint
// ---------------------------------------------------------------------------

fn footprint(pid: i32) -> u64 {
    let mut ri: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V2,
            &mut ri as *mut _ as *mut libc::rusage_info_t,
        )
    };
    assert_eq!(rc, 0, "proc_pid_rusage failed");
    ri.ri_phys_footprint
}

struct Peak(Arc<AtomicU64>, tokio::task::JoinHandle<()>);

impl Peak {
    fn start(pid: i32) -> Self {
        let max = Arc::new(AtomicU64::new(0));
        let m = max.clone();
        Peak(
            max,
            tokio::spawn(async move {
                loop {
                    m.fetch_max(footprint(pid), Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }),
        )
    }
    fn stop(self) -> u64 {
        self.1.abort();
        self.0.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// The device: a smoltcp stack on a utun-framed socketpair
// ---------------------------------------------------------------------------

fn socketpair() -> (RawFd, RawFd) {
    let mut fds = [0; 2];
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
        0
    );
    // Deep enough that neither side ever sees ENOBUFS; a utun queue is not the
    // variable under test.
    for fd in fds {
        for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
            let v: libc::c_int = 7 << 20;
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    opt,
                    &v as *const _ as *const libc::c_void,
                    4,
                );
            }
        }
    }
    (fds[0], fds[1])
}

fn device(fd: RawFd) -> Net {
    let sock = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(fd) };
    sock.set_nonblocking(true).unwrap();
    let mut caps = DeviceCapabilities::default();
    caps.medium = Medium::Ip;
    caps.max_transmission_unit = 1500;
    let dev = Dev {
        sock: UnixDatagram::from_std(sock).unwrap(),
        rbuf: vec![0u8; 2048],
        pending: None,
        caps,
        held: VecDeque::new(),
        rtt: Duration::from_micros(env_or("BENCH_RTT_US", 0)),
        timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
    };
    let mut iface = tokio_smoltcp::smoltcp::iface::Config::new(HardwareAddress::Ip);
    iface.random_seed = 0x5EED;
    let mut config = NetConfig::new(
        iface,
        IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24),
        vec![IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1))],
    );
    config.buffer_size = BufferSize {
        tcp_rx_size: 4 << 20,
        tcp_tx_size: 256 << 10,
        ..Default::default()
    };
    Net::new(dev, config)
}

struct Dev {
    sock: UnixDatagram,
    rbuf: Vec<u8>,
    pending: Option<Vec<u8>>,
    caps: DeviceCapabilities,
    /// Packets from the extension, held for `rtt` to model the device <->
    /// extension round trip (BENCH_RTT_US; 0 is same-host IPC, ~tens of us).
    held: VecDeque<(tokio::time::Instant, Vec<u8>)>,
    rtt: Duration,
    timer: Pin<Box<tokio::time::Sleep>>,
}

impl Stream for Dev {
    type Item = io::Result<Vec<u8>>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            let mut rb = ReadBuf::new(&mut this.rbuf);
            match this.sock.poll_recv(cx, &mut rb)? {
                Poll::Ready(()) => {
                    let n = rb.filled().len();
                    if n > 4 {
                        let pkt = this.rbuf[4..n].to_vec();
                        if this.rtt.is_zero() {
                            return Poll::Ready(Some(Ok(pkt)));
                        }
                        this.held
                            .push_back((tokio::time::Instant::now() + this.rtt, pkt));
                    }
                }
                Poll::Pending => break,
            }
        }
        let Some(&(due, _)) = this.held.front() else {
            return Poll::Pending;
        };
        if due > tokio::time::Instant::now() {
            this.timer.as_mut().reset(due);
            ready!(this.timer.as_mut().poll(cx));
        }
        Poll::Ready(Some(Ok(this.held.pop_front().unwrap().1)))
    }
}

impl Sink<Vec<u8>> for Dev {
    type Error = io::Error;
    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
    fn start_send(self: Pin<&mut Self>, pkt: Vec<u8>) -> io::Result<()> {
        let af: u32 = if pkt.first().map(|b| b >> 4) == Some(6) {
            libc::AF_INET6
        } else {
            libc::AF_INET
        } as u32;
        let mut framed = af.to_be_bytes().to_vec();
        framed.extend_from_slice(&pkt);
        self.get_mut().pending = Some(framed);
        Ok(())
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(p) = &this.pending {
            ready!(this.sock.poll_send(cx, p))?;
            this.pending = None;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl tokio_smoltcp::device::AsyncDevice for Dev {
    fn capabilities(&self) -> &DeviceCapabilities {
        &self.caps
    }
}

// ---------------------------------------------------------------------------
// The proxy: SOCKS5, then `<n>` lines answered with n bytes; `bye` closes.
// ---------------------------------------------------------------------------

async fn serve_proxy(listener: TcpListener, live: Arc<AtomicUsize>) {
    loop {
        let (s, _) = listener.accept().await.unwrap();
        let live = live.clone();
        tokio::spawn(async move {
            let _ = serve(s, live).await;
        });
    }
}

async fn serve(mut s: tokio::net::TcpStream, live: Arc<AtomicUsize>) -> io::Result<()> {
    let mut b = [0u8; 262];
    s.read_exact(&mut b[..2]).await?;
    let n = b[1] as usize;
    s.read_exact(&mut b[..n]).await?;
    s.write_all(&[5, 0]).await?;
    s.read_exact(&mut b[..4]).await?;
    let alen = match b[3] {
        1 => 4,
        4 => 16,
        _ => {
            s.read_exact(&mut b[..1]).await?;
            b[0] as usize
        }
    };
    s.read_exact(&mut b[..alen + 2]).await?;
    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    s.set_nodelay(true)?;
    live.fetch_add(1, Ordering::SeqCst);

    let (r, mut w) = s.split();
    let mut lines = BufReader::new(r).lines();
    let zeros = vec![0u8; 64 << 10];
    while let Some(line) = lines.next_line().await? {
        if line == "bye" {
            break;
        }
        let mut left: usize = line.parse().unwrap_or(0);
        while left > 0 {
            let k = left.min(zeros.len());
            w.write_all(&zeros[..k]).await?;
            left -= k;
        }
    }
    Ok(())
}
