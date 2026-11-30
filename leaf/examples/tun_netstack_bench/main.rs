//! Memory and throughput harness for the TUN-side (tun2socks) smoltcp netstack.
//!
//! macOS only, no root. Two processes, so the footprint measured is leaf's alone:
//!
//! * the extension: leaf with a tun inbound on one end of a SOCK_DGRAM
//!   socketpair (one packet per datagram behind the 4-byte AF header, which is
//!   utun's framing) and a socks outbound to the driver. This is Picard's TUN
//!   topology, on the single-thread runtime `px_start` uses;
//! * the driver: plays the device's kernel (a smoltcp stack on the other end
//!   of the socketpair, with buffers large enough never to be the limit) and
//!   Picard's local proxy (a SOCKS5 server that answers each request line `<n>`
//!   with n bytes, and closes first on `bye`, as Picard does with
//!   `Connection: close`).
//!
//! Footprint is the extension's phys_footprint, the number jetsam enforces,
//! read with proc_pid_rusage.
//!
//!   cargo run --release -p leaf --features picard --example tun_netstack_bench -- 16 32 64 128 320
//!
//! Arguments are per-flow buffer sizes in KiB (320 means the crate default,
//! 0x3FFF * 20). Every NETSTACK_* variable in the environment reaches the
//! extension, so channel depths, the socket cap and TIME-WAIT are varied the
//! same way (NETSTACK_TCP_TIME_WAIT_MS=10000 reproduces smoltcp's own 10 s).
//!
//!   BENCH_BYTES            single-flow transfer, default 64 MiB
//!   BENCH_RTT_US           device <-> extension round trip added on the device
//!                          side, default 0; tokio's 1 ms timer rounds it up,
//!                          so 1000 measures as ~2.3 ms effective
//!   BENCH_CHURN_RATE       Connection: close requests per second, default 50
//!   BENCH_THROUGHPUT_ONLY  stop after the throughput rows
//!
//! "live" columns count flows whose buffers are still allocated, from
//! `heap`, which is the reliable number: phys_footprint also carries pages
//! macOS malloc keeps after a free.

// Footprint and live-flow counts come from proc_pid_rusage and `heap`, so the
// harness exists on macOS only; elsewhere it builds to a stub.
#[cfg(target_os = "macos")]
include!("bench.rs");

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("tun_netstack_bench runs on macOS only");
}
