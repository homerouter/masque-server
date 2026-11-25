use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use super::bench_udp::InFlight;
use super::benchmark_io;
use super::quic_client::BUF_SIZE;
#[cfg(target_os = "macos")]
use super::quic_client::bind_udp_socket_to_requested_interface;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::quic_client::tune_udp_socket_buffers;

pub(crate) fn connect_echo_socket(echo_addr: &str) -> Result<UdpSocket> {
    let peer: SocketAddr = echo_addr.parse().context("parse echo server addr")?;
    let bind_addr = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_addr)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    tune_udp_socket_buffers(&socket);
    // Keep the direct baseline on the same underlay as the QUIC client.
    #[cfg(target_os = "macos")]
    bind_udp_socket_to_requested_interface(&socket)?;
    socket.connect(peer)?;
    Ok(socket)
}

pub(crate) fn run_echo_server(bind_addr: &str) -> Result<()> {
    let tcp_listener = TcpListener::bind(bind_addr)
        .with_context(|| format!("bind TCP echo server at {bind_addr}"))?;
    std::thread::spawn(move || {
        for stream in tcp_listener.incoming() {
            match stream {
                Ok(mut stream) => {
                    std::thread::spawn(move || {
                        let mut buffer = [0_u8; BUF_SIZE];
                        loop {
                            match stream.read(&mut buffer) {
                                Ok(0) => return,
                                Ok(len) => {
                                    if stream.write_all(&buffer[..len]).is_err() {
                                        return;
                                    }
                                }
                                Err(_) => return,
                            }
                        }
                    });
                }
                Err(_) => return,
            }
        }
    });

    let socket = UdpSocket::bind(bind_addr)
        .with_context(|| format!("bind UDP echo server at {bind_addr}"))?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    tune_udp_socket_buffers(&socket);
    run_udp_echo_loop(&socket, None)
}

#[cfg(not(target_os = "linux"))]
fn run_udp_echo_loop(socket: &UdpSocket, stop: Option<&AtomicBool>) -> Result<()> {
    use std::sync::atomic::Ordering;
    if stop.is_some() {
        socket.set_read_timeout(Some(Duration::from_millis(20)))?;
    }
    let mut buf = [0u8; BUF_SIZE];
    loop {
        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Ok(());
        }
        let (len, peer) = match socket.recv_from(&mut buf) {
            Ok(packet) => packet,
            Err(error)
                if stop.is_some()
                    && matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
            {
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Ok(());
        }
        let sent = socket.send_to(&buf[..len], peer)?;
        if sent != len {
            bail!("short UDP echo send: {sent}/{len}");
        }
    }
}

#[cfg(target_os = "linux")]
fn run_udp_echo_loop(socket: &UdpSocket, stop: Option<&AtomicBool>) -> Result<()> {
    linux_echo::run(socket, stop)
}

#[cfg(target_os = "linux")]
mod linux_echo {
    use std::io;
    use std::mem::MaybeUninit;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};

    use anyhow::{Result, ensure};

    use super::BUF_SIZE;

    const BATCH_SIZE: usize = 64;
    // Advance the slot start by one cache line modulo 4 KiB to spread
    // consecutive slots across cache sets.
    const SLOT_STRIDE: usize = ((BUF_SIZE + 63) & !63) + 64;

    pub(super) fn run(socket: &UdpSocket, stop: Option<&AtomicBool>) -> Result<()> {
        socket.set_nonblocking(true)?;
        let mut storage = vec![0u8; SLOT_STRIDE * BATCH_SIZE];
        // SAFETY: zero-initialized `sockaddr_storage` values hold no pointers.
        let mut addrs: [libc::sockaddr_storage; BATCH_SIZE] =
            [unsafe { std::mem::zeroed() }; BATCH_SIZE];

        loop {
            if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                return Ok(());
            }

            let (count, meta) = {
                let mut iovecs = [MaybeUninit::<libc::iovec>::uninit(); BATCH_SIZE];
                let mut messages = [MaybeUninit::<libc::mmsghdr>::uninit(); BATCH_SIZE];
                for (((slot, addr), iovec_slot), msg_slot) in storage
                    .chunks_exact_mut(SLOT_STRIDE)
                    .zip(addrs.iter_mut())
                    .zip(iovecs.iter_mut())
                    .zip(messages.iter_mut())
                {
                    let iovec_ptr: *mut libc::iovec = iovec_slot.write(libc::iovec {
                        iov_base: slot.as_mut_ptr().cast(),
                        iov_len: BUF_SIZE,
                    });
                    // SAFETY: all-zero `msghdr` clears optional pointers and musl
                    // ABI padding before setting the non-empty address/iov fields.
                    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
                    hdr.msg_name = (addr as *mut libc::sockaddr_storage).cast();
                    hdr.msg_namelen =
                        std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                    hdr.msg_iov = iovec_ptr;
                    hdr.msg_iovlen = 1;
                    msg_slot.write(libc::mmsghdr {
                        msg_hdr: hdr,
                        msg_len: 0,
                    });
                }

                // SAFETY: all `BATCH_SIZE` `messages` entries and their referenced
                // `addrs`, `iovecs`, and disjoint `storage` slices stay live for
                // the duration of this nonblocking syscall.
                let result = unsafe {
                    libc::recvmmsg(
                        socket.as_raw_fd(),
                        messages.as_mut_ptr().cast::<libc::mmsghdr>(),
                        BATCH_SIZE as libc::c_uint,
                        libc::MSG_DONTWAIT as _,
                        std::ptr::null_mut(),
                    )
                };
                if result < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::WouldBlock {
                        wait_poll(socket, libc::POLLIN, stop.is_some())?;
                        continue;
                    }
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error.into());
                }
                if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                    return Ok(());
                }

                let count = (result as usize).min(BATCH_SIZE);
                let mut meta = [(0usize, 0 as libc::socklen_t, false); BATCH_SIZE];
                for (slot, message) in meta.iter_mut().zip(messages.iter().take(count)) {
                    // SAFETY: `recvmmsg` populated the first `count` initialized headers.
                    let msg = unsafe { message.assume_init_ref() };
                    let truncated = (msg.msg_hdr.msg_flags & libc::MSG_TRUNC) != 0;
                    *slot = (
                        (msg.msg_len as usize).min(BUF_SIZE),
                        msg.msg_hdr.msg_namelen,
                        truncated,
                    );
                }
                (count, meta)
            };

            let mut send_iovecs = [MaybeUninit::<libc::iovec>::uninit(); BATCH_SIZE];
            let mut send_msgs = [MaybeUninit::<libc::mmsghdr>::uninit(); BATCH_SIZE];
            let mut send_iov_iter = send_iovecs.iter_mut();
            let mut send_msg_iter = send_msgs.iter_mut();
            let mut send_count = 0usize;

            for ((slot, addr), &(len, namelen, truncated)) in storage
                .chunks_exact_mut(SLOT_STRIDE)
                .zip(addrs.iter_mut())
                .zip(meta.iter().take(count))
            {
                if truncated {
                    continue;
                }
                let iovec_ptr: *mut libc::iovec = send_iov_iter
                    .next()
                    .expect("send iovec slot within BATCH_SIZE")
                    .write(libc::iovec {
                        iov_base: slot.as_mut_ptr().cast(),
                        iov_len: len,
                    });
                // SAFETY: all-zero `msghdr` clears optional pointers and musl
                // ABI padding before setting destination and payload pointers.
                let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
                hdr.msg_name = (addr as *mut libc::sockaddr_storage).cast();
                hdr.msg_namelen = namelen;
                hdr.msg_iov = iovec_ptr;
                hdr.msg_iovlen = 1;
                send_msg_iter
                    .next()
                    .expect("send mmsghdr slot within BATCH_SIZE")
                    .write(libc::mmsghdr {
                        msg_hdr: hdr,
                        msg_len: 0,
                    });
                send_count += 1;
            }

            let mut offset = 0usize;
            while offset < send_count {
                let remaining = send_count - offset;
                // SAFETY: `send_msgs[offset..send_count]` holds initialized headers
                // pointing to disjoint live `addrs`, `send_iovecs`, and `storage`
                // slices for the syscall. Use `SYS_sendmmsg` to batch under musl.
                let sent = unsafe {
                    libc::syscall(
                        libc::SYS_sendmmsg,
                        socket.as_raw_fd(),
                        send_msgs[offset..].as_mut_ptr().cast::<libc::mmsghdr>(),
                        remaining as libc::c_uint,
                        libc::MSG_DONTWAIT,
                    )
                };
                if sent < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::WouldBlock {
                        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                            return Ok(());
                        }
                        wait_poll(socket, libc::POLLOUT, stop.is_some())?;
                        continue;
                    }
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error.into());
                }
                let sent = sent as usize;
                ensure!(sent > 0, "UDP echo sendmmsg accepted no packets");
                offset += sent;
            }
        }
    }

    fn wait_poll(socket: &UdpSocket, events: libc::c_short, bounded: bool) -> io::Result<()> {
        let mut pfd = libc::pollfd {
            fd: socket.as_raw_fd(),
            events,
            revents: 0,
        };
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 20_000_000,
        };
        let timeout_ptr = if bounded {
            &timeout as *const libc::timespec
        } else {
            std::ptr::null()
        };
        // SAFETY: `pfd` (and optional `timeout`) remain live throughout `ppoll`.
        let result = unsafe { libc::ppoll(&mut pfd, 1, timeout_ptr, std::ptr::null()) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        Ok(())
    }
}

/// Exercise the same echo process without MASQUE/QUIC so the benchmark can
/// distinguish proxy overhead from the load generator and echo-server ceiling.
pub(crate) fn run_direct_echo_throughput(
    echo_addr: &str,
    payload_size: usize,
    duration: Duration,
    window: usize,
    expiry: Duration,
) -> Result<(u64, u64, u64)> {
    let socket = connect_echo_socket(echo_addr)?;
    socket.set_nonblocking(true)?;

    let started = Instant::now();
    let deadline = started + duration;
    let drain_deadline = deadline + expiry;
    let mut payload = vec![0x5a; payload_size];
    let mut recv_buf = [0u8; BUF_SIZE];
    let mut in_flight = InFlight::with_capacity(window);
    let mut next_sequence = 0_u64;
    let mut sent = 0_u64;
    let mut received = 0_u64;
    let mut expired = 0_u64;

    while Instant::now() < drain_deadline {
        let mut made_progress = false;
        let mut send_blocked = false;
        loop {
            match socket.recv(&mut recv_buf) {
                Ok(len) => {
                    if len >= 8 {
                        let sequence = u64::from_be_bytes(recv_buf[..8].try_into().unwrap());
                        if in_flight.remove(&sequence) {
                            received += 1;
                        }
                    }
                    made_progress = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }

        let now = Instant::now();
        expired += in_flight.expire(now, expiry);

        while now < deadline && in_flight.len() < window {
            payload[..8].copy_from_slice(&next_sequence.to_be_bytes());
            match socket.send(&payload) {
                Ok(len) if len == payload.len() => {
                    in_flight.insert(next_sequence, Instant::now());
                    next_sequence += 1;
                    sent += 1;
                    made_progress = true;
                }
                Ok(len) => bail!("short UDP send: {len}/{}", payload.len()),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    send_blocked = true;
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }

        if now >= deadline && in_flight.is_empty() {
            break;
        }
        if !made_progress {
            let mut wake = if now < deadline {
                deadline
            } else {
                drain_deadline
            };
            if let Some(expires) = in_flight.next_expiry(expiry) {
                wake = wake.min(expires);
            }
            benchmark_io::wait((&socket, send_blocked), None, wake)?;
        }
    }

    expired += in_flight.len() as u64;
    Ok((sent, received, expired))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, atomic::Ordering};

    use super::*;

    #[test]
    fn udp_echo_loop_echoes_multi_client_bursts() {
        let server_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        tune_udp_socket_buffers(&server_socket);
        let server_addr = server_socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_worker = Arc::clone(&stop);
        let handle =
            std::thread::spawn(move || run_udp_echo_loop(&server_socket, Some(&stop_worker)));

        let clients = [
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
        ];
        for client in &clients {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tune_udp_socket_buffers(client);
            client.connect(server_addr).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }

        // Queue 80 packets across two clients before reading so Linux exercises
        // a full 64-packet recvmmsg/sendmmsg batch plus a trailing 16-packet batch.
        for payload_len in [64usize, 1200] {
            for (client_idx, client) in clients.iter().enumerate() {
                for seq in 0..40u8 {
                    let mut payload = vec![0x55 ^ seq; payload_len];
                    payload[0] = client_idx as u8 + 1;
                    payload[1] = seq;
                    assert_eq!(client.send(&payload).unwrap(), payload_len);
                }
            }
            for (client_idx, client) in clients.iter().enumerate() {
                let mut reply = [0u8; 2048];
                for seq in 0..40u8 {
                    let len = client.recv(&mut reply).unwrap();
                    let mut expected = vec![0x55 ^ seq; payload_len];
                    expected[0] = client_idx as u8 + 1;
                    expected[1] = seq;
                    assert_eq!(&reply[..len], expected.as_slice());
                }
            }
        }

        stop.store(true, Ordering::Relaxed);
        let _ = clients[0].send(&[0u8; 4]);
        handle
            .join()
            .expect("echo server thread panicked")
            .expect("echo loop exited with error");
    }
}

// ---------------------------------------------------------------------------
// Server readiness check
// ---------------------------------------------------------------------------
