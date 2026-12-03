//! Optional Linux `io_uring` transport backend (`--features io-uring`).
//!
//! Uses `io-uring` `Send`/`Recv` SQEs and probes kernel/seccomp availability at runtime,
//! gracefully falling back to `epoll` when containers restrict `io_uring_setup`.

#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub mod linux {
    use celer_core::{CelerError, PhaseTimings, TransportErrorKind};
    use io_uring::{IoUring, opcode, types};
    use quanta::Clock;
    use std::net::SocketAddr;
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    /// Probes whether `io_uring_setup` is permitted by the current kernel and seccomp profile.
    pub fn probe_io_uring_available() -> bool {
        IoUring::new(8).is_ok()
    }

    /// Single-connection `io_uring` HTTP/1.1 executor.
    pub struct IoUringConnection {
        ring: IoUring,
        stream: Option<std::net::TcpStream>,
        read_buf: Vec<u8>,
    }

    impl IoUringConnection {
        pub fn new() -> Result<Self, CelerError> {
            let ring = IoUring::new(64).map_err(|e| {
                CelerError::RuntimeFailure(format!("io_uring_setup failed (seccomp?): {e}"))
            })?;
            Ok(Self {
                ring,
                stream: None,
                read_buf: vec![0u8; 64 * 1024],
            })
        }

        /// Executes one HTTP/1.1 request over `io_uring` `Send` + `Recv` SQEs.
        #[allow(clippy::type_complexity)]
        pub fn execute(
            &mut self,
            addr: SocketAddr,
            wire_req: &[u8],
            timeout: Duration,
            clock: &Clock,
        ) -> Result<(u16, u64, u64, PhaseTimings, u64), (TransportErrorKind, PhaseTimings, u64)>
        {
            let t0 = clock.raw();
            let mut phases = PhaseTimings::default();

            if self.stream.is_none() {
                let t_tcp = clock.raw();
                let s = std::net::TcpStream::connect_timeout(&addr, timeout).map_err(|_| {
                    (
                        TransportErrorKind::TcpRefused,
                        phases,
                        clock.delta_as_nanos(t0, clock.raw()),
                    )
                })?;
                let _ = s.set_nodelay(true);
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                phases.tcp_connect_ns = clock.delta_as_nanos(t_tcp, clock.raw());
                phases.connection_reused = false;
                self.stream = Some(s);
            } else {
                phases.connection_reused = true;
            }

            let fd = types::Fd(self.stream.as_ref().unwrap().as_raw_fd());

            // Submit write via io_uring Send SQE
            let t_write = clock.raw();
            let mut sent = 0usize;
            while sent < wire_req.len() {
                let send_e = opcode::Send::new(
                    fd,
                    wire_req[sent..].as_ptr(),
                    (wire_req.len() - sent) as u32,
                )
                .build()
                .user_data(1);
                // SAFETY: `wire_req` stays alive and pinned on stack/heap until `submit_and_wait` completes.
                if unsafe { self.ring.submission().push(&send_e) }.is_err() {
                    self.stream = None;
                    return Err((
                        TransportErrorKind::LocalResourceError,
                        phases,
                        clock.delta_as_nanos(t0, clock.raw()),
                    ));
                }
                let cqe = loop {
                    match self.ring.submit_and_wait(1) {
                        Ok(_) => {
                            if let Some(c) = self.ring.completion().next() {
                                break c;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            self.stream = None;
                            return Err((
                                TransportErrorKind::TcpReset,
                                phases,
                                clock.delta_as_nanos(t0, clock.raw()),
                            ));
                        }
                    }
                };
                if cqe.result() <= 0 {
                    self.stream = None;
                    return Err((
                        TransportErrorKind::TcpReset,
                        phases,
                        clock.delta_as_nanos(t0, clock.raw()),
                    ));
                }
                sent += cqe.result() as usize;
            }
            phases.req_write_ns = clock.delta_as_nanos(t_write, clock.raw());

            // Submit read via io_uring Recv SQE
            let t_ttfb = clock.raw();
            let mut received = 0usize;
            let mut first_byte_seen = false;
            loop {
                if received >= self.read_buf.len() {
                    let next_len = (self.read_buf.len() * 2).min(4 * 1024 * 1024);
                    if next_len == self.read_buf.len() {
                        self.stream = None;
                        break;
                    }
                    self.read_buf.resize(next_len, 0);
                }
                let recv_e = opcode::Recv::new(
                    fd,
                    self.read_buf[received..].as_mut_ptr(),
                    (self.read_buf.len() - received) as u32,
                )
                .build()
                .user_data(2);
                // SAFETY: `self.read_buf` remains allocated and unmoved until `submit_and_wait` completes.
                if unsafe { self.ring.submission().push(&recv_e) }.is_err() {
                    self.stream = None;
                    return Err((
                        TransportErrorKind::LocalResourceError,
                        phases,
                        clock.delta_as_nanos(t0, clock.raw()),
                    ));
                }
                let cqe = loop {
                    match self.ring.submit_and_wait(1) {
                        Ok(_) => {
                            if let Some(c) = self.ring.completion().next() {
                                break c;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            self.stream = None;
                            return Err((
                                TransportErrorKind::TcpReset,
                                phases,
                                clock.delta_as_nanos(t0, clock.raw()),
                            ));
                        }
                    }
                };
                let n = cqe.result();
                if n <= 0 {
                    self.stream = None;
                    break;
                }
                if !first_byte_seen {
                    phases.ttfb_ns = clock.delta_as_nanos(t_ttfb, clock.raw());
                    first_byte_seen = true;
                }
                received += n as usize;

                if let Ok(Some((status, hdr_len, framing, keep_alive, _))) =
                    crate::lean_http1::parse_response_headers(&self.read_buf[..received])
                {
                    let complete = match framing {
                        crate::lean_http1::BodyFraming::ContentLength(cl) => {
                            received >= hdr_len + cl
                        }
                        crate::lean_http1::BodyFraming::Chunked => {
                            crate::lean_http1::try_drain_chunked_in_slice(&self.read_buf[hdr_len..received])
                                .is_ok_and(|c| c.is_some())
                        }
                        crate::lean_http1::BodyFraming::UntilEof => false,
                    };
                    if complete {
                        if !keep_alive {
                            self.stream = None;
                        }
                        let total_ns = clock.delta_as_nanos(t0, clock.raw());
                        phases.body_read_ns = total_ns
                            .saturating_sub(phases.tcp_connect_ns)
                            .saturating_sub(phases.req_write_ns)
                            .saturating_sub(phases.ttfb_ns);
                        return Ok((status, sent as u64, received as u64, phases, total_ns));
                    }
                }
            }

            Err((
                TransportErrorKind::ProtocolError,
                phases,
                clock.delta_as_nanos(t0, clock.raw()),
            ))
        }
    }
}

/// Returns whether the `io_uring` backend is compiled in and permitted at runtime.
pub fn is_io_uring_supported() -> bool {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    {
        linux::probe_io_uring_available()
    }
    #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
    {
        false
    }
}
