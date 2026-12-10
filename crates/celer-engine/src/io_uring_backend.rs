//! Linux `io_uring` transport backend.
//!
//! Uses `io-uring` `Send`/`Recv` SQEs and probes kernel/seccomp availability at runtime,
//! gracefully falling back to `epoll` when containers restrict `io_uring_setup`.

#[cfg(target_os = "linux")]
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
        ring: Option<IoUring>,
        stream: Option<std::net::TcpStream>,
        read_buf: Vec<u8>,
    }

    impl IoUringConnection {
        /// Creates a new single-connection `io_uring` executor with a 64-entry ring and 64 KiB read buffer.
        ///
        /// Returns [`CelerError::RuntimeFailure`] if `io_uring_setup` is unavailable or blocked by seccomp.
        pub fn new() -> Result<Self, CelerError> {
            let ring = IoUring::new(64).map_err(|e| {
                CelerError::RuntimeFailure(format!("io_uring_setup failed (seccomp?): {e}"))
            })?;
            Ok(Self {
                ring: Some(ring),
                stream: None,
                read_buf: vec![0u8; 64 * 1024],
            })
        }

        /// Unconditionally drops `self.ring` before closing `self.stream` so no unsubmitted SQE
        /// referencing temporary slices or closed FDs can ever survive an error return.
        fn reset_after_ring_error(&mut self) {
            self.ring = None;
            self.stream = None;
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

            if self.ring.is_none() {
                let fresh = IoUring::new(64).map_err(|_| {
                    (
                        TransportErrorKind::LocalResourceError,
                        phases,
                        clock.delta_as_nanos(t0, clock.raw()),
                    )
                })?;
                self.ring = Some(fresh);
            }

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
                let push_res = {
                    let ring = self.ring.as_mut().expect("io_uring initialized");
                    // SAFETY: `wire_req` stays alive until `submit_and_wait` completes; on any error,
                    // `reset_after_ring_error` unconditionally drops `self.ring` before returning so
                    // the pushed SQE pointer can never be submitted after `wire_req` is dropped.
                    unsafe { ring.submission().push(&send_e) }
                };
                if push_res.is_err() {
                    self.reset_after_ring_error();
                    return Err((
                        TransportErrorKind::LocalResourceError,
                        phases,
                        clock.delta_as_nanos(t0, clock.raw()),
                    ));
                }
                let cqe = loop {
                    let wait_res = self
                        .ring
                        .as_mut()
                        .expect("io_uring initialized")
                        .submit_and_wait(1);
                    match wait_res {
                        Ok(_) => {
                            if let Some(c) = self
                                .ring
                                .as_mut()
                                .expect("io_uring initialized")
                                .completion()
                                .next()
                            {
                                break c;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            self.reset_after_ring_error();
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
            let mut until_eof_status: Option<u16> = None;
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
                let push_res = {
                    let ring = self.ring.as_mut().expect("io_uring initialized");
                    // SAFETY: `self.read_buf` remains allocated and unmoved until `submit_and_wait`
                    // completes; on any error, `reset_after_ring_error` unconditionally drops
                    // `self.ring` before returning so any unsubmitted SQE is discarded.
                    unsafe { ring.submission().push(&recv_e) }
                };
                if push_res.is_err() {
                    self.reset_after_ring_error();
                    return Err((
                        TransportErrorKind::LocalResourceError,
                        phases,
                        clock.delta_as_nanos(t0, clock.raw()),
                    ));
                }
                let cqe = loop {
                    let wait_res = self
                        .ring
                        .as_mut()
                        .expect("io_uring initialized")
                        .submit_and_wait(1);
                    match wait_res {
                        Ok(_) => {
                            if let Some(c) = self
                                .ring
                                .as_mut()
                                .expect("io_uring initialized")
                                .completion()
                                .next()
                            {
                                break c;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            self.reset_after_ring_error();
                            return Err((
                                TransportErrorKind::TcpReset,
                                phases,
                                clock.delta_as_nanos(t0, clock.raw()),
                            ));
                        }
                    }
                };
                let n = cqe.result();
                if n == 0 {
                    self.stream = None;
                    if let Some(status) = until_eof_status {
                        let total_ns = clock.delta_as_nanos(t0, clock.raw());
                        phases.body_read_ns = total_ns
                            .saturating_sub(phases.tcp_connect_ns)
                            .saturating_sub(phases.req_write_ns)
                            .saturating_sub(phases.ttfb_ns);
                        return Ok((status, sent as u64, received as u64, phases, total_ns));
                    }
                    break;
                }
                if n < 0 {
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
                            crate::lean_http1::try_drain_chunked_in_slice(
                                &self.read_buf[hdr_len..received],
                            )
                            .is_ok_and(|c| c.is_some())
                        }
                        crate::lean_http1::BodyFraming::UntilEof => {
                            until_eof_status = Some(status);
                            false
                        }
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

/// Returns whether the Linux `io_uring` backend is permitted at runtime.
pub fn is_io_uring_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::probe_io_uring_available()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}
