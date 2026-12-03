use celer_core::{ArrivalDistribution, LiveControl, LoadStage, StageInterpolation};
use quanta::Clock;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Sleep threshold (50 µs): waits longer than 50 µs park in the kernel hrtimer / Tokio driver
/// rather than busy-yielding, avoiding CPU starvation of the target server at high RPS.
const SLEEP_THRESHOLD_NS: u64 = 50_000;
/// Early-wake margin for Linux `timerfd` hrtimer sleeps (30 µs) so wakeups land before deadline.
#[cfg(target_os = "linux")]
const TIMERFD_MARGIN_NS: u64 = 30_000;
/// Threshold above which non-Linux fallback wakes early (500 µs margin).
#[cfg(not(target_os = "linux"))]
const LONG_SLEEP_THRESHOLD_NS: u64 = 2_000_000;
/// Early-wake margin for non-Linux long (>2 ms) sleeps.
#[cfg(not(target_os = "linux"))]
const LONG_SLEEP_MARGIN_NS: u64 = 500_000;
/// Final synchronous TSC spin threshold (5 µs) for microsecond arrival precision.
const FINAL_SPIN_NS: u64 = 5_000;
/// Epoch interval (10 ms) for reading `LiveControl` or staged interpolation without hot-path atomics.
const CONTROL_EPOCH_NS: u64 = 10_000_000;

#[cfg(target_os = "linux")]
enum TimerFdState {
    Uninitialized,
    Ready(tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>),
    Unavailable,
}

/// High-precision open-loop TSC pacer with hybrid hrtimer sleep + spin and worker phase staggering.
pub struct Pacer {
    clock: Clock,
    distribution: ArrivalDistribution,
    rng: SmallRng,
    worker_count: usize,
    base_rate_per_worker: f64,
    current_rate_per_worker: f64,
    next_deadline_ns: u64,
    start_raw: u64,
    last_epoch_ns: u64,
    stages: Option<Vec<LoadStage>>,
    #[cfg(target_os = "linux")]
    timerfd: TimerFdState,
    pub delayed_ticks: u64,
}

/// Output of each pacer tick for Coordinated Omission accounting.
#[derive(Debug, Clone, Copy)]
pub struct PacerTick {
    /// Ideal arrival timestamp relative to run start (ns).
    pub scheduled_at_ns: u64,
    /// Actual dispatch timestamp relative to run start (ns).
    pub dispatched_at_ns: u64,
    /// Expected inter-arrival interval (ns) for `record_corrected_value`.
    pub expected_interval_ns: u64,
}

impl Pacer {
    /// Creates a new per-worker pacer with deterministic phase staggering `(worker_idx / W) * (1 / R_w)`.
    pub fn new(
        clock: Clock,
        total_rate_rps: f64,
        worker_idx: usize,
        worker_count: usize,
        distribution: ArrivalDistribution,
        seed: Option<u64>,
        stages: Option<Vec<LoadStage>>,
    ) -> Self {
        let w = worker_count.max(1);
        let initial_total = if let Some(st) = &stages {
            st.first().map_or(total_rate_rps, |s| s.target).max(0.01)
        } else {
            total_rate_rps.max(0.01)
        };
        let rate_w = (initial_total / w as f64).max(1e-6);
        let interval_ns = (1_000_000_000.0 / rate_w) as u64;
        let phase_offset_ns = ((worker_idx as f64 / w as f64) * interval_ns as f64) as u64;

        let effective_seed = seed
            .unwrap_or(0x517C_C1B7_2722_0A95)
            .wrapping_add((worker_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let rng = SmallRng::seed_from_u64(effective_seed);

        let start_raw = clock.raw();
        Self {
            clock,
            distribution,
            rng,
            worker_count: w,
            base_rate_per_worker: rate_w,
            current_rate_per_worker: rate_w,
            next_deadline_ns: phase_offset_ns,
            start_raw,
            last_epoch_ns: 0,
            stages,
            #[cfg(target_os = "linux")]
            timerfd: TimerFdState::Uninitialized,
            delayed_ticks: 0,
        }
    }

    /// Resets the pacer origin at the warmup boundary.
    pub fn reset_origin(&mut self, worker_idx: usize) {
        self.start_raw = self.clock.raw();
        self.last_epoch_ns = 0;
        self.delayed_ticks = 0;
        let interval_ns = (1_000_000_000.0 / self.current_rate_per_worker.max(1e-6)) as u64;
        self.next_deadline_ns =
            ((worker_idx as f64 / self.worker_count as f64) * interval_ns as f64) as u64;
    }

    /// Waits until the next scheduled dispatch using hybrid async sleep + TSC spin.
    /// Returns `None` if cancelled before the tick fires.
    pub async fn next_tick(
        &mut self,
        control: &LiveControl,
        cancel: &CancellationToken,
    ) -> Option<PacerTick> {
        loop {
            if cancel.is_cancelled() {
                return None;
            }

            let now_ns = self.clock.delta_as_nanos(self.start_raw, self.clock.raw());

            // Refresh rate from stages or LiveControl once per 10ms epoch (zero per-request atomics).
            if now_ns.saturating_sub(self.last_epoch_ns) >= CONTROL_EPOCH_NS {
                self.last_epoch_ns = now_ns;
                if control.is_paused() {
                    tokio::select! {
                        _ = cancel.cancelled() => return None,
                        _ = tokio::time::sleep(Duration::from_millis(10)) => continue,
                    }
                }
                self.update_rate(now_ns, control);
            }

            let dispatched_at_ns = if now_ns < self.next_deadline_ns {
                let remaining_ns = self.next_deadline_ns - now_ns;
                if remaining_ns > SLEEP_THRESHOLD_NS {
                    if !self.sleep_precise(remaining_ns, cancel).await {
                        return None;
                    }
                    continue;
                } else if remaining_ns > FINAL_SPIN_NS {
                    tokio::task::yield_now().await;
                    continue;
                } else {
                    loop {
                        let t = self.clock.delta_as_nanos(self.start_raw, self.clock.raw());
                        if t >= self.next_deadline_ns {
                            break t;
                        }
                        std::hint::spin_loop();
                    }
                }
            } else {
                if now_ns - self.next_deadline_ns > 1_000_000 {
                    self.delayed_ticks += 1;
                }
                now_ns
            };
            let scheduled_at_ns = self.next_deadline_ns;
            let expected_interval_ns = self.sample_interval_ns();
            self.next_deadline_ns = self.next_deadline_ns.saturating_add(expected_interval_ns);

            return Some(PacerTick {
                scheduled_at_ns,
                dispatched_at_ns,
                expected_interval_ns,
            });
        }
    }

    /// Parks the pacer task until shortly before the deadline. Returns `false` if cancelled.
    /// On Linux, uses a single per-pacer `timerfd` (`CLOCK_MONOTONIC`) for ~20–50 µs hrtimer
    /// accuracy at 0% idle CPU, avoiding Tokio's 1 ms timer-wheel granularity.
    async fn sleep_precise(&mut self, remaining_ns: u64, cancel: &CancellationToken) -> bool {
        #[cfg(target_os = "linux")]
        {
            if matches!(self.timerfd, TimerFdState::Uninitialized) {
                self.timerfd = init_timerfd();
            }
            if let TimerFdState::Ready(ref afd) = self.timerfd {
                let arm_ns = remaining_ns.saturating_sub(TIMERFD_MARGIN_NS).max(1_000);
                if arm_timerfd(afd.get_ref(), arm_ns) {
                    loop {
                        let readable = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return false,
                            r = afd.readable() => r,
                        };
                        match readable {
                            Ok(mut guard) => {
                                let mut expirations = 0u64;
                                // SAFETY: `afd` owns a valid non-blocking timerfd; `expirations` is an 8-byte stack buffer.
                                let n = unsafe {
                                    libc::read(
                                        std::os::fd::AsRawFd::as_raw_fd(afd.get_ref()),
                                        (&mut expirations as *mut u64).cast::<libc::c_void>(),
                                        size_of::<u64>(),
                                    )
                                };
                                if n == size_of::<u64>() as isize {
                                    // Clear readiness so the next arm waits for a fresh kernel expiration.
                                    guard.clear_ready();
                                    return true;
                                }
                                let err = std::io::Error::last_os_error();
                                if err.kind() == std::io::ErrorKind::WouldBlock {
                                    guard.clear_ready();
                                    continue;
                                }
                                return true;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => false,
                _ = tokio::time::sleep(Duration::from_nanos(remaining_ns)) => true,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let sleep_ns = if remaining_ns > LONG_SLEEP_THRESHOLD_NS {
                remaining_ns.saturating_sub(LONG_SLEEP_MARGIN_NS)
            } else {
                remaining_ns
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => false,
                _ = tokio::time::sleep(Duration::from_nanos(sleep_ns)) => true,
            }
        }
    }

    fn update_rate(&mut self, now_ns: u64, control: &LiveControl) {
        if let Some(stages) = &self.stages {
            let total_rps = evaluate_stage_target(stages, Duration::from_nanos(now_ns));
            self.current_rate_per_worker = (total_rps / self.worker_count as f64).max(1e-6);
            return;
        }
        let live_rps = control.target_rps();
        if live_rps > 0.0 {
            self.current_rate_per_worker = (live_rps / self.worker_count as f64).max(1e-6);
        } else {
            self.current_rate_per_worker = self.base_rate_per_worker;
        }
    }

    #[inline]
    fn sample_interval_ns(&mut self) -> u64 {
        let mean_ns = 1_000_000_000.0 / self.current_rate_per_worker.max(1e-6);
        match self.distribution {
            ArrivalDistribution::Uniform => (mean_ns as u64).max(1),
            ArrivalDistribution::Poisson => {
                // Exponential inter-arrival time: Δt = -ln(U) / R_w
                let u: f64 = self.rng.gen_range(f64::EPSILON..1.0);
                ((-u.ln() * mean_ns) as u64).max(1)
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn init_timerfd() -> TimerFdState {
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: `timerfd_create` with valid clock/flags returns a new owned fd or -1 on error.
    let fd = unsafe {
        libc::timerfd_create(
            libc::CLOCK_MONOTONIC,
            libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
        )
    };
    if fd < 0 {
        return TimerFdState::Unavailable;
    }
    // SAFETY: `fd` was just returned as a valid owned file descriptor by `timerfd_create`.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `owned` is a freshly created `OwnedFd` with exclusive ownership; it remains
    // open and valid for the entire lifetime of the returned `AsyncFd`.
    match unsafe { tokio::io::unix::AsyncFd::register(owned) } {
        Ok(afd) => TimerFdState::Ready(afd),
        Err(_) => TimerFdState::Unavailable,
    }
}

#[cfg(target_os = "linux")]
fn arm_timerfd(fd: &std::os::fd::OwnedFd, delay_ns: u64) -> bool {
    let spec = libc::itimerspec {
        it_interval: libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        it_value: libc::timespec {
            tv_sec: (delay_ns / 1_000_000_000) as libc::time_t,
            tv_nsec: (delay_ns % 1_000_000_000) as libc::c_long,
        },
    };
    // SAFETY: `fd` is a valid owned timerfd and `spec` is a valid initialized `itimerspec`.
    unsafe {
        libc::timerfd_settime(
            std::os::fd::AsRawFd::as_raw_fd(fd),
            0,
            &spec,
            std::ptr::null_mut(),
        ) == 0
    }
}

/// Evaluates target RPS or VU count at `elapsed` along a staged load profile.
pub fn evaluate_stage_target(stages: &[LoadStage], elapsed: Duration) -> f64 {
    if stages.is_empty() {
        return 0.0;
    }
    let mut cursor = Duration::ZERO;
    let mut prev_target = stages[0].target;

    for (idx, stage) in stages.iter().enumerate() {
        let end = cursor + stage.duration;
        if elapsed <= end {
            if idx == 0 {
                // Ramp from 0 to first stage target or hold if step
                return match stage.interpolation {
                    StageInterpolation::Step => stage.target,
                    StageInterpolation::Linear => {
                        let frac = if stage.duration.is_zero() {
                            1.0
                        } else {
                            (elapsed.as_secs_f64() / stage.duration.as_secs_f64()).clamp(0.0, 1.0)
                        };
                        (stage.target * frac).max(0.01)
                    }
                };
            }
            return match stage.interpolation {
                StageInterpolation::Step => stage.target,
                StageInterpolation::Linear => {
                    let into = elapsed.saturating_sub(cursor);
                    let frac = if stage.duration.is_zero() {
                        1.0
                    } else {
                        (into.as_secs_f64() / stage.duration.as_secs_f64()).clamp(0.0, 1.0)
                    };
                    prev_target + (stage.target - prev_target) * frac
                }
            };
        }
        cursor = end;
        prev_target = stage.target;
    }

    stages.last().map_or(0.0, |s| s.target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_linear_interpolation() {
        let stages = vec![
            LoadStage {
                duration: Duration::from_secs(10),
                target: 100.0,
                interpolation: StageInterpolation::Linear,
            },
            LoadStage {
                duration: Duration::from_secs(10),
                target: 300.0,
                interpolation: StageInterpolation::Linear,
            },
        ];
        assert!((evaluate_stage_target(&stages, Duration::from_secs(5)) - 50.0).abs() < 1e-6);
        assert!((evaluate_stage_target(&stages, Duration::from_secs(15)) - 200.0).abs() < 1e-6);
    }
}
