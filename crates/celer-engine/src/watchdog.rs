use celer_core::ClientTelemetry;
use quanta::Clock;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Shared atomic counters updated only on exceptional local-resource events (zero steady-state overhead).
#[derive(Debug, Default)]
pub struct WatchdogCounters {
    pub fd_exhaustion: AtomicU64,
    pub port_exhaustion: AtomicU64,
}

/// Output produced by the background generator self-saturation watchdog.
#[derive(Debug, Default)]
pub struct WatchdogReport {
    pub telemetry: ClientTelemetry,
    pub saturation_reasons: Vec<String>,
}

/// Background generator self-saturation watchdog (see ADR 0003).
///
/// Monitors:
/// 1. Scheduler lag (10ms timer drift p99 > 5ms)
/// 2. Process CPU utilization (> 85% for >= 3 consecutive 250ms samples)
/// 3. Socket / FD exhaustion (`EMFILE`/`ENFILE`/`EADDRNOTAVAIL` > 0)
pub struct SaturationWatchdog {
    handle: JoinHandle<WatchdogReport>,
}

impl SaturationWatchdog {
    pub fn spawn(
        allocated_threads: usize,
        counters: Arc<WatchdogCounters>,
        cancel: CancellationToken,
    ) -> Self {
        let handle =
            tokio::spawn(
                async move { run_watchdog(allocated_threads.max(1), counters, cancel).await },
            );
        Self { handle }
    }

    pub async fn finish(self) -> WatchdogReport {
        self.handle.await.unwrap_or_default()
    }
}

async fn run_watchdog(
    allocated_threads: usize,
    counters: Arc<WatchdogCounters>,
    cancel: CancellationToken,
) -> WatchdogReport {
    let clock = Clock::new();
    const MAX_CPU_SAMPLES: usize = 1024;
    const MAX_LAG_SAMPLES: usize = 4096;
    let mut cpu_samples = Vec::with_capacity(64);
    let mut cpu_idx = 0usize;
    let mut lag_samples_ms = Vec::with_capacity(256);
    let mut lag_idx = 0usize;
    let mut high_cpu_streak = 0usize;
    let mut cpu_saturated = false;
    let mut peak_rss_bytes = 0u64;

    let mut prev_cpu_us = sample_process_cpu_us();
    let mut prev_wall_raw = clock.raw();

    // Sample scheduler lag every 10ms, aggregate CPU every 25 ticks (~250ms).
    let mut tick_count = 0u64;
    let interval_ns = 10_000_000u64;

    loop {
        let before = clock.raw();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
        let elapsed_ns = clock.delta_as_nanos(before, clock.raw());
        let drift_ns = elapsed_ns.saturating_sub(interval_ns);
        let drift_ms = drift_ns as f64 / 1_000_000.0;
        if lag_samples_ms.len() < MAX_LAG_SAMPLES {
            lag_samples_ms.push(drift_ms);
        } else {
            lag_samples_ms[lag_idx] = drift_ms;
            lag_idx = (lag_idx + 1) % MAX_LAG_SAMPLES;
        }

        tick_count += 1;
        if tick_count % 25 == 0 {
            let now_raw = clock.raw();
            let wall_us = (clock.delta_as_nanos(prev_wall_raw, now_raw) / 1_000).max(1);
            let now_cpu_us = sample_process_cpu_us();
            let delta_cpu_us = now_cpu_us.saturating_sub(prev_cpu_us);
            prev_cpu_us = now_cpu_us;
            prev_wall_raw = now_raw;

            let cpu_pct =
                (delta_cpu_us as f64 / (wall_us as f64 * allocated_threads as f64)) * 100.0;
            if cpu_samples.len() < MAX_CPU_SAMPLES {
                cpu_samples.push(cpu_pct);
            } else {
                cpu_samples[cpu_idx] = cpu_pct;
                cpu_idx = (cpu_idx + 1) % MAX_CPU_SAMPLES;
            }
            if cpu_pct > 85.0 {
                high_cpu_streak += 1;
                if high_cpu_streak >= 3 {
                    cpu_saturated = true;
                }
            } else {
                high_cpu_streak = 0;
            }
            peak_rss_bytes = peak_rss_bytes.max(sample_peak_rss_bytes());
        }
    }

    peak_rss_bytes = peak_rss_bytes.max(sample_peak_rss_bytes());

    let cpu_mean_pct = if cpu_samples.is_empty() {
        0.0
    } else {
        cpu_samples.iter().sum::<f64>() / cpu_samples.len() as f64
    };
    let cpu_peak_pct = cpu_samples.iter().copied().fold(0.0f64, f64::max);

    lag_samples_ms.sort_by(|a, b| a.total_cmp(b));
    let scheduler_lag_p99_ms = if lag_samples_ms.is_empty() {
        0.0
    } else {
        let idx = ((lag_samples_ms.len() as f64 * 0.99).ceil() as usize)
            .saturating_sub(1)
            .min(lag_samples_ms.len() - 1);
        lag_samples_ms[idx]
    };

    let fd_events = counters.fd_exhaustion.load(Ordering::Relaxed);
    let port_events = counters.port_exhaustion.load(Ordering::Relaxed);

    let mut saturation_reasons = Vec::new();
    if scheduler_lag_p99_ms > 5.0 {
        saturation_reasons.push(format!(
            "scheduler lag p99 ({scheduler_lag_p99_ms:.2}ms) exceeded 5ms threshold"
        ));
    }
    if cpu_saturated {
        saturation_reasons.push(format!(
            "process CPU utilization sustained >85% (peak {cpu_peak_pct:.1}%)"
        ));
    }
    if fd_events > 0 {
        saturation_reasons.push(format!(
            "open file descriptor exhaustion (EMFILE/ENFILE) occurred {fd_events} time(s)"
        ));
    }
    if port_events > 0 {
        saturation_reasons.push(format!(
            "ephemeral port exhaustion (EADDRNOTAVAIL) occurred {port_events} time(s)"
        ));
    }

    WatchdogReport {
        telemetry: ClientTelemetry {
            cpu_mean_pct,
            cpu_peak_pct,
            peak_rss_bytes,
            scheduler_lag_p99_ms,
            fd_exhaustion_events: fd_events,
            port_exhaustion_events: port_events,
            write_backpressure_ratio: 0.0,
            delayed_pacing_ticks: 0,
        },
        saturation_reasons,
    }
}

#[cfg(unix)]
fn sample_process_cpu_us() -> u64 {
    // SAFETY: `libc::rusage` is a plain C POD struct for which all-zero bytes are valid.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `getrusage` writes into our valid stack-allocated `rusage` struct.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return 0;
    }
    let user_us = (usage.ru_utime.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(usage.ru_utime.tv_usec as u64);
    let sys_us = (usage.ru_stime.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(usage.ru_stime.tv_usec as u64);
    user_us.saturating_add(sys_us)
}

#[cfg(not(unix))]
fn sample_process_cpu_us() -> u64 {
    0
}

#[cfg(unix)]
fn sample_peak_rss_bytes() -> u64 {
    // SAFETY: `libc::rusage` is a plain C POD struct for which all-zero bytes are valid.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `getrusage` writes into our valid stack-allocated `rusage` struct.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return 0;
    }
    #[cfg(target_os = "macos")]
    {
        usage.ru_maxrss as u64 // macOS reports bytes
    }
    #[cfg(not(target_os = "macos"))]
    {
        (usage.ru_maxrss as u64).saturating_mul(1024) // Linux reports KiB
    }
}

#[cfg(not(unix))]
fn sample_peak_rss_bytes() -> u64 {
    0
}
