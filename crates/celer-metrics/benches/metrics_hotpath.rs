//! Microbenchmarks for `celer-metrics` hot-path recording, HdrHistogram V2 serialization,
//! lossless multi-worker aggregation, and statistical comparison.
//!
//! Run with: `cargo bench -p celer-metrics`

use celer_core::PhaseTimings;
use celer_metrics::{
    WorkerMetrics, decode_histogram_v2_b64, encode_histogram_v2_b64, new_latency_histogram,
    summarize_histogram,
};
use std::hint::black_box;
use std::time::Instant;

fn run_bench<F: FnMut()>(name: &str, warmup_iters: u64, iters: u64, mut f: F) {
    for _ in 0..warmup_iters {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let ns_per_op = elapsed.as_nanos() as f64 / iters as f64;
    let ops_per_sec = if elapsed.as_secs_f64() > 0.0 {
        iters as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    println!("{name:<48} | {ns_per_op:>10.2} ns/op | {ops_per_sec:>14.0} ops/s | ({iters} iters)");
}

fn main() {
    println!("=== celer-metrics microbenchmarks ===");
    println!(
        "{:<48} | {:>16} | {:>20} | Samples",
        "Benchmark", "Latency", "Throughput"
    );
    println!("{}", "-".repeat(102));

    let phases = PhaseTimings {
        dns_ns: 0,
        tcp_connect_ns: 0,
        tls_handshake_ns: 0,
        req_write_ns: 6_200,
        ttfb_ns: 84_000,
        body_read_ns: 180,
        connection_reused: true,
    };

    // 1. Hot-path record_success (raw only, no phase timings)
    let mut wm_fast = WorkerMetrics::new(0, false, 60);
    let mut lat = 85_000u64;
    run_bench(
        "worker_metrics/record_success_fast",
        10_000,
        2_000_000,
        || {
            lat = lat.wrapping_mul(6364136223846793005).wrapping_add(1);
            let sample_ns = 10_000 + (lat % 500_000);
            wm_fast.record_success(
                black_box(200),
                black_box(sample_ns),
                None,
                None,
                black_box(&phases),
                128,
                256,
                1,
                false,
            );
        },
    );
    black_box(wm_fast.completed);

    // 2. Hot-path record_success (raw + phase timings)
    let mut wm_phases = WorkerMetrics::new(0, false, 60);
    run_bench(
        "worker_metrics/record_success_with_phases",
        10_000,
        1_000_000,
        || {
            lat = lat.wrapping_mul(6364136223846793005).wrapping_add(1);
            let sample_ns = 10_000 + (lat % 500_000);
            wm_phases.record_success(
                black_box(200),
                black_box(sample_ns),
                None,
                None,
                black_box(&phases),
                128,
                256,
                1,
                true,
            );
        },
    );
    black_box(wm_phases.completed);

    // 3. Hot-path record_success with Coordinated Omission correction
    let mut wm_co = WorkerMetrics::new(0, true, 60);
    run_bench(
        "worker_metrics/record_success_co_corrected",
        10_000,
        1_000_000,
        || {
            lat = lat.wrapping_mul(6364136223846793005).wrapping_add(1);
            let sample_ns = 50_000 + (lat % 400_000);
            wm_co.record_success(
                black_box(200),
                black_box(sample_ns),
                Some(sample_ns + 50_000),
                Some(200_000),
                black_box(&phases),
                128,
                256,
                1,
                false,
            );
        },
    );
    black_box(wm_co.completed);

    // 4. HdrHistogram V2 lossless encode & decode
    let mut hist = new_latency_histogram();
    for i in 0..100_000u64 {
        let _ = hist.record(10_000 + ((i.wrapping_mul(2654435761)) % 5_000_000));
    }

    let mut encoded = String::new();
    run_bench("histogram/encode_v2_base64 (100k pts)", 20, 1_000, || {
        encoded = encode_histogram_v2_b64(black_box(&hist)).expect("encode");
        black_box(&encoded);
    });

    run_bench("histogram/decode_v2_base64 (100k pts)", 20, 1_000, || {
        let decoded = decode_histogram_v2_b64(black_box(&encoded)).expect("decode");
        black_box(decoded.len());
    });

    run_bench(
        "histogram/summarize_percentiles (100k pts)",
        100,
        10_000,
        || {
            let summary = summarize_histogram(black_box(&hist));
            black_box(summary.p99_ms);
        },
    );

    // 5. Lossless merge of 8 worker histograms
    let workers: Vec<_> = (0..8).map(|_| hist.clone()).collect();
    run_bench("histogram/merge_8_workers (800k pts)", 20, 2_000, || {
        let mut merged = new_latency_histogram();
        for w in &workers {
            merged.add(black_box(w)).expect("merge");
        }
        black_box(merged.len());
    });
}
