//! Microbenchmarks for `celer-engine` hot-path HTTP/1.1 response parsing,
//! pre-serialized request construction, and engine mode resolution.
//!
//! Run with: `cargo bench -p celer-engine`

use bytes::Bytes;
use celer_core::{RunConfig, ScenarioPlan};
use celer_engine::resolve_engine_mode;
use http::Method;
use quanta::Clock;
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
    println!("=== celer-engine microbenchmarks ===");
    println!(
        "{:<48} | {:>16} | {:>20} | Samples",
        "Benchmark", "Latency", "Throughput"
    );
    println!("{}", "-".repeat(102));

    // 1. Quanta TSC raw timestamp read + delta_as_nanos (used on every request)
    let clock = Clock::new();
    run_bench("clock/quanta_raw_pair_delta_ns", 10_000, 5_000_000, || {
        let t0 = clock.raw();
        let t1 = clock.raw();
        black_box(clock.delta_as_nanos(black_box(t0), black_box(t1)));
    });

    // 2. httparse HTTP/1.1 response header parsing (Lean HTTP/1.1 fast path)
    let raw_resp: &[u8] = b"HTTP/1.1 200 OK\r\n\
        content-type: application/octet-stream\r\n\
        content-length: 128\r\n\
        connection: keep-alive\r\n\
        x-celer-server: 0.1.0\r\n\
        date: Tue, 01 Dec 2026 04:00:00 GMT\r\n\r\n";

    run_bench(
        "lean_http1/httparse_response_headers",
        10_000,
        2_000_000,
        || {
            let mut headers = [httparse::EMPTY_HEADER; 32];
            let mut resp = httparse::Response::new(&mut headers);
            let status = resp.parse(black_box(raw_resp)).expect("parse");
            black_box((status.is_complete(), resp.code));
        },
    );

    // 3. ScenarioPlan single_request construction & engine mode resolution
    let url = url::Url::parse("http://127.0.0.1:8080/?size=128").expect("url");
    let plan = ScenarioPlan::single_request(
        Method::GET,
        url,
        vec![("Accept".to_string(), "*/*".to_string())],
        Bytes::new(),
        true,
    )
    .expect("plan");
    let cfg = RunConfig::default();

    run_bench("engine/resolve_engine_mode", 10_000, 5_000_000, || {
        let mode = resolve_engine_mode(black_box(&cfg), black_box(&plan)).expect("mode");
        black_box(mode);
    });

    // 4. Zero-copy Bytes clone of pre-serialized wire HTTP/1.1 request
    let wire_req = Bytes::from_static(
        b"GET /?size=128 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nUser-Agent: celer/0.1.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
    );
    run_bench(
        "lean_http1/preserialized_bytes_clone",
        10_000,
        5_000_000,
        || {
            let cloned = black_box(&wire_req).clone();
            black_box(cloned.len());
        },
    );
}
