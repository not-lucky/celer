//! Microbenchmarks for `celer-scenarios` bytecode template rendering, Vose alias table
//! sampling, JSONPath evaluation, and input parsers.
//!
//! Run with: `cargo bench -p celer-scenarios`

use bytes::BytesMut;
use celer_scenarios::{
    AliasTable, VarTable, compile_template, eval_jsonpath, parse_curl_command, parse_jsonpath,
    parse_vegeta_targets, render_template,
};
use rand::SeedableRng;
use rand::rngs::SmallRng;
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
    println!("=== celer-scenarios microbenchmarks ===");
    println!(
        "{:<48} | {:>16} | {:>20} | Samples",
        "Benchmark", "Latency", "Throughput"
    );
    println!("{}", "-".repeat(102));

    // 1. Bytecode template compilation + O(1) slot rendering (zero HashMap lookups)
    let mut vars = VarTable::new();
    let template_str =
        "https://api.example.com/v1/users/{{ user_id }}/orders/{{ order_id }}?region={{ region }}";
    let segments = compile_template(template_str, &mut vars);
    let slots = vec![
        Some("usr_987654".to_string()),
        Some("ord_123456".to_string()),
        Some("us-east-1".to_string()),
    ];
    let mut rng = SmallRng::seed_from_u64(42);
    let mut scratch = BytesMut::with_capacity(256);

    run_bench(
        "template/render_3_slots_reused_buf",
        10_000,
        2_000_000,
        || {
            render_template(
                black_box(&segments),
                black_box(&slots),
                &mut rng,
                &mut scratch,
            );
            black_box(scratch.len());
        },
    );

    // 2. Vose Alias Table O(1) weighted scenario selection
    let alias = AliasTable::build(&[50.0, 25.0, 15.0, 7.0, 3.0]);
    run_bench("alias_table/sample_5_weights", 10_000, 5_000_000, || {
        black_box(alias.sample(&mut rng));
    });

    // 3. JSONPath parsing & evaluation on realistic API response
    let json_val: serde_json::Value = serde_json::from_str(
        r#"{"status":"ok","data":{"user":{"id":42,"email":"alice@example.com","roles":["admin","dev"]},"items":[{"sku":"A1","price":19.99},{"sku":"B2","price":49.50}]}}"#,
    )
    .expect("json");
    let tokens = parse_jsonpath("$.data.items[1].sku").expect("jsonpath");

    run_bench(
        "jsonpath/eval_nested_array_field",
        10_000,
        2_000_000,
        || {
            let res = eval_jsonpath(black_box(&json_val), black_box(&tokens));
            black_box(res);
        },
    );

    // 4. curl command parser
    let curl_cmd = r#"curl -X POST https://api.example.com/v1/items -H "Authorization: Bearer tok_123" -H "Content-Type: application/json" -d '{"name":"widget","qty":5}'"#;
    run_bench("parser/parse_curl_command", 1_000, 100_000, || {
        let parsed = parse_curl_command(black_box(curl_cmd), true).expect("curl");
        black_box(parsed.plan.scenarios.len());
    });

    // 5. Vegeta targets file parser (10 targets)
    let vegeta_input = (0..10)
        .map(|i| format!("GET http://127.0.0.1:8080/items/{i}\nX-Req-Id: {i}\n\n"))
        .collect::<String>();
    run_bench("parser/parse_vegeta_targets_10", 500, 50_000, || {
        let parsed =
            parse_vegeta_targets(black_box(vegeta_input.as_bytes()), true).expect("vegeta");
        black_box(parsed.scenarios.len());
    });
}
