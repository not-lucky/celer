use bytes::BytesMut;
use celer_core::{AssertionRule, CaptureRule};
use celer_scenarios::{
    AliasTable, CompiledAssertion, CompiledCapture, DetectedInput, FeederStrategy, MmapFeeder,
    OpenApiOverrides, ResponseView, UrlOrder, VarTable, compile_template, detect_input,
    parse_access_log, parse_curl_command, parse_hurl_spec, parse_openapi_spec, parse_siege_urls,
    parse_vegeta_targets, parse_yaml_workflow, render_template,
};
use rand::SeedableRng;
use rand::rngs::SmallRng;
use std::collections::BTreeMap;
use tempfile::TempDir;
use url::Url;

#[test]
fn bytecode_template_and_vose_alias_table() {
    let mut vars = VarTable::new();
    let segs = compile_template(
        "POST /users/{{ user.id }}?req={{ uuid }}&n={{ rand_int }}&t={{ timestamp_ms }}",
        &mut vars,
    );
    let slot = vars.get("user.id").unwrap();
    let mut slots = vec![None; vars.len()];
    slots[slot] = Some("u_42".to_string());

    let mut rng = SmallRng::seed_from_u64(42);
    let mut out = BytesMut::new();
    render_template(&segs, &slots, &mut rng, &mut out);
    let rendered = std::str::from_utf8(&out).unwrap();
    assert!(rendered.starts_with("POST /users/u_42?req="));
    assert!(rendered.contains("&n="));
    assert!(rendered.contains("&t="));

    // Vose Alias Table 70% / 30% weight check
    let alias = AliasTable::build(&[7.0, 3.0]);
    let mut c0 = 0usize;
    let total = 20_000usize;
    for _ in 0..total {
        if alias.sample(&mut rng) == 0 {
            c0 += 1;
        }
    }
    let ratio = c0 as f64 / total as f64;
    assert!((ratio - 0.70).abs() < 0.02, "expected ~0.70, got {ratio}");
}

#[test]
fn mmap_feeders_csv_jsonl_lines_and_strategies() {
    let dir = TempDir::new().unwrap();
    let csv_path = dir.path().join("users.csv");
    std::fs::write(
        &csv_path,
        "email,password\nalice@example.com,pw1\nbob@example.com,pw2\n",
    )
    .unwrap();

    let mut vars = VarTable::new();
    let e_slot = vars.intern("user.email");
    let p_slot = vars.intern("user.password");
    let mut slots = vec![None; vars.len()];
    let mut rng = SmallRng::seed_from_u64(1);

    // RoundRobin wraps around
    let rr = MmapFeeder::open("user", &csv_path, FeederStrategy::RoundRobin).unwrap();
    assert_eq!(rr.row_count(), 2);
    assert!(rr.next_into_slots(&vars, &mut slots, &mut rng));
    assert_eq!(slots[e_slot].as_deref(), Some("alice@example.com"));
    assert_eq!(slots[p_slot].as_deref(), Some("pw1"));
    assert!(rr.next_into_slots(&vars, &mut slots, &mut rng));
    assert_eq!(slots[e_slot].as_deref(), Some("bob@example.com"));
    assert!(rr.next_into_slots(&vars, &mut slots, &mut rng));
    assert_eq!(slots[e_slot].as_deref(), Some("alice@example.com"));

    // Unique exhausts after 2 rows
    let uniq = MmapFeeder::open("user", &csv_path, FeederStrategy::Unique).unwrap();
    assert!(uniq.next_into_slots(&vars, &mut slots, &mut rng));
    assert!(uniq.next_into_slots(&vars, &mut slots, &mut rng));
    assert!(!uniq.next_into_slots(&vars, &mut slots, &mut rng));

    // JSONL feeder
    let jsonl_path = dir.path().join("items.jsonl");
    std::fs::write(&jsonl_path, "{\"sku\":\"W-1\"}\n{\"sku\":\"W-2\"}\n").unwrap();
    let sku_slot = vars.intern("sku");
    slots.resize(vars.len(), None);
    let jf = MmapFeeder::open("items", &jsonl_path, FeederStrategy::RoundRobin).unwrap();
    assert!(jf.next_into_slots(&vars, &mut slots, &mut rng));
    assert_eq!(slots[sku_slot].as_deref(), Some("W-1"));
}

#[test]
fn captures_and_assertions_jsonpath_regex_header_xpath() {
    let mut vars = VarTable::new();
    let cap_jp = CompiledCapture::compile(
        &CaptureRule {
            name: "tok".into(),
            expr: "jsonpath:$.auth.tokens[0]".into(),
        },
        &mut vars,
    )
    .unwrap();
    let cap_hdr = CompiledCapture::compile(
        &CaptureRule {
            name: "cache".into(),
            expr: "header:X-Cache".into(),
        },
        &mut vars,
    )
    .unwrap();
    let cap_re = CompiledCapture::compile(
        &CaptureRule {
            name: "num".into(),
            expr: r#"regex:"id":(\d+)"#.into(),
        },
        &mut vars,
    )
    .unwrap();

    let body = br#"{"id":99,"ok":true,"auth":{"tokens":["abc123"]}}"#;
    let headers = vec![("X-Cache".into(), "HIT".into())];
    let view = ResponseView {
        status: 201,
        duration_ms: 42.0,
        headers: &headers,
        body,
    };
    let json: serde_json::Value = serde_json::from_slice(body).unwrap();

    assert_eq!(
        cap_jp.extract(&view, Some(&json)).as_deref(),
        Some("abc123")
    );
    assert_eq!(cap_hdr.extract(&view, Some(&json)).as_deref(), Some("HIT"));
    assert_eq!(cap_re.extract(&view, Some(&json)).as_deref(), Some("99"));

    for expr in [
        "status == 201",
        "status in 200..299",
        "duration < 100ms",
        r#"header["X-Cache"] == "HIT""#,
        r#"jsonpath("$.ok") == true"#,
        r#"body contains "abc123""#,
    ] {
        let a = CompiledAssertion::compile(&AssertionRule {
            expr: expr.to_string(),
        })
        .unwrap();
        assert!(a.evaluate(&view, Some(&json)), "assertion failed: {expr}");
    }

    // XPath capture
    let cap_xp = CompiledCapture::compile(
        &CaptureRule {
            name: "xml_id".into(),
            expr: "xpath://order/@id".into(),
        },
        &mut vars,
    )
    .unwrap();
    let xml_view = ResponseView {
        status: 200,
        duration_ms: 5.0,
        headers: &[],
        body: br#"<root><order id="ORD-77">ok</order></root>"#,
    };
    assert_eq!(cap_xp.extract(&xml_view, None).as_deref(), Some("ORD-77"));
}

#[test]
fn curl_posix_lexer_and_warnings() {
    let cmd = r#"curl -X POST 'https://api.example.com/v1/items' \
      -H "Content-Type: application/json" \
      -u alice:secret \
      -k --http2 --compressed --unknown-flag \
      --data-raw $'{"name":"widget\n1"}'"#;

    let parsed = parse_curl_command(cmd, true).unwrap();
    assert!(parsed.insecure);
    assert!(parsed.http2);
    assert_eq!(parsed.warnings.len(), 1);
    assert!(parsed.warnings[0].contains("--unknown-flag"));

    let step = &parsed.plan.scenarios[0].steps[0];
    assert_eq!(step.method, "POST");
    assert_eq!(step.url.as_str(), "https://api.example.com/v1/items");
    assert!(
        step.headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v.starts_with("Basic "))
    );
    assert!(
        step.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
    );
    assert_eq!(
        std::str::from_utf8(&step.body).unwrap(),
        "{\"name\":\"widget\n1\"}"
    );
}

#[test]
fn vegeta_siege_yaml_hurl_replay_and_openapi_parsers() {
    // Vegeta
    let veg = b"GET http://127.0.0.1:8080/a\nX-A: 1\n\nPOST http://127.0.0.1:8080/b\n";
    let vplan = parse_vegeta_targets(&veg[..], true).unwrap();
    assert_eq!(vplan.scenarios.len(), 2);

    // Siege
    let siege = b"# comment\nhttp://127.0.0.1:8080/1\nhttp://127.0.0.1:8080/2\n";
    let splan_seq = parse_siege_urls(&siege[..], UrlOrder::Sequential, true).unwrap();
    assert_eq!(splan_seq.scenarios[0].steps.len(), 2);
    let splan_rnd = parse_siege_urls(&siege[..], UrlOrder::Random, true).unwrap();
    assert_eq!(splan_rnd.scenarios.len(), 2);

    // YAML workflow
    let yaml = r#"
name: "Auth Flow"
base_url: "http://127.0.0.1:8080"
steps:
  - name: "login"
    method: POST
    path: "/login"
    json: { email: "{{ user.email }}" }
    capture: { token: "jsonpath:$.token" }
    assert: ["status == 200"]
  - name: "orders"
    method: GET
    path: "/orders"
    headers: { Authorization: "Bearer {{ token }}" }
"#;
    let wf = parse_yaml_workflow(yaml, None, true).unwrap();
    assert_eq!(wf.plan.scenarios[0].steps.len(), 2);
    assert!(wf.var_table.get("token").is_some());

    // .hurl
    let hurl = r#"
POST http://127.0.0.1:8080/auth
Content-Type: application/json
{"user": "a"}
HTTP 200
[Captures]
tok: jsonpath "$.token"
[Asserts]
duration < 200

GET http://127.0.0.1:8080/me
Authorization: Bearer {{ tok }}
HTTP 200
"#;
    let (hplan, hvars) = parse_hurl_spec(hurl, true).unwrap();
    assert_eq!(hplan.scenarios[0].steps.len(), 2);
    assert!(hvars.get("tok").is_some());

    // Nginx + JSON access log replay
    let log = r#"127.0.0.1 - - [10/Oct/2026:13:55:36 +0000] "GET /items HTTP/1.1" 200 123
127.0.0.1 - - [10/Oct/2026:13:55:38 +0000] "POST /items HTTP/1.1" 201 45
{"timestamp": "2026-10-10T13:55:40Z", "method": "GET", "path": "/health"}
"#;
    let base = Url::parse("http://127.0.0.1:8080").unwrap();
    let rep = parse_access_log(log.as_bytes(), &base, 2.0, Some("GET"), true).unwrap();
    assert_eq!(rep.entries.len(), 2);
    assert!((rep.entries[1].offset.as_secs_f64() - 2.0).abs() < 0.05);

    // OpenAPI 3.x
    let spec = r#"
openapi: "3.0.3"
info: { title: "Demo", version: "1.0" }
servers: [{ url: "http://127.0.0.1:8080" }]
paths:
  /items/{id}:
    get:
      operationId: getItem
      parameters:
        - name: id
          in: path
          example: 42
    post:
      operationId: createItem
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                sku: { type: string, example: "SKU-1" }
                qty: { type: integer, default: 3 }
"#;
    let ov = OpenApiOverrides {
        headers: BTreeMap::from([("X-API-Key".into(), "demo".into())]),
        ..Default::default()
    };
    let oplan = parse_openapi_spec(
        spec,
        None,
        Some(&["GET".into(), "POST".into()]),
        Some(&ov),
        true,
    )
    .unwrap();
    assert_eq!(oplan.scenarios.len(), 2);
    assert!(
        oplan
            .scenarios
            .iter()
            .any(|s| s.steps[0].url.path() == "/items/42")
    );

    // Auto-detection
    assert!(matches!(
        detect_input("https://example.com").unwrap(),
        DetectedInput::Url(_)
    ));
    assert!(matches!(
        detect_input("curl https://example.com").unwrap(),
        DetectedInput::Curl(_)
    ));
}

#[test]
fn bound_feeder_slots_and_jsonpath_single_quote_and_openapi_prefix() {
    // 1-char quote in JSONPath must return Err, never panic
    assert!(celer_scenarios::parse_jsonpath(r#"$.a["]"#).is_err());

    // OpenAPI base_url path prefix preserved
    let spec = r#"
openapi: 3.0.0
info: { title: t, version: "1.0" }
servers:
  - url: https://api.example.com/v1
paths:
  /users:
    get:
      operationId: listUsers
      responses: { "200": { description: ok } }
"#;
    let plan = parse_openapi_spec(spec, None, None, None, true).unwrap();
    assert_eq!(
        plan.scenarios[0].steps[0].url.as_str(),
        "https://api.example.com/v1/users"
    );

    // Hurl HTTP/1.1 status line and '#' inside body
    let hurl =
        "POST https://example.com/items\nContent-Type: text/plain\n\n#heading\nHTTP/1.1 201\n";
    let (hplan, _) = parse_hurl_spec(hurl, true).unwrap();
    assert_eq!(hplan.scenarios[0].steps[0].body.as_ref(), b"#heading");
    assert!(
        hplan.scenarios[0].steps[0]
            .assertions
            .iter()
            .any(|a| a.expr == "status == 201")
    );
}
