use bytes::{BufMut, Bytes, BytesMut};
use celer_core::{GeneratorKind, TemplateSegment};
use rand::Rng;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Compile-time symbol table mapping variable names (e.g. `user.email`, `token`) to dense
/// integer slot IDs (`0..N`) so worker loops never touch a `HashMap` on the hot path.
#[derive(Debug, Clone, Default)]
pub struct VarTable {
    names: Vec<String>,
    by_name: HashMap<String, usize>,
}

impl VarTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Interns a variable name and returns its dense integer slot ID.
    pub fn intern(&mut self, name: &str) -> usize {
        let key = name.trim();
        if let Some(&id) = self.by_name.get(key) {
            return id;
        }
        let id = self.names.len();
        self.names.push(key.to_string());
        self.by_name.insert(key.to_string(), id);
        id
    }

    pub fn get(&self, name: &str) -> Option<usize> {
        self.by_name.get(name.trim()).copied()
    }

    pub fn name(&self, slot: usize) -> Option<&str> {
        self.names.get(slot).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn names(&self) -> &[String] {
        &self.names
    }
}

/// Returns true if `input` contains at least one `{{ ... }}` template placeholder.
pub fn has_placeholders(input: &str) -> bool {
    if let Some(start) = input.find("{{") {
        input[start + 2..].contains("}}")
    } else {
        false
    }
}

/// Compiles a template string containing `{{ ... }}` expressions into flat bytecode segments.
///
/// Built-in generators:
/// - `{{ uuid }}` / `{{ uuidv4 }}` -> `GeneratorKind::UuidV4`
/// - `{{ rand_int }}` / `{{ random_int }}` -> `GeneratorKind::RandInt`
/// - `{{ timestamp_ms }}` / `{{ now_ms }}` -> `GeneratorKind::TimestampMs`
///
/// All other names are interned in `vars` as `TemplateSegment::Var(slot_id)`.
pub fn compile_template(input: &str, vars: &mut VarTable) -> Vec<TemplateSegment> {
    let mut segments = Vec::new();
    let mut rest = input;

    while let Some(open) = rest.find("{{") {
        if open > 0 {
            segments.push(TemplateSegment::Literal(Bytes::copy_from_slice(
                &rest.as_bytes()[..open],
            )));
        }
        let after_open = &rest[open + 2..];
        let Some(close) = after_open.find("}}") else {
            // Unclosed `{{`: treat remainder as literal bytes.
            segments.push(TemplateSegment::Literal(Bytes::copy_from_slice(
                &rest.as_bytes()[open..],
            )));
            return segments;
        };
        let expr = after_open[..close].trim();
        let seg = match expr {
            "uuid" | "uuidv4" | "uuid_v4" => TemplateSegment::Generator(GeneratorKind::UuidV4),
            "rand_int" | "random_int" | "randint" => {
                TemplateSegment::Generator(GeneratorKind::RandInt)
            }
            "timestamp_ms" | "now_ms" | "timestamp" => {
                TemplateSegment::Generator(GeneratorKind::TimestampMs)
            }
            other => TemplateSegment::Var(vars.intern(other)),
        };
        segments.push(seg);
        rest = &after_open[close + 2..];
    }

    if !rest.is_empty() {
        segments.push(TemplateSegment::Literal(Bytes::copy_from_slice(
            rest.as_bytes(),
        )));
    }
    segments
}

#[inline]
fn push_u64_ascii(mut n: u64, out: &mut BytesMut) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.put_slice(&buf[i..]);
}

/// Reusable per-VU variable slot preserving heap `String` capacity across iterations.
#[derive(Debug, Clone, Default)]
pub struct SlotValue {
    pub val: String,
    pub set: bool,
}

impl SlotValue {
    /// Overwrites this slot's value with `s` in place, reusing the underlying `String` allocation.
    #[inline]
    pub fn assign(&mut self, s: &str) {
        self.val.clear();
        self.val.push_str(s);
        self.set = true;
    }

    /// Marks this slot as empty without freeing its retained `String` buffer capacity.
    #[inline]
    pub fn unset(&mut self) {
        self.set = false;
    }

    /// Returns the assigned string value if the slot is currently set, or `None` if unset.
    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        if self.set {
            Some(self.val.as_str())
        } else {
            None
        }
    }
}

/// Renders pre-compiled bytecode segments directly into a reusable `BytesMut` scratch buffer
/// from capacity-reusing `SlotValue` slots (zero `HashMap` lookups, zero per-iteration slot frees).
pub fn render_template_slots<R: Rng>(
    segments: &[TemplateSegment],
    slots: &[SlotValue],
    rng: &mut R,
    out: &mut BytesMut,
) {
    out.clear();
    for seg in segments {
        match seg {
            TemplateSegment::Literal(lit) => out.put_slice(lit),
            TemplateSegment::Var(slot_id) => {
                if let Some(s) = slots.get(*slot_id).and_then(SlotValue::as_str) {
                    out.put_slice(s.as_bytes());
                }
            }
            TemplateSegment::Generator(kind) => render_generator(*kind, rng, out),
        }
    }
}

#[inline]
fn render_generator<R: Rng>(kind: GeneratorKind, rng: &mut R, out: &mut BytesMut) {
    match kind {
        GeneratorKind::UuidV4 => {
            let mut bytes = [0u8; 16];
            rng.fill(&mut bytes);
            bytes[6] = (bytes[6] & 0x0f) | 0x40;
            bytes[8] = (bytes[8] & 0x3f) | 0x80;
            let id = uuid::Uuid::from_bytes(bytes);
            let mut buf = [0u8; uuid::fmt::Hyphenated::LENGTH];
            let s = id.hyphenated().encode_lower(&mut buf);
            out.put_slice(s.as_bytes());
        }
        GeneratorKind::RandInt => {
            let v: u64 = rng.gen_range(0..1_000_000);
            push_u64_ascii(v, out);
        }
        GeneratorKind::TimestampMs => {
            let ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64);
            push_u64_ascii(ms, out);
        }
    }
}

/// Renders pre-compiled bytecode segments directly into a reusable `BytesMut` scratch buffer
/// using O(1) integer slot indexing (zero `HashMap` lookups).
pub fn render_template<R: Rng>(
    segments: &[TemplateSegment],
    slots: &[Option<String>],
    rng: &mut R,
    out: &mut BytesMut,
) {
    out.clear();
    for seg in segments {
        match seg {
            TemplateSegment::Literal(lit) => out.put_slice(lit),
            TemplateSegment::Var(slot_id) => {
                if let Some(Some(val)) = slots.get(*slot_id) {
                    out.put_slice(val.as_bytes());
                }
            }
            TemplateSegment::Generator(kind) => match kind {
                GeneratorKind::UuidV4 => {
                    let mut bytes = [0u8; 16];
                    rng.fill(&mut bytes);
                    bytes[6] = (bytes[6] & 0x0f) | 0x40;
                    bytes[8] = (bytes[8] & 0x3f) | 0x80;
                    let id = uuid::Uuid::from_bytes(bytes);
                    let mut buf = [0u8; uuid::fmt::Hyphenated::LENGTH];
                    let s = id.hyphenated().encode_lower(&mut buf);
                    out.put_slice(s.as_bytes());
                }
                GeneratorKind::RandInt => {
                    let v: u64 = rng.gen_range(0..1_000_000);
                    push_u64_ascii(v, out);
                }
                GeneratorKind::TimestampMs => {
                    let ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64);
                    push_u64_ascii(ms, out);
                }
            },
        }
    }
}

/// O(1) Vose Alias Table for constant-time weighted scenario selection.
#[derive(Debug, Clone)]
pub struct AliasTable {
    prob: Vec<f64>,
    alias: Vec<usize>,
}

impl AliasTable {
    /// Builds a Vose Alias Table from positive weights (falling back to uniform if all <= 0).
    pub fn build(weights: &[f64]) -> Self {
        let n = weights.len();
        assert!(n > 0, "AliasTable requires at least one weight");

        let total: f64 = weights.iter().map(|w| w.max(0.0)).sum();
        let mut scaled: Vec<f64> = if total <= 0.0 {
            vec![1.0; n]
        } else {
            weights
                .iter()
                .map(|w| (w.max(0.0) / total) * (n as f64))
                .collect()
        };

        let mut prob = vec![0.0; n];
        let mut alias = vec![0usize; n];
        let mut small = Vec::with_capacity(n);
        let mut large = Vec::with_capacity(n);

        for (i, &p) in scaled.iter().enumerate() {
            if p < 1.0 {
                small.push(i);
            } else {
                large.push(i);
            }
        }

        while let (Some(l), Some(g)) = (small.pop(), large.pop()) {
            prob[l] = scaled[l];
            alias[l] = g;
            scaled[g] = (scaled[g] + scaled[l]) - 1.0;
            if scaled[g] < 1.0 {
                small.push(g);
            } else {
                large.push(g);
            }
        }

        for g in large {
            prob[g] = 1.0;
            alias[g] = g;
        }
        for l in small {
            prob[l] = 1.0;
            alias[l] = l;
        }

        Self { prob, alias }
    }

    /// Samples an index in `0..len` in O(1) time using a single RNG draw.
    #[inline]
    pub fn sample<R: Rng>(&self, rng: &mut R) -> usize {
        let n = self.prob.len();
        if n == 1 {
            return 0;
        }
        let u = rng.r#gen::<f64>() * (n as f64);
        let col = (u as usize).min(n - 1);
        let frac = u - (col as f64);
        if frac < self.prob[col] {
            col
        } else {
            self.alias[col]
        }
    }
}
