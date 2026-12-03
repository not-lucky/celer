use celer_core::{LoadModel, LoadStage, RunConfig};

/// Load partitioning strategy across cluster workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PartitionStrategy {
    /// Allocate load proportionally to each worker's physical core count (`cores_i / sum(cores)`).
    #[default]
    CoreWeighted,
    /// Uniform equal split across all connected workers.
    Equal,
}

/// Behavior when a worker drops mid-run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnWorkerLoss {
    /// Immediately cancel remaining workers and exit 1 so partial capacity is never misreported.
    #[default]
    Abort,
    /// Mark partial cluster failure and merge surviving workers.
    Continue,
}

/// Computes normalized worker weights summing to `1.0`.
pub fn compute_worker_weights(cores: &[usize], strategy: PartitionStrategy) -> Vec<f64> {
    let n = cores.len();
    if n == 0 {
        return Vec::new();
    }
    match strategy {
        PartitionStrategy::Equal => vec![1.0 / n as f64; n],
        PartitionStrategy::CoreWeighted => {
            let total: usize = cores.iter().map(|&c| c.max(1)).sum();
            cores
                .iter()
                .map(|&c| c.max(1) as f64 / total as f64)
                .collect()
        }
    }
}

/// Partitions a cluster-wide `RunConfig` for worker `worker_idx` using normalized `weights`.
///
/// Preserves exact integer totals for `max_requests` and `concurrency` across all workers.
pub fn partition_config_for_worker(
    base: &RunConfig,
    worker_idx: usize,
    weights: &[f64],
) -> RunConfig {
    let mut cfg = base.clone();
    let w = weights.get(worker_idx).copied().unwrap_or(1.0);

    // Exact partition of `-n <TOTAL>` across workers using largest-remainder allocation.
    if let Some(total) = base.max_requests {
        let allocs = partition_u64(total, weights);
        cfg.max_requests = Some(allocs[worker_idx]);
    }

    cfg.load_model = match &base.load_model {
        LoadModel::ClosedLoop {
            concurrency,
            think_time,
        } => {
            let allocs = partition_usize(*concurrency, weights);
            LoadModel::ClosedLoop {
                concurrency: allocs[worker_idx].max(1),
                think_time: *think_time,
            }
        }
        LoadModel::OpenLoop {
            rate_rps,
            distribution,
            max_in_flight,
        } => {
            let inflight_allocs = partition_usize(*max_in_flight, weights);
            LoadModel::OpenLoop {
                rate_rps: (*rate_rps * w).max(0.1),
                distribution: *distribution,
                max_in_flight: inflight_allocs[worker_idx].max(1),
            }
        }
        LoadModel::Staged { stages, mode } => {
            let scaled: Vec<LoadStage> = stages
                .iter()
                .map(|s| LoadStage {
                    duration: s.duration,
                    target: s.target * w,
                    interpolation: s.interpolation,
                })
                .collect();
            LoadModel::Staged {
                stages: scaled,
                mode: *mode,
            }
        }
        LoadModel::CapacityRamp {
            start_rps,
            step_rps,
            step_duration,
            max_rps,
            refine_binary_search,
        } => LoadModel::CapacityRamp {
            start_rps: (*start_rps * w).max(0.1),
            step_rps: (*step_rps * w).max(0.1),
            step_duration: *step_duration,
            max_rps: (*max_rps * w).max(0.1),
            refine_binary_search: *refine_binary_search,
        },
    };

    // Deterministic per-worker seed staggering so Poisson streams are independent across nodes.
    cfg.seed = base
        .seed
        .map(|s| s.wrapping_add((worker_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)));

    cfg
}

/// Largest-remainder exact integer partitioning of `total` across `weights`.
pub fn partition_u64(total: u64, weights: &[f64]) -> Vec<u64> {
    let n = weights.len();
    if n == 0 {
        return Vec::new();
    }
    let mut floors = Vec::with_capacity(n);
    let mut fracs = Vec::with_capacity(n);
    let mut sum = 0u64;
    for (i, &w) in weights.iter().enumerate() {
        let exact = (total as f64) * w;
        let fl = exact.floor() as u64;
        floors.push(fl);
        fracs.push((i, exact - fl as f64));
        sum += fl;
    }
    let mut rem = total.saturating_sub(sum);
    fracs.sort_by(|a, b| b.1.total_cmp(&a.1));
    for (idx, _) in fracs {
        if rem == 0 {
            break;
        }
        floors[idx] += 1;
        rem -= 1;
    }
    floors
}

fn partition_usize(total: usize, weights: &[f64]) -> Vec<usize> {
    partition_u64(total as u64, weights)
        .into_iter()
        .map(|v| v as usize)
        .collect()
}
