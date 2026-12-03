use crate::cli::DoctorArgs;
use celer_core::{CelerError, EXIT_OK};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Info,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub current: String,
    pub target: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub os: String,
    pub arch: String,
    pub checks: Vec<DoctorCheck>,
}

/// Runs `celer doctor` to audit host OS/network/ulimit/port/CPU/TSC readiness in <50ms.
pub fn run_doctor(args: &DoctorArgs) -> Result<i32, CelerError> {
    let checks = vec![
        check_celer_home(),
        check_open_file_descriptors(),
        check_ephemeral_port_range(),
        check_tcp_tw_reuse(),
        check_tcp_buffers_and_congestion(),
        check_io_uring_availability(),
        check_cpu_topology_and_tsc(),
    ];

    let report = DoctorReport {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        checks,
    };

    if args.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| CelerError::RuntimeFailure(e.to_string()))?;
        println!("{json}");
    } else {
        println!(
            "celer doctor — OS & Network Performance Audit ({}/{})\n",
            report.os, report.arch
        );
        for c in &report.checks {
            let badge = match c.status {
                CheckStatus::Pass => "[PASS]",
                CheckStatus::Warn => "[WARN]",
                CheckStatus::Info => "[INFO]",
            };
            println!(
                "{badge} {:<32} current: {} (target: {})",
                c.name, c.current, c.target
            );
            if let Some(fix) = &c.remediation {
                println!("       fix: {fix}");
            }
        }
    }

    Ok(EXIT_OK)
}

fn check_open_file_descriptors() -> DoctorCheck {
    #[cfg(unix)]
    {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `getrlimit` writes into our valid stack-allocated `rlimit` struct.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
        if rc == 0 {
            #[allow(clippy::unnecessary_cast)]
            let cur = rl.rlim_cur as u64;
            let ok = cur >= 65_536;
            return DoctorCheck {
                name: "Open File Descriptors (NOFILE)".into(),
                status: if ok {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Warn
                },
                current: format!("{cur} (hard: {})", rl.rlim_max),
                target: ">= 65536".into(),
                remediation: if ok {
                    None
                } else {
                    Some("ulimit -n 65536".into())
                },
            };
        }
    }

    DoctorCheck {
        name: "Open File Descriptors (NOFILE)".into(),
        status: CheckStatus::Info,
        current: "unknown".into(),
        target: ">= 65536".into(),
        remediation: None,
    }
}

fn check_ephemeral_port_range() -> DoctorCheck {
    #[cfg(target_os = "linux")]
    if let Ok(contents) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range") {
        let parts: Vec<u32> = contents
            .split_whitespace()
            .filter_map(|p| p.parse().ok())
            .collect();
        if parts.len() == 2 && parts[1] >= parts[0] {
            let span = parts[1] - parts[0] + 1;
            let ok = span >= 30_000;
            return DoctorCheck {
                name: "Ephemeral Port Range".into(),
                status: if ok {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Warn
                },
                current: format!("{}..{} ({span} ports)", parts[0], parts[1]),
                target: ">= 30000 ports".into(),
                remediation: if ok {
                    None
                } else {
                    Some("sudo sysctl -w net.ipv4.ip_local_port_range=\"1024 65535\"".into())
                },
            };
        }
    }

    DoctorCheck {
        name: "Ephemeral Port Range".into(),
        status: CheckStatus::Info,
        current: "OS default (inspect via sysctl)".into(),
        target: ">= 30000 ports".into(),
        remediation: None,
    }
}

fn check_tcp_tw_reuse() -> DoctorCheck {
    #[cfg(target_os = "linux")]
    if let Ok(contents) = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_tw_reuse") {
        let val = contents.trim();
        let ok = val == "1" || val == "2";
        return DoctorCheck {
            name: "TCP TIME_WAIT Reuse".into(),
            status: if ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            current: format!("tcp_tw_reuse = {val}"),
            target: "1 or 2".into(),
            remediation: if ok {
                None
            } else {
                Some("sudo sysctl -w net.ipv4.tcp_tw_reuse=1".into())
            },
        };
    }

    DoctorCheck {
        name: "TCP TIME_WAIT Reuse".into(),
        status: CheckStatus::Info,
        current: "Linux-specific check (skipped on this OS)".into(),
        target: "1 or 2 (Linux)".into(),
        remediation: None,
    }
}

fn check_tcp_buffers_and_congestion() -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        let cc = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into());
        let rmem = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let ok = rmem >= 4 * 1024 * 1024;
        DoctorCheck {
            name: "TCP Congestion & Socket Buf".into(),
            status: if ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            current: format!("cc={cc}, rmem_max={} bytes", rmem),
            target: "bbr / rmem_max >= 4 MiB".into(),
            remediation: if ok {
                None
            } else {
                Some(
                    "sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216 net.ipv4.tcp_congestion_control=bbr"
                        .into(),
                )
            },
        }
    }

    #[cfg(not(target_os = "linux"))]
    DoctorCheck {
        name: "TCP Congestion & Socket Buf".into(),
        status: CheckStatus::Info,
        current: "OS default".into(),
        target: "rmem_max >= 4 MiB".into(),
        remediation: None,
    }
}

fn check_io_uring_availability() -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into());
        let parts: Vec<u32> = release
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .take(2)
            .filter_map(|s| s.parse().ok())
            .collect();
        let kernel_ok = parts.len() == 2 && (parts[0] > 5 || (parts[0] == 5 && parts[1] >= 10));
        let runtime_ok = celer_engine::io_uring_backend::is_io_uring_supported();
        let ok = kernel_ok && runtime_ok;
        DoctorCheck {
            name: "Linux io_uring Readiness".into(),
            status: if ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Warn
            },
            current: format!("kernel {release}, probe={runtime_ok}"),
            target: "Linux >= 5.10 with io_uring_setup permitted".into(),
            remediation: if ok {
                None
            } else {
                Some("Ensure kernel >= 5.10, --features io-uring enabled, and seccomp allows io_uring_setup".into())
            },
        }
    }

    #[cfg(not(target_os = "linux"))]
    DoctorCheck {
        name: "Linux io_uring Readiness".into(),
        status: CheckStatus::Info,
        current: "not applicable (non-Linux)".into(),
        target: "Linux >= 5.10".into(),
        remediation: None,
    }
}

fn check_cpu_topology_and_tsc() -> DoctorCheck {
    let cores = core_affinity::get_core_ids().map_or(0, |v| v.len());
    let logical = std::thread::available_parallelism().map_or(1, |n| n.get());

    #[cfg(target_os = "linux")]
    let tsc_note = std::fs::read_to_string("/proc/cpuinfo")
        .map(|s| {
            if s.contains("constant_tsc") && s.contains("nonstop_tsc") {
                "invariant TSC detected"
            } else {
                "standard clocksource"
            }
        })
        .unwrap_or("clocksource unknown");

    #[cfg(not(target_os = "linux"))]
    let tsc_note = "quanta monotonic clock active";

    DoctorCheck {
        name: "CPU Topology & TSC Clock".into(),
        status: CheckStatus::Pass,
        current: format!("{cores} affinity cores / {logical} logical ({tsc_note})"),
        target: "core_affinity + quanta TSC".into(),
        remediation: None,
    }
}

fn check_celer_home() -> DoctorCheck {
    let paths = celer_core::CelerPaths::resolve();
    DoctorCheck {
        name: "celer_home".into(),
        status: CheckStatus::Info,
        current: paths.root().display().to_string(),
        target: "~/.celer (or $CELER_HOME)".into(),
        remediation: None,
    }
}
