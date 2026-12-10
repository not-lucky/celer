use arc_swap::ArcSwap;
use celer_core::{CelerError, DnsCacheMode, DnsConfig, Guardrails, IpPreference};
use hickory_resolver::TokioAsyncResolver;
use hickory_resolver::config::{NameServerConfig, Protocol, ResolverConfig, ResolverOpts};
use quanta::Clock;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use url::Url;

struct CachedEntry {
    addrs: Vec<SocketAddr>,
    valid_until: Option<Instant>,
}

/// Lock-free DNS resolver and cache backed by `hickory-resolver` + `arc-swap`.
pub struct DnsCache {
    host: String,
    port: u16,
    cache_mode: DnsCacheMode,
    ip_preference: IpPreference,
    static_addr: Option<SocketAddr>,
    resolver: Option<TokioAsyncResolver>,
    addrs: ArcSwap<CachedEntry>,
    rr_cursor: AtomicUsize,
    guardrails: Guardrails,
}

impl DnsCache {
    /// Initializes the DNS cache and pre-resolves the target host (validating resolved IPs against guardrails).
    pub async fn new(
        url: &Url,
        dns_config: &DnsConfig,
        guardrails: &Guardrails,
    ) -> Result<Arc<Self>, CelerError> {
        let raw_host = url
            .host_str()
            .ok_or_else(|| CelerError::InvalidConfig(format!("URL '{url}' missing host")))?
            .trim_start_matches('[')
            .trim_end_matches(']');
        let raw_port = url.port_or_known_default().unwrap_or(80);

        // Apply --connect-to override if configured.
        let (target_host, target_port) = dns_config
            .connect_to
            .iter()
            .find(|ov| ov.source_host.eq_ignore_ascii_case(raw_host) && ov.source_port == raw_port)
            .map_or_else(
                || (raw_host.to_string(), raw_port),
                |ov| (ov.target_host.clone(), ov.target_port),
            );

        if let Ok(ip) = target_host.parse::<IpAddr>() {
            guardrails.validate_resolved_ip(ip)?;
            let addr = SocketAddr::new(ip, target_port);
            return Ok(Arc::new(Self {
                host: target_host,
                port: target_port,
                cache_mode: dns_config.cache_mode,
                ip_preference: dns_config.ip_preference,
                static_addr: Some(addr),
                resolver: None,
                addrs: ArcSwap::from_pointee(CachedEntry {
                    addrs: vec![addr],
                    valid_until: None,
                }),
                rr_cursor: AtomicUsize::new(0),
                guardrails: guardrails.clone(),
            }));
        }

        let resolver = build_resolver(dns_config)?;

        let cache = Arc::new(Self {
            host: target_host,
            port: target_port,
            cache_mode: dns_config.cache_mode,
            ip_preference: dns_config.ip_preference,
            static_addr: None,
            resolver: Some(resolver),
            addrs: ArcSwap::from_pointee(CachedEntry {
                addrs: Vec::new(),
                valid_until: None,
            }),
            rr_cursor: AtomicUsize::new(0),
            guardrails: guardrails.clone(),
        });

        // Pre-resolve and validate guardrails before any socket is opened.
        let initial = cache.resolve_fresh().await?;
        cache.addrs.store(Arc::new(initial));
        Ok(cache)
    }

    /// Returns pre-resolved socket addresses when static or TTL-cached (for sync epoll workers).
    pub fn cached_addrs(&self) -> Option<Vec<SocketAddr>> {
        if let Some(addr) = self.static_addr {
            return Some(vec![addr]);
        }
        if self.cache_mode == DnsCacheMode::Ttl {
            let guard = self.addrs.load();
            if !guard.addrs.is_empty() {
                return Some(guard.addrs.clone());
            }
        }
        None
    }

    /// Resolves a `SocketAddr` for dialing, returning `(addr, dns_elapsed_ns)`.
    /// On cache hits or IP literals, `dns_elapsed_ns` is `0` with zero locks.
    pub async fn resolve(&self, clock: &Clock) -> Result<(SocketAddr, u64), CelerError> {
        if let Some(addr) = self.static_addr {
            return Ok((addr, 0));
        }
        if self.cache_mode == DnsCacheMode::Ttl {
            let guard = self.addrs.load();
            let not_expired = guard
                .valid_until
                .is_none_or(|deadline| Instant::now() < deadline);
            if not_expired && !guard.addrs.is_empty() {
                if guard.addrs.len() == 1 {
                    return Ok((guard.addrs[0], 0));
                }
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % guard.addrs.len();
                return Ok((guard.addrs[idx], 0));
            }
        }

        let t0 = clock.raw();
        let fresh = self.resolve_fresh().await?;
        let elapsed_ns = clock.delta_as_nanos(t0, clock.raw());
        let chosen =
            fresh.addrs[self.rr_cursor.fetch_add(1, Ordering::Relaxed) % fresh.addrs.len()];
        if self.cache_mode == DnsCacheMode::Ttl {
            self.addrs.store(Arc::new(fresh));
        }
        Ok((chosen, elapsed_ns))
    }

    async fn resolve_fresh(&self) -> Result<CachedEntry, CelerError> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            self.guardrails.validate_resolved_ip(ip)?;
            return Ok(CachedEntry {
                addrs: vec![SocketAddr::new(ip, self.port)],
                valid_until: None,
            });
        }

        let resolver = self
            .resolver
            .as_ref()
            .ok_or_else(|| CelerError::RuntimeFailure("DNS resolver uninitialized".into()))?;
        let lookup = resolver.lookup_ip(&self.host).await.map_err(|e| {
            CelerError::RuntimeFailure(format!("DNS lookup failed for '{}': {e}", self.host))
        })?;
        let valid_until = Some(lookup.valid_until());

        let mut results = Vec::new();
        for ip in lookup.iter() {
            let matches_pref = match self.ip_preference {
                IpPreference::Any => true,
                IpPreference::Ipv4Only => ip.is_ipv4(),
                IpPreference::Ipv6Only => ip.is_ipv6(),
            };
            if !matches_pref {
                continue;
            }
            self.guardrails.validate_resolved_ip(ip)?;
            results.push(SocketAddr::new(ip, self.port));
        }

        if results.is_empty() {
            return Err(CelerError::RuntimeFailure(format!(
                "DNS lookup for '{}' returned no usable IP addresses",
                self.host
            )));
        }
        Ok(CachedEntry {
            addrs: results,
            valid_until,
        })
    }
}

fn build_resolver(dns_config: &DnsConfig) -> Result<TokioAsyncResolver, CelerError> {
    if let Some(server) = &dns_config.dns_server {
        let addr: SocketAddr = if let Ok(ip) = server.parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else {
            server.parse().map_err(|e| {
                CelerError::InvalidConfig(format!("invalid --dns-server '{server}': {e}"))
            })?
        };
        let mut cfg = ResolverConfig::new();
        cfg.add_name_server(NameServerConfig::new(addr, Protocol::Udp));
        cfg.add_name_server(NameServerConfig::new(addr, Protocol::Tcp));
        return Ok(TokioAsyncResolver::tokio(cfg, ResolverOpts::default()));
    }

    TokioAsyncResolver::tokio_from_system_conf().or_else(|_| {
        Ok(TokioAsyncResolver::tokio(
            ResolverConfig::default(),
            ResolverOpts::default(),
        ))
    })
}
