//! Additional DNS path only for the explicitly selected subscription rule set.
use super::Plugin;
use crate::flow::{DestinationAddr, HostName};
use serde::Serialize;
use std::net::IpAddr;

pub struct PhoneDns {
    pub servers: Vec<String>,
    pub ipv6: bool,
}
#[derive(Serialize)]
struct Doh<'a> {
    url: &'a str,
    next: &'a str,
}
#[derive(Serialize)]
struct Host<'a> {
    doh: Vec<Doh<'a>>,
    tcp: Vec<String>,
    udp: Vec<String>,
    ipv6: bool,
}
#[derive(Serialize)]
struct Redirect<'a> {
    dest: DestinationAddr,
    tcp_next: &'a str,
    udp_next: &'a str,
}
#[derive(Serialize)]
struct Resolve<'a> {
    resolver: String,
    tcp_next: Option<&'a str>,
    udp_next: &'a str,
}
#[derive(Serialize)]
struct Tls<'a> {
    next: &'a str,
    skip_cert_check: bool,
}

fn plugin(name: String, kind: &str, config: impl Serialize) -> Option<Plugin> {
    Some(Plugin {
        id: None,
        name,
        plugin: kind.into(),
        plugin_version: 0,
        param: cbor4ii::serde::to_vec(vec![], &config).ok()?,
    })
}

impl PhoneDns {
    pub(super) fn plugins(&self, prefix: &str) -> Option<Vec<Plugin>> {
        if !(1..=4).contains(&self.servers.len()) {
            return None;
        }
        let mut plugins = vec![];
        let tls = format!("{prefix}-tls.tcp");
        let mut host = Host {
            tcp: vec![],
            udp: vec![],
            doh: vec![],
            ipv6: self.ipv6,
        };
        for (i, server) in self.servers.iter().enumerate() {
            if let Some(literal) = server.strip_prefix("https://") {
                let ip = literal.strip_suffix("/dns-query")?;
                let ip = ip
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(ip);
                let addr = ip.parse::<IpAddr>().ok()?;
                if !addr.is_global()
                    || addr.is_multicast()
                    || server.parse::<http::Uri>().ok()?.host().is_none()
                {
                    return None;
                }
                let expected = match addr {
                    IpAddr::V4(a) => format!("https://{a}/dns-query"),
                    IpAddr::V6(a) => format!("https://[{a}]/dns-query"),
                };
                if &expected != server {
                    return None;
                }
                host.doh.push(Doh {
                    url: server,
                    next: &tls,
                });
            } else {
                let ip = server.parse::<IpAddr>().ok()?;
                if !ip.is_global() || ip.is_multicast() {
                    return None;
                }
                let name = format!("{prefix}-udp-{i}");
                host.udp.push(format!("{name}.udp"));
                plugins.push(plugin(
                    name,
                    "redirect",
                    Redirect {
                        dest: DestinationAddr {
                            host: HostName::Ip(ip),
                            port: 53,
                        },
                        tcp_next: "phy.tcp",
                        udp_next: "phy.udp",
                    },
                )?);
            }
        }
        if !host.doh.is_empty() {
            plugins.push(plugin(
                format!("{prefix}-tls"),
                "tls-client",
                Tls {
                    next: "phy.tcp",
                    skip_cert_check: false,
                },
            )?);
        }
        plugins.push(plugin(format!("{prefix}-dns"), "host-resolver", host)?);
        for (suffix, tcp_next, udp_next) in [
            ("direct", Some("direct-forward.tcp"), "direct-forward.udp"),
            ("proxy", None, "proxy-forward.udp"),
        ] {
            plugins.push(plugin(
                format!("{prefix}-{suffix}"),
                "resolve-dest",
                Resolve {
                    resolver: format!("{prefix}-dns.resolver"),
                    tcp_next,
                    udp_next,
                },
            )?);
        }
        Some(plugins)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::plugin::*;
    #[test]
    fn validate_subscription_dns_graph() {
        let config = PhoneDns {
            ipv6: false,
            servers: vec![
                "1.1.1.1".into(),
                "https://223.5.5.5/dns-query".into(),
                "2606:4700:4700::1111".into(),
            ],
        };
        let p = config.plugins("test").unwrap();
        RedirectFactory::parse(&p[0]).unwrap();
        RedirectFactory::parse(&p[1]).unwrap();
        TlsFactory::parse(&p[2]).unwrap();
        HostResolverFactory::parse(&p[3]).unwrap();
        ResolveDestFactory::parse(&p[4]).unwrap();
        ResolveDestFactory::parse(&p[5]).unwrap();
        for bad in [
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "https://1.1.1.1/other",
            "https://[::1]/dns-query",
            "tls://1.1.1.1",
        ] {
            assert!(PhoneDns {
                servers: vec![bad.into()],
                ipv6: true
            }
            .plugins("t")
            .is_none());
        }
    }
}
