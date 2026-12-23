use super::clash_yaml::{nodes, Fields};
use super::{DecodeError, DecodeResult, Subscription, SubscriptionFormat};
use crate::proxy::protocol::{
    AnyTlsHints, AnyTlsProxy, ProxyProtocolType, ShadowsocksProxy, VlessProxy,
};
use crate::proxy::tls::ProxyTlsLayer;
use crate::proxy::{Proxy, ProxyLeg};
use ytflow::config::plugin::parse_supported_cipher;
use ytflow::flow::{DestinationAddr, HostName};

impl SubscriptionFormat<'static> {
    pub const CLASH: Self = SubscriptionFormat(b"clash\0");
}

fn flag(value: Option<&str>) -> Option<Option<bool>> {
    match value {
        None => Some(None),
        Some("true" | "1") => Some(Some(true)),
        Some("false" | "0") => Some(Some(false)),
        _ => None,
    }
}

fn transport(fields: &Fields) -> Option<Option<crate::proxy::obfs::ProxyObfsType>> {
    use crate::proxy::obfs::{ProxyObfsType, WebSocketObfs};
    let get = |key: &str| fields.get(key)?.first().map(String::as_str);
    let obfs = match get("network") {
        None | Some("tcp") if !fields.keys().any(|k| k.starts_with("ws-opts")) => None,
        Some("ws") => {
            if get("ws-opts").is_some_and(|s| !s.is_empty())
                || get("ws-opts.headers").is_some_and(|s| !s.is_empty())
            {
                return None;
            }
            let host = match (get("ws-opts.headers.Host"), get("ws-opts.headers.host")) {
                (Some(_), Some(_)) => return None,
                (a, b) => a.or(b).map(str::to_owned),
            };
            let path = get("ws-opts.path").unwrap_or("/");
            if !path.starts_with('/')
                || path.contains(['\r', '\n', ' ', '#'])
                || host
                    .as_ref()
                    .is_some_and(|s| s.is_empty() || s.contains(['\r', '\n', ' ', '/']))
            {
                return None;
            }
            Some(ProxyObfsType::WebSocket(WebSocketObfs {
                host,
                path: path.into(),
                ..Default::default()
            }))
        }
        _ => return None,
    };
    Some(obfs)
}

fn convert(fields: Fields) -> Option<Proxy> {
    let get = |key: &str| fields.get(key)?.first().map(String::as_str);
    let kind = get("type")?;
    for key in fields.keys().map(String::as_str) {
        match key {
            "name" | "type" | "server" | "port" | "password" | "udp" => (),
            "cipher" if matches!(kind, "ss" | "vmess") => (),
            "username" if matches!(kind, "socks5" | "http") => (),
            "uuid" | "alterId" if kind == "vmess" => (),
            "network" | "sni" | "servername" | "tls" | "alpn" | "skip-cert-verify"
                if matches!(kind, "vmess" | "trojan" | "http" | "socks5") =>
            {
                ()
            }
            "insecure" if kind == "anytls" => (),
            "uuid" | "network" | "tls" | "sni" | "servername" | "alpn" | "skip-cert-verify"
            | "encryption" | "packet-encoding" | "flow"
                if kind == "vless" =>
            {
                ()
            }
            "ws-opts"
            | "ws-opts.path"
            | "ws-opts.headers"
            | "ws-opts.headers.Host"
            | "ws-opts.headers.host"
                if matches!(kind, "vless" | "trojan" | "vmess") =>
            {
                ()
            }
            "sni" | "servername" | "client-fingerprint" | "tfo" | "alpn" | "skip-cert-verify"
            | "network"
                if kind == "anytls" =>
            {
                ()
            }
            _ => return None, // do not silently strip unknown transports or trust options
        }
        if key != "alpn" && get(key).is_none() {
            return None;
        }
    }
    let name = get("name")?;
    let server = get("server")?;
    let port: u16 = get("port")?.parse().ok()?;
    let password = if matches!(kind, "http" | "socks5") {
        get("password").unwrap_or("")
    } else if matches!(kind, "vless" | "vmess") {
        get("uuid")?
    } else {
        get("password")?
    };
    if name.is_empty()
        || name.len() > 512
        || name.chars().any(char::is_control)
        || port == 0
        || (password.is_empty() && !matches!(kind, "http" | "socks5"))
        || server.is_empty()
        || server.len() > 253
    {
        return None;
    }
    let host = match server.parse() {
        Ok(ip) => HostName::Ip(ip),
        Err(_) => match url::Host::parse(server).ok()? {
            url::Host::Domain(domain) => HostName::from_domain_name(domain).ok()?,
            url::Host::Ipv4(ip) => HostName::Ip(ip.into()),
            url::Host::Ipv6(ip) => HostName::Ip(ip.into()),
        },
    };
    if matches!(kind, "http" | "socks5" | "trojan" | "vmess") {
        use crate::proxy::protocol::{HttpProxy, Socks5Proxy, TrojanProxy, VMessProxy};
        use ytflow::config::plugin::parse_supported_security;
        let obfs = transport(&fields)?;
        if (obfs.is_some() && !matches!(kind, "trojan" | "vmess"))
            || flag(get("skip-cert-verify"))?.unwrap_or(false)
        {
            return None;
        }
        let tls = if flag(get("tls"))?.unwrap_or(kind == "trojan") {
            let sni = match (get("sni"), get("servername")) {
                (Some(_), Some(_)) => return None,
                (a, b) => a.or(b).map(str::to_owned),
            };
            if sni
                .as_ref()
                .is_some_and(|n| n.is_empty() || n.len() > 253 || url::Host::parse(n).is_err())
            {
                return None;
            }
            let alpn = fields.get("alpn").cloned().unwrap_or_default();
            if alpn
                .iter()
                .any(|s| s.is_empty() || s.len() > 255 || s.contains(','))
                || alpn.iter().map(|s| s.len() + 1).sum::<usize>() > 4096
            {
                return None;
            }
            Some(ProxyTlsLayer {
                sni,
                alpn,
                skip_cert_check: Some(false),
            })
        } else {
            if kind == "trojan"
                || ["sni", "servername", "alpn"]
                    .iter()
                    .any(|k| fields.contains_key(*k))
            {
                return None;
            }
            None
        };
        let udp_supported = flag(get("udp"))?.unwrap_or(false);
        if udp_supported && matches!(kind, "vmess" | "trojan" | "socks5") {
            return None;
        }
        let protocol = match kind {
            "vmess" => {
                let user_id = uuid::Uuid::parse_str(password).ok()?;
                if user_id.is_nil() || get("password").is_some() {
                    return None;
                }
                ProxyProtocolType::VMess(VMessProxy {
                    user_id,
                    alter_id: get("alterId").unwrap_or("0").parse().ok()?,
                    security: parse_supported_security(get("cipher").unwrap_or("auto").as_bytes())?,
                })
            }
            "trojan" => ProxyProtocolType::Trojan(TrojanProxy {
                password: serde_bytes::ByteBuf::from(password.as_bytes().to_vec()),
            }),
            _ => {
                let user = get("username").unwrap_or("");
                if user.is_empty() != password.is_empty()
                    || user.len() > 255
                    || password.len() > 255
                {
                    return None;
                }
                let username = serde_bytes::ByteBuf::from(user.as_bytes().to_vec());
                let password = serde_bytes::ByteBuf::from(password.as_bytes().to_vec());
                if kind == "socks5" {
                    ProxyProtocolType::Socks5(Socks5Proxy { username, password })
                } else {
                    if udp_supported {
                        return None;
                    }
                    ProxyProtocolType::Http(HttpProxy { username, password })
                }
            }
        };
        let p = Proxy {
            name: name.into(),
            legs: vec![ProxyLeg {
                protocol,
                dest: DestinationAddr { host, port },
                tls,
                obfs,
            }],
            udp_supported,
        };
        crate::proxy::data::compose_data_proxy_v1(&p).ok()?;
        return Some(p);
    }
    if kind == "vless" {
        let user = uuid::Uuid::parse_str(password).ok()?;
        if user.is_nil()
            || get("password").is_some()
            || !matches!(get("flow"), None | Some(""))
            || !matches!(get("encryption"), None | Some("none"))
            || flag(get("skip-cert-verify"))?.unwrap_or(false)
        {
            return None;
        }
        let tls = if flag(get("tls"))?.unwrap_or(false) {
            let sni = match (get("sni"), get("servername")) {
                (Some(_), Some(_)) => return None,
                (a, b) => a.or(b).map(str::to_owned),
            };
            if sni.as_ref().is_some_and(|n| url::Host::parse(n).is_err()) {
                return None;
            }
            Some(ProxyTlsLayer {
                sni,
                alpn: fields.get("alpn").cloned().unwrap_or_default(),
                skip_cert_check: Some(false),
            })
        } else {
            if ["sni", "servername", "alpn"]
                .iter()
                .any(|key| fields.contains_key(*key))
            {
                return None;
            }
            None
        };
        let obfs = transport(&fields)?;
        let p = Proxy {
            name: name.into(),
            legs: vec![ProxyLeg {
                protocol: ProxyProtocolType::Vless(VlessProxy {
                    user_id: user.to_string(),
                    xudp: match get("packet-encoding") {
                        None => false,
                        Some("xudp") => true,
                        _ => return None,
                    },
                }),
                dest: DestinationAddr { host, port },
                tls,
                obfs,
            }],
            udp_supported: flag(get("udp"))?.unwrap_or(get("packet-encoding") == Some("xudp")),
        };
        crate::proxy::data::compose_data_proxy_v1(&p).ok()?;
        return Some(p);
    }
    let password = serde_bytes::ByteBuf::from(password.as_bytes().to_vec());
    let (protocol, tls) = match kind {
        "anytls" => {
            if !matches!(get("network"), None | Some("tcp")) {
                return None;
            }
            let sni = match (get("sni"), get("servername")) {
                (Some(_), Some(_)) => return None,
                (a, b) => a.or(b).map(str::to_owned),
            };
            if sni
                .as_ref()
                .is_some_and(|s| s.is_empty() || s.len() > 253 || url::Host::parse(s).is_err())
            {
                return None;
            }
            let alpn = fields.get("alpn").cloned().unwrap_or_default();
            if alpn
                .iter()
                .any(|s| s.is_empty() || s.len() > 255 || s.contains(','))
                || alpn.iter().map(|s| s.len() + 1).sum::<usize>() > 4096
            {
                return None;
            }
            let hints = AnyTlsHints {
                skip_cert_verify: match (flag(get("skip-cert-verify"))?, flag(get("insecure"))?) {
                    (Some(a), Some(b)) if a != b => return None,
                    (a, b) => a.or(b),
                },
                client_fingerprint: get("client-fingerprint").map(str::to_owned),
                tfo: flag(get("tfo"))?,
            };
            if hints
                .client_fingerprint
                .as_ref()
                .is_some_and(|v| v.len() > 64)
            {
                return None;
            }
            (
                ProxyProtocolType::AnyTls(AnyTlsProxy {
                    password,
                    hints: hints.nonempty(),
                }),
                Some(ProxyTlsLayer {
                    sni,
                    alpn,
                    skip_cert_check: Some(false),
                }),
            )
        }
        "ss" => (
            ProxyProtocolType::Shadowsocks(ShadowsocksProxy {
                cipher: parse_supported_cipher(get("cipher")?.as_bytes())?,
                password,
            }),
            None,
        ),
        _ => return None,
    };
    Some(Proxy {
        name: name.to_owned(),
        legs: vec![ProxyLeg {
            protocol,
            dest: DestinationAddr { host, port },
            obfs: None,
            tls,
        }],
        udp_supported: flag(get("udp"))?.unwrap_or(false),
    })
}

fn group_from_fields(mut fields: Fields) -> Option<ytflow::data::ClashGroup> {
    let mut take = |k: &str| fields.remove(k)?.into_iter().next();
    let name = take("name")?;
    let kind = take("type")?;
    if kind == "load-balance" && take("strategy")?.as_str() != "round-robin" {
        return None;
    }
    if !matches!(
        kind.as_str(),
        "select" | "url-test" | "fallback" | "load-balance"
    ) || name.is_empty()
        || name.len() > 256
        || name.chars().any(char::is_control)
    {
        return None;
    }
    let members = fields.remove("proxies")?;
    if members.is_empty()
        || (kind == "load-balance" && members.len() > 16)
        || fields.keys().any(|k| {
            !matches!(
                k.as_str(),
                "url"
                    | "interval"
                    | "lazy"
                    | "tolerance"
                    | "timeout"
                    | "expected-status"
                    | "icon"
                    | "hidden"
            )
        })
    {
        return None;
    }
    Some(ytflow::data::ClashGroup {
        name,
        kind,
        members,
    })
}

pub fn decode_clash(data: &[u8]) -> DecodeResult<Subscription> {
    let text = std::str::from_utf8(data).map_err(|_| DecodeError::InvalidEncoding)?;
    let mut proxies = Vec::new();
    let mut skipped = 0;
    let mut groups = vec![];
    nodes(
        text,
        |fields| {
            if let Some(node) = convert(fields) {
                proxies.push(node)
            } else {
                skipped += 1;
            }
        },
        |fields| {
            if let Some(group) = group_from_fields(fields) {
                groups.push(group);
            }
        },
        None,
    )
    .ok_or(DecodeError::InvalidEncoding)?;
    Ok(Subscription {
        proxies,
        skipped,
        groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::data::{analyze_data_proxy, compose_data_proxy_v1};
    use crate::subscription::{decode_subscription, decode_subscription_with_format};

    #[test]
    fn mixed_feed_preserves_hints_and_transport() {
        let yaml = r#"dns: {enable: true, nameserver: [192.0.2.1]}
proxies:
 - {name: "节点, 1", type: anytls, server: 127.0.0.1, port: 443, password: 0021, client-fingerprint: chrome, udp: true, tfo: true, alpn: [h2, http/1.1], sni: example.org, skip-cert-verify: true}
 - {name: alias, type: anytls, server: 127.0.0.1, port: 443, password: 0021, client-fingerprint: chrome, udp: true, tfo: true, alpn: [h2, http/1.1], sni: example.org, skip-cert-verify: true}
 - name: second
   type: ss
   server: "::1"
   port: 8388
   cipher: aes-128-gcm
   password: "p@ss#word"
   udp: true
 - {name: unknown, type: other}
proxy-groups:
 - {type: select, name: pick, proxies: [second]}
rules: [MATCH]
"#;
        let (sub, fmt) = decode_subscription(yaml.as_bytes()).unwrap();
        assert_eq!(fmt, SubscriptionFormat::CLASH);
        assert_eq!(sub.proxies.len(), 2);
        assert_eq!(sub.skipped, 1);
        assert_eq!(sub.groups[0].members, ["second"]);
        assert_eq!(
            decode_subscription_with_format(yaml.as_bytes(), fmt).unwrap(),
            sub
        );
        let first = &sub.proxies[0];
        assert_eq!(first.name, "节点, 1");
        let ProxyProtocolType::AnyTls(p) = &first.legs[0].protocol else {
            panic!()
        };
        assert_eq!(&p.password[..], b"0021");
        let h = p.hints.as_ref().unwrap();
        assert_eq!(h.skip_cert_verify, Some(true));
        assert_eq!(h.client_fingerprint.as_deref(), Some("chrome"));
        assert_eq!(h.tfo, Some(true));
        let tls = first.legs[0].tls.as_ref().unwrap();
        assert_eq!(tls.sni.as_deref(), Some("example.org"));
        assert_eq!(tls.alpn, ["h2", "http/1.1"]);
        assert_eq!(tls.skip_cert_check, Some(false));
        for p in sub.proxies {
            let data = compose_data_proxy_v1(&p).unwrap();
            assert_eq!(analyze_data_proxy(p.name.clone(), &data, 0).unwrap(), p);
        }
    }

    #[test]
    fn explicit_rotation_only() {
        for (strategy, accepted) in [
            ("", false),
            (", strategy: consistent-hashing", false),
            (", strategy: round-robin", true),
        ] {
            let y=format!("proxies: [{{name: a, type: http, server: localhost, port: 1080}}]\nproxy-groups: [{{name: g, type: load-balance, proxies: [a]{strategy}}}]");
            let s = decode_subscription(y.as_bytes()).unwrap().0;
            assert_eq!(!s.groups.is_empty(), accepted);
        }
    }
    #[test]
    fn websocket_proxy_roundtrip() {
        for (kind, auth) in [
            ("vmess", "uuid: 11111111-1111-1111-1111-111111111111"),
            ("trojan", "password: value"),
        ] {
            for (net, path, ok) in [
                ("ws", "/r2", true),
                ("tcp", "/r2", false),
                ("ws", "bad", false),
            ] {
                let y = format!("proxies: [{{name: relay, type: {kind}, server: example.org, port: 443, {auth}, tls: true, network: {net}, ws-opts: {{path: {path}, headers: {{Host: example.org}}}}}}]");
                if !ok {
                    assert!(decode_subscription(y.as_bytes()).is_err());
                    continue;
                }
                let p = decode_subscription(y.as_bytes())
                    .unwrap()
                    .0
                    .proxies
                    .remove(0);
                assert!(p.legs[0].obfs.is_some());
                let bytes = compose_data_proxy_v1(&p).unwrap();
                assert_eq!(analyze_data_proxy(p.name.clone(), &bytes, 0).unwrap(), p);
            }
        }
    }

    #[test]
    fn invalid_and_ambiguous_yaml_rejected() {
        for suffix in [
            "port: 0",
            "skip-cert-verify: maybe",
            "password: duplicate",
            "network: ws",
            "alpn: ['']",
            "sni: a, servername: b",
            "plugin: other",
        ] {
            let yaml=format!("proxies:\n - {{name: test, type: anytls, server: localhost, port: 443, password: test, {suffix}}}");
            assert!(decode_subscription(yaml.as_bytes()).is_err());
        }
        for bad in [
            "proxies: [*unknown]",
            "proxies: []\nproxies: []",
            "proxies: [",
            "proxies: []\n---\nproxies: []",
        ] {
            assert!(decode_clash(bad.as_bytes()).is_err());
        }
    }
}

#[test]
fn anchored_vless_and_typed_websocket() {
    let doc = r#"base: &base
  type: vless
  uuid: 11111111-1111-1111-1111-111111111111
  server: localhost
  tls: true
  port: 444
  network: ws
  ws-opts: {path: /echo, headers: {Host: demo.test}}
proxies:
  - {name: one, <<: *base, port: 443}
  - {name: two, <<: [*base]}
"#;
    let nodes = decode_clash(doc.as_bytes()).unwrap().proxies;
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].legs[0].dest.port, 443);
    assert_eq!(nodes[1].legs[0].dest.port, 444);
    assert!(decode_clash(b"proxies: [&a {<<: *a}]").is_err());
    let mut bomb = String::from("a: &a [one]\n");
    for (prev, next) in [('a', 'b'), ('b', 'c'), ('c', 'd'), ('d', 'e'), ('e', 'f')] {
        bomb += &format!("{next}: &{next} [{}]\n", format!("*{prev},").repeat(16));
    }
    bomb += "proxies: []\n";
    assert!(decode_clash(bomb.as_bytes()).is_err());
}

#[test]
fn mixed_yaml_uses_existing_protocol_factories() {
    let s=decode_clash(br#"proxies:
 - {name: vm, type: vmess, server: example.org, port: 443, uuid: "a2345678-1234-4321-b234-567812345678", alterId: 0, cipher: auto, tls: true}
 - {name: http, type: http, server: proxy.example.org, port: 8080}
 - {name: socks, type: socks5, server: proxy.example.org, port: 1080, username: user, password: pass, udp: false}
 - {name: trojan, type: trojan, server: example.org, port: 443, password: value}
 - {name: invalid, type: trojan, server: example.org, port: 443, password: value, tls: false}
"#).unwrap();
    assert_eq!(s.proxies.len(), 4);
    assert!(s.proxies[3].legs[0].tls.is_some());
    for p in s.proxies {
        let data = crate::proxy::data::compose_data_proxy_v1(&p).unwrap();
        assert!(!data.is_empty());
    }
}
