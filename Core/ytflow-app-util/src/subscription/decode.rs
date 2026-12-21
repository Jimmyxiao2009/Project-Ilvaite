use thiserror::Error;

use super::b64_links::decode_b64_links;
use super::clash::decode_clash;
use super::sip008::decode_sip008;
use super::surge_proxy_list::decode_surge_proxy_list;
use super::{Subscription, SubscriptionFormat};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DecodeError {
    #[error("unknown format")]
    UnknownFormat,
    #[error("invalid URL, UTF-8 or Base64 encoding")]
    InvalidEncoding,
    #[error("subscription contains no recognizable proxy")]
    NoProxy,
    #[error(r#"unknown value for field "{0}"#)]
    UnknownValue(&'static str),
}

pub type DecodeResult<T> = Result<T, DecodeError>;

impl Subscription {
    pub fn ensure_proxies(mut self) -> DecodeResult<Subscription> {
        if self.proxies.is_empty() {
            Err(DecodeError::NoProxy)
        } else {
            // Keep the first label and original order. Use the endpoint only as an
            // index, then compare every leg (credentials, transport, TLS) and UDP.
            // References avoid copying passwords on memory-constrained phones.
            let mut by_endpoint = std::collections::HashMap::new();
            let mut keep = Vec::with_capacity(self.proxies.len());
            for proxy in &self.proxies {
                let key = proxy.legs.first().map(|leg| (&leg.dest.host, leg.dest.port));
                let bucket: &mut Vec<&crate::proxy::Proxy> = by_endpoint.entry(key).or_default();
                let unique = !bucket.iter().any(|p| {
                    p.udp_supported == proxy.udp_supported && p.legs == proxy.legs
                });
                if unique {
                    bucket.push(proxy);
                }
                keep.push(unique);
            }
            drop(by_endpoint);
            let mut flags = keep.into_iter();
            self.proxies.retain(|_| flags.next().unwrap_or(true));
            Ok(self)
        }
    }
}

pub fn decode_subscription(
    data: &[u8],
) -> DecodeResult<(Subscription, SubscriptionFormat<'static>)> {
    if std::str::from_utf8(data).is_ok_and(|s| s.trim_start_matches('\u{feff}').lines()
        .any(|line| line.trim_start().starts_with("proxies:"))) {
        return decode_clash(data).and_then(Subscription::ensure_proxies)
            .map(|sub| (sub, SubscriptionFormat::CLASH));
    }
    decode_sip008(data)
        .and_then(Subscription::ensure_proxies)
        .map(|sub| (sub, SubscriptionFormat::SIP008))
        .or_else(|_| {
            decode_surge_proxy_list(data)
                .and_then(Subscription::ensure_proxies)
                .map(|sub| (sub, SubscriptionFormat::SURGE_PROXY_LIST))
        })
        .or_else(|_| {
            decode_b64_links(data)
                .and_then(Subscription::ensure_proxies)
                .map(|sub| (sub, SubscriptionFormat::B64_LINKS))
        })
}

pub fn decode_subscription_with_format(
    data: &[u8],
    format: SubscriptionFormat,
) -> DecodeResult<Subscription> {
    match format {
        SubscriptionFormat::CLASH => decode_clash(data),
        SubscriptionFormat::SIP008 => decode_sip008(data),
        SubscriptionFormat::SURGE_PROXY_LIST => decode_surge_proxy_list(data),
        SubscriptionFormat::B64_LINKS => decode_b64_links(data),
        _ => return Err(DecodeError::UnknownFormat),
    }
    .and_then(Subscription::ensure_proxies)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_keeps_first_label_and_distinct_credentials() {
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD.encode(concat!(
            "anytls://a@vpn.example:443?sni=a.example#First\n",
            "anytls://b@vpn.example:443?sni=a.example#Second\n",
            "anytls://a@vpn.example:443?sni=a.example#Alias\n",
            "anytls://a@vpn.example:443?sni=b.example#Third\n",
            "anytls://a@vpn.example:444?sni=a.example#Fourth\n",
        ));
        let (sub, fmt) = decode_subscription(data.as_bytes()).unwrap();
        assert_eq!(fmt, SubscriptionFormat::B64_LINKS);
        let names: Vec<_> = sub.proxies.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["First", "Second", "Third", "Fourth"]);
        assert_eq!(decode_subscription_with_format(data.as_bytes(), fmt).unwrap(), sub);
    }

    #[test]
    fn mixed_subscription_import_and_refresh_use_verified_anytls() {
        use crate::proxy::data::{analyze_data_proxy, compose_data_proxy_v1};
        use crate::proxy::protocol::ProxyProtocolType;
        use crate::share_link::encode_share_link;
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let mut links = String::new();
        for port in 8000..8040 {
            links.push_str(&format!(
                "anytls://p%40ss@vpn.example:{port}/?fp=chrome&insecure=1&sni=cdn.example&type=tcp#%E8%8A%82%E7%82%B9{port}\r\n"
            ));
        }
        links.push_str("anytls://p%40ss@vpn.example:8000?fp=chrome&insecure=1&sni=cdn.example#alias\n");
        links.push_str("ss://YWVzLTEyOC1nY206YWJjZA@ss.example:8388#SS");
        let data = format!("\u{feff}{}  \n", STANDARD.encode(links));
        let (sub, fmt) = decode_subscription(data.as_bytes()).unwrap();
        assert_eq!(fmt, SubscriptionFormat::B64_LINKS);
        assert_eq!(sub.proxies.len(), 41);
        assert_eq!(sub.proxies[0].name, "节点8000");
        assert_eq!(decode_subscription_with_format(data.as_bytes(), fmt).unwrap(), sub);
        for (i, proxy) in sub.proxies.iter().enumerate() {
            let leg = &proxy.legs[0];
            assert!(proxy.udp_supported);
            if i < 40 {
                let ProxyProtocolType::AnyTls(p) = &leg.protocol else {panic!()};
                let hints = p.hints.as_ref().unwrap();
                assert_eq!(hints.skip_cert_verify, Some(true));
                assert_eq!(hints.client_fingerprint.as_deref(), Some("chrome"));
                let tls = leg.tls.as_ref().unwrap();
                assert_eq!(tls.sni.as_deref(), Some("cdn.example"));
                assert_eq!(tls.skip_cert_check, Some(false));
                let link = encode_share_link(proxy).unwrap();
                assert!(!link.contains("insecure") && !link.contains("fp="));
            } else {
                assert!(matches!(leg.protocol, ProxyProtocolType::Shadowsocks(_)));
            }
            let buf = compose_data_proxy_v1(proxy).unwrap();
            assert_eq!(&analyze_data_proxy(proxy.name.clone(), &buf, 0).unwrap(), proxy);
        }
    }

    #[test]
    fn anytls_subscription_rejects_ambiguous_or_unsupported_options() {
        use base64::Engine;
        for query in [
            "type=ws", "type=ws&type=tcp", "security=reality", "fp=unknown",
            "insecure=maybe", "sni=a.example&sni=b.example", "insecure=true&skip-cert-verify=1",
        ] {
            let data = base64::engine::general_purpose::STANDARD
                .encode(format!("anytls://p@vpn.example?{query}"));
            assert_eq!(decode_subscription(data.as_bytes()), Err(DecodeError::NoProxy));
        }
    }

    const SUBSCRIPTION_SIP008: &str = r#"{
        "version": 1,
        "servers": [
            {
                "remarks": "server 1",
                "server": "server1.example.com",
                "server_port": 12345,
                "method": "aes-256-gcm",
                "password": "password1"
            }
        ]
    }"#;
    const SUBSCRIPTION_SURGE_PROXY_LIST: &str = r#"aa = http, a.com, 114"#;
    const SUBSCRIPTION_B64_LINKS: &str = "c3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2WVdKalpBQGFhLmNvbTo4Mzg4Lz9ncm91cD1xdXEjYWEKc3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2WVdKalpBQGFiLmNvbTo4Mzg4Lz9ncm91cD1xdXEjYWI=\nc3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2WVdKalpBQGFjLmNvbTo4Mzg4Lz9ncm91cD1xdXEjYWM=";
    const SUBSCRIPTION_LIST: &[(&str, SubscriptionFormat)] = &[
        (SUBSCRIPTION_SIP008, SubscriptionFormat::SIP008),
        (
            SUBSCRIPTION_SURGE_PROXY_LIST,
            SubscriptionFormat::SURGE_PROXY_LIST,
        ),
        (SUBSCRIPTION_B64_LINKS, SubscriptionFormat::B64_LINKS),
    ];

    #[test]
    fn test_decode_subscription() {
        for (data, format) in SUBSCRIPTION_LIST {
            let (sub, fmt) = decode_subscription(data.as_bytes()).unwrap();
            assert_eq!(fmt, *format);
            assert!(sub.proxies.len() >= 1);
        }
    }

    #[test]
    fn test_decode_subscription_invalid() {
        let result = decode_subscription("invalid".as_bytes());
        assert_eq!(result.unwrap_err(), DecodeError::NoProxy);
    }

    #[test]
    fn test_decode_subscription_with_format() {
        for (data, format) in SUBSCRIPTION_LIST {
            let sub = decode_subscription_with_format(data.as_bytes(), *format).unwrap();
            assert!(sub.proxies.len() >= 1);
        }
    }

    #[test]
    fn test_decode_subscription_with_format_invalid_format() {
        let result = decode_subscription_with_format(
            SUBSCRIPTION_SURGE_PROXY_LIST.as_bytes(),
            SubscriptionFormat(b"??\0"),
        );
        assert_eq!(result.unwrap_err(), DecodeError::UnknownFormat);
    }

    #[test]
    fn test_decode_subscription_with_format_invalid() {
        let result = decode_subscription_with_format("[]".as_bytes(), SubscriptionFormat::SIP008);
        assert_eq!(result.unwrap_err(), DecodeError::NoProxy);
    }
}
