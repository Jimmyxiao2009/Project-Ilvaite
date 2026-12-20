use percent_encoding::{percent_encode, NON_ALPHANUMERIC};
use url::Url;
use ytflow::flow::DestinationAddr;

use super::decode::{
    extract_name_from_frag, parse_host_transparent, DecodeError, DecodeResult, QueryMap,
};
use super::encode::{url_encode_host, EncodeError, EncodeResult};
use crate::proxy::protocol::{ProxyProtocolType, VlessProxy};
use crate::proxy::tls::ProxyTlsLayer;
use crate::proxy::{Proxy, ProxyLeg};

impl VlessProxy {
    pub(super) fn decode_share_link(url: &Url, queries: &mut QueryMap) -> DecodeResult<Proxy> {
        let user = uuid::Uuid::parse_str(url.username()).map_err(|_| DecodeError::InvalidUrl)?;
        let port = url.port().ok_or(DecodeError::InvalidUrl)?;
        if user.is_nil() || port == 0 || url.password().is_some() || !matches!(url.path(), "" | "/")
        {
            return Err(DecodeError::InvalidUrl);
        }
        let mut keys = std::collections::BTreeSet::new();
        for (key, _) in url.query_pairs() {
            if !keys.insert(key) {
                return Err(DecodeError::InvalidUrl);
            }
        }
        if !matches!(
            queries.remove("type").as_deref(),
            None | Some("tcp" | "raw")
        ) || !matches!(queries.remove("headerType").as_deref(), None | Some("none"))
            || !matches!(queries.remove("flow").as_deref(), None | Some(""))
            || !matches!(queries.remove("encryption").as_deref(), None | Some("none"))
        {
            return Err(DecodeError::UnknownValue("transport"));
        }
        for key in ["insecure", "allowInsecure", "skip-cert-verify"] {
            if !matches!(queries.remove(key).as_deref(), None | Some("0" | "false")) {
                return Err(DecodeError::UnknownValue("insecure"));
            }
        }
        let tls = match queries.remove("security").as_deref() {
            Some("tls") => {
                let sni = queries.remove("sni").map(|s| s.into_owned());
                if sni
                    .as_ref()
                    .is_some_and(|s| s.is_empty() || s.len() > 253 || url::Host::parse(s).is_err())
                {
                    return Err(DecodeError::InvalidUrl);
                }
                let alpn: Vec<String> = queries
                    .remove("alpn")
                    .map(|s| s.split(',').map(str::to_owned).collect())
                    .unwrap_or_default();
                if alpn.iter().any(|v| v.is_empty() || v.len() > 255)
                    || alpn.iter().map(|v| v.len() + 1).sum::<usize>() > 4096
                {
                    return Err(DecodeError::InvalidUrl);
                }
                Some(ProxyTlsLayer {
                    sni,
                    alpn,
                    skip_cert_check: Some(false),
                })
            }
            None | Some("none")
                if !queries.contains_key("sni") && !queries.contains_key("alpn") =>
            {
                None
            }
            _ => return Err(DecodeError::UnknownValue("security")),
        };
        if !queries.is_empty() {
            return Err(DecodeError::UnknownValue("parameter"));
        }
        let dest = DestinationAddr {
            host: parse_host_transparent(url)?,
            port,
        };
        Ok(Proxy {
            name: extract_name_from_frag(url, &dest)?,
            legs: vec![ProxyLeg {
                protocol: ProxyProtocolType::Vless(Self {
                    user_id: user.to_string(),
                }),
                dest,
                obfs: None,
                tls,
            }],
            udp_supported: true,
        })
    }

    pub(super) fn encode_share_link(&self, leg: &ProxyLeg, proxy: &Proxy) -> EncodeResult<String> {
        if leg.obfs.is_some() {
            return Err(EncodeError::UnsupportedComponent("obfs"));
        }
        let id = uuid::Uuid::parse_str(&self.user_id)
            .map_err(|_| EncodeError::InvalidEncoding("user_id"))?;
        let mut url = Url::parse(&format!(
            "vless://{}@{}:{}#{}",
            id,
            url_encode_host(&leg.dest.host),
            leg.dest.port,
            percent_encode(proxy.name.as_bytes(), NON_ALPHANUMERIC)
        ))
        .map_err(|_| EncodeError::InvalidEncoding("host"))?;
        let mut q = url.query_pairs_mut();
        q.append_pair("type", "tcp")
            .append_pair("encryption", "none");
        if let Some(tls) = &leg.tls {
            if tls.skip_cert_check == Some(true) {
                return Err(EncodeError::UnsupportedComponent("insecure"));
            }
            q.append_pair("security", "tls");
            if let Some(sni) = &tls.sni {
                q.append_pair("sni", sni);
            }
            if !tls.alpn.is_empty() {
                q.append_pair("alpn", &tls.alpn.join(","));
            }
        } else {
            q.append_pair("security", "none");
        }
        drop(q);
        Ok(url.to_string())
    }
}

#[cfg(test)]
mod tests {
    use crate::proxy::data::{analyze_data_proxy, compose_data_proxy_v1};
    use crate::share_link::{decode_share_link, encode_share_link};
    const BASE: &str = "vless://66df3775-487f-4011-bf3e-c05dbc81b2a8@[::1]:443?";
    #[test]
    fn vless_round_trip() {
        for suffix in [
            "type=tcp&security=none#Lab",
            "type=raw&security=tls&sni=v.example&alpn=h2#Phone",
        ] {
            let proxy = decode_share_link(&format!("{BASE}{suffix}")).unwrap();
            assert_eq!(
                decode_share_link(&encode_share_link(&proxy).unwrap()).unwrap(),
                proxy
            );
            let buf = compose_data_proxy_v1(&proxy).unwrap();
            assert_eq!(
                analyze_data_proxy(proxy.name.clone(), &buf, 0).unwrap(),
                proxy
            );
        }
    }
    #[test]
    fn no_silent_downgrade() {
        for suffix in [
            "type=ws",
            "security=reality",
            "flow=xtls-rprx-vision",
            "security=tls&allowInsecure=1",
            "security=tls&security=none",
            "security=none&sni=server",
            "encryption=unknown",
            "fp=chrome",
        ] {
            assert!(decode_share_link(&format!("{BASE}{suffix}")).is_err());
        }
    }
}
