use percent_encoding::{percent_decode_str, percent_encode, NON_ALPHANUMERIC};
use serde_bytes::ByteBuf;
use url::Url;

use ytflow::flow::DestinationAddr;

use super::decode::{
    extract_name_from_frag, parse_host_transparent, DecodeError, DecodeResult, QueryMap,
};
use super::encode::{url_encode_host, EncodeError, EncodeResult};
use crate::proxy::protocol::{AnyTlsProxy, ProxyProtocolType};
use crate::proxy::tls::ProxyTlsLayer;
use crate::proxy::{Proxy, ProxyLeg};

impl AnyTlsProxy {
    pub(super) fn decode_share_link(
        url: &Url,
        queries: &mut QueryMap,
        subscription: bool,
    ) -> DecodeResult<Proxy> {
        if !matches!(queries.remove("type").as_deref(), None | Some("" | "tcp")) {
            return Err(DecodeError::UnknownValue("type"));
        }
        let mut hints = crate::proxy::protocol::AnyTlsHints::default();
        if subscription {
            if let Some(value) = queries.remove("fp") {
                if value != "chrome" {
                    return Err(DecodeError::UnknownValue("fp"));
                }
                hints.client_fingerprint = Some(value.into_owned());
            }
            for key in ["insecure", "allowInsecure", "skip-cert-verify"] {
                if let Some(value) = queries.remove(key) {
                    if hints.skip_cert_verify.is_some() {
                        return Err(DecodeError::InvalidUrl);
                    }
                    hints.skip_cert_verify = Some(match value.as_ref() {
                        "1" | "true" => true,
                        "0" | "false" => false,
                        _ => return Err(DecodeError::UnknownValue("insecure")),
                    });
                }
            }
        }
        if !matches!(&*queries.remove("security").unwrap_or_default(), "" | "tls") {
            return Err(DecodeError::UnknownValue("security"));
        }

        let password = ByteBuf::from(
            percent_decode_str(url.username())
                .decode_utf8()
                .map_err(|_| DecodeError::InvalidEncoding)?
                .into_owned(),
        );
        let host = parse_host_transparent(url)?;
        let port = url.port().unwrap_or(443);
        if password.is_empty()
            || url.password().is_some()
            || port == 0
            || !matches!(url.path(), "" | "/")
        {
            return Err(DecodeError::InvalidUrl);
        }
        for key in ["insecure", "allowInsecure", "skip-cert-verify"] {
            if !matches!(queries.remove(key).as_deref(), None | Some("0" | "false")) {
                return Err(DecodeError::UnknownValue("insecure"));
            }
        }
        let skip_cert_check = Some(false);
        let sni = queries.remove("sni").map(|s| s.into_owned());
        if let Some(value) = &sni {
            if value.is_empty()
                || value.len() > 253
                || value.contains('\0')
                || url::Host::parse(value).is_err()
            {
                return Err(DecodeError::InvalidUrl);
            }
        }
        let alpn: Vec<String> = queries
            .remove("alpn")
            .map(|s| s.split(',').map(|a| a.to_owned()).collect())
            .unwrap_or_default();

        if alpn.iter().any(|v| v.is_empty() || v.len() > 255)
            || alpn.iter().map(|v| v.len() + 1).sum::<usize>() > 4096
        {
            return Err(DecodeError::InvalidUrl);
        }
        let leg = ProxyLeg {
            protocol: ProxyProtocolType::AnyTls(AnyTlsProxy {
                password,
                hints: hints.nonempty(),
            }),
            dest: DestinationAddr { host, port },
            obfs: None,
            tls: Some(ProxyTlsLayer {
                alpn,
                sni,
                skip_cert_check,
            }),
        };

        Ok(Proxy {
            name: extract_name_from_frag(url, &leg.dest)?,
            legs: vec![leg],
            udp_supported: true,
        })
    }

    pub(super) fn encode_share_link(&self, leg: &ProxyLeg, proxy: &Proxy) -> EncodeResult<String> {
        if proxy.legs.len() != 1 {
            return Err(EncodeError::TooManyLegs);
        }
        if leg.obfs.is_some() {
            return Err(EncodeError::UnsupportedComponent("obfs"));
        }
        let Some(tls) = &leg.tls else {
            return Err(EncodeError::UnsupportedComponent("tls"));
        };
        let host = url_encode_host(&leg.dest.host);
        let mut url = Url::parse(&format!(
            "anytls://{}@{}:{}#{}",
            percent_encode(&self.password, NON_ALPHANUMERIC).to_string(),
            host,
            leg.dest.port,
            percent_encode(proxy.name.as_bytes(), NON_ALPHANUMERIC),
        ))
        .expect("host name should be valid");

        let mut query = url.query_pairs_mut();
        if tls.skip_cert_check == Some(true) {
            return Err(EncodeError::UnsupportedComponent("insecure"));
        }
        if let Some(sni) = tls.sni.as_ref().filter(|s| !s.is_empty()) {
            query.append_pair("sni", sni);
        }
        let alpn = tls.alpn.join(",");
        if !alpn.is_empty() {
            query.append_pair("alpn", &alpn);
        }
        drop(query);
        if url.query() == Some("") {
            url.set_query(None);
        }

        Ok(url.to_string())
    }
}

#[cfg(test)]
mod tests {
    use crate::proxy::data::{analyze_data_proxy, compose_data_proxy_v1};
    use crate::share_link::{decode_share_link, encode_share_link};
    #[test]
    fn anytls_round_trip() {
        let proxy =
            decode_share_link("anytls://p%40ss@[::1]:444?sni=example.org&alpn=h2#Ilvaite").unwrap();
        assert!(proxy.udp_supported);
        assert_eq!(
            decode_share_link(&encode_share_link(&proxy).unwrap()).unwrap(),
            proxy
        );
        let buf = compose_data_proxy_v1(&proxy).unwrap();
        assert_eq!(
            analyze_data_proxy(proxy.name.clone(), &buf, 0).unwrap(),
            proxy
        );
        for link in [
            "anytls://host",
            "anytls://p@host?insecure=1",
            "anytls://p@host:0",
            "anytls://p@host?sni=%00",
            "anytls://p@host?alpn=,",
        ] {
            assert!(decode_share_link(link).is_err());
        }
    }
}
