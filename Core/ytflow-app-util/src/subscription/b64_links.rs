use std::str;

#[cfg(test)]
use base64::engine::general_purpose::STANDARD as base64;
use base64::prelude::*;

use super::decode::{DecodeError, DecodeResult};
use crate::share_link::decode_subscription_link;
use crate::subscription::{Subscription, SubscriptionFormat};

impl SubscriptionFormat<'static> {
    pub const B64_LINKS: Self = SubscriptionFormat(b"b64_links\0");
}

pub fn decode_b64_links(data: &[u8]) -> DecodeResult<Subscription> {
    let data = str::from_utf8(data).map_err(|_| DecodeError::InvalidEncoding)?;
    let mut proxies = Vec::new();
    let mut skipped = 0;
    for line in data
        .lines()
        .map(|s| s.trim().trim_start_matches('\u{feff}'))
        .filter(|s| !s.is_empty())
    {
        let decoded;
        let text = if line.contains("://") {
            line
        } else {
            use ::base64::engine::general_purpose::*;
            let Some(bytes) = [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
                .iter()
                .find_map(|engine| engine.decode(line).ok())
            else {
                skipped += 1;
                continue;
            };
            decoded = String::from_utf8(bytes).map_err(|_| DecodeError::InvalidEncoding)?;
            &decoded
        };
        for item in text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            match decode_subscription_link(item) {
                Ok(p) => proxies.push(p),
                Err(_) => skipped += 1,
            }
            if proxies.len() + skipped > 4096 {
                return Err(DecodeError::InvalidEncoding);
            }
        }
    }
    Ok(Subscription {
        proxies,
        skipped,
        groups: vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anytls_subscription() {
        let data = base64
            .encode(b"anytls://pass@vpn.example:443?sni=vpn.example#Mobile\nanytls://invalid\n");
        let s = decode_b64_links(data.as_bytes()).unwrap();
        assert_eq!(s.proxies.len(), 1);
        assert_eq!(s.skipped, 1);
        assert_eq!(s.proxies[0].name, "Mobile");
        assert!(s.proxies[0].udp_supported);
    }
    #[test]
    fn test_decode_b64_links_invalid_utf8() {
        let res = decode_b64_links(b"\xff");
        assert_eq!(res, Err(DecodeError::InvalidEncoding));
    }
    #[test]
    fn test_decode_b64_links_invalid_utf8_b64() {
        let res = decode_b64_links(b"/w==");
        assert_eq!(res, Err(DecodeError::InvalidEncoding));
    }
}
