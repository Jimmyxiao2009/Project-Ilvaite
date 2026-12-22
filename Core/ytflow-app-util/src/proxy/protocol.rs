use serde::{Deserialize, Serialize};

mod http;
mod shadowsocks;
mod socks5;
mod trojan;
mod vmess;

pub use http::HttpProxy;
pub use shadowsocks::ShadowsocksProxy;
pub use socks5::Socks5Proxy;
pub use trojan::TrojanProxy;
pub use vmess::VMessProxy;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyProtocolType {
    Shadowsocks(shadowsocks::ShadowsocksProxy),
    AnyTls(AnyTlsProxy),
    Vless(VlessProxy),
    Trojan(trojan::TrojanProxy),
    Http(http::HttpProxy),
    Socks5(socks5::Socks5Proxy),
    VMess(vmess::VMessProxy),
}

impl ProxyProtocolType {
    pub fn require_udp_next(&self) -> bool {
        match self {
            ProxyProtocolType::Shadowsocks(_) => true,
            ProxyProtocolType::Vless(_) | ProxyProtocolType::AnyTls(_) => false,
            ProxyProtocolType::Trojan(_) => false,
            ProxyProtocolType::Http(_) => false,
            ProxyProtocolType::Socks5(_) => true,
            ProxyProtocolType::VMess(_) => false,
        }
    }
    pub fn provide_udp(&self) -> bool {
        match self {
            ProxyProtocolType::Shadowsocks(_) => true,
            ProxyProtocolType::Vless(_) | ProxyProtocolType::AnyTls(_) => true,
            ProxyProtocolType::Trojan(_) => true,
            ProxyProtocolType::Http(_) => false,
            ProxyProtocolType::Socks5(_) => true,
            ProxyProtocolType::VMess(_) => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessProxy {
    #[serde(default)]
    pub xudp: bool,
    pub user_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnyTlsProxy {
    pub password: serde_bytes::ByteBuf,
    #[serde(default)]
    pub hints: Option<AnyTlsHints>,
}

// Source preferences only. Never deserialize them as local trust decisions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnyTlsHints {
    pub skip_cert_verify: Option<bool>,
    pub client_fingerprint: Option<String>,
    pub tfo: Option<bool>,
}

impl AnyTlsHints {
    pub(crate) fn nonempty(self) -> Option<Self> {
        (self != Self::default()).then_some(self)
    }
}
