use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use itertools::Itertools;
use thiserror::Error;

use super::config::v1;
use crate::plugin::diagnostics as log;
use sha2::{Digest, Sha256};
const SAVED: &str = "ilvaite.selection.v1";

fn identity(group: u32, version: u16, config: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(group.to_le_bytes())
        .chain_update(version.to_le_bytes())
        .chain_update(config)
        .finalize()
        .into()
}
use crate::config::PluginSet;
use crate::flow::{DatagramSessionFactory, StreamOutboundFactory};
use crate::plugin::null::Null;
use crate::plugin::tls::{CompatibilityAuthorization, NodeLeaf, ObservedLeaf};

#[cfg(windows)]
pub(super) fn local_leaf(key: &str) -> Result<Option<Vec<u8>>, ()> {
    use base64::Engine;
    use windows::{core::HSTRING, Storage::ApplicationData};
    let read = || -> windows::core::Result<Option<HSTRING>> {
        let settings = ApplicationData::Current()?.LocalSettings()?.Values()?;
        let key = HSTRING::from(format!("Ilvaite.Leaf.v1.{key}").as_str());
        if !settings.HasKey(&key)? {
            return Ok(None);
        }
        Ok(Some(HSTRING::try_from(settings.Lookup(&key)?)?))
    };
    read()
        .map_err(|_| ())?
        .map(|v| {
            base64::engine::general_purpose::STANDARD
                .decode(String::from_utf16_lossy(v.as_wide()))
                .map_err(|_| ())
        })
        .transpose()
}

#[cfg(not(windows))]
pub(super) fn local_leaf(_: &str) -> Result<Option<Vec<u8>>, ()> {
    Ok(None)
}

// The key contains the group's immutable creation timestamp as well as its
// ID because SQLite can reuse a deleted group's ID. No URL or credential
// enters local policy keys.
#[cfg(windows)]
pub(super) fn local_compatibility(key: &str) -> bool {
    use windows::{core::HSTRING, Storage::ApplicationData};
    let read = || -> windows::core::Result<bool> {
        let settings = ApplicationData::Current()?.LocalSettings()?.Values()?;
        let key = HSTRING::from(format!("Ilvaite.AnyTlsCompatibility.v1.{key}").as_str());
        if !settings.HasKey(&key)? {
            return Ok(false);
        }
        Ok(
            String::from_utf16_lossy(HSTRING::try_from(settings.Lookup(&key)?)?.as_wide())
                == "allow",
        )
    };
    read().unwrap_or(false)
}
#[cfg(not(windows))]
pub(super) fn local_compatibility(_: &str) -> bool {
    false
}

// Single-hop AnyTLS only. Never include credentials or names in the UI key.
// Bind to the group, redirect endpoint and TLS configuration, not list order.
fn leaf_key(group: u32, plugins: &[v1::Plugin]) -> Option<String> {
    let [tls, redirect, protocol] = plugins else {
        return None;
    };
    if tls.plugin != "tls-client"
        || redirect.plugin != "redirect"
        || protocol.plugin != "anytls-client"
    {
        return None;
    }
    let mut hash = Sha256::new().chain_update(group.to_le_bytes());
    for part in [tls, redirect] {
        hash.update((part.param.len() as u64).to_le_bytes());
        hash.update(&part.param[..]);
    }
    Some(format!("{:x}", hash.finalize()))
}

#[derive(serde::Deserialize, Default)]
struct Source {
    hints: Option<SourceHints>,
}
#[derive(serde::Deserialize, serde::Serialize)]
pub(super) struct SourceHints {
    skip_cert_verify: Option<bool>,
    client_fingerprint: Option<String>,
    tfo: Option<bool>,
}

pub(super) struct Selection {
    pub(super) hints: Option<SourceHints>,
    pub(super) review_key: Option<(u32, String)>,
    pub(super) leaf_key: Option<String>,
    pub(super) pin_count: usize,
    pub(super) compatibility: Option<CompatibilityAuthorization>,
    pub(super) observed: Option<ObservedLeaf>,
    pub(super) idx: usize,
    identity: Option<[u8; 32]>,
    pub(super) name: String,
    pub(super) tcp: Arc<dyn StreamOutboundFactory>,
    pub(super) udp: Arc<dyn DatagramSessionFactory>,
    pub(super) has_udp: bool,
    _plugin_set: Option<PluginSet>, // Keep dependent plugins alive
}

#[derive(Debug, Error)]
pub enum SelectError {
    #[error("bad proxy version: {0}")]
    BadProxyVersion(u16),
    #[error("cannot read local certificate")]
    BadCertificate,
    #[error("proxy not found")]
    ProxyNotFound,
    #[error("failed to parse proxy")]
    ProxyParseError,
    #[error("no outbound")]
    NoOutbound,
    #[error("error parsing proxy: {0:?}")]
    ConfigParseError(Vec<crate::config::ConfigError>),
    #[error("error loading plugins: {0:?}")]
    PluginLoadError(Vec<crate::config::LoadError>),
    #[error("bad plugin name")]
    BadPluginName,
    #[error("tcp/udp entry point not found: {0}")]
    EntrypointNotFound(String),
}

impl super::DynOutbound {
    pub(crate) fn restore(&self) -> crate::data::DataResult<()> {
        self.load_proxies()?;
        let list = self.proxy_list.load_full();
        log::code("已读取节点数量", list.0.len() as i32);
        let idx = if let Some(saved) = self.plugin_cache.get::<[u8; 32]>(SAVED)? {
            let Some(idx) = list
                .0
                .iter()
                .position(|(p, g)| identity(g.0, p.proxy_version, &p.proxy) == saved)
            else {
                log::event("原节点已删除或配置已变，请重新选择");
                return Ok(());
            };
            idx + self.fixed_outbounds.len()
        } else if self
            .plugin_cache
            .get::<usize>(super::PLUGIN_CACHE_KEY_LAST_SELECT)?
            .is_some()
        {
            log::event("旧版仅保存序号，请重新选择一次节点");
            return Ok(());
        } else if !list.0.is_empty() {
            self.fixed_outbounds.len()
        } else {
            log::event("尚无节点，请导入订阅");
            return Ok(());
        };
        if self.manual_select(idx).is_err() {
            log::event("启动恢复失败，请手动选择节点");
        }
        Ok(())
    }

    pub(super) fn remap_selection(&self) {
        let current = self.current.load_full();
        let Some(key) = current.as_ref().as_ref().and_then(|s| s.identity) else {
            return;
        };
        let index = self
            .proxy_list
            .load()
            .0
            .iter()
            .position(|(p, g)| identity(g.0, p.proxy_version, &p.proxy) == key)
            .map(|i| i + self.fixed_outbounds.len());
        if !index.is_some_and(|idx| self.manual_select(idx).is_ok()) {
            self.current.store(Arc::new(None));
            log::event("原节点已移除或配置已变，等待重新选择");
        }
    }

    pub(super) fn reload_leaf(&self, key: &str) -> bool {
        let current = self.current.load_full();
        let Some(active) = current.as_ref() else {
            return false;
        };
        if active.leaf_key.as_deref() != Some(key) {
            return false;
        }
        // A refresh may have reordered the node list. Never select by stale index.
        self.current.store(Arc::new(None));
        let result = self
            .proxy_list
            .load()
            .0
            .iter()
            .position(|(p, group)| {
                Some(identity(group.0, p.proxy_version, &p.proxy)) == active.identity
            })
            .map(|i| i + self.fixed_outbounds.len());
        result.is_some_and(|i| self.manual_select(i).is_ok())
    }

    pub fn manual_select(&self, idx: usize) -> Result<(), SelectError> {
        let new_selection = if idx >= self.fixed_outbounds.len() {
            self.load_proxy(idx)
        } else {
            self.load_fixed_outbound(idx)
        }
        .map_err(|e| {
            log::event(match &e {
                SelectError::BadCertificate => "本机节点证书读取失败，拒绝连接",
                SelectError::ProxyNotFound => "节点不存在",
                SelectError::PluginLoadError(_) => "节点插件加载失败",
                SelectError::NoOutbound | SelectError::EntrypointNotFound(_) => "节点缺少出站入口",
                _ => "节点格式或配置解析失败",
            });
            e
        })?;
        if let Some(key) = new_selection.identity {
            if self.plugin_cache.set(SAVED, &key).is_err() {
                log::event("节点选择保存失败");
            }
        }
        self.current.store(Arc::new(Some(new_selection)));
        self.clear_rotation();
        log::code("节点加载成功，序号", idx as i32 + 1);
        Ok(())
    }
    pub(super) fn load_fixed_outbound(&self, idx: usize) -> Result<Selection, SelectError> {
        let outbound = self
            .fixed_outbounds
            .get(idx)
            .ok_or(SelectError::ProxyNotFound)?;
        let tcp = outbound.tcp_next.upgrade().ok_or(SelectError::NoOutbound)?;
        let udp = outbound.udp_next.upgrade().ok_or(SelectError::NoOutbound)?;
        Ok(Selection {
            idx,
            identity: None,
            review_key: None,
            leaf_key: None,
            hints: None,
            pin_count: 0,
            compatibility: None,
            observed: None,
            name: outbound.name.to_owned(),
            tcp,
            udp,
            has_udp: true,
            _plugin_set: None,
        })
    }
    pub(super) fn load_proxy(&self, idx: usize) -> Result<Selection, SelectError> {
        let list = self.proxy_list.load_full();
        let (proxy, version, name, group) = list
            .0
            .get(idx - self.fixed_outbounds.len())
            .map(|(p, g)| (p.proxy.clone(), p.proxy_version, p.name.clone(), g.0))
            .ok_or(SelectError::ProxyNotFound)?;
        if version != 0 {
            return Err(SelectError::BadProxyVersion(version));
        }
        let v1::Proxy {
            plugins,
            tcp_entry,
            udp_entry,
        } = cbor4ii::serde::from_slice(&proxy).map_err(|_| SelectError::ProxyParseError)?;
        if plugins
            .iter()
            .any(|p| p.name.is_empty() || v1::BUILTIN_PLUGIN_NAMES.contains(&&*p.name))
        {
            return Err(SelectError::BadPluginName);
        }
        let mut leaf_key = leaf_key(group, &plugins);
        let hints = leaf_key
            .as_ref()
            .and_then(|_| plugins.last())
            .and_then(|p| cbor4ii::serde::from_slice::<Source>(&p.param).ok())
            .and_then(|s| s.hints);
        // Batch pins use a distinct namespace. Strict siblings sharing the
        // same redirect and SNI never inherit a subscription review decision.
        // Existing manual pins take precedence, including after an upgrade.
        let mut review_key = None;
        let mut compatibility = None;
        if hints.as_ref().and_then(|h| h.skip_cert_verify) == Some(true) {
            if let (Some(key), Some(group_record)) = (
                leaf_key.as_ref(),
                list.1
                    .iter()
                    .find(|g| g.id.0 == group && g.r#type == "subscription"),
            ) {
                if (self.read_leaf)(key)
                    .map_err(|_| SelectError::BadCertificate)?
                    .is_none()
                {
                    let auth = CompatibilityAuthorization {
                        key: format!("{}.{:?}", group, group_record.created_at),
                        read: self.read_compatibility,
                    };
                    if auth.active() {
                        // Explicit manual pins take precedence. Old batch
                        // review pins do not force another review in this mode.
                        compatibility = Some(auth);
                    } else {
                        let key = format!(
                            "{:x}",
                            Sha256::digest(format!("ilvaite.review.v1/{key}").as_bytes())
                        );
                        review_key = Some((group, key.clone()));
                        leaf_key = Some(key);
                    }
                }
            }
        }
        let mut trusted: Vec<openssl::x509::X509> = Vec::new();
        if let Some(key) = leaf_key.as_deref() {
            // Slot zero is the original v1 setting. A subscription cannot supply pins.
            for n in 0..4 {
                let slot = if n == 0 {
                    key.to_owned()
                } else {
                    format!("{key}.{n}")
                };
                let Some(der) = (self.read_leaf)(&slot).map_err(|_| SelectError::BadCertificate)?
                else {
                    break;
                };
                if der.is_empty() || der.len() > 3000 {
                    return Err(SelectError::BadCertificate);
                }
                let cert =
                    openssl::x509::X509::from_der(&der).map_err(|_| SelectError::BadCertificate)?;
                if cert.to_der().ok().as_ref() != Some(&der)
                    || trusted
                        .iter()
                        .any(|c| c.to_der().ok().as_ref() == Some(&der))
                {
                    return Err(SelectError::BadCertificate);
                }
                trusted.push(cert);
            }
        }
        let pin_count = trusted.len();
        let observed = leaf_key
            .as_ref()
            .filter(|_| compatibility.is_none())
            .map(|_| ObservedLeaf::default());
        let leaf = leaf_key.as_ref().map(|_| NodeLeaf {
            trusted,
            candidate: observed.clone().unwrap_or_default(),
            compatibility: compatibility.clone(),
        });
        let plugins = plugins.into_iter().map(|p| p.into()).collect_vec();

        let mut preset_stream_outbounds = BTreeMap::new();
        let mut preset_datagram_outbounds = BTreeMap::new();
        preset_stream_outbounds.insert(
            "$out.tcp",
            self.tcp_next.upgrade().ok_or(SelectError::NoOutbound)?,
        );
        let udp_next = self.udp_next.upgrade().ok_or(SelectError::NoOutbound)?;
        preset_datagram_outbounds.insert("$out.udp", udp_next.clone());
        static NULL: LazyLock<Arc<Null>> = LazyLock::new(|| Arc::new(Null));
        preset_stream_outbounds.insert("$null.tcp", NULL.clone());
        preset_datagram_outbounds.insert("$null.udp", NULL.clone());
        let (loader, errs) = crate::config::loader::proxy::ProxyLoader::parse_with_preset_outbounds(
            preset_stream_outbounds,
            preset_datagram_outbounds,
            [tcp_entry.as_str()],
            udp_entry.as_deref(),
            &plugins,
        );
        if !errs.is_empty() {
            return Err(SelectError::ConfigParseError(errs));
        }

        let handle = tokio::runtime::Handle::current();
        let mut load_res = if leaf.is_some() {
            loader.load_with_leaf(&handle, Some(&self.db), leaf)
        } else {
            loader.load_all(&handle, Some(&self.db))
        };
        if !load_res.errors.is_empty() {
            return Err(SelectError::PluginLoadError(load_res.errors));
        }
        let tcp = load_res
            .required_stream_outbounds
            .remove(&*tcp_entry)
            .ok_or_else(|| SelectError::EntrypointNotFound(tcp_entry.clone()))?;
        let udp = udp_entry
            .as_deref()
            .map(|udp_entry| {
                load_res
                    .required_datagram_outbounds
                    .remove(udp_entry)
                    .ok_or_else(|| SelectError::EntrypointNotFound(udp_entry.into()))
            })
            .transpose()?
            // An absent UDP entry means this proxy cannot carry UDP.
            // Only the explicit direct route may use the underlying socket.
            .unwrap_or_else(|| NULL.clone());

        Ok(Selection {
            idx,
            name,
            tcp,
            udp,
            identity: Some(identity(group, version, &proxy)),
            review_key,
            leaf_key,
            hints,
            observed,
            pin_count,
            compatibility,
            has_udp: udp_entry.is_some(),
            _plugin_set: Some(load_res.plugin_set),
        })
    }
}

#[test]
fn restore_is_independent_of_row_position_and_label() {
    let saved = identity(7, 0, b"config");
    let updated = [
        identity(7, 0, b"new"),
        identity(2, 0, b"config"),
        identity(7, 0, b"config"),
    ];
    assert_eq!(updated.iter().position(|v| *v == saved), Some(2));
    assert_ne!(saved, identity(7, 1, b"config"));
}
