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

pub(super) struct Selection {
    pub(super) idx: usize,
    identity: Option<[u8; 32]>,
    pub(super) name: String,
    pub(super) tcp: Arc<dyn StreamOutboundFactory>,
    pub(super) udp: Arc<dyn DatagramSessionFactory>,
    _plugin_set: Option<PluginSet>, // Keep dependent plugins alive
}

#[derive(Debug, Error)]
pub enum SelectError {
    #[error("bad proxy version: {0}")]
    BadProxyVersion(u16),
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

    pub fn manual_select(&self, idx: usize) -> Result<(), SelectError> {
        let new_selection = if idx >= self.fixed_outbounds.len() {
            self.load_proxy(idx)
        } else {
            self.load_fixed_outbound(idx)
        }
        .map_err(|e| {
            log::event(match &e {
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
            name: outbound.name.to_owned(),
            tcp,
            udp,
            _plugin_set: None,
        })
    }
    pub(super) fn load_proxy(&self, idx: usize) -> Result<Selection, SelectError> {
        let (proxy, version, name, group) = self
            .proxy_list
            .load()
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

        let mut load_res = loader.load_all(&tokio::runtime::Handle::current(), Some(&self.db));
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
            .unwrap_or(udp_next);

        Ok(Selection {
            idx,
            name,
            tcp,
            udp,
            identity: Some(identity(group, version, &proxy)),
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
