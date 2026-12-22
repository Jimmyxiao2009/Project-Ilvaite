use super::probe::{Monitor, Report};
use std::sync::{Arc, Mutex};

use cbor4ii::serde::{from_slice, to_vec};
use serde::Serialize;

use crate::control::{PluginRequestError, PluginRequestResult, PluginResponder};

pub struct Responder {
    dyn_outbound: Arc<super::DynOutbound>,
    monitor: Mutex<Monitor>,
}

impl Responder {
    pub fn new(dyn_outbound: Arc<super::DynOutbound>) -> Self {
        Self {
            dyn_outbound,
            monitor: Mutex::default(),
        }
    }
}

#[derive(Serialize)]
struct Info<'a> {
    probe: &'a Report,
    hints: Option<&'a super::select::SourceHints>,
    leaf_key: Option<String>,
    pinned: bool,
    pin_count: usize,
    candidate: &'static str,
    current_proxy_idx: Option<u32>,
    current_proxy_name: Option<String>,
}
#[derive(Serialize)]
struct ProxyListItem<'a> {
    name: &'a str,
    idx: u32,
    id: u32,
    group_id: u32,
    group_name: &'a str,
}
#[derive(Serialize)]
struct FixedOutboundItem<'a> {
    name: &'a str,
    idx: u32,
}
#[derive(Serialize)]
struct ListProxiesRes<'a> {
    proxies: Vec<ProxyListItem<'a>>,
    fixed_outbounds: Vec<FixedOutboundItem<'a>>,
}

impl PluginResponder for Responder {
    fn collect_info(&self, _hashcode: &mut u32) -> Option<Vec<u8>> {
        let current = self.dyn_outbound.current.load_full();
        let selected = current.as_ref().as_ref();
        let (current_proxy_idx, current_proxy_name) = selected
            .as_ref()
            .map(|c| (c.idx as u32, c.name.clone()))
            .unzip();
        let monitor = self.monitor.lock().unwrap();
        let report = monitor.report.lock().unwrap();
        let info = Info {
            probe: &report,
            hints: selected.and_then(|s| s.hints.as_ref()),
            leaf_key: selected.and_then(|s| s.leaf_key.clone()),
            pinned: selected.is_some_and(|s| s.pin_count != 0),
            pin_count: selected.map_or(0, |s| s.pin_count),
            candidate: selected
                .and_then(|s| s.observed.as_ref())
                .map_or("empty", |o| o.status()),
            current_proxy_idx,
            current_proxy_name,
        };
        Some(to_vec(vec![], &info).unwrap())
    }

    fn on_request(&self, func: &str, params: &[u8]) -> PluginRequestResult<Vec<u8>> {
        Ok(match func {
            "observed_leaf" => {
                let key: String = from_slice(params)?;
                let current = self.dyn_outbound.current.load_full();
                let result = current
                    .as_ref()
                    .as_ref()
                    .filter(|s| s.leaf_key.as_deref() == Some(key.as_str()))
                    .and_then(|s| s.observed.as_ref())
                    .map(|o| o.snapshot())
                    .unwrap_or_else(|| ("unavailable", String::new()));
                to_vec(vec![], &result).unwrap()
            }
            "reload_leaf" => {
                let key: String = from_slice(params)?;
                let mut monitor = self.monitor.lock().unwrap();
                monitor.stop();
                monitor.discard_observation(&key);
                let ok = self.dyn_outbound.reload_leaf(&key);
                to_vec(vec![], &ok).unwrap()
            }
            "diagnostics" => to_vec(vec![], &crate::plugin::diagnostics::snapshot()).unwrap(),
            "clear_diagnostics" => {
                crate::plugin::diagnostics::clear();
                to_vec(vec![], &()).unwrap()
            }
            "probe_current" => {
                let key: String = from_slice(params)?;
                let ok = self
                    .monitor
                    .lock()
                    .unwrap()
                    .current(&self.dyn_outbound, &key);
                to_vec(vec![], &ok).unwrap()
            }
            "probe" => {
                let automatic: bool = from_slice(params)?;
                self.monitor
                    .lock()
                    .unwrap()
                    .start(self.dyn_outbound.clone(), automatic);
                to_vec(vec![], &()).unwrap()
            }
            "stop_probe" => {
                self.monitor.lock().unwrap().stop();
                to_vec(vec![], &()).unwrap()
            }
            "select" => {
                let idx: u32 = from_slice(params)?;
                let mut monitor = self.monitor.lock().unwrap();
                monitor.stop();
                let err = self
                    .dyn_outbound
                    .manual_select(idx as usize)
                    .err()
                    .map(|_| "节点加载失败，请查看连接日志");
                if err.is_none() {
                    monitor.restore_observation(&self.dyn_outbound);
                }
                to_vec(vec![], &err).unwrap()
            }
            "list_proxies" => {
                self.monitor.lock().unwrap().refresh(&self.dyn_outbound);
                let fixed_outbounds = self
                    .dyn_outbound
                    .fixed_outbounds
                    .iter()
                    .enumerate()
                    .map(|(idx, f)| FixedOutboundItem {
                        name: &f.name,
                        idx: idx as u32,
                    })
                    .collect::<Vec<_>>();
                let list = self.dyn_outbound.proxy_list.load_full();
                let (proxies, groups) = &*list;
                let proxies = proxies
                    .iter()
                    .enumerate()
                    .map(|(idx, (p, gid))| ProxyListItem {
                        name: &p.name,
                        idx: (idx + fixed_outbounds.len()) as u32,
                        id: p.id.0,
                        group_id: gid.0,
                        group_name: groups
                            .iter()
                            .find(|g| g.id == *gid)
                            .map(|g| &*g.name)
                            .unwrap_or_default(),
                    })
                    .collect::<Vec<_>>();
                to_vec(
                    vec![],
                    &ListProxiesRes {
                        proxies,
                        fixed_outbounds,
                    },
                )
                .unwrap()
            }
            _ => {
                return Err(PluginRequestError::NoSuchFunc);
            }
        })
    }
}
