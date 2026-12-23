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
        let mut monitor = Monitor::default();
        monitor.resume(dyn_outbound.clone());
        Self {
            dyn_outbound,
            monitor: Mutex::new(monitor),
        }
    }
}

#[derive(Serialize)]
struct Info<'a> {
    revision: u32,
    probe: &'a Report,
    hints: Option<&'a super::select::SourceHints>,
    leaf_key: Option<String>,
    pinned: bool,
    compatibility_active: bool,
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
    policies: &'a [super::dyn_outbound::Policy],
    revision: u32,
    proxies: Vec<ProxyListItem<'a>>,
    fixed_outbounds: Vec<FixedOutboundItem<'a>>,
}

impl PluginResponder for Responder {
    fn collect_info(&self, _hashcode: &mut u32) -> Option<Vec<u8>> {
        let monitor = self.monitor.lock().unwrap();
        let report = monitor.report.lock().unwrap();
        let current = self.dyn_outbound.current.load_full();
        let selected = current.as_ref().as_ref();
        let (current_proxy_idx, current_proxy_name) = selected
            .as_ref()
            .map(|c| (c.idx as u32, c.name.clone()))
            .unzip();
        let info = Info {
            revision: monitor.revision,
            probe: &report,
            hints: selected.and_then(|s| s.hints.as_ref()),
            leaf_key: selected.and_then(|s| s.leaf_key.clone()),
            pinned: selected.is_some_and(|s| s.pin_count != 0),
            compatibility_active: selected
                .and_then(|s| s.compatibility.as_ref())
                .is_some_and(|a| a.active()),
            pin_count: selected.map_or(0, |s| s.pin_count),
            candidate: selected
                .and_then(|s| s.observed.as_ref())
                .map_or("empty", |o| o.status()),
            current_proxy_idx,
            current_proxy_name,
        };
        use std::hash::Hasher;
        let bytes = to_vec(vec![], &info).ok()?;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        h.write(&bytes);
        let stamp = (h.finish() as u32).max(1);
        (std::mem::replace(_hashcode, stamp) != stamp).then_some(bytes)
    }

    fn on_request(&self, func: &str, params: &[u8]) -> PluginRequestResult<Vec<u8>> {
        Ok(match func {
            "review_batch" | "reload_batch" => {
                let (revision, group): (u32, u32) = from_slice(params)?;
                let mut monitor = self.monitor.lock().unwrap();
                if !monitor.refresh(&self.dyn_outbound) || revision != monitor.revision {
                    return Ok(to_vec(vec![], &Option::<bool>::None).unwrap());
                }
                {
                    let report = monitor.report.lock().unwrap();
                    if report.running || report.automatic || report.review_count == 0 {
                        return Ok(to_vec(vec![], &Option::<bool>::None).unwrap());
                    }
                    let mut reviews = report
                        .reviews
                        .iter()
                        .filter(|r| group == 0 || r.group == group)
                        .collect::<Vec<_>>();
                    if reviews.is_empty() || reviews.iter().any(|r| r.group != reviews[0].group) {
                        return Ok(to_vec(vec![], &Option::<bool>::None).unwrap());
                    }
                    if func == "review_batch" {
                        reviews.sort_by_key(|r| r.idx);
                        return Ok(to_vec(vec![], &reviews).unwrap());
                    }
                }
                monitor.stop();
                self.dyn_outbound.remap_selection();
                to_vec(vec![], &true).unwrap()
            }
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
                self.dyn_outbound.clear_rotation();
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
                    .current(&self.dyn_outbound, Some(&key));
                to_vec(vec![], &ok).unwrap()
            }
            "measure" => {
                let (revision, automatic, current, idx, options): (
                    u32,
                    bool,
                    bool,
                    Option<usize>,
                    super::probe::Options,
                ) = from_slice(params)?;
                let outbound = &self.dyn_outbound;
                let mut monitor = self.monitor.lock().unwrap();
                let mut ok = options.endpoint().is_some()
                    && monitor.refresh(outbound)
                    && revision == monitor.revision
                    && !options.indices(outbound).is_empty();
                if current {
                    let report = monitor.report.lock().unwrap();
                    ok &= !automatic
                        && !report.automatic
                        && !report.running
                        && idx.is_some()
                        && idx == outbound.current.load().as_ref().as_ref().map(|s| s.idx);
                }
                if ok && monitor.save(outbound, &options, automatic) {
                    monitor.report.lock().unwrap().options = options;
                    if current {
                        ok = monitor.current(outbound, None);
                    } else {
                        monitor.start(outbound.clone(), automatic);
                    }
                } else {
                    ok = false;
                }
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
                self.monitor.lock().unwrap().disable(&self.dyn_outbound);
                to_vec(vec![], &()).unwrap()
            }
            "select" | "select_checked" => {
                let mut monitor = self.monitor.lock().unwrap();
                let idx: u32 = if func == "select_checked" {
                    let (revision, idx): (u32, u32) = from_slice(params)?;
                    if !monitor.refresh(&self.dyn_outbound) || revision != monitor.revision {
                        return Ok(to_vec(vec![], &"列表已变化，请刷新后再选择").unwrap());
                    }
                    idx
                } else {
                    from_slice(params)?
                };
                monitor.disable(&self.dyn_outbound);
                let err = self
                    .dyn_outbound
                    .manual_select(idx as usize)
                    .err()
                    .map(|_| "节点加载失败，请查看连接日志");
                to_vec(vec![], &err).unwrap()
            }
            "list_proxies" => {
                let mut monitor = self.monitor.lock().unwrap();
                if !monitor.refresh(&self.dyn_outbound) {
                    return Ok(to_vec(vec![], &()).unwrap());
                }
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
                let (proxies, groups, policies) = &*list;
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
                        policies,
                        revision: monitor.revision,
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
