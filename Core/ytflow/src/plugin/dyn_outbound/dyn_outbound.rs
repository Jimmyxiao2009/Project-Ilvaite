use std::sync::{Arc, Weak};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use itertools::Itertools;

use crate::data::{self, DataResult, Database, PluginCache};
use crate::flow::*;
use crate::plugin::diagnostics as log;

pub struct FixedOutbound {
    pub name: String,
    pub tcp_next: Weak<dyn StreamOutboundFactory>,
    pub udp_next: Weak<dyn DatagramSessionFactory>,
}
#[derive(serde::Serialize, PartialEq, Eq)]
pub(super) struct Policy {
    pub group: u32,
    pub name: String,
    pub kind: String,
    pub indices: Vec<usize>,
}
use std::sync::atomic::{AtomicUsize, Ordering};
type Chain = Arc<Option<super::select::Selection>>;

struct Rotation {
    tcp: Vec<Chain>,
    udp: Vec<Chain>,
    next_tcp: AtomicUsize,
    next_udp: AtomicUsize,
}

pub struct DynOutbound {
    rotation: arc_swap::ArcSwapOption<Rotation>,
    pub(super) read_leaf: fn(&str) -> Result<Option<Vec<u8>>, ()>,
    pub(super) read_compatibility: fn(&str) -> bool,
    pub(super) db: Database,
    pub(super) plugin_cache: PluginCache,
    pub(super) fixed_outbounds: Vec<FixedOutbound>,
    pub(super) proxy_list: ArcSwap<(
        Vec<(data::Proxy, data::ProxyGroupId)>,
        Vec<data::ProxyGroup>,
        Vec<Policy>,
    )>,
    pub(super) current: ArcSwap<Option<super::select::Selection>>,
    pub(super) tcp_next: Weak<dyn StreamOutboundFactory>,
    pub(super) udp_next: Weak<dyn DatagramSessionFactory>,
}

impl DynOutbound {
    pub fn new(
        db: Database,
        plugin_cache: PluginCache,
        fixed_outbounds: Vec<FixedOutbound>,
        tcp_next: Weak<dyn StreamOutboundFactory>,
        udp_next: Weak<dyn DatagramSessionFactory>,
    ) -> Self {
        Self {
            rotation: Default::default(),
            read_leaf: super::select::local_leaf,
            read_compatibility: super::select::local_compatibility,
            db,
            plugin_cache,
            fixed_outbounds,
            proxy_list: ArcSwap::new(Default::default()),
            current: ArcSwap::new(Arc::new(None)),
            tcp_next,
            udp_next,
        }
    }

    /// Trusted host storage, independent of downloaded proxy configuration.
    pub fn with_leaf_reader(mut self, read: fn(&str) -> Result<Option<Vec<u8>>, ()>) -> Self {
        self.read_leaf = read;
        self
    }

    /// Test/host authorization storage. Not a field from a subscription.
    pub fn with_compatibility_reader(mut self, read: fn(&str) -> bool) -> Self {
        self.read_compatibility = read;
        self
    }

    pub(super) fn clear_rotation(&self) {
        self.rotation.store(None);
    }

    pub(super) fn rotate(&self, healthy: &[usize]) -> bool {
        if healthy.is_empty() || healthy.len() > 16 {
            return false;
        }
        // Construct the entire replacement first. A flow keeps its own chain
        // while dialing, even when the next health check replaces this pool.
        let mut tcp = vec![];
        let mut udp = vec![];
        for &i in healthy {
            let Ok(selection) = self.load_proxy(i) else {
                return false;
            };
            let datagrams = selection.has_udp;
            let chain = Arc::new(Some(selection));
            if datagrams {
                udp.push(chain.clone());
            }
            tcp.push(chain);
        }
        self.current.store(tcp[0].clone());
        self.rotation.store(Some(Arc::new(Rotation {
            tcp,
            udp,
            next_tcp: AtomicUsize::new(0),
            next_udp: AtomicUsize::new(0),
        })));
        true
    }

    fn next_chain(&self, datagram: bool) -> Chain {
        let guard = self.rotation.load();
        let Some(rotation) = guard.as_ref() else {
            return self.current.load_full();
        };
        let (chains, cursor) = if datagram {
            (&rotation.udp, &rotation.next_udp)
        } else {
            (&rotation.tcp, &rotation.next_tcp)
        };
        if chains.is_empty() {
            return Arc::new(None);
        }
        chains[cursor.fetch_add(1, Ordering::Relaxed) % chains.len()].clone()
    }

    pub fn load_proxies(&self) -> DataResult<()> {
        let mut db = self.db.connect()?;
        let conn = db.transaction()?;
        let groups = data::ProxyGroup::query_all(&conn)?;
        let all_proxies = groups
            .iter()
            .map(|g| {
                data::Proxy::query_all_by_group(g.id, &conn)
                    .map(|ps| ps.into_iter().map(|p| (p, g.id)).collect_vec())
            })
            .collect::<DataResult<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect_vec();
        let mut policies = vec![];
        let mut names = std::collections::BTreeMap::new();
        for (idx, (p, g)) in all_proxies.iter().enumerate() {
            names
                .entry((g.0, p.name.as_str()))
                .and_modify(|v| *v = None)
                .or_insert(Some(idx + self.fixed_outbounds.len()));
        }
        for g in &groups {
            if g.r#type != "subscription" {
                continue;
            }
            let definitions = data::Proxy::policy_groups(g.id, &conn)?;
            let mut group_names = std::collections::BTreeMap::new();
            for d in &definitions {
                *group_names.entry(&d.name).or_insert(0usize) += 1;
            }
            for d in &definitions {
                if group_names.get(&d.name) != Some(&1) || d.members.is_empty() {
                    continue;
                }
                let mut seen = std::collections::BTreeSet::new();
                let indices = d
                    .members
                    .iter()
                    .map(|name| {
                        if matches!(name.as_str(), "DIRECT" | "REJECT" | "GLOBAL")
                            || group_names.contains_key(name)
                            || !seen.insert(name)
                        {
                            return None;
                        }
                        names.get(&(g.id.0, name.as_str())).copied().flatten()
                    })
                    .collect::<Option<Vec<_>>>();
                if let Some(indices) = indices {
                    policies.push(Policy {
                        group: g.id.0,
                        name: d.name.clone(),
                        kind: d.kind.clone(),
                        indices,
                    });
                }
            }
        }
        conn.commit()?;
        self.proxy_list
            .store(Arc::new((all_proxies, groups, policies)));
        Ok(())
    }
}

#[async_trait]
impl StreamOutboundFactory for DynOutbound {
    async fn create_outbound(
        &self,
        context: &mut FlowContext,
        initial_data: &'_ [u8],
    ) -> FlowResult<(Box<dyn Stream>, Buffer)> {
        let current = self.next_chain(false);
        let Some(selected) = current.as_ref() else {
            log::event("TCP 无已加载节点，请手动选择");
            return Err(FlowError::NoOutbound);
        };
        log::trace(async {
            log::code("代理 TCP 开始，节点序号", selected.idx as i32 + 1);
            let result = selected.tcp.create_outbound(context, initial_data).await;
            log::event(if result.is_ok() {
                "代理 TCP 出站已建立"
            } else {
                "代理 TCP 出站失败"
            });
            result
        })
        .await
    }
}

#[async_trait]
impl DatagramSessionFactory for DynOutbound {
    async fn bind(&self, context: Box<FlowContext>) -> FlowResult<Box<dyn DatagramSession>> {
        let current = self.next_chain(true);
        let Some(selected) = current.as_ref() else {
            log::event("UDP 无已加载节点，请手动选择");
            return Err(FlowError::NoOutbound);
        };
        log::trace(async {
            log::code("代理 UDP 开始，节点序号", selected.idx as i32 + 1);
            let result = selected.udp.bind(context).await;
            log::event(if result.is_ok() {
                "UDP 出站已建立"
            } else {
                "UDP 出站失败"
            });
            result
        })
        .await
    }
}
