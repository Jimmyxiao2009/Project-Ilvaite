use serde::Serialize;

use super::*;
use crate::control::{PluginRequestError, PluginRequestResult, PluginResponder};
use crate::data::PluginCache;

pub const PLUGIN_CACHE_KEY_LAST_SELECT: &str = "last_select";

#[derive(Clone, Serialize)]
pub struct Choice {
    pub name: String,
    pub description: String,
    #[serde(skip)]
    pub tcp_next: Weak<dyn StreamHandler>,
    #[serde(skip)]
    pub udp_next: Weak<dyn DatagramSessionHandler>,
}

pub struct Responder {
    pub choices: Vec<Choice>,
    pub switch: Arc<Switch>,
    pub cache: PluginCache,
    pub transaction: std::sync::Mutex<()>,
}

#[derive(Serialize)]
struct Info<'a> {
    choices: &'a [Choice],
    current: u32,
}

impl Responder {
    pub fn switch(&self, idx: u32) -> Option<u32> {
        let _transaction = self.transaction.lock().ok()?;
        let new_choice = self.choices.get(idx as usize)?;
        if new_choice.tcp_next.upgrade().is_none() || new_choice.udp_next.upgrade().is_none() {
            return None;
        }
        if self.switch.current_choice.load().idx == idx {
            return Some(idx);
        }
        let new_choice = CurrentChoice {
            idx,
            tcp_next: new_choice.tcp_next.clone(),
            udp_next: new_choice.udp_next.clone(),
        };
        // Serialize writers across both RPC listeners. Readers see one complete TCP/UDP pair.
        let name = &self.choices[idx as usize].name;
        if name.starts_with("Clash#") {
            self.cache.set(PLUGIN_CACHE_KEY_LAST_SELECT, name).ok()?;
        } else {
            self.cache.set(PLUGIN_CACHE_KEY_LAST_SELECT, &idx).ok()?;
        }
        let old_choice = self.switch.current_choice.swap(Arc::new(new_choice));
        Some(old_choice.idx)
    }
}

impl PluginResponder for Responder {
    fn collect_info(&self, hash: &mut u32) -> Option<Vec<u8>> {
        let guard = self.switch.current_choice.load();

        // An allocator can reuse an address between polls. Choices are immutable
        // and indices are below u32::MAX, so zero can stay the initial sentinel.
        let selection = guard.idx + 1;
        if std::mem::replace(hash, selection) == selection {
            return None;
        }

        let current = guard.idx;
        drop(guard);

        Some(
            cbor4ii::serde::to_vec(
                vec![],
                &Info {
                    choices: &self.choices,
                    current,
                },
            )
            .unwrap(),
        )
    }

    fn on_request(&self, func: &str, params: &[u8]) -> PluginRequestResult<Vec<u8>> {
        match func {
            "set_mode" => {
                let idx: u32 = cbor4ii::serde::from_slice(params)?;
                let applied = self.switch(idx).map(|_| idx);
                Ok(cbor4ii::serde::to_vec(Vec::with_capacity(5), &applied).unwrap())
            }
            "s" => {
                let choice_idx: u32 = cbor4ii::serde::from_slice(params)?;
                let ret = self.switch(choice_idx);
                Ok(cbor4ii::serde::to_vec(Vec::with_capacity(4), &ret).unwrap())
            }
            _ => Err(PluginRequestError::NoSuchFunc),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{
        rpc::{serve_stream, ControlHubService},
        ControlHub,
    };
    use crate::plugin::reject::RejectHandler;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn fixture(handler: &Arc<RejectHandler>) -> Responder {
        let weak = Arc::downgrade(handler);
        let tcp_next: Weak<dyn StreamHandler> = weak.clone();
        let udp_next: Weak<dyn DatagramSessionHandler> = weak;
        Responder {
            choices: ["Rule", "Proxy", "Direct", "OfflineCN"]
                .into_iter()
                .map(|name| Choice {
                    name: name.into(),
                    description: String::new(),
                    tcp_next: tcp_next.clone(),
                    udp_next: udp_next.clone(),
                })
                .collect(),
            cache: PluginCache::new(1.into(), None),
            transaction: Default::default(),
            switch: Arc::new(Switch {
                current_choice: arc_swap::ArcSwap::from_pointee(CurrentChoice {
                    idx: 0,
                    tcp_next,
                    udp_next,
                }),
            }),
        }
    }
    #[tokio::test]
    async fn modes_over_framed_rpc_reopen_after_eof() {
        let handler = Arc::new(RejectHandler);
        let responder = fixture(&handler);
        let switch = responder.switch.clone();
        let mut hub = ControlHub::default();
        hub.create_plugin_control("rule-switch".into(), "switch", responder);
        for start in 0..4u32 {
            for next in 0..4u32 {
                let (mut tx, rx) = tokio::io::duplex(1024);
                let mut service = ControlHubService(&hub);
                let client = async {
                    for idx in [start, next, 999] {
                        #[derive(Serialize)]
                        struct Command<'a> {
                            id: u32,
                            r#fn: &'a str,
                            p: serde_bytes::ByteBuf,
                        }
                        let params = cbor4ii::serde::to_vec(vec![], &idx).unwrap();
                        let command = std::collections::BTreeMap::from([(
                            "p",
                            Command {
                                id: 1,
                                r#fn: "set_mode",
                                p: serde_bytes::ByteBuf::from(params),
                            },
                        )]);
                        let bytes = cbor4ii::serde::to_vec(vec![], &command).unwrap();
                        tx.write_u32(bytes.len() as u32).await.unwrap();
                        tx.write_all(&bytes).await.unwrap();
                        let mut reply = vec![0; tx.read_u32().await.unwrap() as usize];
                        tx.read_exact(&mut reply).await.unwrap();
                        #[derive(serde::Deserialize)]
                        struct Reply {
                            c: String,
                            d: serde_bytes::ByteBuf,
                        }
                        let r: Reply = cbor4ii::serde::from_slice(&reply).unwrap();
                        assert_eq!(r.c, "Ok");
                        let ack: Option<u32> = cbor4ii::serde::from_slice(&r.d).unwrap();
                        assert_eq!(ack, (idx < 4).then_some(idx));
                        assert_eq!(switch.current_choice.load().idx, ack.unwrap_or(next));
                    }
                    tx.shutdown().await.unwrap();
                };
                let (result, ()) =
                    futures::future::join(serve_stream(&mut service, rx), client).await;
                assert_eq!(
                    result.unwrap_err().kind(),
                    std::io::ErrorKind::UnexpectedEof
                );
            }
        }
    }

    #[test]
    fn unavailable_exit_cannot_replace_mode() {
        let handler = Arc::new(RejectHandler);
        let r = fixture(&handler);
        assert_eq!(r.switch(2), Some(0));
        drop(handler);
        assert_eq!(r.switch(1), None);
        assert_eq!(r.switch.current_choice.load().idx, 2);
    }
}
