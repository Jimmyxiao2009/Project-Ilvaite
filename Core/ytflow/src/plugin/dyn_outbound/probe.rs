//! Small end-to-end HTTPS checks through independent proxy chains.
//! No user traffic is moved while candidates are being measured.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{stream, StreamExt};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{sleep, timeout, Instant};

use super::DynOutbound;
use crate::flow::*;
use crate::plugin::diagnostics as log;
use crate::plugin::tls::{ObservedLeaf, SslStreamFactory};

const HOST: &str = "connectivitycheck.gstatic.com";
const GET: &[u8] = b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nConnection: close\r\n\r\n";
const INTERVAL: Duration = Duration::from_secs(120);
const DEADLINE: Duration = Duration::from_secs(8);

#[derive(Default, Serialize)]
pub(super) struct Report {
    pub running: bool,
    pub automatic: bool,
    pub current_delay: Option<i32>,
    pub done: usize,
    // Each slot includes the fixed-outbound offset. 0 pending, -1 failed,
    // -2 certificate needs review, >0 ms.
    pub delays: Vec<i32>,
    pub switched: bool,
    pub switch_error: bool,
    #[serde(skip)]
    generation: u64,
    #[serde(skip)]
    observations: BTreeMap<String, ObservedLeaf>,
}

#[derive(Default)]
pub(super) struct Monitor {
    pub report: Arc<Mutex<Report>>,
    worker: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Monitor {
    pub fn stop(&mut self) {
        let mut report = self.report.lock().unwrap();
        report.generation = report.generation.wrapping_add(1);
        report.running = false;
        report.automatic = false;
        report.current_delay = None;
        report.switched = false;
        report.switch_error = false;
        if let Some(worker) = self.worker.take() {
            worker.abort();
        }
    }

    pub fn discard_observation(&self, key: &str) {
        self.report.lock().unwrap().observations.remove(key);
    }

    pub fn restore_observation(&self, outbound: &DynOutbound) {
        let current = outbound.current.load_full();
        if let Some(selection) = current.as_ref() {
            if let (Some(key), Some(observed)) = (&selection.leaf_key, &selection.observed) {
                if let Some(prior) = self.report.lock().unwrap().observations.get(key) {
                    observed.inherit_observation(prior);
                }
            }
        }
    }

    // Reuse the selected chain so a rejected leaf is visible to the review UI.
    // Do not merge this result into the indexed list (it may have been reordered).
    pub fn current(&mut self, outbound: &DynOutbound, key: &str) -> bool {
        let current = outbound.current.load_full();
        let Some(selected) = current.as_ref() else {
            return false;
        };
        if selected.leaf_key.as_deref() != Some(key) {
            return false;
        }
        {
            let report = self.report.lock().unwrap();
            if report.automatic || report.running {
                return false;
            }
        }
        self.stop();
        let state = self.report.clone();
        let generation = {
            let mut report = state.lock().unwrap();
            report.running = true;
            report.current_delay = Some(0);
            report.generation
        };
        self.worker = Some(tokio::spawn(async move {
            let Some(selected) = current.as_ref() else {
                return;
            };
            let delay = log::trace(async {
                log::code("测试当前节点，序号", selected.idx as i32 + 1);
                check(&selected.tcp).await
            })
            .await;
            let mut report = state.lock().unwrap();
            if report.generation == generation {
                report.current_delay = Some(delay);
                report.running = false;
            }
        }));
        true
    }

    pub fn refresh(&mut self, outbound: &DynOutbound) {
        let mut report = self.report.lock().unwrap();
        if report.running {
            return;
        }
        let old = outbound.proxy_list.load_full();
        if outbound.load_proxies().is_err() {
            return;
        }
        let new = outbound.proxy_list.load_full();
        if old
            .0
            .iter()
            .map(|(p, _)| (p.id.0, &p.proxy, p.proxy_version))
            .ne(new
                .0
                .iter()
                .map(|(p, _)| (p.id.0, &p.proxy, p.proxy_version)))
        {
            report.delays.clear();
            report.observations.clear();
            report.done = 0;
            report.switched = false;
        }
    }

    pub fn start(&mut self, outbound: Arc<DynOutbound>, automatic: bool) {
        self.stop();
        let generation = {
            let mut report = self.report.lock().unwrap();
            report.automatic = automatic;
            report.running = true;
            report.done = 0;
            report.delays.clear();
            report.generation
        };
        let state = self.report.clone();
        self.worker = Some(tokio::spawn(async move {
            loop {
                let first = outbound.fixed_outbounds.len();
                let count = {
                    let mut report = state.lock().unwrap();
                    if report.generation != generation {
                        return;
                    }
                    let count = outbound.proxy_list.load().0.len();
                    report.running = true;
                    report.done = 0;
                    report.switched = false;
                    report.switch_error = false;
                    report.delays = vec![0; first + count];
                    report.observations.clear();
                    count
                };
                let mut jobs = stream::iter(first..first + count)
                    .map(|idx| {
                        let outbound = &outbound;
                        async move { (idx, measure(outbound, idx).await) }
                    })
                    .buffer_unordered(3);
                let mut winner: Option<(i32, super::select::Selection)> = None;
                while let Some((idx, (delay, candidate))) = jobs.next().await {
                    let mut report = state.lock().unwrap();
                    if report.generation != generation {
                        return;
                    }
                    report.delays[idx] = delay;
                    report.done += 1;
                    if delay == -2 {
                        if let Some(candidate) = candidate.as_ref() {
                            if let (Some(key), Some(observed)) = (&candidate.leaf_key, &candidate.observed) {
                                // Bound memory even for very large subscriptions.
                                if report.observations.len() < 256 {
                                    report.observations.insert(key.clone(), observed.clone());
                                }
                            }
                        }
                    }
                    if automatic && delay > 0 {
                        if let Some(candidate) = candidate {
                            if winner.as_ref().map_or(true, |(ms, old)| (delay, idx) < (*ms, old.idx)) {
                                winner = Some((delay, candidate));
                            }
                        }
                    }
                }
                {
                    let mut report = state.lock().unwrap();
                    if report.generation != generation {
                        return;
                    }
                    report.running = false;
                    if !automatic {
                        return;
                    }
                    if let Some((_, selection)) = winner {
                        // Only install a chain that passed the full HTTPS check.
                        // Keep its warm session rather than reopening TLS.
                        debug_assert_eq!(best(&report.delays), Some(selection.idx));
                        outbound.install_selection(selection);
                        report.switched = true;
                    }
                }
                // Avoid repeatedly scanning the whole subscription on mobile data.
                loop {
                    sleep(INTERVAL).await;
                    let current = outbound.current.load_full();
                    let Some(selection) = current.as_ref() else {
                        break;
                    };
                    if check(&selection.tcp).await > 0 {
                        continue;
                    }
                    sleep(Duration::from_secs(5)).await;
                    if check(&selection.tcp).await < 0 {
                        break;
                    }
                }
            }
        }));
    }
}

fn best(delays: &[i32]) -> Option<usize> {
    delays
        .iter()
        .enumerate()
        .filter(|(_, ms)| **ms > 0)
        .min_by_key(|(_, ms)| **ms)
        .map(|(idx, _)| idx)
}

async fn measure(outbound: &DynOutbound, idx: usize) -> (i32, Option<super::select::Selection>) {
    log::trace(async {
        log::code("测速开始，节点序号", idx as i32 + 1);
        let Ok(candidate) = outbound.load_proxy(idx) else {
            log::event("测速无法加载节点");
            return (-1, None);
        };
        let delay = check(&candidate.tcp).await;
        let delay = if delay < 0 && candidate.observed.as_ref().is_some_and(|o| {
            matches!(o.status(), "ready" | "multiple" | "large")
        }) { -2 } else { delay };
        (delay, Some(candidate))
    })
    .await
}

async fn check(tcp: &Arc<dyn StreamOutboundFactory>) -> i32 {
    let start = Instant::now();
    let probe = async {
        let dest = DestinationAddr {
            host: HostName::DomainName(HOST.into()),
            port: 443,
        };
        let mut ctx = FlowContext::new(([127, 0, 0, 1], 0).into(), dest);
        let tls = SslStreamFactory::new(
            Arc::downgrade(tcp),
            vec!["http/1.1"],
            false,
            Some(HOST.into()),
        );
        let (inner, data) = tls.create_outbound(&mut ctx, GET).await.ok()?;
        let mut stream = CompatStream {
            inner,
            reader: StreamReader::new(1024, data),
        };
        status_204(&mut stream).await.then_some(())
    };
    match timeout(DEADLINE, probe).await {
        Ok(Some(())) => {
            let ms = start.elapsed().as_millis().max(1) as i32;
            log::code("测速 HTTPS 204 成功，毫秒", ms);
            ms
        }
        Ok(None) => {
            log::event("测速未取得 HTTPS 204");
            -1
        }
        Err(_) => {
            log::event("测速超时（8 秒）");
            -1
        }
    }
}

async fn status_204(stream: &mut (impl AsyncRead + Unpin)) -> bool {
    let mut prefix = [0u8; 13];
    stream.read_exact(&mut prefix).await.is_ok()
        && (&prefix == b"HTTP/1.1 204 " || &prefix == b"HTTP/1.0 204 ")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selection_excludes_failures_and_pending() {
        assert_eq!(best(&[0, -1, 210, 72, 72]), Some(3));
        assert_eq!(best(&[-1, -2, 0]), None);
        assert_eq!(best(&[]), None);
    }

    #[tokio::test]
    async fn reject_portals_and_truncated_replies() {
        assert!(status_204(&mut &b"HTTP/1.1 204 No Content\r\n"[..]).await);
        assert!(!status_204(&mut &b"HTTP/1.1 302 Found\r\n"[..]).await);
        assert!(!status_204(&mut &b"HTTP/1.1 2040 invalid"[..]).await);
        assert!(!status_204(&mut &b"HTTP/1.1 20"[..]).await);
    }

    #[test]
    fn manual_override_invalidates_jobs() {
        let mut monitor = Monitor::default();
        let state = monitor.report.clone();
        state.lock().unwrap().automatic = true;
        monitor.stop();
        let report = state.lock().unwrap();
        assert!(!report.running && !report.automatic);
        assert_eq!(report.generation, 1);
    }
}
