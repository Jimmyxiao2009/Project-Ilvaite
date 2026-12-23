//! Small end-to-end HTTPS checks through independent proxy chains.
//! No user traffic is moved while candidates are being measured.
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{stream, StreamExt};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{sleep, timeout, Instant};

use super::DynOutbound;
use crate::flow::*;
use crate::plugin::diagnostics as log;
use crate::plugin::tls::SslStreamFactory;

const INTERVAL: Duration = Duration::from_secs(120);
const SETTINGS: &str = "ilvaite.probe.v2";
#[derive(serde::Deserialize, Serialize, Clone, Debug, PartialEq)]
pub(super) struct Options {
    pub url: String,
    pub seconds: u64,
    pub parallel: usize,
    pub fallback: bool,
    pub group: Option<u32>,
    #[serde(default)]
    pub policy: Option<String>,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            url: "https://connectivitycheck.gstatic.com/generate_204".into(),
            seconds: 8,
            parallel: 3,
            fallback: false,
            group: None,
            policy: None,
        }
    }
}
impl Options {
    pub(super) fn endpoint(&self) -> Option<(String, u16, Vec<u8>)> {
        if self.url.len() > 1024
            || !(2..=30).contains(&self.seconds)
            || !(1..=4).contains(&self.parallel)
            || self.url.contains('#')
            || self.url.contains('\\')
            || self.url.bytes().any(|b| !b.is_ascii_graphic())
        {
            return None;
        }
        let uri = self.url.parse::<http::Uri>().ok()?;
        let host = uri.host()?;
        let authority = uri.authority()?.as_str();
        if uri.scheme_str() != Some("https")
            || authority.contains('@')
            || host.len() > 253
            || (!host.contains('.') && host != "localhost")
            || host.split('.').any(|s| {
                s.is_empty()
                    || s.len() > 63
                    || s.starts_with('-')
                    || s.ends_with('-')
                    || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || host.parse::<std::net::IpAddr>().is_ok()
        {
            return None;
        }
        let port = if authority.contains(':') {
            uri.port_u16().filter(|p| *p != 0)?
        } else {
            443
        };
        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        let req = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
        Some((host.to_owned(), port, req.into_bytes()))
    }
    pub(super) fn indices(&self, outbound: &DynOutbound) -> Vec<usize> {
        if let Some(name) = &self.policy {
            return outbound
                .proxy_list
                .load()
                .2
                .iter()
                .find(|p| Some(p.group) == self.group && p.name == *name)
                .map(|p| p.indices.clone())
                .unwrap_or_default();
        }
        let first = outbound.fixed_outbounds.len();
        outbound
            .proxy_list
            .load()
            .0
            .iter()
            .enumerate()
            .filter_map(|(i, (_, g))| self.group.map_or(true, |id| id == g.0).then_some(first + i))
            .collect()
    }
}

#[derive(Serialize)]
pub(super) struct Review {
    pub group: u32,
    pub idx: usize,
    pub key: String,
    pub der: String,
}

#[derive(Default, Serialize)]
pub(super) struct Report {
    // DER only leaves the VPN plugin on an explicit review request.
    #[serde(skip)]
    pub reviews: Vec<Review>,
    pub review_count: usize,
    pub options: Options,
    pub total: usize,
    pub running: bool,
    pub automatic: bool,
    pub current_delay: Option<i32>,
    pub done: usize,
    // Each slot includes the fixed-outbound offset. 0 pending, -1 failed, >0 ms.
    pub delays: Vec<i32>,
    pub rotating: usize,
    pub switched: bool,
    pub switch_error: bool,
    #[serde(rename = "review_round")]
    generation: u64,
}

#[derive(Default)]
pub(super) struct Monitor {
    pub report: Arc<Mutex<Report>>,
    pub revision: u32,
    worker: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Monitor {
    pub fn resume(&mut self, outbound: Arc<DynOutbound>) {
        let Ok(Some((options, auto))) = outbound.plugin_cache.get::<(Options, bool)>(SETTINGS)
        else {
            return;
        };
        if options.endpoint().is_none() || options.indices(&outbound).is_empty() {
            return;
        }
        self.report.lock().unwrap().options = options;
        if auto && tokio::runtime::Handle::try_current().is_ok() {
            self.start(outbound, true);
        }
    }
    pub fn save(&self, outbound: &DynOutbound, options: &Options, auto: bool) -> bool {
        outbound
            .plugin_cache
            .set(SETTINGS, &(options, auto))
            .is_ok()
    }
    pub fn disable(&mut self, outbound: &DynOutbound) {
        let options = self.report.lock().unwrap().options.clone();
        if !self.save(outbound, &options, false) {
            log::event("未能保存自动切换设置");
        }
        self.stop();
        outbound.clear_rotation();
    }
    pub fn stop(&mut self) {
        let mut report = self.report.lock().unwrap();
        report.generation = report.generation.wrapping_add(1);
        report.reviews.clear();
        report.review_count = 0;
        report.running = false;
        report.automatic = false;
        report.current_delay = None;
        report.rotating = 0;
        report.switched = false;
        report.switch_error = false;
        if let Some(worker) = self.worker.take() {
            worker.abort();
        }
    }

    // Reuse the selected chain so a rejected leaf is visible to the review UI.
    // Do not merge this result into the indexed list (it may have been reordered).
    pub fn current(&mut self, outbound: &DynOutbound, key: Option<&str>) -> bool {
        let current = outbound.current.load_full();
        let Some(selected) = current.as_ref() else {
            return false;
        };
        if key.is_some_and(|k| selected.leaf_key.as_deref() != Some(k)) {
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
        let options = state.lock().unwrap().options.clone();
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
                check(&selected.tcp, &options).await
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

    pub fn refresh(&mut self, outbound: &Arc<DynOutbound>) -> bool {
        let mut report = self.report.lock().unwrap();
        let old = outbound.proxy_list.load_full();
        if outbound.load_proxies().is_err() {
            return false;
        }
        let new = outbound.proxy_list.load_full();
        if old.2 != new.2
            || old
                .0
                .iter()
                .map(|(p, g)| (p.id.0, g.0, &p.name, &p.proxy, p.proxy_version))
                .ne(new
                    .0
                    .iter()
                    .map(|(p, g)| (p.id.0, g.0, &p.name, &p.proxy, p.proxy_version)))
        {
            let auto = report.automatic;
            report.generation = report.generation.wrapping_add(1);
            report.delays.clear();
            report.done = 0;
            report.total = 0;
            self.revision = self.revision.wrapping_add(1);
            drop(report);
            self.stop();
            outbound.clear_rotation();
            outbound.remap_selection();
            let options = self.report.lock().unwrap().options.clone();
            if auto && !options.indices(outbound).is_empty() {
                self.start(outbound.clone(), true);
            } else if auto {
                self.disable(outbound);
            }
        }
        true
    }

    pub fn start(&mut self, outbound: Arc<DynOutbound>, automatic: bool) {
        self.stop();
        outbound.clear_rotation();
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
            let options = state.lock().unwrap().options.clone();
            let rotate = outbound.proxy_list.load().2.iter().any(|p| {
                Some(p.group) == options.group
                    && options.policy.as_ref() == Some(&p.name)
                    && p.kind == "load-balance"
            });
            loop {
                let first = outbound.fixed_outbounds.len();
                let indices = {
                    let mut report = state.lock().unwrap();
                    if report.generation != generation {
                        return;
                    }
                    let count = outbound.proxy_list.load().0.len();
                    report.running = true;
                    report.done = 0;
                    report.switched = false;
                    report.switch_error = false;
                    let indices = options.indices(&outbound);
                    report.total = indices.len();
                    report.reviews.clear();
                    report.review_count = 0;
                    report.delays = vec![-2; first + count];
                    for &idx in &indices {
                        report.delays[idx] = 0;
                    }
                    indices
                };
                let mut jobs = stream::iter(indices.iter().copied())
                    .map(|idx| {
                        let outbound = &outbound;
                        let options = &options;
                        async move { (idx, measure(outbound, idx, options).await) }
                    })
                    .buffer_unordered(options.parallel);
                while let Some((idx, (delay, review))) = jobs.next().await {
                    let mut report = state.lock().unwrap();
                    if report.generation != generation {
                        return;
                    }
                    if let Some(item) = review {
                        if report.reviews.len() < 128
                            && !report.reviews.iter().any(|r| r.key == item.key)
                        {
                            report.reviews.push(item);
                            report.review_count = report.reviews.len();
                        }
                    }
                    report.delays[idx] = delay;
                    report.done += 1;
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
                    let ordered = indices
                        .iter()
                        .map(|i| report.delays[*i])
                        .collect::<Vec<_>>();
                    let winner = choose(&ordered, options.fallback).map(|i| indices[i]);
                    if rotate {
                        let healthy = indices
                            .iter()
                            .copied()
                            .filter(|&i| report.delays[i] > 0)
                            .collect::<Vec<_>>();
                        if outbound.rotate(&healthy) {
                            report.rotating = healthy.len();
                            report.switched = true;
                        } else {
                            outbound.clear_rotation();
                            report.rotating = 0;
                            report.switch_error = !healthy.is_empty();
                        }
                    } else if let Some(idx) = winner {
                        // Only install a chain that passed the full HTTPS check.
                        match outbound.manual_select(idx) {
                            Ok(()) => report.switched = true,
                            Err(_) => report.switch_error = true,
                        }
                    }
                }
                // Retry a failed group even if the previous unrelated node is healthy.
                let applied = state.lock().unwrap().switched;
                // Avoid repeatedly scanning the whole subscription on mobile data.
                loop {
                    sleep(INTERVAL).await;
                    if !applied || rotate {
                        break;
                    }
                    let current = outbound.current.load_full();
                    let Some(selection) = current.as_ref() else {
                        break;
                    };
                    if check(&selection.tcp, &options).await > 0 {
                        continue;
                    }
                    sleep(Duration::from_secs(5)).await;
                    if check(&selection.tcp, &options).await < 0 {
                        break;
                    }
                }
            }
        }));
    }
}

fn choose(delays: &[i32], fallback: bool) -> Option<usize> {
    if fallback {
        delays.iter().position(|ms| *ms > 0)
    } else {
        best(delays)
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

async fn measure(outbound: &DynOutbound, idx: usize, options: &Options) -> (i32, Option<Review>) {
    log::trace(async {
        log::code("测速开始，节点序号", idx as i32 + 1);
        let Ok(candidate) = outbound.load_proxy(idx) else {
            log::event("测速无法加载节点");
            return (-1, None);
        };
        let delay = check(&candidate.tcp, options).await;
        let review = (|| {
            if delay >= 0 || candidate.pin_count != 0 {
                return None;
            }
            let (group, key) = candidate.review_key.as_ref()?;
            let ("ready", der) = candidate.observed.as_ref()?.snapshot() else {
                return None;
            };
            Some(Review {
                group: *group,
                idx,
                key: key.clone(),
                der,
            })
        })();
        (delay, review)
    })
    .await
}

async fn check(tcp: &Arc<dyn StreamOutboundFactory>, options: &Options) -> i32 {
    let start = Instant::now();
    let probe = async {
        let (host, port, req) = options.endpoint()?;
        let dest = DestinationAddr {
            host: HostName::DomainName(host.clone().into()),
            port,
        };
        let mut ctx = FlowContext::new(([127, 0, 0, 1], 0).into(), dest);
        let tls = SslStreamFactory::new(
            Arc::downgrade(tcp),
            vec!["http/1.1"],
            false,
            Some(host.into()),
        );
        let (inner, data) = tls.create_outbound(&mut ctx, &req).await.ok()?;
        let mut stream = CompatStream {
            inner,
            reader: StreamReader::new(1024, data),
        };
        status_204(&mut stream).await.then_some(())
    };
    match timeout(Duration::from_secs(options.seconds), probe).await {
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
            log::code("测速超时，秒", options.seconds as i32);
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
        assert_eq!(best(&[-1, 0]), None);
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

#[test]
fn options_restrict_probe_scope_and_origin() {
    assert_eq!(choose(&[-2, 0, -1, 100, 20], true), Some(3));
    assert_eq!(choose(&[-2, 0, -1, 100, 20], false), Some(4));
    let mut o = Options::default();
    assert!(o.endpoint().is_some());
    for bad in [
        "http://example.org",
        "https://a@b.co",
        "https://example.org:65536",
        "https://example.org/a\r\nX:",
        "https://example.org/#hi",
    ] {
        o.url = bad.into();
        assert!(o.endpoint().is_none(), "{bad}");
    }
    o.url = "https://example.org:444/check?a=1".into();
    assert_eq!(
        o.endpoint().unwrap(),
        (
            "example.org".into(),
            444,
            b"GET /check?a=1 HTTP/1.1\r\nHost: example.org:444\r\nConnection: close\r\n\r\n"
                .to_vec()
        )
    );
    o.parallel = 5;
    assert!(o.endpoint().is_none());
    o.parallel = 1;
    o.seconds = 0;
    assert!(o.endpoint().is_none());
}
