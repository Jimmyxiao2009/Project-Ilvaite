//! Volatile diagnostics. Accept only fixed labels and numeric codes, never
//! user input, error strings, host names, certificate contents or payloads.
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

const LIMIT: usize = 96;
static START: LazyLock<Instant> = LazyLock::new(Instant::now);
static EVENTS: LazyLock<Mutex<VecDeque<String>>> = LazyLock::new(Default::default);
static NEXT: AtomicU32 = AtomicU32::new(1);
tokio::task_local! { static TRACE: u32; }

pub(crate) async fn trace<T>(f: impl std::future::Future<Output = T>) -> T {
    TRACE.scope(NEXT.fetch_add(1, Ordering::Relaxed), f).await
}

pub fn tun_overflow() {
    static DROPS: AtomicU32 = AtomicU32::new(0);
    let drops = DROPS.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if drops.is_power_of_two() {
        code("VPN 入站队列已满，进程累计丢包", drops as i32);
    }
}

pub fn unsupported_clash_rules() {
    event("此 Clash 订阅无可用完整规则或超出上限，保留原路由");
}

pub(crate) fn event(label: &'static str) {
    record(label, None);
}

pub(crate) fn code(label: &'static str, n: i32) {
    record(label, Some(n));
}

pub(crate) fn io(label: &'static str, e: &std::io::Error) {
    record(label, e.raw_os_error());
}

fn record(label: &'static str, n: Option<i32>) {
    let id = TRACE.try_with(|id| *id).unwrap_or_default();
    let mut events = EVENTS.lock().unwrap();
    if events.len() == LIMIT {
        events.pop_front();
    }
    let ms = START.elapsed().as_millis();
    let mut line = format!("+{ms}ms #{id} {label}");
    if let Some(code) = n {
        line.push_str(&format!(" [{code}]"));
    }
    events.push_back(line);
}

pub(crate) fn clear() {
    EVENTS.lock().unwrap().clear();
}
pub fn snapshot() -> String {
    EVENTS
        .lock()
        .unwrap()
        .iter()
        .cloned()
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn verify_error(code: i32) {
    let label = match code {
        9 => "TLS 证书尚未生效，请检查手机时间",
        10 => "TLS 证书已过期，请检查手机时间",
        18 => "TLS 节点自签名证书不受信任，可在“节点证书”中核对指纹",
        19 => "TLS 证书链含不受信任的自签名根证书",
        2 | 20 | 21 | 27 => "TLS 证书链不完整或根证书不受信任",
        23 => "TLS 证书已吊销",
        62 | 64 => "TLS 证书与主机名或 IP 不匹配，请检查 SNI",
        _ => "TLS 证书校验失败",
    };
    self::code(label, code);
}
