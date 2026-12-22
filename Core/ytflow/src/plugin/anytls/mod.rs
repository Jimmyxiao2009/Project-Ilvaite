mod uot;
mod wire;

use super::shadowsocks::util::{parse_dest, write_dest};
use crate::flow::*;
use crate::plugin::diagnostics as log;
use async_trait::async_trait;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{self, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

type Session = wire::Session<CompatStream>;
type Pool = Mutex<Vec<(u64, Session, tokio::time::Instant)>>;

pub struct AnyTlsOutbound {
    password: Vec<u8>,
    next: Weak<dyn StreamOutboundFactory>,
    policy: wire::Policy,
    compatibility: Option<super::tls::CompatibilityAuthorization>,
    pool: Arc<Pool>,
    // u64 atomics are not required on 32-bit phones.
    serial: Mutex<u64>,
}

impl AnyTlsOutbound {
    pub fn new(password: &[u8], next: Weak<dyn StreamOutboundFactory>) -> Self {
        Self::with_compatibility(password, next, None)
    }

    pub(crate) fn with_compatibility(
        password: &[u8],
        next: Weak<dyn StreamOutboundFactory>,
        compatibility: Option<super::tls::CompatibilityAuthorization>,
    ) -> Self {
        Self {
            password: password.to_vec(),
            next,
            policy: Default::default(),
            compatibility,
            pool: Default::default(),
            serial: Mutex::new(0),
        }
    }

    async fn connect(
        &self,
        ctx: &mut FlowContext,
        dest: Vec<u8>,
        first: &[u8],
    ) -> FlowResult<DuplexStream> {
        let compatibility = self.compatibility.as_ref().is_some_and(|a| a.active());
        if self.compatibility.is_some() && !compatibility {
            log::event("AnyTLS 订阅 TLS 授权已撤销，请重新选择节点");
            return Err(FlowError::UnexpectedData);
        }
        log::event(if compatibility {
            "AnyTLS 使用用户授权的订阅 TLS 兼容模式（服务器身份未验证）"
        } else {
            "AnyTLS 开始，严格证书校验，无浏览器指纹模拟"
        });
        let idle = self.pool.lock().unwrap().pop();
        let (seq, mut session) = if let Some((seq, session, _)) = idle {
            log::event("AnyTLS 复用空闲会话");
            (seq, session)
        } else {
            let next = self.next.upgrade().ok_or(FlowError::NoOutbound)?;
            let (inner, data) = next.create_outbound(ctx, &[]).await?;
            match inner.tls_state() {
                TlsState::Plain => {
                    log::event("AnyTLS 未建立 TLS，已停止认证");
                    return Err(FlowError::UnexpectedData);
                }
                TlsState::Encrypted if compatibility => {
                    log::event("AnyTLS 加密但未验证服务器身份，采用用户明确授权的兼容策略");
                }
                TlsState::Encrypted => {
                    log::event("AnyTLS 已加密，未验证服务器身份，已停止认证");
                    return Err(FlowError::UnexpectedData);
                }
                TlsState::Verified => log::event("AnyTLS 已通过系统信任验证身份"),
                TlsState::Pinned => log::event("AnyTLS 已通过绑定证书验证身份"),
            }
            if self.compatibility.as_ref().is_some_and(|a| !a.active()) {
                return Err(FlowError::UnexpectedData);
            }
            let tls = CompatStream {
                inner,
                reader: StreamReader::new(4096, data),
            };
            let session = Session::new(tls, &self.password, self.policy.clone())
                .await
                .map_err(|err| {
                    log::io("AnyTLS 认证数据写入失败", &err);
                    err
                })?;
            log::event("AnyTLS 认证数据已发出");
            let mut seq = self.serial.lock().unwrap();
            *seq += 1;
            (*seq, session)
        };
        if self.compatibility.as_ref().is_some_and(|a| !a.active()) {
            return Err(FlowError::UnexpectedData);
        }
        session.open(&dest, first).await.map_err(|err| {
            use std::io::ErrorKind::*;
            log::event(match err.kind() {
                PermissionDenied => "AnyTLS 服务端返回警告",
                ConnectionRefused => "AnyTLS 服务端拒绝目标连接",
                TimedOut => "AnyTLS 等待服务端确认超时",
                UnexpectedEof | ConnectionReset => "AnyTLS 确认前断开，请核对密码和协议",
                _ => "AnyTLS 打开流失败",
            });
            err
        })?;
        log::event("AnyTLS 已收到开流确认或首包");
        let (local, remote) = io::duplex(16384);
        let pool = Arc::downgrade(&self.pool);
        tokio::spawn(async move {
            if let Err(e) = session.relay(remote).await {
                log::io("AnyTLS 转发中断", &e);
                return;
            }
            let timestamp = tokio::time::Instant::now();
            {
                let Some(owner) = pool.upgrade() else { return };
                let mut idle = owner.lock().unwrap();
                idle.push((seq, session, timestamp));
                idle.sort_unstable_by_key(|p| p.0);
                if idle.len() > 4 {
                    idle.remove(0);
                }
            }
            tokio::time::sleep(Duration::from_secs(45)).await;
            if let Some(owner) = pool.upgrade() {
                owner
                    .lock()
                    .unwrap()
                    .retain(|p| p.0 != seq || p.2 != timestamp);
            }
        });
        Ok(local)
    }
    async fn dial(
        &self,
        ctx: &mut FlowContext,
        dest: Vec<u8>,
        first: &[u8],
    ) -> FlowResult<DuplexStream> {
        let result = timeout(Duration::from_secs(25), self.connect(ctx, dest, first))
            .await
            .map_err(|_| {
                log::event("AnyTLS 建连总超时（25 秒）");
                std::io::Error::from(std::io::ErrorKind::TimedOut)
            })?;
        result
    }
}
#[async_trait]
impl StreamOutboundFactory for AnyTlsOutbound {
    async fn create_outbound(
        &self,
        ctx: &mut FlowContext,
        first: &'_ [u8],
    ) -> FlowResult<(Box<dyn Stream>, Buffer)> {
        let mut addr = vec![];
        write_dest(&mut addr, &ctx.remote_peer);
        let local = self.dial(ctx, addr, first).await?;
        Ok((Box::new(CompatFlow::new(local, 4096)), vec![]))
    }
}

type Packet = (DestinationAddr, Buffer);
struct Udp {
    tx: futures::channel::mpsc::Sender<Buffer>,
    rx: mpsc::Receiver<Packet>,
}
impl DatagramSession for Udp {
    fn poll_recv_from(&mut self, cx: &mut Context) -> Poll<Option<Packet>> {
        self.rx.poll_recv(cx)
    }
    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.tx.poll_ready(cx).map(|_| ())
    }
    fn send_to(&mut self, peer: DestinationAddr, buf: Buffer) {
        let mut addr = vec![];
        write_dest(&mut addr, &peer);
        if let Some(data) = uot::packet(addr, &buf) {
            let _ = self.tx.try_send(data);
        }
    }
    fn poll_shutdown(&mut self, _: &mut Context<'_>) -> Poll<FlowResult<()>> {
        self.tx.close_channel();
        self.rx.close();
        Poll::Ready(Ok(()))
    }
}

#[async_trait]
impl DatagramSessionFactory for AnyTlsOutbound {
    async fn bind(&self, mut ctx: Box<FlowContext>) -> FlowResult<Box<dyn DatagramSession>> {
        use futures::StreamExt;
        let mut addr = vec![];
        write_dest(&mut addr, &ctx.remote_peer);
        let stream = self
            .dial(&mut ctx, uot::target(), &uot::request(&addr))
            .await?;
        let (mut r, mut w) = io::split(stream);
        let (tx, mut outgoing) = futures::channel::mpsc::channel::<Buffer>(8);
        let (incoming, rx) = mpsc::channel(8);
        tokio::spawn(async move {
            let send = async {
                while let Some(packet) = outgoing.next().await {
                    if w.write_all(&packet).await.is_err() {
                        break;
                    }
                }
            };
            let receive = async {
                while let Ok((addr, data)) = uot::read(&mut r).await {
                    let Some((peer, _)) = parse_dest(&addr) else {
                        break;
                    };
                    if incoming.send((peer, data)).await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! { _=send=>(), _=receive=>() }
        });
        Ok(Box::new(Udp { tx, rx }))
    }
}
