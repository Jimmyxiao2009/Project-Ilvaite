mod wire;
mod xudp;

use super::shadowsocks::util::write_dest;
use crate::flow::*;
use async_trait::async_trait;
use std::sync::Weak;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{self, AsyncWriteExt};
use tokio::sync::mpsc;

pub struct VlessOutbound {
    pub id: [u8; 16],
    pub require_tls: bool,
    pub xudp: bool,
    pub next: Weak<dyn StreamOutboundFactory>,
}

impl VlessOutbound {
    async fn dial(
        &self,
        ctx: &mut FlowContext,
        udp: bool,
        initial: &[u8],
    ) -> FlowResult<wire::Response<CompatStream>> {
        let mut dest = Vec::new();
        write_dest(&mut dest, &ctx.remote_peer);
        let header = if udp && self.xudp {
            wire::header(&self.id, 3)?
        } else {
            wire::request(&self.id, udp, &dest)?
        };
        let next = self.next.upgrade().ok_or(FlowError::NoOutbound)?;
        let connect = async {
            let (inner, data) = next.create_outbound(ctx, &[]).await?;
            if self.require_tls && !inner.verified_tls() {
                return Err(FlowError::UnexpectedData);
            }
            let mut stream = CompatStream {
                inner,
                reader: StreamReader::new(4096, data),
            };
            stream.write_all(&header).await?;
            stream.write_all(initial).await?;
            stream.flush().await?;
            Ok(wire::Response::new(stream))
        };
        tokio::time::timeout(Duration::from_secs(25), connect)
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
    }
}

#[async_trait]
impl StreamOutboundFactory for VlessOutbound {
    async fn create_outbound(
        &self,
        ctx: &mut FlowContext,
        first: &'_ [u8],
    ) -> FlowResult<(Box<dyn Stream>, Buffer)> {
        let stream = self.dial(ctx, false, first).await?;
        Ok((Box::new(CompatFlow::new(stream, 4096)), vec![]))
    }
}

struct Udp {
    dest: DestinationAddr,
    xudp: bool,
    tx: futures::channel::mpsc::Sender<(DestinationAddr, Buffer)>,
    rx: mpsc::Receiver<(DestinationAddr, Buffer)>,
}

impl DatagramSession for Udp {
    fn poll_recv_from(&mut self, cx: &mut Context) -> Poll<Option<(DestinationAddr, Buffer)>> {
        self.rx.poll_recv(cx)
    }
    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.tx.poll_ready(cx).map(|_| ())
    }
    fn send_to(&mut self, peer: DestinationAddr, buf: Buffer) {
        if (self.xudp || peer == self.dest) && buf.len() <= u16::MAX as usize {
            let _ = self.tx.try_send((peer, buf));
        }
    }
    fn poll_shutdown(&mut self, _: &mut Context<'_>) -> Poll<FlowResult<()>> {
        self.tx.close_channel();
        self.rx.close();
        Poll::Ready(Ok(()))
    }
}

#[async_trait]
impl DatagramSessionFactory for VlessOutbound {
    async fn bind(&self, mut ctx: Box<FlowContext>) -> FlowResult<Box<dyn DatagramSession>> {
        use futures::StreamExt;
        let dest = ctx.remote_peer.clone();
        let stream = self.dial(&mut ctx, true, &[]).await?;
        let (mut r, mut w) = io::split(stream);
        let (tx, mut outgoing) = futures::channel::mpsc::channel::<(DestinationAddr, Buffer)>(8);
        let (incoming, rx) = mpsc::channel(8);
        let xudp = self.xudp;
        let default = dest.clone();
        tokio::spawn(async move {
            let send = async {
                let mut first = true;
                while let Some((peer, packet)) = outgoing.next().await {
                    let result = if xudp {
                        xudp::send(&mut w, first, &peer, &packet).await
                    } else {
                        wire::send(&mut w, &packet).await
                    };
                    first = false;
                    if let Err(e) = result {
                        eprintln!("VLESS UDP write: {:?}", e.kind());
                        break;
                    }
                }
            };
            let receive = async {
                loop {
                    let got = if xudp {
                        xudp::receive(&mut r, &default).await
                    } else {
                        wire::receive(&mut r)
                            .await
                            .map(|buf| (default.clone(), buf))
                    };
                    match got {
                        Ok(data) => {
                            if incoming.send(data).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            eprintln!("VLESS UDP read: {:?}", e.kind());
                            break;
                        }
                    }
                }
            };
            tokio::select! { _=send=>(), _=receive=>() }
        });
        Ok(Box::new(Udp { dest, xudp, tx, rx }))
    }
}
