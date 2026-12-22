//! Test-only loopback transport under the production VLESS and TLS factories.
use async_trait::async_trait;
use std::{env, future::poll_fn, net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ytflow::flow::*;
use ytflow::plugin::{tls::SslStreamFactory, vless::VlessOutbound};

struct Loopback(u16);

#[async_trait]
impl StreamOutboundFactory for Loopback {
    async fn create_outbound(
        &self,
        _: &mut FlowContext,
        first: &'_ [u8],
    ) -> FlowResult<(Box<dyn Stream>, Buffer)> {
        let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", self.0)).await?;
        socket.write_all(first).await?;
        Ok((Box::new(CompatFlow::new(socket, 4096)), vec![]))
    }
}

#[tokio::test]
async fn xray() {
    tokio::time::timeout(Duration::from_secs(25), run())
        .await
        .unwrap();
}

async fn run() {
    let port: u16 = env::var("XRAY_PORT").unwrap().parse().unwrap();
    let tls = env::var("XRAY_TLS").unwrap() == "1";
    let raw: Arc<dyn StreamOutboundFactory> = Arc::new(Loopback(port));
    let secure = |name: &str| -> Arc<dyn StreamOutboundFactory> {
        Arc::new(SslStreamFactory::new(
            Arc::downgrade(&raw),
            vec![],
            false,
            Some(name.to_string()),
        ))
    };
    let next = if tls {
        secure("localhost")
    } else {
        raw.clone()
    };
    let outbound = VlessOutbound {
        xudp: false,
        id: [0x11; 16],
        require_tls: tls,
        next: Arc::downgrade(&next),
    };
    let ports = env::var("XRAY_TARGETS").unwrap();
    for (i, p) in ports.split(',').enumerate() {
        let host = if i % 2 == 0 { "127.0.0.1" } else { "::1" };
        let dest = DestinationAddr {
            host: HostName::Ip(host.parse().unwrap()),
            port: p.parse().unwrap(),
        };
        let local: SocketAddr = "127.0.0.1:10000".parse().unwrap();
        let mut ctx = FlowContext::new(local, dest.clone());
        if tls && i == 0 {
            let mismatch = secure("wrong.example");
            for bad in [&mismatch, &raw] {
                let rejected = VlessOutbound {
                    xudp: false,
                    id: [0x11; 16],
                    require_tls: true,
                    next: Arc::downgrade(bad),
                };
                assert!(rejected.create_outbound(&mut ctx, b"").await.is_err());
            }
            println!("PASS OpenSSL wrong name and missing TLS rejected");
        }
        if i < 2 {
            let data: Vec<u8> = (0..70000usize).map(|n| n as u8).collect();
            let (inner, prefix) = outbound
                .create_outbound(&mut ctx, &data[..37])
                .await
                .unwrap();
            let mut stream = CompatStream {
                inner,
                reader: StreamReader::new(4096, prefix),
            };
            stream.write_all(&data[37..]).await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = vec![0; data.len()];
            stream.read_exact(&mut reply).await.unwrap();
            assert!(data == reply);
            println!("PASS YtFlow TCP {host}, TLS={tls}");
        } else {
            let mut session = outbound.bind(Box::new(ctx)).await.unwrap();
            let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03org\x00\x00\x01\x00\x01";
            poll_fn(|cx| session.poll_send_ready(cx)).await;
            session.send_to(dest.clone(), query.to_vec());
            let (peer, reply) = poll_fn(|cx| session.poll_recv_from(cx)).await.unwrap();
            assert_eq!(peer, dest);
            assert_eq!(&reply[..4], b"\x12\x34\x81\x80");
            assert!(reply.ends_with(&[192, 0, 2, 10]));
            poll_fn(|cx| session.poll_shutdown(cx)).await.unwrap();
            println!("PASS YtFlow UDP DNS {host}, TLS={tls}");
        }
    }
}
