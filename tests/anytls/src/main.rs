//! The test-only TLS endpoint is provided by the Python harness over stdio.
#[path = "../../../Core/ytflow/src/plugin/anytls/uot.rs"]
mod uot;
#[path = "../../../Core/ytflow/src/plugin/anytls/wire.rs"]
mod wire;
use std::time::Duration;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};

fn address(v6: bool, port: u16) -> Vec<u8> {
    let mut b = if v6 {
        let mut b = vec![4];
        b.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        b
    } else {
        vec![1, 127, 0, 0, 1]
    };
    b.extend_from_slice(&port.to_be_bytes());
    b
}
async fn run() -> std::io::Result<()> {
    let ports: Vec<u16> = std::env::args()
        .skip(1)
        .map(|s| s.parse().unwrap())
        .collect();
    let (io, pipe) = io::duplex(32768);
    let (mut r, mut w) = io::split(pipe);
    tokio::spawn(async move {
        let _ = io::copy(&mut io::stdin(), &mut w).await;
        w.shutdown().await
    });
    tokio::spawn(async move { io::copy(&mut r, &mut io::stdout()).await });
    let mut session = wire::Session::new(io, b"ilvaite-local-test", Default::default()).await?;
    for (i, port) in ports.into_iter().enumerate() {
        let target = address(i % 2 == 1, port);
        let udp = i >= 2;
        let data = if udp {
            b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03org\x00\x00\x01\x00\x01".to_vec()
        } else {
            (0..70000).map(|i| (i % 251) as u8).collect()
        };
        let mut initial = vec![];
        let mut dest = target.clone();
        if udp {
            dest = uot::target();
            initial = uot::request(&target);
        }
        session.open(&dest, &initial).await?;
        let (mut client, other) = io::duplex(16384);
        let exchange = async {
            if udp {
                client
                    .write_all(&uot::packet(target.clone(), &data).unwrap())
                    .await?;
                let (peer, answer) = uot::read(&mut client).await?;
                assert_eq!(peer, target);
                let mut expected = data;
                expected[2] = 0x81;
                expected[3] = 0x80;
                expected[7] = 1;
                expected
                    .extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 10]);
                assert_eq!(answer, expected);
            } else {
                for chunk in data.chunks(4093) {
                    client.write_all(chunk).await?;
                    let mut reply = vec![0; chunk.len()];
                    client.read_exact(&mut reply).await?;
                    assert_eq!(chunk, reply);
                }
            }
            client.shutdown().await?;
            Ok::<_, std::io::Error>(())
        };
        tokio::try_join!(session.relay(other), exchange)?;
        eprintln!(
            "PASS stream {} {}",
            i + 1,
            if udp { "UoT DNS" } else { "TCP 70000 bytes" }
        );
    }
    Ok(())
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let result = tokio::time::timeout(Duration::from_secs(25), run()).await;
    if !matches!(result, Ok(Ok(()))) {
        eprintln!("FAILED: {:?}", result);
        std::process::exit(1);
    }
    std::process::exit(0);
}
