//! Local Xray interoperability test. TCP/TLS is supplied by the Python harness.
#[path = "../../../../Core/ytflow/src/plugin/vless/wire.rs"]
mod wire;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let port: u16 = args[1].parse().unwrap();
    let udp = args[2] == "udp";
    let mut addr = if args[3] == "6" {
        let mut buf = vec![4];
        buf.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        buf
    } else {
        vec![1, 127, 0, 0, 1]
    };
    addr.extend_from_slice(&port.to_be_bytes());
    let mut tx = io::stdout();
    let mut rx = wire::Response::new(io::stdin());
    tx.write_all(&wire::request(&[0x11; 16], udp, &addr)?)
        .await?;
    if udp {
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03org\x00\x00\x01\x00\x01";
        wire::send(&mut tx, query).await?;
        let reply = wire::receive(&mut rx).await?;
        assert_eq!(&reply[..4], b"\x12\x34\x81\x80");
        assert_eq!(&reply[12..query.len()], &query[12..]);
        assert!(reply.ends_with(&[192, 0, 2, 10]));
    } else {
        let payload: Vec<u8> = (0..70000usize).map(|i| i as u8).collect();
        tx.write_all(&payload).await?;
        tx.flush().await?;
        let mut reply = vec![0; payload.len()];
        rx.read_exact(&mut reply).await?;
        assert_eq!(reply, payload);
    }
    Ok(())
}
