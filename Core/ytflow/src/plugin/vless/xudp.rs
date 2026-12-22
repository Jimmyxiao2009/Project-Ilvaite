//! One VLESS mux stream per UDP association. No cross-connection session reuse.
use super::wire;
use crate::flow::{Buffer, DestinationAddr};
use crate::plugin::shadowsocks::util::{parse_dest, write_dest};
use std::io::{self, ErrorKind};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub async fn send<W: AsyncWrite + Unpin>(
    w: &mut W,
    first: bool,
    to: &DestinationAddr,
    packet: &[u8],
) -> io::Result<()> {
    let mut addr = Vec::new();
    write_dest(&mut addr, to);
    let mut frame = vec![0, 0, 0, 0, if first { 1 } else { 2 }, 1, 2];
    wire::address(&mut frame, &addr)?;
    let n = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&n.to_be_bytes());
    frame.extend_from_slice(
        &u16::try_from(packet.len())
            .map_err(|_| ErrorKind::InvalidInput)?
            .to_be_bytes(),
    );
    frame.extend_from_slice(packet);
    w.write_all(&frame).await?;
    w.flush().await
}

fn endpoint(meta: &[u8]) -> io::Result<DestinationAddr> {
    let [2, hi, lo, kind, rest @ ..] = meta else {
        return Err(ErrorKind::InvalidData.into());
    };
    let mut addr = vec![match kind {
        1 => 1,
        2 => 3,
        3 => 4,
        _ => return Err(ErrorKind::InvalidData.into()),
    }];
    addr.extend_from_slice(rest);
    addr.extend_from_slice(&[*hi, *lo]);
    let (peer, used) = parse_dest(&addr).ok_or(ErrorKind::InvalidData)?;
    if peer.port == 0 || used != addr.len() {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(peer)
}

pub async fn receive<R: AsyncRead + Unpin>(
    r: &mut R,
    default: &DestinationAddr,
) -> io::Result<(DestinationAddr, Buffer)> {
    let mut header = [0u8; 512];
    loop {
        let size = r.read_u16().await? as usize;
        if !(4..=header.len()).contains(&size) {
            return Err(ErrorKind::InvalidData.into());
        }
        r.read_exact(&mut header[..size]).await?;
        let status = header[2];
        let flags = header[3];
        if flags & 2 != 0 || status == 3 {
            return Err(ErrorKind::ConnectionAborted.into());
        }
        if flags & !1 != 0 || !matches!(status, 2 | 4) || (status == 2 && header[..2] != [0, 0]) {
            return Err(ErrorKind::InvalidData.into());
        }
        if flags == 0 {
            continue;
        }
        let peer = if size == 4 || status == 4 {
            default.clone()
        } else {
            endpoint(&header[4..size])?
        };
        let packet = wire::receive(r).await?;
        if status == 2 {
            return Ok((peer, packet));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn continuation_and_control_frames() {
        let dest = DestinationAddr {
            host: crate::flow::HostName::Ip("::1".parse().unwrap()),
            port: 53,
        };
        let mut bytes = vec![0, 4, 0, 0, 4, 0];
        send(&mut bytes, false, &dest, b"dns").await.unwrap();
        let fallback = DestinationAddr {
            host: crate::flow::HostName::Ip("127.0.0.1".parse().unwrap()),
            port: 42,
        };
        assert_eq!(
            receive(&mut &bytes[..], &fallback).await.unwrap(),
            (dest, b"dns".to_vec())
        );
        for bad in [
            &[0, 4, 0, 0, 3, 0][..],
            &[0, 3],
            &[2, 1],
            &[0, 4, 0, 0, 2, 1, 0, 3, 1],
            &[0, 4, 0, 1, 2, 1, 0, 0],
        ] {
            assert!(receive(&mut &bad[..], &fallback).await.is_err());
        }
    }
}
