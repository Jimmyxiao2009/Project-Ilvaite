//! sing-box UDP over TCP v2. Per-datagram addressing (isConnect=false).
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};
pub fn target() -> Vec<u8> {
    let name = b"sp.v2.udp-over-tcp.arpa";
    let mut b = vec![3, name.len() as u8];
    b.extend_from_slice(name);
    b.extend_from_slice(&[0, 0]);
    b
}
pub fn request(socks: &[u8]) -> Vec<u8> {
    let mut b = vec![0];
    b.extend_from_slice(socks);
    b
}
pub fn packet(mut addr: Vec<u8>, data: &[u8]) -> Option<Vec<u8>> {
    addr[0] = match addr[0] {
        1 => 0,
        4 => 1,
        3 => 2,
        _ => return None,
    };
    addr.extend_from_slice(&u16::try_from(data.len()).ok()?.to_be_bytes());
    addr.extend_from_slice(data);
    Some(addr)
}
pub async fn read<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let (mut addr, len) = match r.read_u8().await? {
        0 => (vec![1], 4),
        1 => (vec![4], 16),
        2 => {
            let n = r.read_u8().await?;
            (vec![3, n], n as usize)
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let head = addr.len();
    addr.resize(head + len + 2, 0);
    r.read_exact(&mut addr[head..]).await?;
    let mut data = vec![0; r.read_u16().await? as usize];
    r.read_exact(&mut data).await?;
    Ok((addr, data))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn addresses() {
        for a in [
            vec![1, 127, 0, 0, 1, 0, 53],
            vec![3, 1, b'a', 0, 53],
            vec![4; 19],
        ] {
            let b = packet(a.clone(), b"hello").unwrap();
            assert_eq!(read(&mut &b[..]).await.unwrap(), (a, b"hello".to_vec()));
            assert!(read(&mut &b[..b.len() - 1]).await.is_err());
        }
        assert!(packet(vec![1], &vec![0; 65536]).is_none());
    }
}
