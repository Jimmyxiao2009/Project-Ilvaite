//! VLESS v0 request, response and UDP datagram framing.
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub fn request(id: &[u8; 16], udp: bool, addr: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = header(id, if udp { 2 } else { 1 })?;
    address(&mut out, addr)?;
    Ok(out)
}

pub fn header(id: &[u8; 16], command: u8) -> io::Result<Vec<u8>> {
    if *id == [0; 16] {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut out = Vec::with_capacity(40);
    out.push(0);
    out.extend_from_slice(id);
    out.push(0);
    out.push(command);
    Ok(out)
}

pub fn address(out: &mut Vec<u8>, addr: &[u8]) -> io::Result<()> {
    // YtFlow passes a SOCKS address. VLESS places the port before the address.
    let kind = match addr.first() {
        Some(1) if addr.len() == 7 => 1,
        Some(4) if addr.len() == 19 => 3,
        Some(3) if addr.len() > 4 && addr[1] as usize + 4 == addr.len() => 2,
        _ => return Err(ErrorKind::InvalidInput.into()),
    };
    let port = addr.len() - 2;
    if addr[port..] == [0, 0] {
        return Err(ErrorKind::InvalidInput.into());
    }
    out.extend_from_slice(&addr[port..]);
    out.push(kind);
    out.extend_from_slice(&addr[1..port]);
    Ok(())
}

// Defer response validation until the first read. Some servers wait for the
// client's application data before sending the VLESS response header.
pub struct Response<S> {
    stream: S,
    header: [u8; 2],
    offset: usize,
}

impl<S> Response<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            header: [0; 2],
            offset: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Response<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while s.offset < 2 {
            let mut part = ReadBuf::new(&mut s.header[s.offset..]);
            std::task::ready!(Pin::new(&mut s.stream).poll_read(cx, &mut part))?;
            if part.filled().is_empty() {
                return Poll::Ready(Err(ErrorKind::UnexpectedEof.into()));
            }
            s.offset += part.filled().len();
        }
        if s.header != [0, 0] {
            return Poll::Ready(Err(ErrorKind::InvalidData.into()));
        }
        Pin::new(&mut s.stream).poll_read(cx, dst)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Response<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub async fn send<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len()).map_err(|_| ErrorKind::InvalidInput)?;
    w.write_u16(len).await?;
    w.write_all(data).await?;
    w.flush().await
}

pub async fn receive<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let len = r.read_u16().await?;
    let mut packet = vec![0; len as usize];
    r.read_exact(&mut packet).await?;
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_layout() {
        let ipv4 = request(&[42; 16], true, &[1, 127, 0, 0, 1, 0, 53]).unwrap();
        assert_eq!(&ipv4[17..], &[0, 2, 0, 53, 1, 127, 0, 0, 1]);
        let domain = request(&[42; 16], false, &[3, 1, b'a', 1, 187]).unwrap();
        assert_eq!(&domain[17..], &[0, 1, 1, 187, 2, 1, b'a']);
        assert!(request(&[42; 16], false, &[3, 255, 1, 187]).is_err());
        assert!(request(&[0; 16], false, &[1, 127, 0, 0, 1, 0, 53]).is_err());
    }
    #[test]
    fn response_and_frames() {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(check_frames());
    }
    async fn check_frames() {
        let (mut writer, reader) = tokio::io::duplex(1);
        let tx = async {
            writer.write_all(&[0, 0]).await.unwrap();
            send(&mut writer, b"hello").await.unwrap();
            send(&mut writer, b"second").await.unwrap();
        };
        let rx = async {
            let mut stream = Response::new(reader);
            assert_eq!(receive(&mut stream).await.unwrap(), b"hello");
            assert_eq!(receive(&mut stream).await.unwrap(), b"second");
        };
        tokio::join!(tx, rx);
        for invalid in [&[1, 0][..], &[0, 1], &[0], &[0, 0, 0, 3, 1]] {
            assert!(receive(&mut Response::new(invalid)).await.is_err());
        }
    }
}
