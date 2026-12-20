//! AnyTLS v2 session. A TLS connection carries one active stream at a time.
use rand::Rng;
use sha2::{Digest, Sha256};
use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::time::timeout;

const DEFAULT: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";
const DEADLINE: Duration = Duration::from_secs(12);
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "AnyTLS invalid frame or padding",
    )
}

#[derive(Clone)]
pub struct Scheme {
    hash: String,
    steps: Vec<Vec<Option<(usize, usize)>>>,
}
impl Default for Scheme {
    fn default() -> Self {
        Self::parse(DEFAULT.as_bytes()).unwrap()
    }
}
impl Scheme {
    fn parse(raw: &[u8]) -> io::Result<Self> {
        if raw.len() > 4096 {
            return Err(invalid());
        }
        let mut lines = std::str::from_utf8(raw).map_err(|_| invalid())?.lines();
        let number = |s: &str| s.parse::<usize>().map_err(|_| invalid());
        let stop = number(
            lines
                .next()
                .and_then(|s| s.strip_prefix("stop="))
                .ok_or_else(invalid)?,
        )?;
        if stop > 64 {
            return Err(invalid());
        }
        let mut steps = vec![vec![]; stop];
        for line in lines {
            let (index, spec) = line.split_once('=').ok_or_else(invalid)?;
            let index = number(index)?;
            let parts = steps.get_mut(index).ok_or_else(invalid)?;
            let mut budget = 0;
            for item in spec.split(',') {
                if parts.len() >= 16 || (index == 0 && !parts.is_empty()) {
                    return Err(invalid());
                }
                if item == "c" && index != 0 {
                    parts.push(None);
                    continue;
                }
                let (lo, hi) = item.split_once('-').ok_or_else(invalid)?;
                let (lo, hi) = (number(lo)?, number(hi)?);
                if lo > hi || hi > 16384 || hi == 0 {
                    return Err(invalid());
                }
                budget += hi;
                if budget > 32768 {
                    return Err(invalid());
                }
                parts.push(Some((lo, hi)));
            }
        }
        Ok(Self {
            hash: format!("{:x}", md5::Md5::digest(raw)),
            steps,
        })
    }
    fn sizes(&self, n: usize) -> Vec<Option<usize>> {
        self.steps
            .get(n)
            .into_iter()
            .flatten()
            .map(|v| v.map(|(lo, hi)| rand::thread_rng().gen_range(lo..=hi)))
            .collect()
    }
}

fn frame(out: &mut Vec<u8>, cmd: u8, id: u32, data: &[u8]) {
    out.push(cmd);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(
        &u16::try_from(data.len())
            .expect("bounded data")
            .to_be_bytes(),
    );
    out.extend_from_slice(data);
}

pub type Policy = Arc<Mutex<Scheme>>;
pub struct Session<T> {
    io: T,
    scheme: Scheme,
    policy: Policy,
    packet: usize,
    id: u32,
    v2: bool,
    pending: Vec<u8>,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Session<T> {
    pub async fn new(mut io: T, password: &[u8], policy: Policy) -> io::Result<Self> {
        let scheme = policy.lock().unwrap().clone();
        let n = scheme.sizes(0).first().copied().flatten().unwrap_or(0);
        let mut auth = Sha256::digest(password).to_vec();
        auth.extend_from_slice(&(n as u16).to_be_bytes());
        auth.resize(34 + n, 0);
        io.write_all(&auth).await?;
        io.flush().await?;
        Ok(Self {
            io,
            scheme,
            policy,
            packet: 0,
            id: 0,
            v2: false,
            pending: vec![],
        })
    }

    async fn send(&mut self, buf: &[u8]) -> io::Result<()> {
        self.packet = self.packet.saturating_add(1);
        let mut left = buf;
        for size in self.scheme.sizes(self.packet) {
            let Some(n) = size else {
                if left.is_empty() {
                    break;
                }
                continue;
            };
            if left.len() >= n {
                self.io.write_all(&left[..n]).await?;
                left = &left[n..];
            } else {
                let mut part = left.to_vec();
                if n >= left.len() + 7 {
                    frame(&mut part, 0, 0, &vec![0; n - left.len() - 7]);
                }
                self.io.write_all(&part).await?;
                left = &[];
            }
        }
        self.io.write_all(left).await?;
        self.io.flush().await
    }

    async fn command(&mut self, cmd: u8, id: u32, data: &[u8]) -> io::Result<()> {
        let mut out = Vec::with_capacity(7 + data.len());
        frame(&mut out, cmd, id, data);
        self.send(&out).await
    }

    // Partial frames survive cancellation by select! when the local application writes.
    async fn receive(&mut self) -> io::Result<(u8, u32, Vec<u8>)> {
        loop {
            let b = &self.pending;
            if b.len() >= 7 {
                let len = u16::from_be_bytes([b[5], b[6]]) as usize;
                if b.len() >= 7 + len {
                    let result = (
                        b[0],
                        u32::from_be_bytes(b[1..5].try_into().unwrap()),
                        b[7..7 + len].to_vec(),
                    );
                    self.pending.drain(..7 + len);
                    return Ok(result);
                }
            }
            let mut scratch = [0; 4096];
            let n = self.io.read(&mut scratch).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.pending.extend_from_slice(&scratch[..n]);
        }
    }

    async fn control(&mut self, cmd: u8, id: u32, data: &[u8]) -> io::Result<()> {
        match cmd {
            0 | 9 => (),
            5 => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "AnyTLS server alert",
                ))
            }
            6 => *self.policy.lock().unwrap() = Scheme::parse(data)?,
            8 if data.is_empty() => self.command(9, id, &[]).await?,
            10 => self.v2 = data.split(|b| *b == b'\n').any(|s| s == b"v=2"),
            2 | 3 | 7 if id < self.id => (), // late response to a locally closed stream
            _ => return Err(invalid()),
        }
        Ok(())
    }

    pub async fn open(&mut self, target: &[u8], initial: &[u8]) -> io::Result<()> {
        if target.is_empty() || target.len() > 259 {
            return Err(invalid());
        }
        self.id = self.id.checked_add(1).ok_or_else(invalid)?;
        let mut first = vec![];
        if self.id == 1 {
            let settings = format!(
                "v=2\nclient=Ilvaite/0.1.0\npadding-md5={}",
                self.scheme.hash
            );
            frame(&mut first, 4, 0, settings.as_bytes());
        }
        frame(&mut first, 1, self.id, &[]);
        frame(&mut first, 2, self.id, target);
        self.send(&first).await?;
        for chunk in initial.chunks(16384) {
            self.command(2, self.id, chunk).await?;
        }
        // Do not replay data after a failed handshake. v1 peers may wait for more client data.
        timeout(DEADLINE, async {
            loop {
                let (cmd, id, data) = self.receive().await?;
                match cmd {
                    7 if id == self.id && data.is_empty() => return Ok(()),
                    7 if id == self.id => return Err(io::ErrorKind::ConnectionRefused.into()),
                    2 if id == self.id && !self.v2 => {
                        let mut saved = vec![];
                        frame(&mut saved, cmd, id, &data);
                        saved.append(&mut self.pending);
                        self.pending = saved;
                        return Ok(());
                    }
                    _ => self.control(cmd, id, &data).await?,
                }
            }
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    pub async fn relay(&mut self, mut local: DuplexStream) -> io::Result<()> {
        let mut tx = vec![0; 8192];
        loop {
            tokio::select! {
                res = local.read(&mut tx) => {
                    let n = res?;
                    if n == 0 { return self.command(3,self.id,&[]).await; }
                    self.command(2,self.id,&tx[..n]).await?;
                }
                res = self.receive() => {
                    let (cmd,id,data) = res?;
                    match cmd {
                        2 if id == self.id => local.write_all(&data).await?,
                        3 if id == self.id && data.is_empty() => return Ok(()),
                        _ => self.control(cmd,id,&data).await?,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_policy() {
        assert_eq!(Scheme::default().sizes(0), vec![Some(30)]);
        for bad in [
            "stop=999999",
            "stop=2\n1=9-2",
            "stop=1\n0=1-65535",
            "stop=1\n0=c",
        ] {
            assert!(Scheme::parse(bad.as_bytes()).is_err());
        }
    }
    #[test]
    fn frame_endianness() {
        let mut buf = vec![];
        frame(&mut buf, 2, 0x1020304, b"ab");
        assert_eq!(buf, [2, 1, 2, 3, 4, 0, 2, 97, 98]);
    }
}
