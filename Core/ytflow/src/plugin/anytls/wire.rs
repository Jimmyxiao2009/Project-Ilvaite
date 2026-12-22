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
const REUSE_DEADLINE: Duration = Duration::from_secs(3);
const FRAME_CHUNK: usize = 16384;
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
    consumed: usize,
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
            consumed: 0,
        })
    }

    async fn send(&mut self, buf: &[u8]) -> io::Result<()> {
        send_packet(&mut self.io, &self.scheme, &mut self.packet, buf).await
    }

    async fn command(&mut self, cmd: u8, id: u32, data: &[u8]) -> io::Result<()> {
        let mut out = Vec::with_capacity(7 + data.len());
        frame(&mut out, cmd, id, data);
        self.send(&out).await
    }

    async fn receive(&mut self) -> io::Result<(u8, u32, Vec<u8>)> {
        read_frame(&mut self.io, &mut self.pending, &mut self.consumed).await
    }

    async fn control(&mut self, cmd: u8, id: u32, data: &[u8]) -> io::Result<()> {
        if control_frame(&self.policy, &mut self.v2, self.id, cmd, id, data)? {
            self.command(9, id, &[]).await?;
        }
        Ok(())
    }

    pub async fn open(&mut self, target: &[u8], initial: &[u8]) -> io::Result<()> {
        if target.is_empty() || target.len() > 259 {
            return Err(invalid());
        }
        let deadline = if self.id != 0 && self.v2 { REUSE_DEADLINE } else { DEADLINE };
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
        timeout(deadline, async {
            loop {
                let (cmd, id, data) = self.receive().await?;
                match cmd {
                    7 if id == self.id && data.is_empty() => return Ok(()),
                    7 if id == self.id => return Err(io::ErrorKind::ConnectionRefused.into()),
                    2 if id == self.id && !self.v2 => {
                        let mut saved = vec![];
                        frame(&mut saved, cmd, id, &data);
                        saved.extend_from_slice(&self.pending[self.consumed..]);
                        self.pending = saved;
                        self.consumed = 0;
                        return Ok(());
                    }
                    _ => self.control(cmd, id, &data).await?,
                }
            }
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    pub async fn relay(&mut self, local: DuplexStream) -> io::Result<()> {
        // Each direction must be independently polled: TLS backpressure cannot
        // stop downstream reads, and a slow local consumer cannot stop uploads.
        let id = self.id;
        let (mut incoming, mut outgoing) = tokio::io::split(&mut self.io);
        let (mut local_rx, mut local_tx) = tokio::io::split(local);
        let (heart_tx, mut heart_rx) = tokio::sync::mpsc::channel::<u32>(8);
        let (pending, consumed, policy, v2) =
            (&mut self.pending, &mut self.consumed, &self.policy, &mut self.v2);
        let (scheme, packet) = (&self.scheme, &mut self.packet);
        let receive = async move {
            loop {
                let (cmd, sid, data) = read_frame(&mut incoming, pending, consumed).await?;
                match cmd {
                    2 if sid == id => local_tx.write_all(&data).await?,
                    3 if sid == id && data.is_empty() => return Ok::<(), io::Error>(()),
                    _ => {
                        if control_frame(policy, v2, id, cmd, sid, &data)? {
                            heart_tx.send(sid).await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                        }
                    }
                }
            }
        };
        let send = async move {
            let mut tx = vec![0; FRAME_CHUNK];
            let mut out = Vec::with_capacity(FRAME_CHUNK + 7);
            loop {
                out.clear();
                tokio::select! {
                    biased;
                    heartbeat = heart_rx.recv() => match heartbeat {
                        Some(sid) => frame(&mut out, 9, sid, &[]),
                        None => return Ok::<(), io::Error>(()),
                    },
                    res = local_rx.read(&mut tx) => {
                        let n = res?;
                        if n == 0 {
                            frame(&mut out, 3, id, &[]);
                            return send_packet(&mut outgoing, scheme, packet, &out).await;
                        }
                        frame(&mut out, 2, id, &tx[..n]);
                    }
                }
                send_packet(&mut outgoing, scheme, packet, &out).await?;
            }
        };
        tokio::pin!(receive, send);
        tokio::select! {
            result = &mut send => result,
            result = &mut receive => {
                result?;
                // A remote FIN closes the control channel. Finish any in-flight
                // frame before pooling the session; never reuse a partial write.
                timeout(Duration::from_secs(5), &mut send)
                    .await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
            }
        }
    }
}

async fn send_packet(
    io: &mut (impl AsyncWrite + Unpin),
    scheme: &Scheme,
    packet: &mut usize,
    buf: &[u8],
) -> io::Result<()> {
    *packet = packet.saturating_add(1);
    let mut left = buf;
    for size in scheme.sizes(*packet) {
        let Some(n) = size else {
            if left.is_empty() {
                break;
            }
            continue;
        };
        if left.len() >= n {
            io.write_all(&left[..n]).await?;
            left = &left[n..];
        } else {
            let mut part = left.to_vec();
            if n >= left.len() + 7 {
                frame(&mut part, 0, 0, &vec![0; n - left.len() - 7]);
            }
            io.write_all(&part).await?;
            left = &[];
        }
    }
    io.write_all(left).await?;
    io.flush().await
}

// Preserve partial reads across select! cancellation and avoid shifting every
// buffered frame on ARM32. Compact only when another socket read is necessary.
async fn read_frame(
    io: &mut (impl AsyncRead + Unpin),
    pending: &mut Vec<u8>,
    consumed: &mut usize,
) -> io::Result<(u8, u32, Vec<u8>)> {
    loop {
        let b = &pending[*consumed..];
        if b.len() >= 7 {
            let len = u16::from_be_bytes([b[5], b[6]]) as usize;
            if b.len() >= 7 + len {
                let result = (
                    b[0],
                    u32::from_be_bytes(b[1..5].try_into().unwrap()),
                    if b[0] == 0 { Vec::new() } else { b[7..7 + len].to_vec() },
                );
                *consumed += 7 + len;
                if *consumed == pending.len() {
                    pending.clear();
                    *consumed = 0;
                }
                return Ok(result);
            }
        }
        if *consumed != 0 {
            let remaining = pending.len() - *consumed;
            pending.copy_within(*consumed.., 0);
            pending.truncate(remaining);
            *consumed = 0;
        }
        pending.reserve(FRAME_CHUNK);
        if io.read_buf(pending).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

// Returns true for a heartbeat reply, which must use the sole writer.
fn control_frame(
    policy: &Policy, v2: &mut bool, active: u32, cmd: u8, id: u32, data: &[u8],
) -> io::Result<bool> {
    match cmd {
        0 | 9 => (),
        5 => return Err(io::Error::new(io::ErrorKind::PermissionDenied, "AnyTLS server alert")),
        6 => *policy.lock().unwrap() = Scheme::parse(data)?,
        8 if data.is_empty() => return Ok(true),
        10 => *v2 = data.split(|b| *b == b'\n').any(|s| s == b"v=2"),
        2 | 3 | 7 if id < active => (),
        _ => return Err(invalid()),
    }
    Ok(false)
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
    #[tokio::test]
    async fn bidirectional_backpressure_does_not_stall() {
        let (io, mut peer) = tokio::io::duplex(1024);
        let (mut client, local) = tokio::io::duplex(1024);
        let scheme = Scheme::parse(b"stop=1\n0=30-30").unwrap();
        let mut session = Session {
            io, scheme: scheme.clone(), policy: Arc::new(Mutex::new(scheme)),
            packet: 1, id: 1, v2: true, pending: Vec::new(), consumed: 0,
        };
        let app = async {
            let (mut r, mut w) = tokio::io::split(&mut client);
            let upload = async { w.write_all(&vec![42; 32768]).await };
            let download = async {
                let mut data = vec![0; 32768];
                r.read_exact(&mut data).await?;
                assert!(data.iter().all(|b| *b == 17));
                Ok::<(), io::Error>(())
            };
            tokio::try_join!(upload, download)?;
            Ok::<(), io::Error>(())
        };
        let server = async {
            // The peer cannot consume upload until its own large write finishes.
            let mut out = Vec::new();
            frame(&mut out, 2, 1, &vec![17; 32768]);
            peer.write_all(&out).await?;
            let (mut pending, mut consumed) = (Vec::new(), 0);
            let mut received = 0;
            while received < 32768 {
                let (cmd, id, data) = read_frame(&mut peer, &mut pending, &mut consumed).await?;
                assert_eq!((cmd, id), (2, 1));
                assert!(data.iter().all(|b| *b == 42));
                received += data.len();
            }
            assert_eq!(received, 32768);
            out.clear();
            frame(&mut out, 3, 1, &[]);
            peer.write_all(&out).await
        };
        timeout(Duration::from_secs(3), async {
            tokio::try_join!(session.relay(local), app, server)
        }).await.unwrap().unwrap();
    }

    #[test]
    fn frame_endianness() {
        let mut buf = vec![];
        frame(&mut buf, 2, 0x1020304, b"ab");
        assert_eq!(buf, [2, 1, 2, 3, 4, 0, 2, 97, 98]);
    }
}
