mod datagram;
mod stream;
mod tcp_socket_entry;

use std::collections::btree_map::{BTreeMap, Entry};
use std::mem::ManuallyDrop;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use flume::{bounded, Sender, TrySendError};
use smoltcp::iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::Socket as TcpSocket;
use smoltcp::storage::RingBuffer;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address, Ipv4Packet,
    Ipv6Address, Ipv6Packet, TcpPacket, UdpPacket,
};
use tokio::time::sleep_until;

use crate::flow::*;

struct Device {
    tx: Option<TunBufferToken>,
    rx: Option<Buffer>,
    tun: Arc<dyn Tun>,
}

impl smoltcp::phy::Device for Device {
    type RxToken<'d> = RxToken<'d>;
    type TxToken<'d> = TxToken<'d>;
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let Self { tx, rx, tun } = self;
        rx.as_ref()?;
        if tx.is_none() {
            *tx = Some(tun.get_tx_buffer()?);
        };
        Some((RxToken(rx, &**tun), TxToken(tx, &**tun)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        let Self { tx, tun, .. } = self;
        if tx.is_none() {
            *tx = Some(tun.get_tx_buffer()?);
        };
        Some(TxToken(tx, &**tun))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut checksum = ChecksumCapabilities::default();
        checksum.tcp = Checksum::Tx;
        checksum.udp = Checksum::Tx;
        checksum.ipv4 = Checksum::Tx;
        checksum.icmpv4 = Checksum::Tx;
        let mut dev = DeviceCapabilities::default();
        dev.medium = Medium::Ip;
        dev.max_transmission_unit = 1500;
        dev.checksum = checksum;
        dev
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        if let Some(rx_buf) = self.rx.take() {
            self.tun.return_recv_buffer(rx_buf);
        }
        if let Some(tx_token) = self.tx.take() {
            self.tun.return_tx_buffer(tx_token);
        }
    }
}

struct RxToken<'d>(&'d mut Option<Buffer>, &'d dyn Tun);
impl<'d> smoltcp::phy::RxToken for RxToken<'d> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let buf = self
            .0
            .take()
            .expect("Consuming a RxToken without tx buffer set");

        struct BufReturnGuard<'d>(ManuallyDrop<Buffer>, &'d dyn Tun);
        impl<'d> Drop for BufReturnGuard<'d> {
            fn drop(&mut self) {
                unsafe {
                    self.1.return_recv_buffer(ManuallyDrop::take(&mut self.0));
                }
            }
        }
        let mut guard = BufReturnGuard(ManuallyDrop::new(buf), self.1);

        f(&mut guard.0)
    }
}

struct TxToken<'d>(&'d mut Option<TunBufferToken>, &'d dyn Tun);
impl<'d> smoltcp::phy::TxToken for TxToken<'d> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let buf = self
            .0
            .as_mut()
            .expect("Consuming a TxToken without tx buffer set");
        if len > buf.data.len() {
            panic!("smoltcp cannot write a packet to a TUN interface with smaller MTU set.")
        }
        let res = f(&mut buf.data[..len]);
        self.1.send(self.0.take().unwrap(), len);
        res
    }
}

type FlowKey = (SocketAddr, SocketAddr);
type IpStack = Arc<Mutex<IpStackInner>>;

struct IpStackInner {
    netif: Interface,
    dev: Device,
    socket_set: SocketSet<'static>,
    tcp_sockets: BTreeMap<FlowKey, SocketHandle>,
    udp_sockets: BTreeMap<FlowKey, (Arc<()>, Sender<(DestinationAddr, Buffer)>)>,
    next_poll: Option<Instant>,
    tcp_next: Weak<dyn StreamHandler>,
    udp_next: Weak<dyn DatagramSessionHandler>,
}

pub fn run(
    tun: Arc<dyn Tun>,
    tcp_next: Weak<dyn StreamHandler>,
    udp_next: Weak<dyn DatagramSessionHandler>,
) -> tokio::task::JoinHandle<()> {
    let stack = make_stack(tun.clone(), tcp_next, udp_next);
    tokio::runtime::Handle::current().spawn_blocking(move || {
        while let Some(recv_buf) = tun.blocking_recv() {
            process_packet(&stack, recv_buf);
        }
    })
}

fn make_stack(
    tun: Arc<dyn Tun>,
    tcp_next: Weak<dyn StreamHandler>,
    udp_next: Weak<dyn DatagramSessionHandler>,
) -> IpStack {
    let mut dev = Device {
        tx: None,
        rx: None,
        tun: tun.clone(),
    };
    let mut netif = Interface::new(
        InterfaceConfig::new(HardwareAddress::Ip),
        &mut dev,
        Instant::now().into(),
    );
    netif.set_any_ip(true);
    netif.update_ip_addrs(|ips| {
        ips.push(IpCidr::new(Ipv4Address::new(192, 168, 3, 1).into(), 0))
            .expect("IPv4 address should not exceed capacity");
        ips.push(IpCidr::new(
            Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).into(),
            0,
        ))
        .expect("IPv6 address should not exceed capacity");
    });
    netif
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(192, 168, 3, 1))
        .expect("IPv4 route should not exceed capacity");
    netif
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2))
        .expect("IPv6 route should not exceed capacity");

    Arc::new(Mutex::new(IpStackInner {
        next_poll: None,
        netif,
        dev,
        socket_set: SocketSet::new(vec![]),
        tcp_sockets: BTreeMap::new(),
        udp_sockets: BTreeMap::new(),
        tcp_next,
        udp_next,
    }))
}

fn process_packet(stack: &IpStack, packet: Buffer) {
    if packet.len() < 20 {
        return;
    }
    match packet[0] >> 4 {
        0b0100 => {
            let mut ipv4_packet = match Ipv4Packet::new_checked(packet) {
                Ok(p) => p,
                Err(_) => return,
            };
            let (src_addr, dst_addr) = (ipv4_packet.src_addr(), ipv4_packet.dst_addr());
            match ipv4_packet.next_header() {
                IpProtocol::Tcp => {
                    let p = match TcpPacket::new_checked(ipv4_packet.payload_mut()) {
                        Ok(p) => p,
                        Err(_) => return,
                    };
                    let (src_port, dst_port, is_syn) = (p.src_port(), p.dst_port(), p.syn());
                    process_tcp(
                        stack,
                        SocketAddr::new(smoltcp_addr_to_std(src_addr.into()), src_port),
                        dst_addr.into(),
                        dst_port,
                        is_syn,
                        ipv4_packet.into_inner(),
                    );
                }
                IpProtocol::Udp => {
                    let mut p = match UdpPacket::new_checked(ipv4_packet.payload_mut()) {
                        Ok(p) => p,
                        Err(_) => return,
                    };
                    let (src_port, dst_port) = (p.src_port(), p.dst_port());
                    process_udp(
                        stack,
                        SocketAddr::new(smoltcp_addr_to_std(src_addr.into()), src_port),
                        dst_addr.into(),
                        dst_port,
                        p.payload_mut(),
                    );
                }
                _ => {}
            }
        }
        0b0110 => {
            let mut ipv6_packet = match Ipv6Packet::new_checked(packet) {
                Ok(p) => p,
                Err(_) => return,
            };
            let (src_addr, dst_addr) = (ipv6_packet.src_addr(), ipv6_packet.dst_addr());
            match ipv6_packet.next_header() {
                IpProtocol::Tcp => {
                    let p = match TcpPacket::new_checked(ipv6_packet.payload_mut()) {
                        Ok(p) => p,
                        Err(_) => return,
                    };
                    let (src_port, dst_port, is_syn) = (p.src_port(), p.dst_port(), p.syn());
                    process_tcp(
                        stack,
                        SocketAddr::new(smoltcp_addr_to_std(src_addr.into()), src_port),
                        dst_addr.into(),
                        dst_port,
                        is_syn,
                        ipv6_packet.into_inner(),
                    );
                }
                IpProtocol::Udp => {
                    let mut p = match UdpPacket::new_checked(ipv6_packet.payload_mut()) {
                        Ok(p) => p,
                        Err(_) => return,
                    };
                    let (src_port, dst_port) = (p.src_port(), p.dst_port());
                    process_udp(
                        stack,
                        SocketAddr::new(smoltcp_addr_to_std(src_addr.into()), src_port),
                        dst_addr.into(),
                        dst_port,
                        p.payload_mut(),
                    );
                }
                _ => {}
            }
        }
        _ => {}
    };
}

fn process_tcp(
    stack: &IpStack,
    src_addr: SocketAddr,
    dst_addr: smoltcp::wire::IpAddress,
    dst_port: u16,
    is_syn: bool,
    packet: Buffer,
) {
    let mut guard = stack.lock().unwrap();
    let IpStackInner {
        tcp_sockets,
        tcp_next,
        dev,
        socket_set,
        ..
    } = &mut *guard;

    if dst_port == 0 {
        return;
    }
    let key = (
        src_addr,
        SocketAddr::new(smoltcp_addr_to_std(dst_addr), dst_port),
    );

    let tcp_socket_count = tcp_sockets.len();
    if let Entry::Vacant(vac) = tcp_sockets.entry(key) {
        if !is_syn || tcp_socket_count >= 1 << 10 {
            return;
        }
        let next = match tcp_next.upgrade() {
            Some(n) => n,
            None => return,
        };
        let mut socket = TcpSocket::new(
            // Note: The buffer sizes effectively affect overall throughput.
            RingBuffer::new(vec![0; 1024 * 14]),
            RingBuffer::new(vec![0; 10240]),
        );
        socket
            .listen(IpEndpoint::new(dst_addr, dst_port))
            // This unwrap cannot panic for a valid TCP packet because:
            // 1) The socket is just created
            // 2) dst_port != 0
            .unwrap();
        socket.set_nagle_enabled(false);
        // The default ACK delay (10ms) significantly reduces uplink throughput.
        // Maybe due to the delay when sending ACK packets?
        socket.set_ack_delay(None);
        let socket_handle = socket_set.add(socket);
        vac.insert(socket_handle);
        let ctx = FlowContext::new(
            src_addr,
            DestinationAddr {
                host: HostName::Ip(smoltcp_addr_to_std(dst_addr)),
                port: dst_port,
            },
        );
        tokio::spawn({
            let stack = stack.clone();
            async move {
                let mut stream = stream::IpStackStream {
                    socket_entry: tcp_socket_entry::TcpSocketEntry {
                        socket_handle,
                        stack,
                        key,
                    },
                    rx_buf: None,
                    tx_buf: Some((Vec::with_capacity(4 * 1024), 0)),
                };
                if stream.handshake().await.is_ok() {
                    next.on_stream(Box::new(stream) as _, Buffer::new(), Box::new(ctx));
                }
            }
        });
    };
    dev.rx = Some(packet);
    poll_stack(stack, &mut guard);
}

fn process_udp(
    stack: &IpStack,
    src_addr: SocketAddr,
    dst_addr: smoltcp::wire::IpAddress,
    dst_port: u16,
    payload: &mut [u8],
) {
    let mut guard = stack.lock().unwrap();
    let IpStackInner {
        udp_sockets,
        udp_next,
        ..
    } = &mut *guard;
    // One app socket may carry DNS, direct and proxied traffic concurrently.
    let key = (
        src_addr,
        SocketAddr::new(smoltcp_addr_to_std(dst_addr), dst_port),
    );
    if udp_sockets
        .get(&key)
        .is_some_and(|(_, tx)| tx.is_disconnected())
    {
        udp_sockets.remove(&key);
    }
    let full = udp_sockets.len() >= 512;
    let tx = match udp_sockets.entry(key) {
        Entry::Occupied(ent) => &ent.into_mut().1,
        Entry::Vacant(vac) => {
            if full {
                return;
            }
            let generation = Arc::new(());
            let owner = generation.clone();
            let next = match udp_next.upgrade() {
                Some(next) => next,
                None => return,
            };
            let (tx, rx) = bounded(48);
            let stack_inner = stack.clone();
            tokio::spawn(async move {
                next.on_session(
                    Box::new(MultiplexedDatagramSessionAdapter::new(
                        datagram::IpStackDatagramSession {
                            stack: stack_inner,
                            key,
                            owner,
                        },
                        rx.into_stream(),
                        120,
                    )),
                    Box::new(FlowContext::new_af_sensitive(
                        src_addr,
                        DestinationAddr {
                            host: HostName::Ip(smoltcp_addr_to_std(dst_addr)),
                            port: dst_port,
                        },
                    )),
                );
            });
            &vac.insert((generation, tx)).1
        }
    };
    if let Err(TrySendError::Disconnected(_)) = tx.try_send((
        DestinationAddr {
            host: HostName::Ip(smoltcp_addr_to_std(dst_addr)),
            port: dst_port,
        },
        payload.to_vec(),
    )) {
        udp_sockets.remove(&key);
    }
    // Drop packet when buffer is full
}

// smoltcp exposes a deadline for the entire interface. A timer may run
// late; compare the scheduled deadline, never wall time, then re-arm it.
fn poll_stack(stack: &IpStack, state: &mut IpStackInner) {
    let now = Instant::now();
    state
        .netif
        .poll(now.into(), &mut state.dev, &mut state.socket_set);
    let Some(delay) = state.netif.poll_delay(now.into(), &state.socket_set) else {
        state.next_poll = None;
        return;
    };
    let deadline = now + Duration::from(delay).max(Duration::from_millis(2));
    if state.next_poll.is_some_and(|old| old <= deadline) {
        return;
    }
    state.next_poll = Some(deadline);
    let weak = Arc::downgrade(stack);
    tokio::spawn(async move {
        sleep_until(deadline.into()).await;
        let Some(stack) = weak.upgrade() else {
            return;
        };
        let mut state = stack.lock().unwrap();
        if state.next_poll == Some(deadline) {
            state.next_poll = None;
            poll_stack(&stack, &mut state);
        }
    });
}

fn smoltcp_addr_to_std(addr: IpAddress) -> IpAddr {
    match addr {
        IpAddress::Ipv4(ip) => IpAddr::V4(ip.into()),
        IpAddress::Ipv6(ip) => IpAddr::V6(ip.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::reject::RejectHandler;
    use std::future::poll_fn;

    #[derive(Default)]
    struct MemoryTun(Mutex<Vec<Buffer>>);
    impl Tun for MemoryTun {
        fn blocking_recv(&self) -> Option<Buffer> {
            None
        }
        fn return_recv_buffer(&self, _: Buffer) {}
        fn get_tx_buffer(&self) -> Option<TunBufferToken> {
            // No opaque pointer is dereferenced. Each allocation is returned
            // exactly once by send or return_tx_buffer.
            Some(unsafe {
                TunBufferToken::new(
                    [std::ptr::null_mut(); 2],
                    Box::leak(vec![0xff; 1500].into_boxed_slice()),
                )
            })
        }
        fn send(&self, buf: TunBufferToken, len: usize) {
            self.0.lock().unwrap().push(buf.data[..len].to_vec());
            self.return_tx_buffer(buf);
        }
        fn return_tx_buffer(&self, buf: TunBufferToken) {
            // SAFETY: get_tx_buffer leaks a unique Box<[u8]> of this length.
            unsafe {
                drop(Box::from_raw(buf.data as *mut [u8]));
            }
        }
    }

    struct Capture(flume::Sender<(Box<dyn DatagramSession>, DestinationAddr)>);
    impl DatagramSessionHandler for Capture {
        fn on_session(&self, s: Box<dyn DatagramSession>, ctx: Box<FlowContext>) {
            assert!(self.0.send((s, ctx.remote_peer)).is_ok());
        }
    }

    fn ipv4(last: u8, proto: u8, len: u8) -> Vec<u8> {
        let mut packet = vec![
            0x45, 0, 0, len, 0, 0, 0, 0, 64, proto, 0, 0, 192, 168, 3, 1, 11, 17, 0, last,
        ];
        packet.resize(len as usize, 0);
        packet[20..22].copy_from_slice(&40000u16.to_be_bytes());
        packet
    }

    #[tokio::test]
    async fn udp_routes_and_lengths_at_tun_boundary() {
        let tun = Arc::new(MemoryTun::default());
        let (tx, rx) = flume::unbounded();
        let handler = Arc::new(Capture(tx));
        let stack = make_stack(
            tun.clone(),
            Arc::downgrade(&Arc::new(RejectHandler)) as _,
            Arc::downgrade(&handler) as _,
        );
        for (last, port) in [(1, 53u16), (1, 443), (2, 443)] {
            let mut packet = ipv4(last, 17, 29);
            packet[22..24].copy_from_slice(&port.to_be_bytes());
            packet[24..26].copy_from_slice(&9u16.to_be_bytes());
            packet[28] = last;
            process_packet(&stack, packet);
        }
        process_udp(
            &stack,
            "[fd00::2]:40000".parse().unwrap(),
            Ipv6Address::new(0x260c, 1, 0, 0, 0, 0, 0, 1).into(),
            53,
            &mut [9],
        );
        assert_eq!(stack.lock().unwrap().udp_sockets.len(), 4);
        for _ in 0..4 {
            let (mut session, peer) = tokio::time::timeout(Duration::from_secs(2), rx.recv_async())
                .await
                .unwrap()
                .unwrap();
            let (dst, data) = poll_fn(|cx| session.poll_recv_from(cx)).await.unwrap();
            assert_eq!(dst, peer);
            session.send_to(peer, data);
        }
        assert!(stack.lock().unwrap().udp_sockets.is_empty());
        let packets = tun.0.lock().unwrap();
        assert_eq!(packets.len(), 4);
        for p in packets.iter() {
            match p[0] >> 4 {
                4 => {
                    assert_eq!(p.len(), 29);
                    let ip = Ipv4Packet::new_checked(&p[..]).unwrap();
                    assert_eq!(ip.total_len(), 29);
                    assert!(ip.verify_checksum());
                    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
                    assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
                }
                6 => {
                    assert_eq!(p.len(), 49);
                    let ip = Ipv6Packet::new_checked(&p[..]).unwrap();
                    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
                    assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
                }
                _ => panic!("invalid IP header"),
            }
        }
    }

    #[tokio::test]
    async fn tcp_releases_socket_buffers_after_concurrent_handshakes() {
        let tun = Arc::new(MemoryTun::default());
        let handler = Arc::new(RejectHandler);
        let stack = make_stack(
            tun.clone(),
            Arc::downgrade(&handler) as _,
            Arc::downgrade(&handler) as _,
        );
        for last in [1, 2] {
            let mut syn = ipv4(last, 6, 40);
            syn[22..24].copy_from_slice(&443u16.to_be_bytes());
            syn[32..36].copy_from_slice(&[0x50, 2, 0x20, 0]);
            process_packet(&stack, syn);
        }
        let replies = tun.0.lock().unwrap().clone();
        assert_eq!(replies.len(), 2);
        assert_eq!(stack.lock().unwrap().tcp_sockets.len(), 2);
        for syn_ack in replies {
            assert_eq!(syn_ack[33] & 0x12, 0x12);
            let mut ack = ipv4(syn_ack[15], 6, 40);
            ack[22..24].copy_from_slice(&443u16.to_be_bytes());
            ack[24..28].copy_from_slice(&syn_ack[28..32]);
            let seq = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap()).wrapping_add(1);
            ack[28..32].copy_from_slice(&seq.to_be_bytes());
            ack[32..36].copy_from_slice(&[0x50, 0x10, 0x20, 0]);
            process_packet(&stack, ack);
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while !stack.lock().unwrap().tcp_sockets.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(stack.lock().unwrap().socket_set.iter().count(), 0);
    }
}
