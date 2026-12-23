use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::Socket as TcpSocket;
use std::sync::MutexGuard;

use super::*;

pub(super) struct TcpSocketEntry {
    pub(super) socket_handle: SocketHandle,
    pub(super) key: FlowKey,
    pub(super) stack: Arc<Mutex<IpStackInner>>,
}

impl TcpSocketEntry {
    pub fn lock(&self) -> SocketEntryGuard<'_> {
        SocketEntryGuard {
            entry: self,
            guard: self.stack.lock().unwrap(),
        }
    }
}

pub(super) struct SocketEntryGuard<'s> {
    pub(super) entry: &'s TcpSocketEntry,
    pub(super) guard: MutexGuard<'s, IpStackInner>,
}

impl<'s> SocketEntryGuard<'s> {
    pub fn with_socket<R>(&mut self, f: impl FnOnce(&mut TcpSocket) -> R) -> R {
        let handle = self.entry.socket_handle;
        let socket = self.guard.socket_set.get_mut::<TcpSocket<'static>>(handle);
        f(socket)
    }

    pub fn poll(&mut self) {
        poll_stack(&self.entry.stack, &mut self.guard);
    }
}
