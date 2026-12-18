//! A blocking Multicast DNS driver for one interface on a standard socket.

use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::num::NonZeroU32;
use std::time::Instant;

use socket2::{Domain, Protocol, Socket, Type};

use crate::querier::Querier;
use crate::responder::{Destination, MDNS_GROUP_V6, MDNS_PORT, Responder, Transmit};

/// Binds a socket to port 5353 on interface `index`, joined to ff02::fb,
/// sending multicast with hop limit 255 (RFC 6762, 11). Other Multicast
/// DNS software on the host keeps working: the port is shared.
pub fn bind(index: u32) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_only_v6(true)?;
    s.set_reuse_address(true)?;
    s.set_reuse_port(true)?;
    s.bind_device_by_index_v6(NonZeroU32::new(index))?;
    s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, MDNS_PORT)).into())?;
    s.join_multicast_v6(&MDNS_GROUP_V6, index)?;
    s.set_multicast_if_v6(index)?;
    s.set_multicast_hops_v6(255)?;
    s.set_unicast_hops_v6(255)?;
    s.set_multicast_loop_v6(true)?;
    Ok(s.into())
}

/// A responder and querier sharing one interface's socket.
pub struct MdnsInterface {
    index: u32,
    socket: UdpSocket,
    /// The responder, if this interface publishes anything.
    pub responder: Option<Responder>,
    /// The querier.
    pub querier: Querier,
}

impl MdnsInterface {
    /// Binds interface `index`.
    pub fn new(index: u32, responder: Option<Responder>, querier: Querier) -> io::Result<Self> {
        Ok(Self {
            index,
            socket: bind(index)?,
            responder,
            querier,
        })
    }

    fn send(&self, t: Transmit) -> io::Result<()> {
        let to = match t.to {
            Destination::Multicast => {
                SocketAddr::V6(SocketAddrV6::new(MDNS_GROUP_V6, MDNS_PORT, 0, self.index))
            }
            Destination::Unicast(a) => a,
        };
        self.socket.send_to(&t.data, to).map(|_| ())
    }

    /// Sends everything queued.
    pub fn flush(&mut self) -> io::Result<()> {
        while let Some(t) = self.responder.as_mut().and_then(Responder::poll_transmit) {
            self.send(t)?;
        }
        while let Some(t) = self.querier.poll_transmit() {
            self.send(t)?;
        }
        Ok(())
    }

    /// The earliest timer of the responder and querier.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let r = self.responder.as_ref().and_then(Responder::poll_timeout);
        match (r, self.querier.poll_timeout()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Waits for one datagram or the next timer, whichever is first, or
    /// until `until`, then sends what that produced.
    pub fn poll(&mut self, until: Option<Instant>) -> io::Result<()> {
        let deadline = match (self.poll_timeout(), until) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let now = Instant::now();
        match deadline {
            Some(d) if d <= now => {
                self.timeout(now);
                return self.flush();
            }
            Some(d) => self.socket.set_read_timeout(Some(d - now))?,
            None => self.socket.set_read_timeout(None)?,
        }
        let mut buf = [0u8; 9000];
        match self.socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                let now = Instant::now();
                if let Some(r) = &mut self.responder {
                    r.receive(&buf[..n], from, now);
                }
                self.querier.receive(&buf[..n], from, now);
                self.timeout(now);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                self.timeout(Instant::now());
            }
            Err(e) => return Err(e),
        }
        self.flush()
    }

    fn timeout(&mut self, now: Instant) {
        if let Some(r) = &mut self.responder {
            r.handle_timeout(now);
        }
        self.querier.handle_timeout(now);
    }
}
