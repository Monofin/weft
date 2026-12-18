//! A blocking UDP driver for [`MessageLayer`] on a standard socket.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::Instant;

use crate::layer::MessageLayer;

/// The default Matter UDP port.
pub const MATTER_PORT: u16 = 5540;

/// A UDP socket driving a [`MessageLayer`].
pub struct UdpTransport {
    socket: UdpSocket,
}

impl UdpTransport {
    /// Binds a socket. `[::]:5540` gives a dual-stack socket on most
    /// systems.
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        Ok(Self {
            socket: UdpSocket::bind(addr)?,
        })
    }

    /// The bound address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Sends every datagram the layer has queued.
    pub fn flush(&self, layer: &mut MessageLayer) -> io::Result<()> {
        while let Some(t) = layer.poll_transmit() {
            self.socket.send_to(&t.data, t.to)?;
        }
        Ok(())
    }

    /// Waits for one datagram or the layer's next timer, whichever is
    /// first, and hands it to the layer. With `until`, returns by then at
    /// the latest; without it and with no timer pending, waits for a
    /// datagram for as long as it takes.
    pub fn poll(&self, layer: &mut MessageLayer, until: Option<Instant>) -> io::Result<()> {
        let deadline = match (layer.poll_timeout(), until) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let now = Instant::now();
        if let Some(d) = deadline {
            if d <= now {
                layer.handle_timeout(now);
                return Ok(());
            }
            self.socket.set_read_timeout(Some(d - now))?;
        } else {
            self.socket.set_read_timeout(None)?;
        }
        // Larger than any acceptable message, so an oversized datagram is
        // seen as oversized rather than cut to fit.
        let mut buf = [0u8; 2048];
        match self.socket.recv_from(&mut buf) {
            Ok((n, from)) => layer.receive(&buf[..n], from, Instant::now()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                layer.handle_timeout(Instant::now())
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use weft_crypto::{Drbg, SymmetricKey};

    use super::*;
    use crate::ids::ProtocolId;
    use crate::layer::{Establishment, Event, Outgoing, Role, SecureSessionConfig};
    use crate::mrp::MrpParameters;

    fn cfg(role: Role, local: u16, peer: u16, peer_addr: SocketAddr) -> SecureSessionConfig {
        SecureSessionConfig {
            establishment: Establishment::Case,
            role,
            local_session_id: local,
            peer_session_id: peer,
            i2r_key: SymmetricKey([1; 16]),
            r2i_key: SymmetricKey([2; 16]),
            local_node_id: if role == Role::Initiator { 1 } else { 2 },
            peer_node_id: if role == Role::Initiator { 2 } else { 1 },
            fabric_index: 1,
            peer_address: peer_addr,
            peer_mrp: MrpParameters::default(),
        }
    }

    // A reliable request and reply over real loopback sockets.
    #[test]
    fn loopback_round_trip() {
        let ta = UdpTransport::bind("[::1]:0".parse().unwrap()).unwrap();
        let tb = UdpTransport::bind("[::1]:0".parse().unwrap()).unwrap();
        let (aa, ab) = (ta.local_addr().unwrap(), tb.local_addr().unwrap());
        let now = Instant::now();
        let mut a = MessageLayer::new(Drbg::new(b"udp a"));
        let mut b = MessageLayer::new(Drbg::new(b"udp b"));
        b.register_protocol(ProtocolId::INTERACTION_MODEL);
        let sa = a
            .add_secure_session(cfg(Role::Initiator, 1, 2, ab), now)
            .unwrap();
        b.add_secure_session(cfg(Role::Responder, 2, 1, aa), now)
            .unwrap();
        let x = a.new_exchange(sa).unwrap();
        let im = ProtocolId::INTERACTION_MODEL;
        a.send(
            x,
            Outgoing {
                protocol: im,
                opcode: 2,
                payload: b"ping",
                reliable: true,
            },
            Instant::now(),
        )
        .unwrap();
        ta.flush(&mut a).unwrap();
        let limit = Instant::now() + Duration::from_secs(5);
        let req = loop {
            tb.poll(&mut b, Some(limit)).unwrap();
            if let Some(Event::Message(m)) = b.poll_event() {
                break m;
            }
            assert!(Instant::now() < limit, "no datagram");
        };
        assert_eq!(req.payload, b"ping");
        b.send(
            req.exchange,
            Outgoing {
                protocol: im,
                opcode: 3,
                payload: b"pong",
                reliable: true,
            },
            Instant::now(),
        )
        .unwrap();
        tb.flush(&mut b).unwrap();
        let mut got = Vec::new();
        while got.len() < 2 && Instant::now() < limit {
            ta.poll(&mut a, Some(limit)).unwrap();
            got.extend(std::iter::from_fn(|| a.poll_event()));
        }
        assert!(matches!(got[0], Event::Acknowledged { exchange, .. } if exchange == x));
        assert!(matches!(&got[1], Event::Message(m) if m.payload == b"pong"));
    }
}
