//! Runs a [`Node`] on real sockets: the Matter UDP socket, the Multicast
//! DNS socket of one interface, and the process signals. One thread waits
//! in `poll` for a datagram, a signal or the node's next timer, whichever
//! comes first; nothing else sets how long it waits.
//!
//! The Matter socket reports each datagram's destination address
//! (IPV6_PKTINFO), which Groupcast testing reports (11.27.7.6), and joins
//! the multicast addresses of the node's groups (11.27.5.1) as they
//! change.
//!
//! With a [`TcpServer`] in [`Inputs`], the node also takes Matter over
//! TCP (4.15) on its port: connections are accepted, their bytes go to
//! the node, and what the node writes or closes is carried out.
//!
//! Signals: SIGTERM and SIGINT shut the node down in order (ShutDown,
//! 11.1.6.2); SIGUSR1 is the user asking the device to enter
//! Commissioning Mode (5.7.2); SIGUSR2 goes to the application, for a
//! change of its own (see [`Application`]).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IoSliceMut, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;
use std::time::Instant;

use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrIn6, recvmsg, setsockopt, sockopt};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use signal_hook::consts::{SIGINT, SIGTERM, SIGUSR1, SIGUSR2};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use weft_dnssd::Destination;
use weft_dnssd::responder::{MDNS_GROUP_V6, MDNS_PORT};
use weft_message::{ConnectionHandle, StreamOutput};

use crate::runtime::{Node, Store};

/// Binds the Matter UDP socket: IPv6 only, on every interface.
pub fn bind_matter(port: u16) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_only_v6(true)?;
    s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    s.set_nonblocking(true)?;
    setsockopt(&s, sockopt::Ipv6RecvPacketInfo, &true).map_err(io::Error::from)?;
    Ok(s.into())
}

/// Receives one datagram on the Matter socket: its length, source and,
/// when the socket reports it, destination address. For a loop of the
/// application's own: the socket from [`bind_matter`] is non-blocking, so
/// this gives `WouldBlock` once the socket is empty.
pub fn recv_matter(
    s: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    let mut iov = [IoSliceMut::new(buf)];
    let mut cmsg = nix::cmsg_space!(nix::libc::in6_pktinfo);
    let r = recvmsg::<SockaddrIn6>(s.as_raw_fd(), &mut iov, Some(&mut cmsg), MsgFlags::empty())
        .map_err(io::Error::from)?;
    let to = r.cmsgs().ok().and_then(|mut c| {
        c.find_map(|m| match m {
            ControlMessageOwned::Ipv6PacketInfo(i) => {
                Some(IpAddr::V6(Ipv6Addr::from(i.ipi6_addr.s6_addr)))
            }
            _ => None,
        })
    });
    let from = r
        .address
        .map(|a| {
            SocketAddr::V6(SocketAddrV6::new(
                a.ip(),
                a.port(),
                a.flowinfo(),
                a.scope_id(),
            ))
        })
        .ok_or_else(|| io::Error::other("datagram without a source address"))?;
    Ok((r.bytes, from, to))
}

/// Joins and leaves multicast addresses on the Matter socket so that it
/// listens on exactly `want`, on interface `index` (0: the system's
/// choice). A join the system refuses is tried again on the next round.
/// For a loop of the application's own: call it after each round with
/// `want` from [`Node::multicast_addresses`], keeping `joined` between
/// calls.
pub fn sync_multicast(
    s: &UdpSocket,
    index: u32,
    joined: &mut BTreeSet<Ipv6Addr>,
    want: &BTreeSet<Ipv6Addr>,
) {
    let sock = SockRef::from(s);
    for a in joined.difference(want).copied().collect::<Vec<_>>() {
        let _ = sock.leave_multicast_v6(&a, index);
        joined.remove(&a);
    }
    for a in want.difference(joined).copied().collect::<Vec<_>>() {
        if sock.join_multicast_v6(&a, index).is_ok() {
            joined.insert(a);
        }
    }
}

/// Binds the Matter TCP listener: IPv6 only, on every interface, on the
/// same port as UDP (4.15).
pub fn bind_tcp(port: u16) -> io::Result<TcpListener> {
    let s = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    s.set_only_v6(true)?;
    s.set_reuse_address(true)?;
    s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    s.listen(16)?;
    s.set_nonblocking(true)?;
    Ok(s.into())
}

/// TCP keep-alive probing of an idle connection (4.15.2.1): the total
/// keep-alive timeout is `time + interval * probes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepAlive {
    /// TCP_KEEP_ALIVE_TIME: from the last data to the first probe.
    pub time: Duration,
    /// TCP_KEEP_ALIVE_INTERVAL: between probes.
    pub interval: Duration,
    /// TCP_KEEP_ALIVE_PROBES: probes unanswered before the connection
    /// counts as dead.
    pub probes: u32,
}

/// How accepted connections are configured (4.15.2.1). Nothing is set by
/// default: the system's own behaviour applies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpSettings {
    /// Keep-alive probing, for long-lived connections.
    pub keep_alive: Option<KeepAlive>,
    /// TCP User Timeout: how long sent data may stay unacknowledged
    /// before the connection is closed.
    pub user_timeout: Option<Duration>,
}

impl TcpSettings {
    /// Applies the settings to a connection.
    pub fn apply(&self, stream: &TcpStream) -> io::Result<()> {
        let s = SockRef::from(stream);
        if let Some(k) = self.keep_alive {
            let ka = socket2::TcpKeepalive::new()
                .with_time(k.time)
                .with_interval(k.interval)
                .with_retries(k.probes);
            s.set_tcp_keepalive(&ka)?;
        }
        if let Some(t) = self.user_timeout {
            s.set_tcp_user_timeout(Some(t))?;
        }
        Ok(())
    }
}

struct Conn {
    stream: TcpStream,
    /// Framed bytes the socket has not taken yet.
    out: Vec<u8>,
}

/// Matter over TCP on a listener: carries bytes between the connections
/// and the node. For a loop of the application's own: poll
/// [`TcpServer::listener`] and the connections, then call
/// [`TcpServer::accept`], [`TcpServer::read`] and [`TcpServer::flush`].
pub struct TcpServer {
    listener: TcpListener,
    settings: TcpSettings,
    conns: BTreeMap<ConnectionHandle, Conn>,
}

impl TcpServer {
    /// A server on `listener` (see [`bind_tcp`]).
    pub fn new(listener: TcpListener, settings: TcpSettings) -> Self {
        Self {
            listener,
            settings,
            conns: BTreeMap::new(),
        }
    }

    /// The listening socket.
    pub fn listener(&self) -> &TcpListener {
        &self.listener
    }

    /// The open connections, and whether each has bytes waiting to be
    /// written.
    pub fn streams(&self) -> impl Iterator<Item = (&TcpStream, bool)> {
        self.conns.values().map(|c| (&c.stream, !c.out.is_empty()))
    }

    /// Accepts the connections waiting on the listener.
    pub fn accept<St: Store>(&mut self, node: &mut Node<St>) -> io::Result<()> {
        loop {
            match self.listener.accept() {
                Ok((stream, peer)) => {
                    let ok = stream.set_nonblocking(true).is_ok()
                        && stream.set_nodelay(true).is_ok()
                        && self.settings.apply(&stream).is_ok();
                    if !ok {
                        continue;
                    }
                    if let Some(h) = node.tcp_accepted(peer, Instant::now())? {
                        self.conns.insert(
                            h,
                            Conn {
                                stream,
                                out: Vec::new(),
                            },
                        );
                    }
                    // Refused: the stream drops here, which closes it.
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // A connection that went before it was taken.
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Reads what has arrived on every connection; a connection the peer
    /// closed or that broke is reported to the node (CORE-4.15.2.2-001).
    pub fn read<St: Store>(&mut self, node: &mut Node<St>, buf: &mut [u8]) -> io::Result<()> {
        let handles: Vec<ConnectionHandle> = self.conns.keys().copied().collect();
        for h in handles {
            while let Some(c) = self.conns.get_mut(&h) {
                match c.stream.read(buf) {
                    Ok(0) => {
                        self.conns.remove(&h);
                        node.tcp_closed(h, Instant::now())?;
                        break;
                    }
                    Ok(n) => node.receive_tcp(h, &buf[..n], Instant::now())?,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        self.conns.remove(&h);
                        node.tcp_closed(h, Instant::now())?;
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// Carries out what the node asks: messages to write, connections to
    /// close; then writes what the sockets take.
    pub fn flush<St: Store>(&mut self, node: &mut Node<St>) -> io::Result<()> {
        while let Some(o) = node.poll_tcp() {
            match o {
                StreamOutput::Send { connection, data } => {
                    if let Some(c) = self.conns.get_mut(&connection) {
                        c.out.extend_from_slice(&data);
                    }
                }
                StreamOutput::Close { connection } => {
                    if let Some(c) = self.conns.remove(&connection) {
                        let _ = c.stream.shutdown(std::net::Shutdown::Both);
                    }
                }
            }
        }
        let mut broken = Vec::new();
        for (h, c) in &mut self.conns {
            while !c.out.is_empty() {
                match c.stream.write(&c.out) {
                    Ok(0) => {
                        broken.push(*h);
                        break;
                    }
                    Ok(n) => {
                        c.out.drain(..n);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        broken.push(*h);
                        break;
                    }
                }
            }
        }
        for h in broken {
            self.conns.remove(&h);
            node.tcp_closed(h, Instant::now())?;
        }
        if node.has_tcp_output() {
            // Closing a broken connection may have asked for more.
            return self.flush(node);
        }
        Ok(())
    }
}

/// The TCP server a loop runs with: `given` when there is one; else, for
/// a node configured as a TCP Server, a listener on the port of its UDP
/// socket with no settings of its own, so that a node that says it is a
/// TCP Server always listens (Table 7 of 4.3.4); else none.
pub fn tcp_listener_for<St: Store>(
    node: &Node<St>,
    matter: &UdpSocket,
    given: Option<TcpServer>,
) -> io::Result<Option<TcpServer>> {
    if given.is_some() || !node.tcp_server() {
        return Ok(given);
    }
    let port = matter.local_addr()?.port();
    Ok(Some(TcpServer::new(
        bind_tcp(port)?,
        TcpSettings::default(),
    )))
}

/// Binds the Multicast DNS socket of interface `index`.
pub fn bind_mdns(index: u32) -> io::Result<UdpSocket> {
    let s = weft_dnssd::socket::bind(index)?;
    s.set_nonblocking(true)?;
    Ok(s)
}

struct SignalPipe {
    read: UnixStream,
}

impl SignalPipe {
    fn new(signal: i32) -> io::Result<Self> {
        let (read, write) = UnixStream::pair()?;
        read.set_nonblocking(true)?;
        signal_hook::low_level::pipe::register(signal, write)?;
        Ok(Self { read })
    }

    /// Whether the signal arrived since the last look.
    fn take(&mut self) -> bool {
        let mut buf = [0u8; 16];
        let mut got = false;
        while let Ok(n) = self.read.read(&mut buf) {
            if n == 0 {
                break;
            }
            got = true;
        }
        got
    }
}

/// What ended a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// SIGTERM or SIGINT: the node shut down in order.
    Shutdown,
}

/// Sends everything the node has to send: Matter datagrams on `matter`,
/// Multicast DNS messages on `mdns` and its interface index. For a loop
/// of the application's own: call it after anything is given to the node.
pub fn send_all<St: Store>(
    node: &mut Node<St>,
    matter: &UdpSocket,
    mdns: Option<(&UdpSocket, u32)>,
) {
    // A datagram the network refuses is lost as it would be on the wire;
    // MRP retransmits what needs it.
    while let Some(t) = node.poll_transmit() {
        let r = matter.send_to(&t.data, t.to);
        // Groupcast messages the node sent are reported to it, for sender
        // testing; the socket is unbound, so the source is not known.
        if t.to.ip().is_multicast() {
            node.group_transmit_done(&t, None, r.is_ok(), Instant::now());
        }
    }
    while let Some(t) = node.poll_mdns_transmit() {
        if let Some((s, index)) = mdns {
            let to = match t.to {
                Destination::Multicast => {
                    SocketAddr::V6(SocketAddrV6::new(MDNS_GROUP_V6, MDNS_PORT, 0, index))
                }
                Destination::Unicast(a) => a,
            };
            let _ = s.send_to(&t.data, to);
        }
    }
}

/// What runs beside the node in the same loop: the device's own
/// functionality.
pub trait Application<St: Store> {
    /// SIGUSR2 arrived: a change the application makes on request.
    fn signal(&mut self, _node: &mut Node<St>, _now: Instant) -> io::Result<()> {
        Ok(())
    }

    /// After each round of input and timers: the application takes what
    /// the node has for it.
    fn poll(&mut self, _node: &mut Node<St>, _now: Instant) -> io::Result<()> {
        Ok(())
    }

    /// A line arrived on the control pipe: a command for the application.
    fn command(&mut self, _node: &mut Node<St>, _line: &str, _now: Instant) -> io::Result<()> {
        Ok(())
    }

    /// A [`Waker`] was woken since the last round: another thread or task
    /// has something for the node, such as a device's answer to a
    /// deferred command.
    fn woken(&mut self, _node: &mut Node<St>, _now: Instant) -> io::Result<()> {
        Ok(())
    }
}

/// Wakes a running [`run_with`] loop from another thread or task, which
/// then calls [`Application::woken`]. Wakes that come before the loop
/// looks are one wake.
#[derive(Clone)]
pub struct Waker {
    write: std::sync::Arc<UnixStream>,
}

impl Waker {
    /// Wakes the loop. Never blocks: when a wake is already waiting, this
    /// one joins it.
    pub fn wake(&self) {
        // WouldBlock: the socket is full of wakes not yet taken, and one
        // is enough.
        let _ = (&*self.write).write(&[1]);
    }
}

/// The loop's end of a [`Waker`]: give it to [`run_with`] in [`Inputs`].
/// It is a file descriptor, so a loop of the application's own can poll
/// it too, through [`AsFd`](std::os::fd::AsFd), and empty it with
/// [`WakeReceiver::take`].
pub struct WakeReceiver {
    read: UnixStream,
}

impl WakeReceiver {
    /// Whether a wake came since the last look; empties the receiver.
    pub fn take(&mut self) -> bool {
        let mut buf = [0u8; 64];
        let mut got = false;
        loop {
            match self.read.read(&mut buf) {
                Ok(0) => return got,
                Ok(_) => got = true,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return got,
            }
        }
    }
}

impl std::os::fd::AsFd for WakeReceiver {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.read.as_fd()
    }
}

/// A [`Waker`] and the receiver it wakes.
pub fn wake_pair() -> io::Result<(Waker, WakeReceiver)> {
    let (read, write) = UnixStream::pair()?;
    read.set_nonblocking(true)?;
    write.set_nonblocking(true)?;
    Ok((
        Waker {
            write: std::sync::Arc::new(write),
        },
        WakeReceiver { read },
    ))
}

/// What [`run_with`] reads besides the node's sockets and signals.
#[derive(Default)]
pub struct Inputs {
    /// Lines on this pipe go to [`Application::command`].
    pub control: Option<ControlPipe>,
    /// Wakes on this go to [`Application::woken`].
    pub wake: Option<WakeReceiver>,
    /// Matter over TCP, for a node configured with [`crate::runtime::Config::tcp`].
    pub tcp: Option<TcpServer>,
}

/// A named pipe an application reads commands from, a line each: made if
/// missing, and held open for writing as well so that a writer closing
/// it never ends it.
pub struct ControlPipe {
    file: std::fs::File,
    partial: Vec<u8>,
}

impl ControlPipe {
    /// Opens the pipe at `path`, making it first if there is none.
    pub fn open(path: &std::path::Path) -> io::Result<Self> {
        use rustix::fs::{CWD, FileType, Mode, OFlags};
        match rustix::fs::mknodat(CWD, path, FileType::Fifo, Mode::from_raw_mode(0o622), 0) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
        if !std::os::unix::fs::FileTypeExt::is_fifo(&std::fs::metadata(path)?.file_type()) {
            return Err(io::Error::other(format!(
                "{}: not a named pipe",
                path.display()
            )));
        }
        let fd = rustix::fs::open(
            path,
            OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            file: fd.into(),
            partial: Vec::new(),
        })
    }

    /// The whole lines that have arrived.
    fn lines(&mut self) -> io::Result<Vec<String>> {
        let mut buf = [0u8; 1024];
        loop {
            match self.file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => self.partial.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let mut out = Vec::new();
        while let Some(i) = self.partial.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=i).collect();
            let line = String::from_utf8_lossy(&line[..i]).trim().to_string();
            if !line.is_empty() {
                out.push(line);
            }
        }
        Ok(out)
    }
}

/// No application: the root node alone.
pub struct NoApplication;

impl<St: Store> Application<St> for NoApplication {}

/// Runs `node` until a signal stops it. `mdns` is the Multicast DNS
/// socket and its interface index.
pub fn run<St: Store>(
    node: &mut Node<St>,
    matter: &UdpSocket,
    mdns: Option<(&UdpSocket, u32)>,
) -> io::Result<Exit> {
    run_with(node, matter, mdns, &mut NoApplication, Inputs::default())
}

/// Runs `node` and `app` until a signal stops them, with what arrives on
/// `inputs` going to the application.
///
/// An application with a loop of its own (an async runtime, say) can
/// instead drive the node itself with [`bind_matter`], [`bind_mdns`],
/// [`recv_matter`], [`send_all`], [`sync_multicast`],
/// [`watch_interfaces`] and [`interfaces_changed`], as this function
/// does.
pub fn run_with<St: Store>(
    node: &mut Node<St>,
    matter: &UdpSocket,
    mdns: Option<(&UdpSocket, u32)>,
    app: &mut dyn Application<St>,
    inputs: Inputs,
) -> io::Result<Exit> {
    let Inputs {
        mut control,
        mut wake,
        tcp,
    } = inputs;
    let mut tcp = tcp_listener_for(node, matter, tcp)?;
    let mut term = SignalPipe::new(SIGTERM)?;
    let mut int = SignalPipe::new(SIGINT)?;
    let mut usr1 = SignalPipe::new(SIGUSR1)?;
    let mut usr2 = SignalPipe::new(SIGUSR2)?;
    // Larger than any acceptable datagram, so an oversized one is seen as
    // oversized rather than cut to fit.
    let mut buf = vec![0u8; 9000];
    let mut joined = BTreeSet::new();
    let index = mdns.map_or(0, |(_, i)| i);
    // Interface changes wake the loop; without the socket the interfaces
    // are read at start only.
    let links = watch_interfaces().ok();
    loop {
        send_all(node, matter, mdns);
        if let Some(t) = &mut tcp {
            t.flush(node)?;
        }
        let want: BTreeSet<Ipv6Addr> = node.multicast_addresses().into_iter().collect();
        if want != joined {
            sync_multicast(matter, index, &mut joined, &want);
        }
        let timeout = node
            .poll_timeout()
            .map(|t| t.saturating_duration_since(Instant::now()))
            .map(|d| {
                Timespec::try_from(d).unwrap_or(Timespec {
                    tv_sec: i64::MAX,
                    tv_nsec: 0,
                })
            });
        {
            let mut fds = vec![
                PollFd::new(matter, PollFlags::IN),
                PollFd::new(&term.read, PollFlags::IN),
                PollFd::new(&int.read, PollFlags::IN),
                PollFd::new(&usr1.read, PollFlags::IN),
                PollFd::new(&usr2.read, PollFlags::IN),
            ];
            if let Some((s, _)) = mdns {
                fds.push(PollFd::new(s, PollFlags::IN));
            }
            if let Some(l) = &links {
                fds.push(PollFd::new(l, PollFlags::IN));
            }
            if let Some(c) = &control {
                fds.push(PollFd::new(&c.file, PollFlags::IN));
            }
            if let Some(w) = &wake {
                fds.push(PollFd::new(&w.read, PollFlags::IN));
            }
            if let Some(t) = &tcp {
                fds.push(PollFd::new(t.listener(), PollFlags::IN));
                for (s, pending) in t.streams() {
                    let flags = if pending {
                        PollFlags::IN | PollFlags::OUT
                    } else {
                        PollFlags::IN
                    };
                    fds.push(PollFd::new(s, flags));
                }
            }
            match poll(&mut fds, timeout.as_ref()) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let now = Instant::now();
        if term.take() | int.take() {
            node.shut_down(now)?;
            send_all(node, matter, mdns);
            if let Some(t) = &mut tcp {
                t.flush(node)?;
            }
            return Ok(Exit::Shutdown);
        }
        if usr1.take() {
            node.open_window_by_user(now)?;
        }
        if usr2.take() {
            app.signal(node, now)?;
        }
        if let Some(c) = &mut control {
            for line in c.lines()? {
                app.command(node, &line, now)?;
            }
        }
        if wake.as_mut().is_some_and(WakeReceiver::take) {
            app.woken(node, now)?;
        }
        loop {
            match recv_matter(matter, &mut buf) {
                Ok((n, from, to)) => node.receive_at(&buf[..n], from, to, Instant::now())?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // ICMP errors of earlier sends surface here on Linux.
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                Err(e) => return Err(e),
            }
        }
        if let Some(t) = &mut tcp {
            t.accept(node)?;
            t.read(node, &mut buf)?;
        }
        if let Some((s, _)) = mdns {
            loop {
                match s.recv_from(&mut buf) {
                    Ok((n, from)) => node.receive_mdns(&buf[..n], from, Instant::now())?,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
        }
        if links.as_ref().is_some_and(interfaces_changed) {
            node.network_interfaces_changed(Instant::now())?;
        }
        node.handle_timeout(Instant::now())?;
        app.poll(node, Instant::now())?;
    }
}

// ----- the platform the diagnostics clusters read (11.12, 11.13, 11.16) -----

/// The diagnostics a Linux host gives: its network interfaces, the
/// Ethernet interface's state and counters from sysfs, and the process's
/// threads. Heap and stack figures are not reported: Linux does not give
/// them for a process without help from its allocator.
pub struct LinuxPlatform {
    ethernet: String,
}

impl LinuxPlatform {
    /// The platform, with `ethernet` the interface Matter runs on.
    pub fn new(ethernet: &str) -> Self {
        Self {
            ethernet: ethernet.into(),
        }
    }

    fn sys(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(format!("/sys/class/net/{}/{name}", self.ethernet))
            .ok()
            .map(|s| s.trim().to_string())
    }

    fn counter(&self, name: &str) -> u64 {
        self.sys(&format!("statistics/{name}"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }
}

fn interface_kind(name: &str) -> crate::diagnostics::InterfaceType {
    use crate::diagnostics::InterfaceType as T;
    let base = format!("/sys/class/net/{name}");
    if std::path::Path::new(&format!("{base}/wireless")).exists() {
        return T::WiFi;
    }
    match std::fs::read_to_string(format!("{base}/type")).map(|s| s.trim().to_string()) {
        // ARPHRD_ETHER.
        Ok(t) if t == "1" => T::Ethernet,
        _ => T::Unspecified,
    }
}

impl crate::diagnostics::Platform for LinuxPlatform {
    fn network_interfaces(&mut self) -> Vec<crate::diagnostics::NetworkInterface> {
        let Ok(list) = weft_dnssd::linux::interfaces() else {
            return Vec::new();
        };
        let mut v4: std::collections::BTreeMap<String, Vec<[u8; 4]>> = Default::default();
        if let Ok(addrs) = nix::ifaddrs::getifaddrs() {
            for a in addrs {
                if let Some(sin) = a.address.as_ref().and_then(|s| s.as_sockaddr_in()) {
                    v4.entry(a.interface_name.clone())
                        .or_default()
                        .push(sin.ip().octets());
                }
            }
        }
        list.into_iter()
            .filter(|i| !i.loopback)
            .map(|i| crate::diagnostics::NetworkInterface {
                kind: interface_kind(&i.name),
                up: i.up && i.addresses.iter().any(|a| a.usable()),
                off_premise_ipv4: None,
                off_premise_ipv6: None,
                hardware_address: i.mac.clone().unwrap_or_default(),
                ipv4: v4.remove(&i.name).unwrap_or_default(),
                ipv6: i
                    .addresses
                    .iter()
                    .filter(|a| !a.addr.is_multicast())
                    .map(|a| a.addr.octets())
                    .collect(),
                name: i.name,
            })
            .collect()
    }

    fn ethernet(&mut self) -> crate::diagnostics::EthernetStats {
        let carrier = self.sys("carrier").map(|c| c == "1");
        let up = carrier == Some(true);
        crate::diagnostics::EthernetStats {
            phy_rate: up
                .then(|| self.sys("speed").and_then(|s| s.parse::<u64>().ok()))
                .flatten()
                .and_then(crate::diagnostics::phy_rate),
            full_duplex: up
                .then(|| self.sys("duplex").map(|d| d == "full"))
                .flatten(),
            carrier,
            rx: self.counter("rx_packets"),
            tx: self.counter("tx_packets"),
            tx_errors: self.counter("tx_errors"),
            collisions: self.counter("collisions"),
            // Packets dropped for want of buffer memory: ring and FIFO
            // overflows in, FIFO underruns out.
            overruns: self.counter("rx_over_errors")
                + self.counter("rx_missed_errors")
                + self.counter("tx_fifo_errors"),
            carrier_changes: self
                .sys("carrier_changes")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
        }
    }

    fn software(&mut self) -> crate::diagnostics::SoftwareMetrics {
        let mut threads = Vec::new();
        if let Ok(dir) = std::fs::read_dir("/proc/self/task") {
            for e in dir.flatten() {
                let Some(id) = e.file_name().to_str().and_then(|s| s.parse::<u64>().ok()) else {
                    continue;
                };
                let name = std::fs::read_to_string(e.path().join("comm"))
                    .ok()
                    .map(|s| s.trim().to_string());
                threads.push(crate::diagnostics::ThreadMetrics {
                    id,
                    name,
                    ..Default::default()
                });
            }
        }
        threads.sort_by_key(|t| t.id);
        crate::diagnostics::SoftwareMetrics {
            threads,
            ..Default::default()
        }
    }
}

/// A route netlink socket that becomes readable when a link or an
/// address changes, so the node reads its interfaces again then and only
/// then.
pub fn watch_interfaces() -> io::Result<std::os::fd::OwnedFd> {
    use nix::sys::socket::{
        AddressFamily, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, socket,
    };
    // RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR.
    const GROUPS: u32 = 0x1 | 0x10 | 0x100;
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )
    .map_err(io::Error::from)?;
    bind(fd.as_raw_fd(), &NetlinkAddr::new(0, GROUPS)).map_err(io::Error::from)?;
    Ok(fd)
}

/// Empties the socket from [`watch_interfaces`]; whether anything was
/// there, in which case the application calls
/// [`Node::network_interfaces_changed`].
pub fn interfaces_changed(fd: &std::os::fd::OwnedFd) -> bool {
    let mut buf = [0u8; 8192];
    let mut any = false;
    loop {
        match rustix::io::read(fd, &mut buf) {
            Ok(0) => return any,
            Ok(_) => any = true,
            Err(rustix::io::Errno::INTR) => {}
            // ENOBUFS: messages were lost; the interfaces are read anyway.
            Err(rustix::io::Errno::NOBUFS) => any = true,
            Err(_) => return any,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The pipe is made, lines come whole, and a writer closing it does
    // not end it.
    #[test]
    fn control_pipe_lines() {
        let dir = std::env::temp_dir().join(format!("weft-pipe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ctl");
        let mut p = ControlPipe::open(&path).unwrap();
        assert!(p.lines().unwrap().is_empty());
        {
            let mut w = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            w.write_all(b"one\ntw").unwrap();
        }
        assert_eq!(p.lines().unwrap(), ["one"]);
        {
            let mut w = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            w.write_all(b"o\n\nthree\n").unwrap();
        }
        assert_eq!(p.lines().unwrap(), ["two", "three"]);
        // Opening again finds the pipe already there.
        drop(p);
        assert!(ControlPipe::open(&path).is_ok());
        // A file that is not a pipe is refused.
        let f = dir.join("plain");
        std::fs::write(&f, b"x").unwrap();
        assert!(ControlPipe::open(&f).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Wakes from other threads reach the receiver, many before a look are
    // one, and the receiver is empty after a look; the receiver can be
    // polled as a file descriptor.
    #[test]
    fn waker_wakes_and_coalesces() {
        let (w, mut r) = wake_pair().unwrap();
        assert!(!r.take());
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let w = w.clone();
                std::thread::spawn(move || {
                    for _ in 0..10_000 {
                        w.wake();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let mut fds = [PollFd::new(&r, PollFlags::IN)];
        assert_eq!(poll(&mut fds, None).unwrap(), 1);
        assert!(r.take());
        assert!(!r.take());
        w.wake();
        assert!(r.take());
    }
}
