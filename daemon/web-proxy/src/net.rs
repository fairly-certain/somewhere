//! Loopback listener binding and guest-address checks for the local web proxy.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::{TcpListener, TcpSocket};

/// The only address the proxy binds.
pub(crate) const BIND: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// The IPv6 loopback address the proxy also binds where the host has it.
pub(crate) const BIND_V6: Ipv6Addr = Ipv6Addr::LOCALHOST;

/// Default conflict-free loopback mux port for `<service>--<machine>[.<realm>].sw.localhost`.
/// Kept distinct from `sw_federation::DEFAULT_PORT` (`7443`), `mirror::serve::PORT` (`9418`),
/// and `artifacts::PORT` (`9419`).
pub const DEFAULT_MUX_PORT: u16 = 7480;

/// Binds one loopback address and port. Only Linux sets `SO_REUSEADDR`: there it lets a port
/// bind again past `TIME_WAIT` and still refuses a port another socket listens on, while on
/// macOS it would let `forged` take 127.0.0.1:P beside another process's *:P. `IPV6_V6ONLY` is
/// not set: it matters only to a wildcard bind, and a socket bound to ::1 takes no IPv4
/// traffic.
fn bind_one(address: IpAddr, port: u16) -> std::io::Result<TcpListener> {
    let socket = match address {
        IpAddr::V4(_) => TcpSocket::new_v4()?,
        IpAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(cfg!(target_os = "linux"))?;
    socket.bind(SocketAddr::new(address, port))?;
    socket.listen(1024)
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const EAFNOSUPPORT: i32 = 47;
#[cfg(target_os = "linux")]
const EAFNOSUPPORT: i32 = 97;

/// Whether a bind failed because the host has no such address, as a host with IPv6 off has no
/// ::1, rather than because something holds the port.
fn absent(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
    ) || error.raw_os_error() == Some(EAFNOSUPPORT)
}

/// Binds one port on 127.0.0.1 and, where the host has it, on ::1, since a resolver may answer
/// `<machine>.sw.localhost` with ::1 first. A conflict on either address is the port's conflict,
/// and neither is kept; a host without ::1 is no conflict.
pub(crate) fn bind(port: u16) -> Result<Vec<TcpListener>, String> {
    let v4 = bind_one(IpAddr::V4(BIND), port).map_err(|e| format!("127.0.0.1:{port}: {e}"))?;
    match bind_one(IpAddr::V6(BIND_V6), port) {
        Ok(v6) => Ok(vec![v4, v6]),
        Err(e) if absent(&e) => Ok(vec![v4]),
        Err(e) => Err(format!("[::1]:{port}: {e}")),
    }
}

/// Whether `ip` can be a machine's own address: not loopback (unless a test's guests listen
/// there), unspecified, multicast, broadcast or link-local. A provider that reported such an
/// address would make the proxy forward to the host itself or off the machines' networks.
pub(crate) fn guest_address(ip: IpAddr, loopback: bool) -> bool {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if ip.is_loopback() {
        return loopback;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 != 0xfe80,
    }
}
