//! Platform `getifaddrs` discovery and UDP socket buffer tuning helpers for
//! [`super::usb_forwarder`].

use std::net::{Ipv4Addr, Ipv6Addr};

use tokio::net::UdpSocket;

use super::usb_forwarder_net::{
    DiscoveredInterfaces, InterfaceMedia, LocalV4Interface, LocalV6Interface,
};

/// Media (`vi`) UDP buffer target ladder: 4 MiB down to 512 KiB.
#[cfg(unix)]
const MEDIA_BUF_LADDER: [usize; 4] = [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024];
/// Control (`vo`) UDP receive buffer target ladder: 512 KiB down to 256 KiB.
#[cfg(unix)]
const CTRL_RCVBUF_LADDER: [usize; 2] = [512 * 1024, 256 * 1024];
/// Control (`vo`) UDP send buffer target ladder: 256 KiB down to 128 KiB.
#[cfg(unix)]
const CTRL_SNDBUF_LADDER: [usize; 2] = [256 * 1024, 128 * 1024];

/// Effective kernel socket buffer readback recorded after `setsockopt` tuning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct SocketBufferReadback {
    pub(super) rcvbuf_requested: usize,
    pub(super) rcvbuf_actual: usize,
    pub(super) sndbuf_requested: usize,
    pub(super) sndbuf_actual: usize,
}

/// Buffer tuning readbacks across all four UDP sockets of a bridge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct BridgeBufferStats {
    pub(super) down_ctrl: SocketBufferReadback,
    pub(super) up_ctrl: SocketBufferReadback,
    pub(super) down_media: SocketBufferReadback,
    pub(super) up_media: SocketBufferReadback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LegRole {
    Control,
    Media,
}

/// Darwin `<net/if_media.h>`: network media type mask (`IFM_TYPE(x) = x & IFM_NMASK`).
#[cfg(any(target_os = "macos", test))]
pub(super) const DARWIN_IFM_NMASK: i32 = 0x0000_00e0;
/// Darwin `<net/if_media.h>`: Ethernet / USB-C NCM media type.
#[cfg(any(target_os = "macos", test))]
pub(super) const DARWIN_IFM_ETHER: i32 = 0x0000_0020;
/// Darwin `<net/if_media.h>`: IEEE 802.11 wireless LAN media type.
#[cfg(any(target_os = "macos", test))]
pub(super) const DARWIN_IFM_IEEE80211: i32 = 0x0000_0080;

/// Classifies Darwin `SIOCGIFMEDIA` words into [`InterfaceMedia`], failing closed to
/// [`InterfaceMedia::Unknown`] on ioctl error or unrecognized media type and prioritizing
/// [`InterfaceMedia::Wifi`] if either `ifm_current` or `ifm_active` reports `IFM_IEEE80211`.
#[cfg(any(target_os = "macos", test))]
pub(super) fn classify_darwin_media(
    ioctl_ok: bool,
    ifm_current: i32,
    ifm_active: i32,
) -> InterfaceMedia {
    if !ioctl_ok {
        return InterfaceMedia::Unknown;
    }
    let current_ty = ifm_current & DARWIN_IFM_NMASK;
    let active_ty = ifm_active & DARWIN_IFM_NMASK;
    if current_ty == DARWIN_IFM_IEEE80211 || active_ty == DARWIN_IFM_IEEE80211 {
        InterfaceMedia::Wifi
    } else if current_ty == DARWIN_IFM_ETHER || active_ty == DARWIN_IFM_ETHER {
        InterfaceMedia::WiredEthernet
    } else {
        InterfaceMedia::Unknown
    }
}

#[cfg(target_os = "macos")]
mod macos_media {
    use super::{InterfaceMedia, classify_darwin_media};

    /// Darwin `<sys/sockio.h>`: `_IOWR('i', 56, struct ifmediareq)`.
    const SIOCGIFMEDIA: libc::c_ulong = 0xc02c_6938;

    /// Exact Darwin `<net/if.h>` `#pragma pack(4)` layout of `struct ifmediareq` (44 bytes).
    #[repr(C, packed(4))]
    struct IfMediaReq {
        ifm_name: [libc::c_char; libc::IFNAMSIZ],
        ifm_current: libc::c_int,
        ifm_mask: libc::c_int,
        ifm_status: libc::c_int,
        ifm_active: libc::c_int,
        ifm_count: libc::c_int,
        ifm_ulist: *mut libc::c_int,
    }

    const _: () = assert!(std::mem::size_of::<IfMediaReq>() == 44);

    /// RAII wrapper around a single `AF_INET` `SOCK_DGRAM` descriptor used for `SIOCGIFMEDIA`.
    pub(in crate::serve::devices_screen) struct MediaProbeSocket(libc::c_int);

    impl MediaProbeSocket {
        #[expect(
            unsafe_code,
            reason = "opens a local AF_INET datagram socket solely for SIOCGIFMEDIA ioctl media queries"
        )]
        pub(super) fn open() -> Option<Self> {
            // SAFETY: `socket` with standard `AF_INET`/`SOCK_DGRAM`/0 arguments has no pointer preconditions.
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
            (fd >= 0).then_some(Self(fd))
        }

        #[expect(
            unsafe_code,
            reason = "SIOCGIFMEDIA queries kernel interface media type (IFM_IEEE80211 vs IFM_ETHER) without spawning subprocesses"
        )]
        pub(super) fn probe_media(&self, name: &str) -> InterfaceMedia {
            let bytes = name.as_bytes();
            if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
                return InterfaceMedia::Unknown;
            }
            let mut req = IfMediaReq {
                ifm_name: [0; libc::IFNAMSIZ],
                ifm_current: 0,
                ifm_mask: 0,
                ifm_status: 0,
                ifm_active: 0,
                ifm_count: 0,
                ifm_ulist: std::ptr::null_mut(),
            };
            for (dst, &src) in req.ifm_name.iter_mut().zip(bytes.iter()) {
                // Convert each ASCII interface-name byte cleanly without sign ambiguity.
                *dst = libc::c_char::from_ne_bytes([src]);
            }
            // SAFETY: `self.0` is an open `AF_INET` datagram socket and `req` matches Darwin's
            // 44-byte `#pragma pack(4)` `struct ifmediareq` with `ifm_count == 0` and null `ifm_ulist`.
            let rc = unsafe { libc::ioctl(self.0, SIOCGIFMEDIA, &raw mut req) };
            let current = req.ifm_current;
            let active = req.ifm_active;
            classify_darwin_media(rc == 0, current, active)
        }
    }

    impl Drop for MediaProbeSocket {
        #[expect(
            unsafe_code,
            reason = "closes the SIOCGIFMEDIA probe socket fd exactly once on drop"
        )]
        fn drop(&mut self) {
            // SAFETY: `self.0` was returned by `libc::socket` and is closed exclusively here.
            let _ = unsafe { libc::close(self.0) };
        }
    }
}

#[cfg(target_os = "linux")]
fn classify_linux_interface_media(name: &str) -> InterfaceMedia {
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return InterfaceMedia::Unknown;
    }
    let sys_dir = std::path::Path::new("/sys/class/net").join(name);
    if sys_dir.join("wireless").exists() {
        return InterfaceMedia::Wifi;
    }
    // Linux `ARPHRD_ETHER` (`1`) covers physical Ethernet and USB-C NCM/RNDIS links.
    match std::fs::read_to_string(sys_dir.join("type")) {
        Ok(raw) if raw.trim() == "1" => InterfaceMedia::WiredEthernet,
        _ => InterfaceMedia::Unknown,
    }
}

/// Probes a single interface name using Darwin `SIOCGIFMEDIA` (used by discovery and macOS tests).
#[cfg(target_os = "macos")]
pub(super) fn probe_darwin_interface_media(
    probe: Option<&macos_media::MediaProbeSocket>,
    name: &str,
) -> InterfaceMedia {
    probe.map_or(InterfaceMedia::Unknown, |sock| sock.probe_media(name))
}

#[cfg(target_os = "macos")]
pub(super) fn open_darwin_media_probe() -> Option<macos_media::MediaProbeSocket> {
    macos_media::MediaProbeSocket::open()
}

/// Discovers non-loopback local IPv4/IPv6 addresses and active, running IPv4/IPv6 interfaces
/// with their names and netmasks via `getifaddrs` without spawning subprocesses.
#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "getifaddrs enumerates active IPv4/IPv6 interfaces, names, and netmasks without spawning subprocesses"
)]
pub(super) fn discover_local_interfaces() -> DiscoveredInterfaces {
    struct IfAddrs(*mut libc::ifaddrs);

    impl Drop for IfAddrs {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` came from a successful `libc::getifaddrs` call and is
                // freed exactly once here when `IfAddrs` drops.
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }

    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid aligned out-pointer initialized to null; `getifaddrs`
    // populates it only when returning 0.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 || head.is_null() {
        return DiscoveredInterfaces::default();
    }
    let _guard = IfAddrs(head);

    let mut out = DiscoveredInterfaces::default();
    #[cfg(target_os = "macos")]
    let media_probe = open_darwin_media_probe();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: `cursor` points to an initialized node inside the list returned by
        // `getifaddrs`, which remains valid until `_guard` drops.
        let ifa = unsafe { &*cursor };
        let flags = i64::from(ifa.ifa_flags);
        let up = (flags & i64::from(libc::IFF_UP)) != 0;
        let running = (flags & i64::from(libc::IFF_RUNNING)) != 0;
        let loopback = (flags & i64::from(libc::IFF_LOOPBACK)) != 0;
        let point_to_point = (flags & i64::from(libc::IFF_POINTOPOINT)) != 0;
        if !loopback && !ifa.ifa_addr.is_null() {
            // SAFETY: `ifa.ifa_addr` is non-null and points to a valid `sockaddr` header.
            let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            let read_name = || {
                if ifa.ifa_name.is_null() {
                    String::new()
                } else {
                    // SAFETY: `ifa.ifa_name` is a non-null NUL-terminated C string valid until `_guard` drops.
                    unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                        .to_string_lossy()
                        .into_owned()
                }
            };
            match family {
                libc::AF_INET => {
                    // SAFETY: `sa_family == AF_INET` guarantees `ifa.ifa_addr` points to a `sockaddr_in`.
                    let sin = unsafe {
                        std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>())
                    };
                    let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                    if !out.all_local_v4.contains(&ip) {
                        out.all_local_v4.push(ip);
                    }
                    if up && running {
                        let netmask = if !ifa.ifa_netmask.is_null()
                            // SAFETY: `ifa.ifa_netmask` is non-null and owned by `getifaddrs`.
                            && i32::from(unsafe { (*ifa.ifa_netmask).sa_family }) == libc::AF_INET
                        {
                            // SAFETY: `sa_family == AF_INET` guarantees `sockaddr_in`.
                            let mask_sin = unsafe {
                                std::ptr::read_unaligned(
                                    ifa.ifa_netmask.cast::<libc::sockaddr_in>(),
                                )
                            };
                            Ipv4Addr::from(mask_sin.sin_addr.s_addr.to_ne_bytes())
                        } else {
                            Ipv4Addr::UNSPECIFIED
                        };
                        let name = read_name();
                        #[cfg(target_os = "macos")]
                        let media = probe_darwin_interface_media(media_probe.as_ref(), &name);
                        #[cfg(target_os = "linux")]
                        let media = classify_linux_interface_media(&name);
                        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
                        let media = InterfaceMedia::Unknown;
                        out.v4_ifaces.push(LocalV4Interface {
                            name,
                            ip,
                            netmask,
                            point_to_point,
                            media,
                        });
                    }
                }
                libc::AF_INET6 => {
                    // SAFETY: `sa_family == AF_INET6` guarantees `ifa.ifa_addr` points to a `sockaddr_in6`.
                    let sin6 = unsafe {
                        std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in6>())
                    };
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if !out.all_local_v6.contains(&ip) {
                        out.all_local_v6.push(ip);
                    }
                    if up && running {
                        let netmask = if !ifa.ifa_netmask.is_null()
                            // SAFETY: `ifa.ifa_netmask` is non-null and owned by `getifaddrs`.
                            && i32::from(unsafe { (*ifa.ifa_netmask).sa_family }) == libc::AF_INET6
                        {
                            // SAFETY: `sa_family == AF_INET6` guarantees `sockaddr_in6`.
                            let mask_sin6 = unsafe {
                                std::ptr::read_unaligned(
                                    ifa.ifa_netmask.cast::<libc::sockaddr_in6>(),
                                )
                            };
                            Ipv6Addr::from(mask_sin6.sin6_addr.s6_addr)
                        } else {
                            Ipv6Addr::UNSPECIFIED
                        };
                        out.v6_ifaces.push(LocalV6Interface {
                            name: read_name(),
                            ip,
                            netmask,
                            point_to_point,
                        });
                    }
                }
                _ => {}
            }
        }
        cursor = ifa.ifa_next;
    }
    out
}

#[cfg(not(unix))]
pub(super) fn discover_local_interfaces() -> DiscoveredInterfaces {
    DiscoveredInterfaces::default()
}

#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "setsockopt/getsockopt tune SOL_SOCKET UDP receive and send buffer sizes with readback"
)]
fn set_sockbuf_ladder(sock: &UdpSocket, opt: libc::c_int, ladder: &[usize]) -> (usize, usize) {
    use std::os::unix::io::AsRawFd as _;
    let fd = sock.as_raw_fd();
    let mut requested = 0usize;
    for &size in ladder {
        let Ok(val) = libc::c_int::try_from(size) else {
            continue;
        };
        let len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4);
        // SAFETY: `fd` is a valid open UDP socket owned by `sock`, and `val` is a valid
        // initialized `c_int` buffer whose exact byte length is passed as `len`.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&raw const val).cast::<libc::c_void>(),
                len,
            )
        };
        if rc == 0 {
            requested = size;
            break;
        }
    }
    let mut actual: libc::c_int = 0;
    let mut actual_len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4);
    // SAFETY: `fd` is a valid open UDP socket owned by `sock`, and `actual`/`actual_len`
    // are valid aligned out-pointers initialized to `size_of::<c_int>()`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            (&raw mut actual).cast::<libc::c_void>(),
            &raw mut actual_len,
        )
    };
    let readback = if rc == 0 {
        usize::try_from(actual).unwrap_or(0)
    } else {
        0
    };
    (requested, readback)
}

#[cfg(unix)]
pub(super) fn tune_udp_socket(sock: &UdpSocket, role: LegRole) -> SocketBufferReadback {
    let (rcv_ladder, snd_ladder): (&[usize], &[usize]) = match role {
        LegRole::Media => (&MEDIA_BUF_LADDER, &MEDIA_BUF_LADDER),
        LegRole::Control => (&CTRL_RCVBUF_LADDER, &CTRL_SNDBUF_LADDER),
    };
    let (rcvbuf_requested, rcvbuf_actual) = set_sockbuf_ladder(sock, libc::SO_RCVBUF, rcv_ladder);
    let (sndbuf_requested, sndbuf_actual) = set_sockbuf_ladder(sock, libc::SO_SNDBUF, snd_ladder);
    tracing::debug!(
        ?role,
        rcvbuf_requested,
        rcvbuf_actual,
        sndbuf_requested,
        sndbuf_actual,
        "usb_forwarder: tuned UDP socket buffers"
    );
    SocketBufferReadback {
        rcvbuf_requested,
        rcvbuf_actual,
        sndbuf_requested,
        sndbuf_actual,
    }
}

#[cfg(not(unix))]
pub(super) fn tune_udp_socket(_sock: &UdpSocket, _role: LegRole) -> SocketBufferReadback {
    SocketBufferReadback::default()
}
