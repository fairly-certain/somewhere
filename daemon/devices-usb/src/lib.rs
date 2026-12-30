//! Private OS socket/interface FFI seam isolating `unsafe` `getifaddrs`, `setsockopt`,
//! `getsockopt`, and Darwin `SIOCGIFMEDIA` ioctls for USB link-local UDP forwarding.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::net::{Ipv4Addr, Ipv6Addr};

mod sys;

#[cfg(target_os = "macos")]
pub use sys::{MediaProbeSocket, open_darwin_media_probe, probe_darwin_interface_media};
pub use sys::{discover_local_interfaces, tune_udp_socket};

/// OS-verified link media classification for an active IPv4 interface.
///
/// Off-link USB bridge selection requires positive [`InterfaceMedia::WiredEthernet`]
/// verification so Wi-Fi (`en0` on macOS) and failed/unverified probes fail closed.
/// Upstream LAN subnet extraction remains media-agnostic so Wi-Fi LAN routes still work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceMedia {
    /// Positively verified wired or USB Ethernet (`IFM_ETHER` on macOS, `ARPHRD_ETHER` non-wireless on Linux).
    WiredEthernet,
    /// IEEE 802.11 / wireless LAN (`IFM_IEEE80211` on macOS, `/sys/class/net/<if>/wireless` on Linux).
    Wifi,
    /// Media type could not be positively verified (socket/ioctl failure or unsupported media word).
    Unknown,
}

/// Active, running, non-loopback IPv4 interface entry captured from `getifaddrs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalV4Interface {
    pub name: String,
    pub ip: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub point_to_point: bool,
    pub media: InterfaceMedia,
}

impl LocalV4Interface {
    /// Returns `true` when `peer` shares this interface's non-zero IPv4 subnet.
    pub fn same_subnet(&self, peer: Ipv4Addr) -> bool {
        let mask = u32::from(self.netmask);
        if mask == 0 {
            return false;
        }
        (u32::from(self.ip) & mask) == (u32::from(peer) & mask)
    }
}

/// Active, running, non-loopback IPv6 interface entry captured from `getifaddrs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalV6Interface {
    pub name: String,
    pub ip: Ipv6Addr,
    pub netmask: Ipv6Addr,
    pub point_to_point: bool,
}

/// Snapshot of local interfaces and host addresses captured from `getifaddrs`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredInterfaces {
    pub v4_ifaces: Vec<LocalV4Interface>,
    pub v6_ifaces: Vec<LocalV6Interface>,
    pub all_local_v4: Vec<Ipv4Addr>,
    pub all_local_v6: Vec<Ipv6Addr>,
}

/// Effective kernel socket buffer readback recorded after `setsockopt` tuning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketBufferReadback {
    pub rcvbuf_requested: usize,
    pub rcvbuf_actual: usize,
    pub sndbuf_requested: usize,
    pub sndbuf_actual: usize,
}

/// Buffer tuning readbacks across all four UDP sockets of a bridge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BridgeBufferStats {
    pub down_ctrl: SocketBufferReadback,
    pub up_ctrl: SocketBufferReadback,
    pub down_media: SocketBufferReadback,
    pub up_media: SocketBufferReadback,
}

/// Role of a UDP socket leg for buffer ladder tuning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegRole {
    Control,
    Media,
}

/// Darwin `<net/if_media.h>`: network media type mask (`IFM_TYPE(x) = x & IFM_NMASK`).
pub const DARWIN_IFM_NMASK: i32 = 0x0000_00e0;
/// Darwin `<net/if_media.h>`: Ethernet / USB-C NCM media type.
pub const DARWIN_IFM_ETHER: i32 = 0x0000_0020;
/// Darwin `<net/if_media.h>`: IEEE 802.11 wireless LAN media type.
pub const DARWIN_IFM_IEEE80211: i32 = 0x0000_0080;

/// Classifies Darwin `SIOCGIFMEDIA` words into [`InterfaceMedia`], failing closed to
/// [`InterfaceMedia::Unknown`] on ioctl error or unrecognized media type and prioritizing
/// [`InterfaceMedia::Wifi`] if either `ifm_current` or `ifm_active` reports `IFM_IEEE80211`.
pub fn classify_darwin_media(ioctl_ok: bool, ifm_current: i32, ifm_active: i32) -> InterfaceMedia {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_darwin_media_prefers_wifi_and_fails_closed() {
        assert_eq!(
            classify_darwin_media(false, DARWIN_IFM_ETHER, DARWIN_IFM_ETHER),
            InterfaceMedia::Unknown
        );
        assert_eq!(
            classify_darwin_media(true, DARWIN_IFM_ETHER, DARWIN_IFM_IEEE80211),
            InterfaceMedia::Wifi
        );
        assert_eq!(
            classify_darwin_media(true, DARWIN_IFM_ETHER, DARWIN_IFM_ETHER),
            InterfaceMedia::WiredEthernet
        );
        assert_eq!(classify_darwin_media(true, 0, 0), InterfaceMedia::Unknown);
    }
}
