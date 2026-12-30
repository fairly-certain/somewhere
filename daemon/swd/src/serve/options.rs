//! Plain configuration options for composing `swd` without boilerplate `Extras` trait impls.

use super::Extras;

/// Plain configuration options for composing `swd` without boilerplate `Extras` trait impls.
///
/// [`CompositionOptions::shipped`] matches the production daemon; [`CompositionOptions::offline`]
/// disables background account, AWS, VPN, mirror, web-proxy, and hostdir auto-enrolment loops for
/// local/test compositions.
#[derive(Debug, Clone, Copy)]
pub struct CompositionOptions {
    /// Command name reported by `--version`.
    pub command: &'static str,
    /// Observe configured accounts at startup and on schedule.
    pub observe_accounts_at_start: bool,
    /// Follow the recurring AWS session read.
    pub follow_aws_session: bool,
    /// Follow the recurring work VPN gateway read.
    pub follow_vpn: bool,
    /// Follow recurring Git mirror refreshes.
    pub follow_mirrors: bool,
    /// Serve the loopback machine web proxy.
    pub serve_web_proxy: bool,
    /// Compose the work VPN family.
    pub vpn_family: bool,
    /// Auto-configure the built-in `hostdir` instance when `config.yaml` omits one.
    pub auto_enroll_hostdir: bool,
}

impl CompositionOptions {
    /// Production defaults matching [`super::Shipped`].
    #[must_use]
    pub const fn shipped() -> Self {
        Self {
            command: "swd",
            observe_accounts_at_start: true,
            follow_aws_session: true,
            follow_vpn: true,
            follow_mirrors: true,
            serve_web_proxy: true,
            vpn_family: true,
            auto_enroll_hostdir: true,
        }
    }

    /// Offline composition defaults with background network/proxy loops disabled.
    #[must_use]
    pub const fn offline() -> Self {
        Self {
            command: "swd-offline",
            observe_accounts_at_start: false,
            follow_aws_session: false,
            follow_vpn: false,
            follow_mirrors: false,
            serve_web_proxy: false,
            vpn_family: false,
            auto_enroll_hostdir: false,
        }
    }
}

impl Default for CompositionOptions {
    fn default() -> Self {
        Self::shipped()
    }
}

impl Extras for CompositionOptions {
    fn command(&self) -> &'static str {
        self.command
    }

    fn observe_accounts_at_start(&self) -> bool {
        self.observe_accounts_at_start
    }

    fn follow_aws_session(&self, configured: bool) -> bool {
        let _ = configured;
        self.follow_aws_session
    }

    fn follow_vpn(&self, configured: bool) -> bool {
        let _ = configured;
        self.follow_vpn
    }

    fn follow_mirrors(&self) -> bool {
        self.follow_mirrors
    }

    fn serve_web_proxy(&self) -> bool {
        self.serve_web_proxy
    }

    fn vpn_family(&self) -> bool {
        self.vpn_family
    }

    fn auto_enroll_hostdir(&self) -> bool {
        self.auto_enroll_hostdir
    }
}

/// The shipped daemon.
#[derive(Debug, Clone, Copy, Default)]
pub struct Shipped;

impl Extras for Shipped {
    fn command(&self) -> &'static str {
        CompositionOptions::shipped().command()
    }

    fn observe_accounts_at_start(&self) -> bool {
        CompositionOptions::shipped().observe_accounts_at_start()
    }

    fn follow_aws_session(&self, configured: bool) -> bool {
        CompositionOptions::shipped().follow_aws_session(configured)
    }

    fn follow_vpn(&self, configured: bool) -> bool {
        CompositionOptions::shipped().follow_vpn(configured)
    }

    fn follow_mirrors(&self) -> bool {
        CompositionOptions::shipped().follow_mirrors()
    }

    fn serve_web_proxy(&self) -> bool {
        CompositionOptions::shipped().serve_web_proxy()
    }

    fn vpn_family(&self) -> bool {
        CompositionOptions::shipped().vpn_family()
    }

    fn auto_enroll_hostdir(&self) -> bool {
        CompositionOptions::shipped().auto_enroll_hostdir()
    }
}
