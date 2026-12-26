//! The flags, the Go daemon's surface because `sw daemon install` writes units with them,
//! parsed with `lexopt`. `--tailnet-hostname` is gone with the embedded node, and
//! `--print-registry` is new. The harness adds `--control`, `--manual-clock`, and for its
//! fake tailnet `--localapi` and `--peer-roots`.

use std::ffi::OsString;
use std::path::PathBuf;

use lexopt::prelude::*;

use crate::SwdError;

/// What one run of `forged` was asked to do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Flags {
    pub foreground: bool,
    pub socket: Option<PathBuf>,
    pub store: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub no_schedules: bool,
    pub tailnet: bool,
    pub rebuild_catalogue: bool,
    pub check_store: bool,
    /// The store is a copy taken from another daemon, restored as a new incarnation that
    /// writes nothing until a person establishes its exclusive ownership (durability
    /// checkpoint package). Passed once, for the first start of the copy.
    pub restore: bool,
    /// A checkpoint export's directory to restore from: every file is verified against its
    /// sealed manifest before anything is activated, the store snapshot is placed at the
    /// store's path, which must not exist, and the start goes on as `--restore` does.
    pub restore_from: Option<PathBuf>,
    pub version: bool,
    pub print_registry: bool,
    /// Run offline store reclamation (prunes eligible settled artifacts + outbox and enables
    /// incremental auto-vacuum) without starting the daemon or allocating an epoch.
    pub reclaim_store: bool,
    /// Override `SWD_ARTIFACT_MAX_AGE_DAYS` (`0` disables age-based pruning).
    pub artifact_max_age_days: Option<u64>,
    /// Override `SWD_ARTIFACT_MAX_MB` (`0` disables byte-cap pruning).
    pub artifact_max_mb: Option<u64>,
    /// Run the read-only bridge HTTP artifact cache server (`forged --serve-artifacts`).
    pub serve_artifacts: bool,
    /// Retire the old Apple web proxy LaunchAgent that starts `forged --serve-apple-proxy`;
    /// `forged` serves the web proxy itself.
    pub serve_apple_proxy: bool,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub network: Option<String>,
    pub root: Option<PathBuf>,
    /// The harness's control socket.
    pub control: Option<PathBuf>,
    /// The harness's manual clock, starting at this instant.
    pub manual_clock: Option<String>,
    /// The harness's fake LocalAPI, a Unix socket the gate serves, in place of the host's
    /// `tailscaled`.
    pub localapi: Option<PathBuf>,
    /// The harness's extra roots for the peer client, PEM certificates the fake tailnet's
    /// certificates are signed by.
    pub peer_roots: Option<PathBuf>,
}

/// Parses `args`, the arguments after the program's name. `harness` admits the harness's
/// own flags.
pub fn parse(args: impl IntoIterator<Item = OsString>, harness: bool) -> Result<Flags, SwdError> {
    let mut flags = Flags::default();
    let mut parser = lexopt::Parser::from_args(args);
    let bad = |e: lexopt::Error| SwdError::Flags(e.to_string());
    while let Some(arg) = parser.next().map_err(bad)? {
        match arg {
            Long("foreground") => flags.foreground = true,
            Long("socket") => flags.socket = Some(parser.value().map_err(bad)?.into()),
            Long("store") => flags.store = Some(parser.value().map_err(bad)?.into()),
            Long("config") => flags.config = Some(parser.value().map_err(bad)?.into()),
            // Optional companion executable path passed by init units; swd accepts and ignores it.
            Long("somewhere") => {
                let _ = parser.value().map_err(bad)?;
            }
            Long("no-schedules") => flags.no_schedules = true,
            Long("tailnet") => flags.tailnet = true,
            Long("rebuild-catalogue") => flags.rebuild_catalogue = true,
            Long("check-store") => flags.check_store = true,
            Long("restore") => flags.restore = true,
            Long("restore-from") => {
                flags.restore_from = Some(parser.value().map_err(bad)?.into());
            }
            Long("version") => flags.version = true,
            Long("print-registry") => flags.print_registry = true,
            Long("reclaim-store") => flags.reclaim_store = true,
            Long("artifact-max-age-days") => {
                let raw = parser.value().map_err(bad)?.into_string().map_err(|_| {
                    SwdError::Flags("--artifact-max-age-days must be a non-negative integer".into())
                })?;
                flags.artifact_max_age_days = Some(raw.parse::<u64>().map_err(|_| {
                    SwdError::Flags("--artifact-max-age-days must be a non-negative integer".into())
                })?);
            }
            Long("artifact-max-mb") => {
                let raw = parser.value().map_err(bad)?.into_string().map_err(|_| {
                    SwdError::Flags("--artifact-max-mb must be a non-negative integer".into())
                })?;
                flags.artifact_max_mb = Some(raw.parse::<u64>().map_err(|_| {
                    SwdError::Flags("--artifact-max-mb must be a non-negative integer".into())
                })?);
            }
            Long("serve-artifacts") => flags.serve_artifacts = true,
            Long("serve-apple-proxy") => flags.serve_apple_proxy = true,
            Long("address") => {
                flags.address = Some(
                    parser
                        .value()
                        .map_err(bad)?
                        .into_string()
                        .map_err(|_| SwdError::Flags("--address must be UTF-8".into()))?,
                );
            }
            Long("port") => {
                let raw = parser
                    .value()
                    .map_err(bad)?
                    .into_string()
                    .map_err(|_| SwdError::Flags("--port must be a TCP port".into()))?;
                flags.port = Some(
                    raw.parse::<u16>()
                        .map_err(|_| SwdError::Flags("--port must be 0..=65535".into()))?,
                );
            }
            Long("network") => {
                flags.network = Some(
                    parser
                        .value()
                        .map_err(bad)?
                        .into_string()
                        .map_err(|_| SwdError::Flags("--network must be UTF-8".into()))?,
                );
            }
            Long("root") => flags.root = Some(parser.value().map_err(bad)?.into()),
            Long("control") if harness => flags.control = Some(parser.value().map_err(bad)?.into()),
            Long("localapi") if harness => {
                flags.localapi = Some(parser.value().map_err(bad)?.into());
            }
            Long("peer-roots") if harness => {
                flags.peer_roots = Some(parser.value().map_err(bad)?.into());
            }
            Long("manual-clock") if harness => {
                flags.manual_clock =
                    Some(parser.value().map_err(bad)?.into_string().map_err(|_| {
                        SwdError::Flags("--manual-clock is an RFC 3339 instant".into())
                    })?);
            }
            other => return Err(bad(other.unexpected())),
        }
    }
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<OsString> {
        text.split_whitespace().map(OsString::from).collect()
    }

    #[test]
    fn the_go_daemons_flags_parse_and_anything_else_is_refused() {
        let flags = parse(
            args(
                "--foreground --socket /s --store /d --config /c --no-schedules --check-store --restore",
            ),
            false,
        )
        .unwrap();
        assert!(flags.foreground && flags.no_schedules && flags.check_store && flags.restore);
        assert_eq!(flags.socket, Some(PathBuf::from("/s")));
        assert_eq!(flags.store, Some(PathBuf::from("/d")));
        assert!(
            parse(args("--tailnet-hostname x"), false).is_err(),
            "the embedded node is gone"
        );
        assert!(
            parse(args("--control /c"), false).is_err(),
            "only the harness has a control socket"
        );
        assert_eq!(
            parse(args("--control /c"), true).unwrap().control,
            Some(PathBuf::from("/c"))
        );
        assert!(parse(args("--localapi /l"), false).is_err());
        let harness = parse(args("--tailnet --localapi /l --peer-roots /r"), true).unwrap();
        assert!(harness.tailnet);
        assert_eq!(harness.localapi, Some(PathBuf::from("/l")));
        assert_eq!(harness.peer_roots, Some(PathBuf::from("/r")));
        assert!(parse(args("extra"), false).is_err());
    }

    #[test]
    fn reclaim_store_flags_parse_and_validate() {
        let flags = parse(
            args("--reclaim-store --artifact-max-age-days 14 --artifact-max-mb 512"),
            false,
        )
        .unwrap();
        assert!(flags.reclaim_store);
        assert_eq!(flags.artifact_max_age_days, Some(14));
        assert_eq!(flags.artifact_max_mb, Some(512));

        let disabled = parse(
            args("--reclaim-store --artifact-max-age-days 0 --artifact-max-mb 0"),
            false,
        )
        .unwrap();
        assert_eq!(disabled.artifact_max_age_days, Some(0));
        assert_eq!(disabled.artifact_max_mb, Some(0));

        assert!(parse(args("--artifact-max-age-days -1"), false).is_err());
        assert!(parse(args("--artifact-max-age-days abc"), false).is_err());
        assert!(parse(args("--artifact-max-mb -5"), false).is_err());
        assert!(parse(args("--artifact-max-mb nope"), false).is_err());
    }
}
