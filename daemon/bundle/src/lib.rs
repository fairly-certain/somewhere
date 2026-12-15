//! Both sides of the provider protocol (provider-kinds-k2.md, decision 4): a provider kind
//! runs as a supervised process that serves the five traits K1 built over JSON-RPC on its
//! pipes, and the daemon turns a started provider bundle into an [`Instance`] through one
//! adapter, so no family, core or kernel code can tell a process kind from a compiled-in one.
//!
//! - [`frame`]: JSON-RPC pipe framing shared by the daemon and provider processes.
//! - [`limit`]: a module's call limit and its queue.
//! - [`wire`]: protocol 2's methods and their typed parameters and answers.
//! - [`role`]: the provider role a manifest declares, and the manifest a kind writes.
//! - [`remote`]: the daemon's adapter and the session it reaches the process through, which
//!   also serves `deps.http`: the daemon is a provider process's only HTTP client for Unix
//!   sockets.
//! - [`serve()`]: the process's side; a kind's executable calls [`main`].
//! - [`faults`]: the faults at the pipe, which `sw-conform` puts a kind's process under
//!   with no fault code in the kind (K3).
//!
//! The crate sees no part of the application: only `sw-compute`, `sw-kernel` and
//! `sw-digest`, so a kind's own crate can depend on it and stay a provider.
//!
//! [`Instance`]: sw_compute::Instance
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod availability;
pub mod code_role;
pub mod docker_socket;
pub mod faults;
pub mod frame;
pub mod host_wire;
pub mod ingress_role;
pub mod ingress_wire;
pub mod limit;
pub mod network_role;
mod refuse;
pub mod registry_role;
pub mod remote;
pub mod remote_code;
mod remote_exchange;
pub mod remote_ingress;
pub mod remote_registry;
mod remote_stdin;
pub mod remote_swap;
pub mod remote_ticket;
mod remote_transfer;
mod remote_tty;
pub mod role;
mod role_http;
pub mod role_session;
pub mod role_wire;
pub mod serve;
mod serve_clock;
pub mod serve_role;
pub mod serve_role_ingress;
mod serve_transfer;
#[cfg(feature = "testing")]
pub mod testing;
pub mod text;
pub mod ticket_role;
pub mod vpn_pack_role;
pub mod wire;
mod wire_http;
mod wire_transfer;

pub use availability::{AvailabilityHandle, BundleAvailability, MAX_LINK_WAITERS};
pub use refuse::Refuser;
pub use remote::{Forbidden, Session};
pub use remote_code::RemoteCodeHost;
pub use remote_ingress::RemoteIngressProvider;
pub use remote_registry::RemoteArtifactRegistry;
pub use remote_swap::PreparedSwap;
pub use remote_ticket::RemoteTicketSource;
pub use role::{Narrowing, Provider, Resources, Role, Sealed, SocketRule};
pub use role_session::{RoleSession, RoleSessionOptions};
pub use serve::{main, serve};
pub use serve_role::{
    RoleDeps, RoleRouter, serve_code, serve_code_with, serve_registry, serve_registry_with,
    serve_roles, serve_roles_with, serve_ticket, serve_ticket_with,
};
pub use serve_role_ingress::{serve_ingress, serve_ingress_with};
