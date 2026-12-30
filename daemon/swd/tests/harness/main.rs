//! The daemon-wiring rows (development-loop-plan.md, phase 7, item G;
//! docs/contributing/test-ownership.md): each row starts the real `forged-harness` or
//! `forged` that Cargo built from this source, with real flags over a real socket, and proves
//! that one flag, configuration key or route reaches the code behind it. The rule behind the
//! wiring is its owner's to prove. `lifecycle` proves the harness itself. Only `daemon` calls
//! the process, spawn and files methods clippy bans, each item with its reason.
#![cfg(feature = "harness")]

mod bundle;
mod daemon;
mod lifecycle;
mod m8_gdocs_extensibility;
mod placement;
mod wiring;
mod workspace;
