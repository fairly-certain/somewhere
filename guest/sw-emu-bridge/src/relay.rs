//! Pure-std stream-aborting reverse route relay.
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const MAX_CONNS_PER_RELAY: usize = 128;
const MAX_FIELD_LEN: usize = 128;

#[derive(Default)]
struct ConnTable {
    next: u64,
    active: BTreeMap<u64, (TcpStream, TcpStream)>,
}

struct ActiveRelay {
    remote_port: u16,
    local_port: u16,
    relay_port: u16,
    boot_id: String,
    owner: String,
    revoked: AtomicBool,
    conns: Mutex<ConnTable>,
}

impl ActiveRelay {
    fn abort_streams(&self) -> usize {
        self.revoked.store(true, Ordering::Release);
        let drained: Vec<_> = {
            let mut conns = self.conns.lock().expect("relay conns");
            std::mem::take(&mut conns.active).into_values().collect()
        };
        let count = drained.len();
        for (client, upstream) in drained {
            let _ = client.shutdown(Shutdown::Both);
            let _ = upstream.shutdown(Shutdown::Both);
        }
        count
    }

    fn abort_all(&self) -> usize {
        let count = self.abort_streams();
        let addr = SocketAddr::from(([127, 0, 0, 1], self.relay_port));
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(250));
        count
    }

    fn info(&self) -> Value {
        let active_streams = self.conns.lock().expect("relay conns").active.len();
        json!({
            "remote_port": self.remote_port,
            "local_port": self.local_port,
            "relay_port": self.relay_port,
            "boot_id": self.boot_id,
            "owner": self.owner,
            "active_streams": active_streams,
        })
    }
}

#[derive(Default)]
pub(crate) struct RouteRelay {
    routes: Arc<Mutex<BTreeMap<u16, Arc<ActiveRelay>>>>,
}

impl RouteRelay {
    pub(crate) fn route_add<'s>(
        &self,
        scope: &'s thread::Scope<'s, '_>,
        remote_port: u16,
        local_port: u16,
        boot_id: &str,
        owner: &str,
    ) -> io::Result<u16> {
        if remote_port == 0 || local_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ports must be > 0",
            ));
        }
        if boot_id.is_empty() || boot_id.len() > MAX_FIELD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid boot_id",
            ));
        }
        if owner.is_empty() || owner.len() > MAX_FIELD_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid owner"));
        }

        let mut routes = self.routes.lock().expect("routes");
        if let Some(existing) = routes.get(&remote_port) {
            if !existing.revoked.load(Ordering::Acquire)
                && existing.local_port == local_port
                && existing.boot_id == boot_id
                && existing.owner == owner
            {
                return Ok(existing.relay_port);
            }
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "route conflict",
            ));
        }

        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let relay_port = listener.local_addr()?.port();
        let active = Arc::new(ActiveRelay {
            remote_port,
            local_port,
            relay_port,
            boot_id: boot_id.to_owned(),
            owner: owner.to_owned(),
            revoked: AtomicBool::new(false),
            conns: Mutex::default(),
        });
        let worker = Arc::clone(&active);
        let worker_routes = Arc::clone(&self.routes);
        thread::Builder::new().spawn_scoped(scope, move || {
            accept_loop(listener, worker, worker_routes, scope);
        })?;
        routes.insert(remote_port, active);
        Ok(relay_port)
    }

    pub(crate) fn route_revoke(&self, remote_port: u16) -> usize {
        let removed = self.routes.lock().expect("routes").remove(&remote_port);
        match removed {
            Some(relay) => relay.abort_all(),
            None => 0,
        }
    }

    pub(crate) fn route_revoke_all(&self) -> usize {
        let drained: Vec<_> = {
            let mut routes = self.routes.lock().expect("routes");
            std::mem::take(&mut *routes).into_values().collect()
        };
        let mut total = 0usize;
        for relay in drained {
            total += relay.abort_all();
        }
        total
    }

    pub(crate) fn route_list(&self) -> Vec<Value> {
        let relays: Vec<_> = self
            .routes
            .lock()
            .expect("routes")
            .values()
            .cloned()
            .collect();
        relays.into_iter().map(|r| r.info()).collect()
    }
}

impl Drop for RouteRelay {
    fn drop(&mut self) {
        let _ = self.route_revoke_all();
    }
}

fn is_transient_accept_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

fn retire_relay(routes: &Mutex<BTreeMap<u16, Arc<ActiveRelay>>>, relay: &Arc<ActiveRelay>) {
    let removed = {
        let mut map = routes.lock().expect("routes");
        if map
            .get(&relay.remote_port)
            .is_some_and(|current| Arc::ptr_eq(current, relay))
        {
            map.remove(&relay.remote_port)
        } else {
            None
        }
    };
    if let Some(removed) = removed {
        let _ = removed.abort_streams();
    } else {
        let _ = relay.abort_streams();
    }
}

fn accept_loop<'s>(
    listener: TcpListener,
    relay: Arc<ActiveRelay>,
    routes: Arc<Mutex<BTreeMap<u16, Arc<ActiveRelay>>>>,
    scope: &'s thread::Scope<'s, '_>,
) {
    let upstream_addr = SocketAddr::from(([127, 0, 0, 1], relay.local_port));
    let mut consecutive_errors = 0u32;
    loop {
        if relay.revoked.load(Ordering::Acquire) {
            break;
        }
        let client = match listener.accept() {
            Ok((client, _)) => {
                consecutive_errors = 0;
                client
            }
            Err(e) if is_transient_accept_error(&e) => {
                if relay.revoked.load(Ordering::Acquire) {
                    break;
                }
                consecutive_errors = consecutive_errors.saturating_add(1);
                if e.kind() == io::ErrorKind::WouldBlock || consecutive_errors > 1 {
                    thread::park_timeout(Duration::from_millis(5));
                }
                continue;
            }
            Err(_) => {
                if !relay.revoked.load(Ordering::Acquire) {
                    retire_relay(&routes, &relay);
                }
                break;
            }
        };
        if relay.revoked.load(Ordering::Acquire) {
            let _ = client.shutdown(Shutdown::Both);
            break;
        }
        {
            let conns = relay.conns.lock().expect("relay conns");
            if conns.active.len() >= MAX_CONNS_PER_RELAY {
                let _ = client.shutdown(Shutdown::Both);
                continue;
            }
        }
        let Ok(upstream) = TcpStream::connect_timeout(&upstream_addr, Duration::from_secs(2))
        else {
            let _ = client.shutdown(Shutdown::Both);
            continue;
        };
        let _ = client.set_nodelay(true);
        let _ = upstream.set_nodelay(true);

        let (Ok(client_reg), Ok(upstream_reg)) = (client.try_clone(), upstream.try_clone()) else {
            let _ = client.shutdown(Shutdown::Both);
            let _ = upstream.shutdown(Shutdown::Both);
            continue;
        };

        let conn_id = {
            let mut conns = relay.conns.lock().expect("relay conns");
            if relay.revoked.load(Ordering::Acquire) {
                let _ = client_reg.shutdown(Shutdown::Both);
                let _ = upstream_reg.shutdown(Shutdown::Both);
                break;
            }
            if conns.active.len() >= MAX_CONNS_PER_RELAY {
                let _ = client_reg.shutdown(Shutdown::Both);
                let _ = upstream_reg.shutdown(Shutdown::Both);
                continue;
            }
            let id = conns.next;
            conns.next += 1;
            conns.active.insert(id, (client_reg, upstream_reg));
            id
        };

        let relay_conn = Arc::clone(&relay);
        let spawned = thread::Builder::new().spawn_scoped(scope, move || {
            proxy_connection(client, upstream);
            relay_conn
                .conns
                .lock()
                .expect("relay conns")
                .active
                .remove(&conn_id);
        });
        if spawned.is_err()
            && let Some((c, u)) = relay
                .conns
                .lock()
                .expect("relay conns")
                .active
                .remove(&conn_id)
        {
            let _ = c.shutdown(Shutdown::Both);
            let _ = u.shutdown(Shutdown::Both);
        }
    }
}

fn proxy_connection(mut client_r: TcpStream, mut upstream_w: TcpStream) {
    let (Ok(mut client_w), Ok(mut upstream_r)) = (client_r.try_clone(), upstream_w.try_clone())
    else {
        let _ = client_r.shutdown(Shutdown::Both);
        let _ = upstream_w.shutdown(Shutdown::Both);
        return;
    };
    thread::scope(|s| {
        s.spawn(|| match io::copy(&mut upstream_r, &mut client_w) {
            Ok(_) => {
                let _ = client_w.shutdown(Shutdown::Write);
            }
            Err(_) => {
                let _ = client_w.shutdown(Shutdown::Both);
                let _ = upstream_r.shutdown(Shutdown::Both);
            }
        });
        match io::copy(&mut client_r, &mut upstream_w) {
            Ok(_) => {
                let _ = upstream_w.shutdown(Shutdown::Write);
            }
            Err(_) => {
                let _ = upstream_w.shutdown(Shutdown::Both);
                let _ = client_r.shutdown(Shutdown::Both);
            }
        }
    });
}
