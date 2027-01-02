//! The run's own broker: `forge-broker` as `forged` runs it, answered by `forge-conform`
//! instead of the access family. Each destination the manifest declares is granted with the
//! credential `conform.yaml` names, and the pipe's faults decide each exchange: a read fault
//! refuses it, an expired credential sends it upstream with one the upstream refuses, and a
//! kill falls due as it answers.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, bail};
use serde_json::Value;
use sw_broker::protocol::{FromBroker, ToBroker, Verdict};
use sw_bundle::faults::{Exchange, Pipe};
use sw_kernel_types::EffectFuture;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

/// One declared destination, as the manifest names it.
#[derive(Debug, Clone)]
pub(crate) struct Destination {
    pub(crate) name: String,
    base: String,
    credential: Value,
    methods: Vec<String>,
    paths: Vec<String>,
}

impl Destination {
    pub(crate) fn read(value: &Value) -> anyhow::Result<Destination> {
        let text = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .with_context(|| format!("a destination names no {key}: {value}"))
        };
        let list = |key: &str| -> Vec<String> {
            value
                .get(key)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        Ok(Destination {
            name: text("name")?,
            base: text("base")?.trim_end_matches('/').to_owned(),
            credential: value.get("credential").cloned().unwrap_or(Value::Null),
            methods: list("methods")
                .into_iter()
                .map(|m| m.to_ascii_uppercase())
                .collect(),
            paths: list("paths"),
        })
    }

    /// The header the broker adds, with \`secret\` in it.
    fn header(&self, secret: &str) -> anyhow::Result<[String; 2]> {
        use base64::Engine as _;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        Ok(match &self.credential {
            Value::String(kind) if kind == "bearer" || kind == "gcp_bearer" => {
                ["Authorization".into(), format!("Bearer {secret}")]
            }
            Value::Object(map) if map.get("header").is_some() => [
                map["header"].as_str().unwrap_or_default().to_owned(),
                secret.to_owned(),
            ],
            Value::Object(map) if map.get("basic").is_some() => {
                let user = map["basic"]["user"].as_str().unwrap_or_default();
                [
                    "Authorization".into(),
                    format!("Basic {}", encode(format!("{user}:{secret}").as_bytes())),
                ]
            }
            other => bail!(
                "the destination {} names no credential it knows: {other}",
                self.name
            ),
        })
    }
}

/// The run's broker.
#[derive(Debug)]
pub(crate) struct Broker {
    sender: mpsc::UnboundedSender<ToBroker>,
    waiting: Mutex<HashMap<String, oneshot::Sender<Result<(), String>>>>,
    epochs: AtomicU64,
    child: Mutex<Option<tokio::process::Child>>,
    tasks: Mutex<tokio::task::JoinSet<()>>,
}

/// How long a start waits for its socket to open.
const OPEN_WAIT: Duration = Duration::from_secs(10);

impl Broker {
    /// Starts \`executable\` with \`roots\`, and answers it from \`destinations\` and \`secrets\`
    /// under the pipe's faults.
    pub(crate) async fn start(
        executable: &Path,
        roots: Option<&Path>,
        destinations: Vec<Destination>,
        secrets: BTreeMap<String, String>,
        pipe: Arc<Pipe>,
    ) -> anyhow::Result<Arc<Broker>> {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(process): the conformance run starts the broker process"
        )]
        let mut command = tokio::process::Command::new(executable);
        if let Some(roots) = roots {
            command.arg("--roots").arg(roots);
        }
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true);
        let mut child = command
            .spawn()
            .with_context(|| format!("{} did not start", executable.display()))?;
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            bail!("sw-broker's pipes were not made");
        };
        let (sender, mut outbox) = mpsc::unbounded_channel::<ToBroker>();
        let broker = Arc::new(Broker {
            sender: sender.clone(),
            waiting: Mutex::default(),
            epochs: AtomicU64::new(0),
            child: Mutex::new(Some(child)),
            tasks: Mutex::new(tokio::task::JoinSet::new()),
        });
        let (ready, is_ready) = oneshot::channel();
        let destinations: BTreeMap<String, Destination> = destinations
            .into_iter()
            .map(|d| (d.name.clone(), d))
            .collect();
        let reader = broker.clone();
        {
            let mut tasks = broker.tasks.lock().unwrap_or_else(PoisonError::into_inner);
            tasks.spawn(async move {
                while let Some(message) = outbox.recv().await {
                    let Ok(mut line) = serde_json::to_vec(&message) else {
                        continue;
                    };
                    line.push(b'\n');
                    if stdin.write_all(&line).await.is_err() || stdin.flush().await.is_err() {
                        break;
                    }
                }
            });
            tasks.spawn(async move {
                let mut ready = Some(ready);
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let Ok(message) = serde_json::from_str::<FromBroker>(&line) else {
                        continue;
                    };
                    match message {
                        FromBroker::Ready { .. } => {
                            if let Some(ready) = ready.take() {
                                let _ = ready.send(());
                            }
                        }
                        FromBroker::Opened { listener, error } => {
                            let waiter = reader
                                .waiting
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .remove(&listener);
                            if let Some(waiter) = waiter {
                                let _ = waiter.send(error.map_or(Ok(()), Err));
                            }
                        }
                        FromBroker::Ask {
                            id,
                            destination,
                            method,
                            path,
                            ..
                        } => {
                            let verdict = decide(
                                &destinations,
                                &secrets,
                                &pipe,
                                &destination,
                                &method,
                                &path,
                            );
                            let _ = sender.send(ToBroker::Answer { id, verdict });
                        }
                        FromBroker::Used { .. } => pipe.answered(),
                        FromBroker::Refused { .. } => {}
                    }
                }
            });
        }
        tokio::time::timeout(OPEN_WAIT, is_ready)
            .await
            .context("sw-broker did not say it was ready")?
            .context("sw-broker ended before it was ready")?;
        Ok(broker)
    }

    /// Stops the broker.
    pub(crate) fn stop(&self) {
        self.tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .abort_all();
        if let Some(mut child) = self
            .child
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = child.start_kill();
        }
    }
}

/// The verdict on one request the kind's process sent.
fn decide(
    destinations: &BTreeMap<String, Destination>,
    secrets: &BTreeMap<String, String>,
    pipe: &Pipe,
    name: &str,
    method: &str,
    path: &str,
) -> Verdict {
    let refuse = |reason: &str, message: String| Verdict::Refuse {
        reason: reason.into(),
        message,
    };
    let Some(destination) = destinations.get(name) else {
        return refuse(
            "SW_ACCESS_DESTINATION_UNKNOWN",
            format!("the kind declares no destination {name}"),
        );
    };
    let method = method.to_ascii_uppercase();
    if !destination.methods.is_empty() && !destination.methods.contains(&method) {
        return refuse(
            "SW_ACCESS_METHOD",
            format!(
                "{name} allows {}, not {method}",
                destination.methods.join(", ")
            ),
        );
    }
    let bare = path.split(['?', '#']).next().unwrap_or_default();
    if !destination.paths.is_empty()
        && !destination
            .paths
            .iter()
            .any(|p| bare.starts_with(p.as_str()))
    {
        return refuse(
            "SW_ACCESS_PATH",
            format!(
                "{name} allows paths under {}, not {bare}",
                destination.paths.join(", ")
            ),
        );
    }
    let Some(secret) = secrets.get(name) else {
        return refuse(
            "SW_ACCESS_SECRET",
            format!("conform.yaml names no credential for {name}"),
        );
    };
    let secret = match pipe.exchange(path) {
        Exchange::Pass => secret.clone(),
        Exchange::Expired => format!("expired-{secret}"),
        Exchange::Refuse => {
            return refuse(
                "SW_ACCESS_UPSTREAM",
                "the run refused this exchange: a read fault".into(),
            );
        }
        Exchange::Killed => {
            return refuse(
                "SW_ACCESS_UPSTREAM",
                "the run killed the process at this exchange".into(),
            );
        }
    };
    match destination.header(&secret) {
        Ok(header) => Verdict::Allow {
            base: destination.base.clone(),
            header: Some(header),
            rewrite_path: None,
            limits: None,
        },
        Err(e) => refuse("SW_ACCESS_SECRET", e.to_string()),
    }
}

impl sw_extensions::Brokering for Broker {
    fn declare(
        &self,
        _principal: &str,
        _channel: &str,
        _destinations: &[Value],
    ) -> Result<(), String> {
        Ok(())
    }

    fn open<'a>(
        &'a self,
        principal: &'a str,
        socket: &'a Path,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let (heard, answer) = oneshot::channel();
            self.waiting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(principal.to_owned(), heard);
            let epoch = format!("c-{}", self.epochs.fetch_add(1, Ordering::SeqCst) + 1);
            let _ = self.sender.send(ToBroker::Open {
                listener: principal.to_owned(),
                principal: principal.to_owned(),
                epoch,
                path: PathBuf::from(socket),
            });
            match tokio::time::timeout(OPEN_WAIT, answer).await {
                Ok(Ok(opened)) => opened,
                _ => Err(format!("sw-broker did not open {}", socket.display())),
            }
        })
    }

    fn close(&self, principal: &str) {
        let _ = self.sender.send(ToBroker::Close {
            listener: principal.to_owned(),
        });
    }
}
