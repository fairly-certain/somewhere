//! Snapshot capture and `before` / `after` orchestration for `boundary-drill`.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::Path;

use sw_tools_core::time::now_utc;

use crate::DrillError;
use crate::awake::awake;
use crate::client::Client;
use crate::judge::{judge, passed};
use crate::log::log_since;
use crate::paths::Paths;
use crate::report::{instructions, table};
use crate::types::{
    Case, Entry, Load, Observation, Read, Row, Snapshot, Verdict, new_wait_key, parse_cursor,
    settled,
};

/// Takes a snapshot of the daemon and host; when `with_wait` is true, ensures the drill's due wait runs.
pub fn take(
    client: &mut Client,
    paths: &Paths,
    case: Case,
    with_wait: bool,
) -> Result<Snapshot, DrillError> {
    let taken = now_utc();
    let awake_ns = i64::try_from(awake().as_nanos()).unwrap_or(i64::MAX);
    let (daemon, daemon_now, cursor, load) = client.daemon()?;
    let log_offset = fs::metadata(&daemon.log)
        .ok()
        .and_then(|m| i64::try_from(m.len()).ok())
        .unwrap_or(0);

    if with_wait {
        if let Ok(saved) = paths.load(case)
            && !saved.wait_key.is_empty()
        {
            client.key = saved.wait_key;
        }
        if client.mine()?.is_none() {
            client.key = new_wait_key(case, taken);
            client.submit(&daemon.id)?;
        }
    }

    let reads = recurring(client, &daemon.id, &cursor)?;
    let pending = client.pending()?;
    let readiness = client.readiness()?;
    let launchd = paths.launchd()?;

    Ok(Snapshot {
        case,
        taken,
        awake_ns,
        daemon_now,
        daemon,
        socket: paths.socket.display().to_string(),
        wait_key: client.key.clone(),
        cursor,
        load: Load {
            streams: load.streams,
            exchanges: load.exchanges,
            detached: load.detached,
        },
        reads,
        pending,
        readiness,
        launchd,
        log_offset,
    })
}

/// Lists active recurring reads referenced in the recent journal, with the drill's wait marked.
pub fn recurring(client: &Client, daemon: &str, cursor: &str) -> Result<Vec<Read>, DrillError> {
    let now = parse_cursor(cursor)?;
    let mut entries: Vec<Entry> = Vec::new();
    for back in [480i64, 240, 120, 60] {
        let from = (now.seq - back).max(0);
        let after = format!("{daemon}:{}:{from}", now.epoch);
        match client.journal(&after, cursor) {
            Ok(list) => {
                entries = list;
                break;
            }
            Err(DrillError::NotRetained) => continue,
            Err(e) => return Err(e),
        }
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut reads = Vec::new();
    if let Some(mine) = client.mine()? {
        seen.insert(mine.id.clone());
        reads.push(mine);
    }
    for e in entries {
        if e.operation.is_empty() || !seen.insert(e.operation.clone()) {
            continue;
        }
        if let Ok(Some(r)) = client.read(&e.operation)
            && !settled(&r.state)
        {
            reads.push(r);
        }
    }
    Ok(reads)
}

/// Runs the `before` half: ensures the due wait runs, saves the snapshot, and prints instructions.
pub fn before(paths: &Paths, case: Case, out: &mut dyn Write) -> Result<Snapshot, DrillError> {
    let mut client = Client::dial(&paths.socket);
    let snapshot = take(&mut client, paths, case, true)?;
    if snapshot.wait().is_none() {
        return Err(DrillError::Message(format!(
            "the drill's due wait did not start: read sw://views/operation for its key {}",
            client.key
        )));
    }
    paths.save(&snapshot)?;
    let _ = writeln!(
        out,
        "{}\nSaved to {}.",
        instructions(&snapshot),
        paths.snapshot_file(case).display()
    );
    Ok(snapshot)
}

/// Runs the `after` half: reads launchd first, takes snapshot, judges, cancels due wait, writes evidence.
pub fn after(
    paths: &Paths,
    case: Case,
    out: &mut dyn Write,
) -> Result<(Observation, Vec<Row>), DrillError> {
    let before = paths.load(case)?;
    // launchd first: connecting to the socket would start an agent the login did not.
    let unconnected = paths.launchd()?;
    let mut client = Client::dial(&paths.socket);
    if !before.wait_key.is_empty() {
        client.key.clone_from(&before.wait_key);
    }
    let after = take(&mut client, paths, case, false)?;
    let ids: Vec<String> = before.reads.iter().map(|r| r.id.clone()).collect();
    let mut journal_gap = String::new();
    let journal_all = match client.journals(&ids) {
        Ok(list) => list,
        Err(e) => {
            journal_gap = e.to_string();
            Vec::new()
        }
    };
    let from = parse_cursor(&before.cursor)?;
    let journal: Vec<Entry> = journal_all.into_iter().filter(|e| e.past(&from)).collect();
    let log = log_since(Path::new(&after.daemon.log), before.log_offset)
        .map_err(|e| DrillError::Message(format!("the daemon's log: {e}")))?;

    let obs = Observation {
        before,
        after,
        journal,
        log,
        unconnected,
        journal_gap,
    };
    let mut rows = judge(&obs);
    if let Some(wait) = obs.after.wait()
        && let Err(e) = client.cancel(&obs.after.daemon.id, &wait.id)
    {
        rows.push(Row {
            check: "the due wait is cancelled".to_owned(),
            verdict: Verdict::Fail,
            detail: e.to_string(),
        });
    }
    let path = paths.write_evidence(&obs, &rows)?;
    let verdict = if passed(&rows) { "pass" } else { "FAIL" };
    let _ = writeln!(
        out,
        "{}\nVerdict: {verdict}. Evidence: {}",
        table(&rows),
        path.display()
    );
    Ok((obs, rows))
}
