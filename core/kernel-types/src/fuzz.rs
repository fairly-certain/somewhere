//! The kernel's fuzz targets: plain functions over raw bytes that panic when a property
//! fails. The cargo-fuzz crate in `fuzz/` explores them on nightly through
//! `make rust-fuzz`; a test replays every seed under `testdata/fuzz/<target>/` on
//! stable, so the seeds are a gate.

use crate::cursor::{Cursor, Epoch, Seq};
use crate::fold::{Budget, cut};
use crate::id::DaemonId;

/// Following a View's continuations from the start returns every row exactly once, pinned
/// rows first and each group in the fold's order; every page holds at least one row while
/// rows remain; and a page's unpinned rows pass the budget only when one row is alone on
/// its page.
///
/// The input is a budget, then rows: byte 0 is the row limit (0 for none), bytes 1 and 2
/// the byte limit, big-endian (0 for none), and each later byte one row, its low seven bits
/// its size and its high bit whether it is pinned.
pub fn view_cut_reads_every_row_once(data: &[u8]) {
    let [rows_limit, high, low, rest @ ..] = data else {
        return;
    };
    let budget = Budget {
        rows: (*rows_limit > 0).then_some(usize::from(*rows_limit)),
        bytes: (*high > 0 || *low > 0).then_some(usize::from(u16::from_be_bytes([*high, *low]))),
    };
    let rows: Vec<(usize, bool)> = rest
        .iter()
        .map(|b| (usize::from(b & 0x7f), b & 0x80 != 0))
        .collect();
    let at = Cursor {
        authority: DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
        epoch: Epoch::FIRST,
        seq: Seq::new(1),
    };
    let expected: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter_map(|(i, &(_, pinned))| pinned.then_some(i))
        .chain(
            rows.iter()
                .enumerate()
                .filter_map(|(i, &(_, pinned))| (!pinned).then_some(i)),
        )
        .collect();
    let mut seen = Vec::new();
    let mut offset = 0;
    for _ in 0..=rows.len() {
        let page = cut(&rows, |r| r.0, |r| r.1, budget, at, offset);
        assert!(
            !page.kept.is_empty() || offset >= rows.len(),
            "an empty page with rows left at {offset}"
        );
        // An unpinned row past the page's first passes neither limit.
        let mut used = 0;
        for (position, &i) in page.kept.iter().enumerate() {
            let Some(&(size, pinned)) = rows.get(i) else {
                panic!("cut kept out-of-bounds row {i} for {} rows", rows.len());
            };
            if !pinned && position > 0 {
                if let Some(max) = budget.bytes {
                    assert!(used + size <= max, "row {i} took the page past {max} bytes");
                }
                if let Some(max) = budget.rows {
                    assert!(position < max, "row {i} took the page past {max} rows");
                }
            }
            used += size;
        }
        seen.extend(page.kept.iter().copied());
        let Some(next) = page.omissions.continuation else {
            assert_eq!(page.omissions.rows, 0);
            break;
        };
        assert_eq!(next.at, at);
        assert_eq!(page.omissions.rows, rows.len() - next.offset);
        assert!(next.offset > offset, "a continuation advances");
        offset = next.offset;
    }
    assert_eq!(seen, expected, "every row once, in order");
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// A fuzz target: a property over raw bytes.
    type Target = fn(&[u8]);

    /// Every seed under `testdata/fuzz/<target>/` replays on stable.
    #[test]
    fn every_seed_replays() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fuzz");
        let targets: [(&str, Target); 1] = [(
            "view_cut_reads_every_row_once",
            super::view_cut_reads_every_row_once,
        )];
        for (name, target) in targets {
            let dir = root.join(name);
            let mut seeds = 0;
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                target(&std::fs::read(&path).unwrap());
                seeds += 1;
            }
            assert!(seeds > 0, "{} has no seeds", dir.display());
        }
    }
}
