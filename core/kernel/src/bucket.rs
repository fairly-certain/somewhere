//! The one bucket (kernel.md, "One mechanism per noun"): a token bucket keyed by a string,
//! stored as a row and refilled on read. Source request budgets (`source:<instance>`),
//! principal admission budgets (`principal:<principal>`) and subscriber stream budgets are
//! all buckets under different keys. A View's byte budget is a query parameter, not a
//! bucket.

use std::collections::BTreeMap;

use jiff::Timestamp;
use sw_store::{Full, StoreError, Txn};

pub(crate) use sw_kernel_types::{Bucket, BucketKey, Exhausted, Rate};

/// Every bucket by key. A charge that succeeds writes its row in the caller's transaction;
/// a read refills without writing, since refilling is a function of the row and the time.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Buckets {
    rows: BTreeMap<BucketKey, Bucket>,
}

impl Buckets {
    /// The rows a store holds.
    pub fn load(connection: &rusqlite::Connection) -> Result<Buckets, StoreError> {
        let mut statement = connection.prepare("SELECT key, body FROM buckets")?;
        let mut rows = BTreeMap::new();
        for row in
            statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        {
            let (key, body) = row?;
            let bucket: Bucket = serde_json::from_str(&body).map_err(|e| {
                StoreError::Statement(rusqlite::Error::FromSqlConversionFailure(
                    1,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                ))
            })?;
            rows.insert(BucketKey::new(key), bucket);
        }
        Ok(Buckets { rows })
    }

    /// Defines `key` when it is not yet defined, full at `now`.
    pub fn define(
        &mut self,
        tx: &mut Txn<'_, Full>,
        key: &BucketKey,
        capacity: u32,
        refill: Rate,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        if self.rows.contains_key(key) {
            return Ok(());
        }
        let bucket = Bucket::full(capacity, refill, now);
        put(tx, key, &bucket)?;
        self.rows.insert(key.clone(), bucket);
        Ok(())
    }

    /// Charges `n` tokens from `key` at `now`. A key with no bucket is unlimited. A refused
    /// charge writes nothing.
    pub fn take(
        &mut self,
        tx: &mut Txn<'_, Full>,
        key: &BucketKey,
        now: Timestamp,
        n: u32,
    ) -> Result<Result<(), Exhausted>, StoreError> {
        let Some(bucket) = self.rows.get(key) else {
            return Ok(Ok(()));
        };
        let mut charged = bucket.clone();
        if let Err(tokens) = charged.take(now, n) {
            return Ok(Err(Exhausted {
                key: key.clone(),
                tokens,
                capacity: charged.capacity,
                needed: n,
            }));
        }
        put(tx, key, &charged)?;
        self.rows.insert(key.clone(), charged);
        Ok(Ok(()))
    }

    /// `key`'s bucket as it reads at `now`.
    pub fn row(&self, key: &BucketKey, now: Timestamp) -> Option<Bucket> {
        self.rows.get(key).map(|b| b.at(now))
    }
}

fn put(tx: &mut Txn<'_, Full>, key: &BucketKey, bucket: &Bucket) -> Result<(), StoreError> {
    let body = serde_json::to_string(bucket)
        .map_err(|e| StoreError::Statement(rusqlite::Error::ToSqlConversionFailure(Box::new(e))))?;
    tx.execute(
        "INSERT INTO buckets (key, body) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET body = excluded.body",
        (key.as_str(), body),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::SignedDuration;
    use sw_store::Store;

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    #[test]
    fn a_bucket_refills_on_read_and_refuses_when_empty() {
        let t0 = at("2026-11-03T15:00:00Z");
        let mut bucket = Bucket::full(
            2,
            Rate {
                tokens_per_hour: 60.0,
            },
            t0,
        );
        bucket.take(t0, 2).unwrap();
        assert_eq!(bucket.take(t0, 1), Err(0.0));
        let later = t0 + SignedDuration::from_secs(30);
        assert!((bucket.at(later).tokens - 0.5).abs() < 1e-9);
        assert!(bucket.take(later, 1).is_err());
        let minute = t0 + SignedDuration::from_mins(1);
        bucket.take(minute, 1).unwrap();
        assert_eq!(
            bucket.at(t0 + SignedDuration::from_hours(9)).tokens,
            2.0,
            "capped"
        );
        let mut back = bucket.clone();
        let before = back.tokens;
        back.credit(t0, 0);
        assert_eq!(
            back.tokens, before,
            "a clock that went back refills nothing"
        );
    }

    #[test]
    fn a_charge_is_a_row_and_a_reopened_store_reads_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swd.db");
        let t0 = at("2026-11-03T15:00:00Z");
        let key = BucketKey::new("principal:agent:claude/run-1");
        {
            let (mut store, _) = Store::open(&path, &crate::CATALOGUE).unwrap();
            let mut buckets = Buckets::default();
            store
                .full(|tx| {
                    buckets.define(
                        tx,
                        &key,
                        1,
                        Rate {
                            tokens_per_hour: 1.0,
                        },
                        t0,
                    )?;
                    buckets.take(tx, &key, t0, 1)?.unwrap();
                    assert!(buckets.take(tx, &key, t0, 1)?.is_err());
                    let free = BucketKey::new("principal:example@mac");
                    assert!(
                        buckets.take(tx, &free, t0, 100)?.is_ok(),
                        "undefined is unlimited"
                    );
                    Ok(())
                })
                .unwrap();
        }
        let (store, _) = Store::open(&path, &crate::CATALOGUE).unwrap();
        let buckets = Buckets::load(&store.reader().unwrap()).unwrap();
        assert_eq!(buckets.row(&key, t0).unwrap().tokens, 0.0);
        let hour = t0 + SignedDuration::from_hours(1);
        assert_eq!(buckets.row(&key, hour).unwrap().tokens, 1.0);
    }
}
