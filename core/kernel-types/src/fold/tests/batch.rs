use super::*;

#[test]
fn batched_replacement_matches_ordered_reads() {
    // The same key can move before its old owner's read, or be removed and
    // recreated by a later read. Both cases affect history and write fences.
    let rows = |source, minute, keys: &[&str]| {
        read(
            source,
            minute,
            keys.iter()
                .map(|name| json!({"name": name, "value": minute}))
                .collect(),
        )
    };
    for replace in [false, true] {
        let mut initial = KeyedLatest::new(Spec {
            replace,
            ..machines().spec()
        });
        initial.apply(rows("a", 0, &["left", "fresh"]));
        initial.apply(rows("b", 0, &["right"]));
        initial.apply(rows("outside", 0, &["unrelated"]));
        initial.update(rows("a", 1, &["fresh"]), Seq::new(4));
        for began in [None, Some(Seq::new(3)), Some(Seq::new(5))] {
            for mask in 0..64 {
                let mut reads = Vec::new();
                for (i, source) in ["a", "b", "new"].into_iter().enumerate() {
                    let keys: &[&str] = match (mask >> (2 * i)) & 3 {
                        0 => &[],
                        1 => &["left", "fresh"],
                        2 => &["right", "right"],
                        _ => &["left", "right", "new"],
                    };
                    reads.push(rows(source, 2 + i as i64, keys));
                }
                if mask % 2 == 1 {
                    reads.reverse();
                }
                if mask % 7 == 0 {
                    reads.push(rows("a", 6, &[]));
                }
                let mut expected = initial.clone();
                for read in &reads {
                    expected.replace(read.clone(), Seq::new(7), began);
                }
                let mut actual = initial.clone();
                actual.replace_batch(reads, Seq::new(7), began);
                assert_eq!(
                    actual, expected,
                    "mask {mask}, replace {replace}, began {began:?}"
                );
                assert_eq!(actual.coverage(at(8)), expected.coverage(at(8)));
            }
        }
    }
}
