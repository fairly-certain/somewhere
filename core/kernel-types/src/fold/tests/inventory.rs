use super::*;

#[test]
fn colliding_machine_ids_remain_public_keys_before_and_after_removal() {
    let spec = FoldSpec {
        key: "/resource/id".into(),
        ..machines()
    };
    let mut fold = KeyedLatest::new(spec.spec());
    let observe = |fold: &mut KeyedLatest<String, Value>, id: &str, resource: &str| {
        let row = json!({"provider_instance":id,"resource":{"id":resource},"machine":format!("{id}/box")});
        let mut read = spec.read(id, at(0), at(0), &[row]).unwrap();
        for (key, row) in &mut read.rows {
            fold.scope_row_key(&spec, key, row);
        }
        fold.apply(read);
    };
    observe(&mut fold, "boat", "r1");
    observe(&mut fold, "emu", "r1");
    // Opaque provider IDs may themselves look just like a scoped slot.
    observe(&mut fold, "daytona", "::emu::r1");
    let lookup = |fold: &KeyedLatest<String, Value>, field: &str, query: &str| {
        let args = BTreeMap::from([(field.to_owned(), query.to_owned())]);
        let page = fold
            .view_filtered(&spec, cursor(), Budget::FLEET, 0, &args, at(0))
            .unwrap();
        let mut sources = vec![];
        for row in page.rows {
            assert_eq!(row["key"], query);
            assert_eq!(row["current"]["resource"]["id"], query);
            sources.push(row["source"].as_str().unwrap().to_owned());
        }
        sources.sort();
        sources
    };
    for field in ["key", "id"] {
        assert_eq!(lookup(&fold, field, "r1"), ["boat", "emu"]);
        assert_eq!(lookup(&fold, field, "::emu::r1"), ["daytona"]);
    }
    fold.apply(spec.read("boat", at(1), at(1), &[]).unwrap());
    for field in ["key", "id"] {
        assert_eq!(lookup(&fold, field, "r1"), ["emu"]);
    }
}
