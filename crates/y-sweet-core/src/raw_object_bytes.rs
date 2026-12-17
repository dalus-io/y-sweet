//! Raw plain objects (a JS object stored as one value, yrs `Any::Map`) must give the same update
//! bytes at every load, and bytes written in another key order must still load unchanged.
use crate::{
    doc_connection::DOC_NAME,
    doc_sync::DocWithSyncKv,
    store::Store,
    sync_kv::{test::MemoryStore, SyncKv},
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use yrs::types::text::YChange;
use yrs::types::ToJson;
use yrs::updates::decoder::Decode;
use yrs::updates::encoder::{Encoder, EncoderV1};
use yrs::{Any, Doc, Map, Out, ReadTxn, StateVector, Text, Transact, Update, WriteTxn};
use yrs_kvstore::DocOps;

/// Written by yjs 13.6.31, keys in the order the JS writer gave them. `raw_objects.json` holds
/// what yjs reads back from it: the `storage` map and the delta of its formatted text.
fn writer_bytes() -> Vec<u8> {
    let b64 = include_str!("fixtures/raw_objects.update.b64").trim();
    data_encoding::BASE64.decode(b64.as_bytes()).unwrap()
}

fn decoded(update: &[u8]) -> Doc {
    let doc = Doc::new();
    let update = Update::decode_v1(update).unwrap();
    doc.transact_mut().apply_update(update);
    doc
}

fn encoded(doc: &Doc) -> Vec<u8> {
    let txn = doc.transact();
    txn.encode_state_as_update_v1(&StateVector::default())
}

fn json(any: &Any) -> serde_json::Value {
    let mut text = String::new();
    any.to_json(&mut text);
    serde_json::from_str(&text).unwrap()
}

fn values(doc: &Doc) -> serde_json::Value {
    let txn = doc.transact();
    let storage = txn.get_map("storage").unwrap();
    let Some(Out::YText(note)) = storage.get(&txn, "note") else {
        panic!("the fixture has a text named note");
    };
    let delta: Vec<_> = note
        .diff(&txn, YChange::identity)
        .into_iter()
        .map(|chunk| {
            let Out::Any(insert) = chunk.insert else {
                panic!("the note holds text and embedded values only");
            };
            let mut entry = serde_json::json!({ "insert": json(&insert) });
            if let Some(attrs) = chunk.attributes {
                let attrs = attrs.iter().map(|(k, v)| (k.to_string(), v.clone()));
                entry["attributes"] = json(&Any::Map(Arc::new(attrs.collect())));
            }
            entry
        })
        .collect();
    serde_json::json!({ "storage": json(&storage.to_json(&txn)), "delta": delta })
}

fn store_of(store: &MemoryStore) -> Option<Arc<Box<dyn Store>>> {
    Some(Arc::new(Box::new(store.clone())))
}

async fn load(store: &MemoryStore, key: &str) -> DocWithSyncKv {
    let doc = DocWithSyncKv::new(key, store_of(store), || (), false, None);
    doc.await.unwrap()
}

async fn save(doc: &DocWithSyncKv) {
    doc.sync_kv().compact(DOC_NAME).unwrap();
    doc.sync_kv().persist().await.unwrap();
}

#[test]
fn a_plain_map_encodes_in_sorted_key_order() {
    // 8 keys, so a hash order is the sorted order in only 1 of 8! = 40,320 maps.
    let map: HashMap<String, Any> = ["h", "c", "f", "a", "g", "d", "b", "e"]
        .iter()
        .zip(1..)
        .map(|(k, n)| (k.to_string(), Any::Number(n.into())))
        .collect();
    let map = Any::Map(Arc::new(map));
    let mut encoder = EncoderV1::new();
    encoder.write_any(&map);
    // Type 118, 8 entries, then each key (length 1) and its number (type 125, integer).
    let entries = [(b'a', 4), (b'b', 7), (b'c', 2), (b'd', 6)];
    let entries = entries
        .into_iter()
        .chain([(b'e', 8), (b'f', 3), (b'g', 5), (b'h', 1)]);
    let expected: Vec<u8> = [118, 8]
        .into_iter()
        .chain(entries.flat_map(|(k, n)| [1, k, 125, n]))
        .collect();
    assert_eq!(encoder.to_vec(), expected);
    let mut text = String::new();
    map.to_json(&mut text);
    assert_eq!(text, r#"{"a":4,"b":7,"c":2,"d":6,"e":8,"f":3,"g":5,"h":1}"#);
}

#[test]
fn a_plain_map_gives_one_encoding_however_it_was_built() {
    let keys = ["zeta", "alpha", "10", "9", "é", "Z", "mid", ""];
    let mut bytes = HashSet::new();
    let mut texts = HashSet::new();
    for start in 0..32 {
        let inner: HashMap<String, Any> = (0..keys.len())
            .map(|i| keys[(start + i) % keys.len()])
            .map(|k| (k.to_string(), Any::String(k.into())))
            .collect();
        let outer = Any::Map(Arc::new(HashMap::from([
            ("inner".to_string(), Any::Map(Arc::new(inner.clone()))),
            (
                "list".to_string(),
                Any::Array(Arc::from([Any::Map(Arc::new(inner))])),
            ),
        ])));
        let mut encoder = EncoderV1::new();
        encoder.write_any(&outer);
        bytes.insert(encoder.to_vec());
        let mut text = String::new();
        outer.to_json(&mut text);
        texts.insert(text);
    }
    assert_eq!(bytes.len(), 1);
    assert_eq!(texts.len(), 1);
}

#[test]
fn bytes_in_a_writers_key_order_still_load_with_every_value() {
    let expected = include_str!("fixtures/raw_objects.json");
    let expected: serde_json::Value = serde_json::from_str(expected).unwrap();
    assert_eq!(values(&decoded(&writer_bytes())), expected);
}

#[test]
fn a_round_trip_keeps_every_value_and_then_keeps_the_bytes() {
    let first = encoded(&decoded(&writer_bytes()));
    assert_ne!(first, writer_bytes());
    assert_eq!(values(&decoded(&first)), values(&decoded(&writer_bytes())));
    for _ in 0..20 {
        assert_eq!(encoded(&decoded(&first)), first);
    }
}

#[tokio::test]
async fn raw_objects_keep_their_bytes_across_saves_reloads_and_edits() {
    let store = MemoryStore::default();
    let doc = load(&store, "raw").await;
    doc.apply_update(&writer_bytes(), None).unwrap();
    let served = doc.as_update();
    save(&doc).await;
    drop(doc);
    for _ in 0..5 {
        assert_eq!(load(&store, "raw").await.as_update(), served);
    }

    let doc = load(&store, "raw").await;
    {
        let awareness = doc.awareness();
        let guard = awareness.write().unwrap();
        let mut txn = guard.doc.transact_mut();
        let storage = txn.get_or_insert_map("storage");
        let nested = HashMap::from([
            ("y".to_string(), Any::Bool(true)),
            ("x".to_string(), Any::Null),
        ]);
        let result = HashMap::from([
            ("status".to_string(), Any::String("done".into())),
            ("count".to_string(), Any::Number(3.0)),
            ("nested".to_string(), Any::Map(Arc::new(nested))),
        ]);
        storage.insert(&mut txn, "extra", Any::Map(Arc::new(result)));
    }
    let edited = doc.as_update();
    assert_ne!(edited, served);
    save(&doc).await;
    drop(doc);
    for _ in 0..5 {
        assert_eq!(load(&store, "raw").await.as_update(), edited);
    }
}

#[tokio::test]
async fn a_doc_stored_in_another_key_order_serves_one_encoding_and_is_not_rewritten_by_loads() {
    let store = MemoryStore::default();
    {
        let kv = SyncKv::new(store_of(&store), "old", || ()).await.unwrap();
        kv.push_update(DOC_NAME, &writer_bytes()).unwrap();
        kv.persist().await.unwrap();
    }
    let stored = store.get("old/data.ysweet").await.unwrap().unwrap();

    let mut served = HashSet::new();
    for _ in 0..6 {
        let doc = load(&store, "old").await;
        served.insert(doc.as_update());
        doc.sync_kv().persist().await.unwrap();
    }
    assert_eq!(served.len(), 1);
    assert_eq!(store.get("old/data.ysweet").await.unwrap().unwrap(), stored);
    let served = served.into_iter().next().unwrap();
    assert_eq!(values(&decoded(&served)), values(&decoded(&writer_bytes())));
}
