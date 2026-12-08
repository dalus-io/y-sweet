//! The `storage` root map as JSON text, keys in the order yjs `toJSON()` gives after decoding
//! the same update into a new `Y.Doc`. A value whose JSON round trip would not give back what
//! yjs holds in memory makes the whole read return `None`, so the caller reads the update.
use sha2::{Digest, Sha256};
use std::panic::{catch_unwind, AssertUnwindSafe};
use yrs::block::DIFFERS_FROM_YJS;
use yrs::{updates::decoder::Decode, Any, Array, Doc, GetString, Map, Out, ReadTxn};
use yrs::{Options, Transact, Update};

/// Deeper values are refused rather than risk the walk overflowing the thread's stack.
const MAX_DEPTH: usize = 512;

/// Where a value sits under `storage`. The web reads an entry holding undefined differently from
/// a missing one in three places: a top-level key and a port's `attributeIds` (normalizing sets
/// them after a spread, so a present key keeps its position), and an entry of `variables` or
/// `customConnections` (its shape check rejects it). Elsewhere the entry is left out.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    Storage,
    Entries,
    Ports,
    Port,
    Other,
}

/// The place of a map entry under `key`, or of an array item when `key` is `None`.
fn below(place: Place, key: Option<&str>) -> Place {
    match (place, key) {
        (Place::Storage, Some("variables" | "customConnections")) => Place::Entries,
        (Place::Storage, Some("ports")) => Place::Ports,
        (Place::Ports, None) => Place::Port,
        _ => Place::Other,
    }
}

fn write_str(s: &str, out: &mut Vec<u8>) {
    serde_json::to_writer(&mut *out, s).expect("a str always serializes");
}

fn write_key(k: &str, out: &mut Vec<u8>) -> Option<()> {
    // yjs builds objects with `obj[key] = value`, which never creates an own `__proto__`.
    (k != "__proto__").then_some(())?;
    write_str(k, out);
    out.push(b':');
    Some(())
}

fn write_list<I>(
    out: &mut Vec<u8>,
    brackets: &[u8; 2],
    items: impl Iterator<Item = I>,
    mut write: impl FnMut(I, &mut Vec<u8>) -> Option<()>,
) -> Option<()> {
    out.push(brackets[0]);
    for (i, item) in items.enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write(item, out)?;
    }
    out.push(brackets[1]);
    Some(())
}

fn write_any(a: &Any, out: &mut Vec<u8>, depth: usize) -> Option<()> {
    (depth <= MAX_DEPTH).then_some(())?;
    match a {
        Any::Null => out.extend_from_slice(b"null"),
        Any::Bool(b) => serde_json::to_writer(&mut *out, b).ok()?,
        Any::Number(n) if n.is_finite() => serde_json::to_writer(&mut *out, n).ok()?,
        Any::String(s) => write_str(s, out),
        Any::Array(items) => write_list(out, b"[]", items.iter(), |v, out| {
            write_any(v, out, depth + 1)
        })?,
        // Plain maps decode into a hash map, so their key order is only known with one key.
        Any::Map(m) if m.len() <= 1 => write_list(out, b"{}", m.iter(), |(k, v), out| {
            write_key(k, out).and_then(|()| write_any(v, out, depth + 1))
        })?,
        // Undefined, bigint, binary, non-finite numbers, multi-key plain maps.
        _ => return None,
    }
    Some(())
}

fn write_out<T: ReadTxn>(
    v: &Out,
    txn: &T,
    out: &mut Vec<u8>,
    depth: usize,
    place: Place,
) -> Option<()> {
    (depth <= MAX_DEPTH).then_some(())?;
    match v {
        Out::Any(a) => write_any(a, out, depth)?,
        Out::YText(t) => write_str(&t.get_string(txn), out),
        Out::YArray(arr) => write_list(out, b"[]", arr.iter(txn), |v, out| {
            write_out(&v, txn, out, depth + 1, below(place, None))
        })?,
        // Clearing a field writes undefined. JSON.stringify drops it, and the web's own reads
        // already pass storage through one, so the field is left out where that is all it does.
        Out::YMap(m) => {
            let mut refused = false;
            let set = m.iter(txn).filter(|(k, v)| {
                let undefined = matches!(v, Out::Any(Any::Undefined));
                let kept = matches!((place, *k), (Place::Storage | Place::Entries, _));
                refused |= undefined && (kept || (place, *k) == (Place::Port, "attributeIds"));
                !undefined
            });
            write_list(out, b"{}", set, |(k, v), out| {
                write_key(k, out)
                    .and_then(|()| write_out(&v, txn, out, depth + 1, below(place, Some(k))))
            })?;
            (!refused).then_some(())?
        }
        // XML types, sub-documents and untyped references.
        _ => return None,
    }
    Some(())
}

/// A fresh document decoded from `update` (a full-state v1 update), or `None` when the
/// bytes do not decode or yrs integrated them differently from yjs.
pub fn decode(update: &[u8]) -> Option<Doc> {
    let update = Update::decode_v1(update).ok()?;
    // Deleted content is never read here, so collecting it would be wasted work.
    let doc = Doc::with_options(Options {
        skip_gc: true,
        ..Options::default()
    });
    DIFFERS_FROM_YJS.with(|differs| differs.set(false));
    // yrs panics on some damaged documents; yjs cannot read those either.
    catch_unwind(AssertUnwindSafe(|| doc.transact_mut().apply_update(update))).ok()?;
    (!DIFFERS_FROM_YJS.with(|differs| differs.get())).then_some(doc)
}

/// JSON text of the document's `storage` map, or `None` when there is no such map or it
/// holds a value JSON cannot carry exactly.
pub fn storage_json(doc: &Doc) -> Option<Vec<u8>> {
    let txn = doc.transact();
    let mut out = Vec::new();
    let storage = Out::YMap(txn.get_map("storage")?);
    write_out(&storage, &txn, &mut out, 0, Place::Storage).map(|()| out)
}

/// Hex SHA-256 of the update bytes; changes exactly when the encoded document changes.
pub fn update_hash(update: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&Sha256::digest(update))
}

#[cfg(test)]
mod tests {
    use super::*;
    use yrs::{ArrayPrelim, MapPrelim, MapRef, TextPrelim, XmlFragmentPrelim};

    fn full(doc: &Doc) -> Vec<u8> {
        doc.transact()
            .encode_state_as_update_v1(&Default::default())
    }

    fn json_of(update: &[u8]) -> Option<String> {
        storage_json(&decode(update)?).map(|b| String::from_utf8(b).unwrap())
    }

    fn json(build: impl FnOnce(&mut yrs::TransactionMut, MapRef)) -> Option<String> {
        let doc = Doc::new();
        let storage = doc.get_or_insert_map("storage");
        build(&mut doc.transact_mut(), storage);
        json_of(&full(&doc))
    }

    #[test]
    fn writes_each_value_kind_in_insertion_order() {
        let got = json(|txn, s| {
            s.insert(txn, "zeta", TextPrelim::new("caf\u{e9} \u{1f600} \"q\""));
            let m = s.insert(txn, "map", MapPrelim::default());
            m.insert(txn, "b", true);
            m.insert(txn, "a", Any::Null);
            m.insert(txn, "b", false); // overwrite keeps the first position
            m.insert(txn, "cleared", Any::Undefined);
            let a = s.insert(txn, "arr", ArrayPrelim::default());
            a.push_back(txn, 1.5);
            a.push_back(txn, MapPrelim::default());
            a.push_back(txn, TextPrelim::new("t"));
            s.insert(txn, "nums", Any::from_json("[-0.0,1e21,5e-324]").unwrap());
            s.insert(txn, "big", 9007199254740991.0);
            let plain = Any::from_json(r#"{"only":[1,"x",{"y":null}]}"#).unwrap();
            s.insert(txn, "plain", plain);
            s.insert(txn, "gone", "x");
            s.remove(txn, "gone");
        });
        assert_eq!(
            got.as_deref(),
            Some(concat!(
                r#"{"zeta":"café 😀 \"q\"","map":{"b":false,"a":null},"arr":[1.5,{},"t"],"#,
                r#""nums":[0.0,1e21,5e-324],"big":9007199254740991.0,"plain":{"only":[1.0,"x",{"y":null}]}}"#
            ))
        );
        // A whole -0 is encoded as an integer, which drops the sign (yjs reads it back as -0;
        // JSON.stringify writes both as 0). A float -0 keeps its sign through JSON.parse.
        let mut neg_zero = Vec::new();
        write_any(&Any::Number(-0.0), &mut neg_zero, 0).unwrap();
        assert_eq!(neg_zero, b"-0.0");
    }

    #[test]
    fn refuses_values_json_cannot_carry_exactly() {
        let refused: Vec<Box<dyn FnOnce(&mut yrs::TransactionMut, MapRef)>> = vec![
            Box::new(|t, s| drop(s.insert(t, "k", Any::BigInt(1)))),
            Box::new(|t, s| drop(s.insert(t, "k", Any::Buffer(vec![1u8, 2].into())))),
            Box::new(|t, s| drop(s.insert(t, "k", f64::NAN))),
            Box::new(|t, s| drop(s.insert(t, "k", f64::INFINITY))),
            Box::new(|t, s| drop(s.insert(t, "__proto__", true))),
            Box::new(|t, s| drop(s.insert(t, "k", Any::from_json(r#"{"a":1,"b":2}"#).unwrap()))),
            Box::new(|t, s| drop(s.insert(t, "k", XmlFragmentPrelim::default()))),
            Box::new(|t, s| drop(s.insert(t, "k", Doc::new()))),
            Box::new(|t, s| {
                let a = s.insert(t, "k", ArrayPrelim::default());
                a.push_back(t, Any::Undefined);
            }),
        ];
        for (i, build) in refused.into_iter().enumerate() {
            assert_eq!(json(build), None, "case {i}");
        }
        let nest = |levels| {
            json(|t, mut m| {
                for _ in 0..levels {
                    m = m.insert(t, "c", MapPrelim::default());
                }
            })
        };
        assert!(nest(MAX_DEPTH).is_some());
        assert_eq!(nest(MAX_DEPTH + 1), None);
        assert_eq!(nest(20_000), None);
    }

    #[test]
    fn refuses_undefined_only_where_the_web_reads_it() {
        // A dotted path from `storage` to an entry holding undefined; `[]` is an array's item.
        let undefined_at = |path: &str| {
            json(|t, mut m| {
                let (parents, last) = path.rsplit_once('.').unwrap_or(("", path));
                for k in parents.split_terminator('.') {
                    m = match k.strip_suffix("[]") {
                        Some(k) => m
                            .insert(t, k, ArrayPrelim::default())
                            .push_back(t, MapPrelim::default()),
                        None => m.insert(t, k, MapPrelim::default()),
                    };
                }
                m.insert(t, last, Any::Undefined);
            })
        };
        for (path, expected) in [
            ("nodes", None),
            ("anything", None),
            ("variables.v1", None),
            ("customConnections.c1", None),
            ("ports[].attributeIds", None),
            ("ports[].parentId", Some(r#"{"ports":[{}]}"#)),
            ("nodes[].attributeIds", Some(r#"{"nodes":[{}]}"#)),
            ("variables.v1.unit", Some(r#"{"variables":{"v1":{}}}"#)),
            ("other.v1", Some(r#"{"other":{}}"#)),
        ] {
            assert_eq!(undefined_at(path).as_deref(), expected, "{path}");
        }
    }

    #[test]
    fn refuses_a_decode_that_departs_from_yjs() {
        // yjs client 1 writes "a\u{1f680}b" and then z; yjs client 2 inserts "x" between the
        // emoji's halves. yjs decodes the server's state to "a\u{fffd}bx\u{fffd}".
        let hex = |s: &str| data_encoding::HEXLOWER.decode(s.as_bytes()).unwrap();
        let a = hex("0103010027010773746f72616765017402040001000661f09f9a806228010773746f72616765017a017d0100");
        let b = hex("01010200c401020103017800");
        let expected = "{\"t\":\"a\u{1f680}b\",\"z\":1.0}";
        assert_eq!(json_of(&a).as_deref(), Some(expected));
        let server = Doc::new();
        for u in [a, b] {
            server
                .transact_mut()
                .apply_update(Update::decode_v1(&u).unwrap());
        }
        assert_eq!(json_of(&full(&server)), None);
        // Bad bytes, then content yjs reads as {"k":"b"}, {"a":["a","b"]} and {"k":1}.
        let map_text = "0101010024010773746f72616765016b02616200";
        let array_text = "0102010027010773746f726167650161000400010002616200";
        let map_json = "0101010022010773746f72616765016b01013100";
        for h in ["ffff", map_text, array_text, map_json] {
            assert_eq!(json_of(&hex(h)), None, "{h}");
        }
    }

    #[test]
    fn key_order_matches_yjs_on_a_multi_client_doc() {
        // Six yjs clients with interleaved ids editing concurrently with partial syncs;
        // the expected text is JSON.stringify(storage.toJSON()) after a fresh yjs decode.
        let b64 = include_str!("fixtures/storage_order.update.b64").trim();
        let update = data_encoding::BASE64.decode(b64.as_bytes()).unwrap();
        let expected = include_str!("fixtures/storage_order.json").trim();
        assert_eq!(json_of(&update).as_deref(), Some(expected));
        assert_eq!(update_hash(&update).len(), 64);
        assert_ne!(update_hash(&update), update_hash(&update[1..]));
    }
}
