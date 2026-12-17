//! The `storage` root map as JSON text, keys in the order yjs `toJSON()` gives after decoding
//! the same update into a new `Y.Doc`. A value whose JSON round trip would not give back what
//! yjs holds in memory stops the read with a [Refusal], so the caller reads the update.
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};
use yrs::block::DIFFERS_FROM_YJS;
use yrs::{updates::decoder::Decode, Any, Array, Doc, GetString, Map, Out, ReadTxn};
use yrs::{Options, Transact, Update};

/// Deeper values are refused rather than risk the walk overflowing the thread's stack.
const MAX_DEPTH: usize = 512;

/// Why a document's `storage` map cannot be written as JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// The bytes do not decode, or yrs panics on them.
    Undecodable,
    /// yrs integrated the update differently from yjs (see `yrs.patch`).
    DiffersFromYjs,
    /// The document has no `storage` root map.
    NoStorageMap,
    /// NaN or an infinity in a plain value.
    NonFiniteNumber,
    /// A plain object with two or more keys: its key order is not known.
    MultiKeyObject,
    /// Undefined, a bigint or binary data in a plain value.
    UnsupportedPlainValue,
    /// An entry holding undefined where the web reads it as present (see [Place]).
    UndefinedEntry,
    /// A key named `__proto__`.
    ProtoKey,
    /// Nesting deeper than [MAX_DEPTH].
    TooDeep,
    /// An XML type, a sub-document or an untyped reference.
    UnsupportedType,
}

impl Rule {
    pub fn name(self) -> &'static str {
        match self {
            Rule::Undecodable => "undecodable",
            Rule::DiffersFromYjs => "differs-from-yjs",
            Rule::NoStorageMap => "no-storage-map",
            Rule::NonFiniteNumber => "non-finite-number",
            Rule::MultiKeyObject => "multi-key-object",
            Rule::UnsupportedPlainValue => "unsupported-plain-value",
            Rule::UndefinedEntry => "undefined-entry",
            Rule::ProtoKey => "proto-key",
            Rule::TooDeep => "too-deep",
            Rule::UnsupportedType => "unsupported-type",
        }
    }
}

/// Field and collection names of the Dalus model that a [Refusal] path shows as they are, until
/// the path passes a masked key or a field of [SCRIPT_OUTPUT_KEYS]. Every other key is shown
/// only by its length, so no key that a user or a script chose (ids, variable names, keys of
/// script output) reaches the log.
#[rustfmt::skip]
const SHOWN_KEYS: &[&str] = &[
    // Collections of the `storage` map (getDefaultStorage and normalizeStorage of the web).
    "_appliedMigrations", "actions", "actors", "cases", "connections", "controlFlows",
    "customColorGroups", "customConnections", "customRequirementColumns",
    "customRequirementTags", "customRequirementTypes", "customUnits", "documents", "edges",
    "elementCount", "flows", "globalVariableIds", "hazards", "nodes", "operationalEnvironment",
    "parts", "ports", "programPhase", "requirements", "stakeholderNeeds", "stakeholders",
    "states", "steps", "subjects", "testCases", "tradeStudies", "transitions", "variables",
    // Fields of elements, nodes and edges.
    "animated", "attributeIds", "attributes", "childPosition", "color", "createdAt",
    "customFields", "data", "dataType", "deletable", "description", "draggable", "dragging",
    "edgeType", "expanded", "expression", "extent", "failureModes", "handles", "height",
    "hidden", "id", "inputs", "isExecuting", "isParent", "kind", "label", "markerEnd",
    "markerStart", "measured", "name", "notes", "outputs", "parentId", "position",
    "positionAbsolute", "selected", "source", "sourceHandle", "status", "style",
    "successCriteria", "tags", "target", "targetHandle", "text", "title", "type", "unit",
    "updatedAt", "value", "variableId", "variableType", "viewMode", "width", "x", "y", "zIndex",
    // Fields of requirements that writers set as plain values.
    "attachments", "constraints", "customerId", "externalLinks", "jiraLink", "priority",
    "rationale", "statement", "verification", "verifications",
    // Fields of action nodes that hold script code and output.
    "actionJobResultId", "analysisResult", "code", "lastExecutionContext",
    "lastExecutionResult", "line_charts", "pie_charts", "script", "tables",
];

/// Fields of [SHOWN_KEYS] whose content a script writes, with keys that the script chose.
const SCRIPT_OUTPUT_KEYS: &[&str] = &[
    "analysisResult",
    "lastExecutionContext",
    "lastExecutionResult",
    "line_charts",
    "pie_charts",
    "tables",
];

/// One step from a value up to its parent, kept leaf first while a refusal unwinds.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Key(&'static str),
    /// A key that is not in [SHOWN_KEYS], by its length in characters.
    MaskedKey(usize),
    Item(usize),
}

/// Shown in a path at most; a deeper path ends with the count of the steps left out.
const MAX_SHOWN_STEPS: usize = 12;

/// The first value, in document order, that stopped a JSON build: the rule it broke, the kind
/// of value it is, and where it sits under `storage`. It holds no key or value of the document
/// except the names in [SHOWN_KEYS].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub rule: Rule,
    /// The kind of the refused value, for example `undefined`, `object`, `nan` or `y-xml-text`.
    pub kind: &'static str,
    steps: Vec<Step>,
}

impl Refusal {
    fn new(rule: Rule, kind: &'static str) -> Self {
        Refusal {
            rule,
            kind,
            steps: Vec::new(),
        }
    }

    fn under_key(mut self, key: &str) -> Self {
        let step = match SHOWN_KEYS.iter().find(|&&shown| shown == key) {
            Some(&shown) => Step::Key(shown),
            None => Step::MaskedKey(key.chars().count()),
        };
        self.steps.push(step);
        self
    }

    fn under_item(mut self, index: usize) -> Self {
        self.steps.push(Step::Item(index));
        self
    }

    /// Where the value sits under `storage`, for example `nodes[3].data.lastExecutionResult.*6`:
    /// `*6` is a key of 6 characters, `[3]` an array position. A key is shown by name only
    /// when it is in [SHOWN_KEYS] and no key above it is masked or in [SCRIPT_OUTPUT_KEYS].
    /// Empty for a refusal of the whole document.
    pub fn path(&self) -> String {
        self.render(true)
    }

    /// [Refusal::path] with every array position left out (`nodes[].value`), so a value that
    /// only moves to another position keeps its place.
    pub fn place(&self) -> String {
        self.render(false)
    }

    fn render(&self, positions: bool) -> String {
        let mut path = String::new();
        let mut masked = false;
        for (i, step) in self.steps.iter().rev().take(MAX_SHOWN_STEPS).enumerate() {
            let dot = if i > 0 { "." } else { "" };
            let _ = match step {
                Step::Key(k) if masked => write!(path, "{dot}*{}", k.chars().count()),
                Step::Key(k) => write!(path, "{dot}{k}"),
                Step::MaskedKey(len) => write!(path, "{dot}*{len}"),
                Step::Item(index) if positions => write!(path, "[{index}]"),
                Step::Item(_) => write!(path, "[]"),
            };
            masked |= match step {
                Step::Key(k) => SCRIPT_OUTPUT_KEYS.contains(k),
                Step::MaskedKey(_) => true,
                Step::Item(_) => false,
            };
        }
        let left_out = self.steps.len().saturating_sub(MAX_SHOWN_STEPS);
        if left_out > 0 {
            let _ = write!(path, "(+{left_out})");
        }
        path
    }
}

fn any_kind(a: &Any) -> &'static str {
    match a {
        Any::Null => "null",
        Any::Undefined => "undefined",
        Any::Bool(_) => "bool",
        Any::Number(n) if n.is_nan() => "nan",
        Any::Number(n) if *n == f64::INFINITY => "infinity",
        Any::Number(n) if *n == f64::NEG_INFINITY => "-infinity",
        Any::Number(_) => "number",
        Any::BigInt(_) => "bigint",
        Any::String(_) => "string",
        Any::Buffer(_) => "binary",
        Any::Array(_) => "array",
        Any::Map(_) => "object",
    }
}

fn out_kind(v: &Out) -> &'static str {
    match v {
        Out::Any(a) => any_kind(a),
        Out::YText(_) => "y-text",
        Out::YArray(_) => "y-array",
        Out::YMap(_) => "y-map",
        Out::YXmlElement(_) => "y-xml-element",
        Out::YXmlFragment(_) => "y-xml-fragment",
        Out::YXmlText(_) => "y-xml-text",
        Out::YDoc(_) => "y-doc",
        _ => "untyped-ref",
    }
}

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

type Written = Result<(), Refusal>;

fn write_str(s: &str, out: &mut Vec<u8>) {
    serde_json::to_writer(&mut *out, s).expect("a str always serializes");
}

fn write_finite(v: &impl serde::Serialize, out: &mut Vec<u8>) {
    serde_json::to_writer(&mut *out, v).expect("a bool or a finite number serializes");
}

/// Writes `k` and its colon; `kind` is the kind of the value under it.
fn write_key(k: &str, kind: &'static str, out: &mut Vec<u8>) -> Written {
    // yjs builds objects with `obj[key] = value`, which never creates an own `__proto__`.
    if k == "__proto__" {
        return Err(Refusal::new(Rule::ProtoKey, kind));
    }
    write_str(k, out);
    out.push(b':');
    Ok(())
}

/// Writes `items` between `brackets`; `write` gets each item with its position.
fn write_list<I>(
    out: &mut Vec<u8>,
    brackets: &[u8; 2],
    items: impl Iterator<Item = I>,
    mut write: impl FnMut(usize, I, &mut Vec<u8>) -> Written,
) -> Written {
    out.push(brackets[0]);
    for (i, item) in items.enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write(i, item, out)?;
    }
    out.push(brackets[1]);
    Ok(())
}

fn write_any(a: &Any, out: &mut Vec<u8>, depth: usize) -> Written {
    let refuse = |rule| Err(Refusal::new(rule, any_kind(a)));
    if depth > MAX_DEPTH {
        return refuse(Rule::TooDeep);
    }
    match a {
        Any::Null => out.extend_from_slice(b"null"),
        Any::Bool(b) => write_finite(b, out),
        Any::Number(n) if n.is_finite() => write_finite(n, out),
        Any::Number(_) => return refuse(Rule::NonFiniteNumber),
        Any::String(s) => write_str(s, out),
        Any::Array(items) => write_list(out, b"[]", items.iter(), |i, v, out| {
            write_any(v, out, depth + 1).map_err(|r| r.under_item(i))
        })?,
        // Plain maps decode into a hash map, so their key order is only known with one key.
        Any::Map(m) if m.len() <= 1 => write_list(out, b"{}", m.iter(), |_, (k, v), out| {
            write_key(k, any_kind(v), out)
                .and_then(|()| write_any(v, out, depth + 1))
                .map_err(|r| r.under_key(k))
        })?,
        Any::Map(_) => return refuse(Rule::MultiKeyObject),
        Any::Undefined | Any::BigInt(_) | Any::Buffer(_) => {
            return refuse(Rule::UnsupportedPlainValue)
        }
    }
    Ok(())
}

fn write_out<T: ReadTxn>(
    v: &Out,
    txn: &T,
    out: &mut Vec<u8>,
    depth: usize,
    place: Place,
) -> Written {
    let refuse = |rule| Err(Refusal::new(rule, out_kind(v)));
    if depth > MAX_DEPTH {
        return refuse(Rule::TooDeep);
    }
    match v {
        Out::Any(a) => write_any(a, out, depth)?,
        Out::YText(t) => write_str(&t.get_string(txn), out),
        Out::YArray(arr) => write_list(out, b"[]", arr.iter(txn), |i, v, out| {
            let place = below(place, None);
            write_out(&v, txn, out, depth + 1, place).map_err(|r| r.under_item(i))
        })?,
        // Clearing a field writes undefined. JSON.stringify drops it, and the web's own reads
        // already pass storage through one, so the field is left out where that is all it does.
        Out::YMap(m) => {
            let mut refused = None;
            let set = m.iter(txn).filter(|(k, v)| {
                let undefined = matches!(v, Out::Any(Any::Undefined));
                let read = matches!((place, *k), (Place::Storage | Place::Entries, _))
                    || (place, *k) == (Place::Port, "attributeIds");
                if undefined && read && refused.is_none() {
                    let r = Refusal::new(Rule::UndefinedEntry, "undefined");
                    refused = Some(r.under_key(k));
                }
                !undefined
            });
            let written = write_list(out, b"{}", set, |_, (k, v), out| {
                let (kind, place) = (out_kind(&v), below(place, Some(k)));
                write_key(k, kind, out)
                    .and_then(|()| write_out(&v, txn, out, depth + 1, place))
                    .map_err(|r| r.under_key(k))
            });
            // An undefined entry the walk passed comes before a refusal further on.
            if let Some(r) = refused {
                return Err(r);
            }
            written?
        }
        // XML types, sub-documents and untyped references.
        _ => return refuse(Rule::UnsupportedType),
    }
    Ok(())
}

/// A fresh document decoded from `update` (a full-state v1 update), or the refusal when the
/// bytes do not decode or yrs integrated them differently from yjs.
pub fn decode(update: &[u8]) -> Result<Doc, Refusal> {
    let undecodable = || Refusal::new(Rule::Undecodable, "update");
    let update = Update::decode_v1(update).map_err(|_| undecodable())?;
    // Deleted content is never read here, so collecting it would be wasted work.
    let doc = Doc::with_options(Options {
        skip_gc: true,
        ..Options::default()
    });
    DIFFERS_FROM_YJS.with(|differs| differs.set(false));
    // yrs panics on some damaged documents; yjs cannot read those either.
    catch_unwind(AssertUnwindSafe(|| doc.transact_mut().apply_update(update)))
        .map_err(|_| undecodable())?;
    if DIFFERS_FROM_YJS.with(|differs| differs.get()) {
        return Err(Refusal::new(Rule::DiffersFromYjs, "update"));
    }
    Ok(doc)
}

/// JSON text of the document's `storage` map, or the refusal when there is no such map or it
/// holds a value JSON cannot carry exactly.
pub fn storage_json(doc: &Doc) -> Result<Vec<u8>, Refusal> {
    let txn = doc.transact();
    let mut out = Vec::new();
    let storage = txn
        .get_map("storage")
        .ok_or_else(|| Refusal::new(Rule::NoStorageMap, "missing"))?;
    write_out(&Out::YMap(storage), &txn, &mut out, 0, Place::Storage).map(|()| out)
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

    fn built(update: &[u8]) -> Result<String, Refusal> {
        storage_json(&decode(update)?).map(|b| String::from_utf8(b).unwrap())
    }

    fn json_of(update: &[u8]) -> Option<String> {
        built(update).ok()
    }

    fn refusal(build: impl FnOnce(&mut yrs::TransactionMut, MapRef)) -> Result<String, Refusal> {
        let doc = Doc::new();
        let storage = doc.get_or_insert_map("storage");
        build(&mut doc.transact_mut(), storage);
        built(&full(&doc))
    }

    fn json(build: impl FnOnce(&mut yrs::TransactionMut, MapRef)) -> Option<String> {
        refusal(build).ok()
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

    /// The rule, value kind and path of a build's refusal; `None` when it is served.
    fn why(r: Result<String, Refusal>) -> Option<(&'static str, &'static str, String)> {
        r.err().map(|r| (r.rule.name(), r.kind, r.path()))
    }

    #[test]
    fn refuses_values_json_cannot_carry_exactly() {
        let refused = |rule, kind, path: &str| Some((rule, kind, path.to_string()));
        let at_k = |value: Any| why(refusal(|t, s| drop(s.insert(t, "k", value))));
        let plain = |json: &str| at_k(Any::from_json(json).unwrap());
        let bigint = refused("unsupported-plain-value", "bigint", "*1");
        assert_eq!(at_k(Any::BigInt(1)), bigint);
        let binary = refused("unsupported-plain-value", "binary", "*1");
        assert_eq!(at_k(Any::Buffer(vec![1u8, 2].into())), binary);
        let nan = refused("non-finite-number", "nan", "*1");
        assert_eq!(at_k(Any::Number(f64::NAN)), nan);
        let infinity = refused("non-finite-number", "infinity", "*1");
        assert_eq!(at_k(Any::Number(f64::INFINITY)), infinity);
        let object = refused("multi-key-object", "object", "*1");
        assert_eq!(plain(r#"{"a":1,"b":2}"#), object);
        let nested = refused("multi-key-object", "object", "*1.*4[1]");
        assert_eq!(plain(r#"{"only":[0,{"a":1,"b":2}]}"#), nested);
        let proto = refusal(|t, s| drop(s.insert(t, "__proto__", true)));
        assert_eq!(why(proto), refused("proto-key", "bool", "*9"));
        let xml = refusal(|t, s| drop(s.insert(t, "k", XmlFragmentPrelim::default())));
        let fragment = refused("unsupported-type", "y-xml-fragment", "*1");
        assert_eq!(why(xml), fragment);
        let subdoc = refusal(|t, s| drop(s.insert(t, "k", Doc::new())));
        assert_eq!(why(subdoc), refused("unsupported-type", "y-doc", "*1"));
        let undefined_item = refusal(|t, s| {
            let a = s.insert(t, "k", ArrayPrelim::default());
            a.push_back(t, Any::Undefined);
        });
        let undefined = refused("unsupported-plain-value", "undefined", "*1[0]");
        assert_eq!(why(undefined_item), undefined);
        let nest = |levels| {
            refusal(|t, mut m| {
                for _ in 0..levels {
                    m = m.insert(t, "nodes", MapPrelim::default());
                }
            })
        };
        assert!(nest(MAX_DEPTH).is_ok());
        // Only the first steps of a deep path are shown, and the count of the others.
        let path = format!("{}(+501)", ["nodes"; MAX_SHOWN_STEPS].join("."));
        let deep = refused("too-deep", "y-map", &path);
        assert_eq!(why(nest(MAX_DEPTH + 1)), deep);
        assert_eq!(why(nest(20_000)), deep);
        let no_storage = refused("no-storage-map", "missing", "");
        assert_eq!(why(built(&full(&Doc::new()))), no_storage);
    }

    #[test]
    fn refuses_undefined_only_where_the_web_reads_it() {
        // A dotted path from `storage` to an entry holding undefined; `[]` is an array's item.
        let undefined_at = |path: &str| {
            refusal(|t, mut m| {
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
        let refused = |path: &str| Err(("undefined-entry", "undefined", path.into()));
        let reason = |r: &Refusal| (r.rule.name(), r.kind, r.path());
        for (path, expected) in [
            ("nodes", refused("nodes")),
            ("anything", refused("*8")),
            ("variables.v1", refused("variables.*2")),
            ("customConnections.c1", refused("customConnections.*2")),
            ("ports[].attributeIds", refused("ports[0].attributeIds")),
            ("ports[].parentId", Ok(r#"{"ports":[{}]}"#)),
            ("nodes[].attributeIds", Ok(r#"{"nodes":[{}]}"#)),
            ("variables.v1.unit", Ok(r#"{"variables":{"v1":{}}}"#)),
            ("other.v1", Ok(r#"{"other":{}}"#)),
        ] {
            let got = undefined_at(path);
            assert_eq!(got.as_deref().map_err(reason), expected, "{path}");
        }
    }

    #[test]
    fn a_refusal_names_the_first_refused_value_and_masks_every_other_key() {
        let two_refused = |undefined_first: bool| {
            refusal(|t, s| {
                s.insert(t, "elementCount", 1.0);
                if undefined_first {
                    s.insert(t, "kundenProjekt", Any::Undefined);
                }
                let nodes = s.insert(t, "nodes", ArrayPrelim::default());
                let node = nodes.push_back(t, MapPrelim::default());
                node.insert(t, "Geheim-Name", f64::NAN);
                if !undefined_first {
                    s.insert(t, "kundenProjekt", Any::Undefined);
                }
            })
        };
        let undefined = Some(("undefined-entry", "undefined", "*13".into()));
        assert_eq!(why(two_refused(true)), undefined);
        let nan = Some(("non-finite-number", "nan", "nodes[0].*11".into()));
        assert_eq!(why(two_refused(false)), nan);

        // A key a customer chose, deep in script output, under schema names and array positions.
        let secret = "Orionis-Thruster-7";
        let got = refusal(|t, s| {
            let nodes = s.insert(t, "nodes", ArrayPrelim::default());
            nodes.push_back(t, MapPrelim::default());
            let node = nodes.push_back(t, MapPrelim::default());
            let data = node.insert(t, "data", MapPrelim::default());
            let output = format!(r#"{{"{secret}":[1,{{"x":2,"y":3}}]}}"#);
            data.insert(t, "lastExecutionResult", Any::from_json(&output).unwrap());
        });
        let place = got.as_ref().unwrap_err().place();
        assert_eq!(place, "nodes[].data.lastExecutionResult.*18[]");
        let (rule, kind, path) = why(got).unwrap();
        assert_eq!((rule, kind), ("multi-key-object", "object"));
        assert_eq!(path, "nodes[1].data.lastExecutionResult.*18[1]");
        assert!(!path.contains("Orionis") && !path.contains(secret));
        assert!(SHOWN_KEYS.iter().all(|k| !k.starts_with('*')));
    }

    #[test]
    fn a_refusal_masks_shown_names_below_script_output_and_below_a_masked_key() {
        // Script output whose keys a customer chose, also when they equal a shown name.
        let under_node_data = |field: &str, output: &str| {
            let got = refusal(|t, s| {
                let nodes = s.insert(t, "nodes", ArrayPrelim::default());
                let node = nodes.push_back(t, MapPrelim::default());
                let data = node.insert(t, "data", MapPrelim::default());
                data.insert(t, field, Any::from_json(output).unwrap());
            });
            why(got).unwrap().2
        };
        let output = r#"{"status":{"data":{"ok":1,"n":2}}}"#;
        for field in [
            "lastExecutionResult",
            "lastExecutionContext",
            "analysisResult",
        ] {
            let path = format!("nodes[0].data.{field}.*6.*4");
            assert_eq!(under_node_data(field, output), path);
        }
        let table = r#"[{"data":[{"status":{"a":1,"b":2}}]}]"#;
        for field in ["tables", "line_charts", "pie_charts"] {
            let path = format!("nodes[0].data.{field}[0].*4[0].*6");
            assert_eq!(under_node_data(field, table), path);
        }
        // Below a key that is masked, a shown name is masked too.
        let got = refusal(|t, s| {
            let variables = s.insert(t, "variables", MapPrelim::default());
            let entry = variables.insert(t, "Kunde-Wert", MapPrelim::default());
            let value = entry.insert(t, "value", MapPrelim::default());
            value.insert(t, "status", f64::NAN);
        });
        assert_eq!(why(got).unwrap().2, "variables.*10.*5.*6");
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
        let rule = |h: &str| built(&hex(h)).unwrap_err().rule;
        assert_eq!(rule("ffff"), Rule::Undecodable);
        assert_eq!(rule(map_text), Rule::DiffersFromYjs);
        assert_eq!(rule(array_text), Rule::DiffersFromYjs);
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
