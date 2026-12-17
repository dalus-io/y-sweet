//! One log line when the `storage` map of a document version cannot be served as JSON, so an
//! operator can see which rule refused it and where the value sits, without its content.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use y_sweet_core::doc_json::{Refusal, Rule};

/// How long a document's line holds back the next one with the same reason, unless
/// `Y_SWEET_JSON_REFUSAL_LOG_SECONDS` says otherwise (0: a line for every version).
const DEFAULT_INTERVAL: Duration = Duration::from_secs(600);

/// Documents remembered at most. Past it, the entries older than the interval are forgotten,
/// and all of them if that is not enough; a forgotten document only logs again sooner.
const MAX_DOCS: usize = 4096;

struct Logged {
    version: u64,
    rule: Rule,
    kind: &'static str,
    /// The path without array positions, so a value that only moved is the same reason.
    place: String,
    at: Instant,
    /// Refused builds of this document since this line that got no line of their own.
    held_back: u64,
}

pub(crate) struct JsonRefusalLog {
    interval: Duration,
    logged: Mutex<HashMap<String, Logged>>,
}

impl JsonRefusalLog {
    pub(crate) fn new(interval: Duration) -> Self {
        JsonRefusalLog {
            interval,
            logged: Mutex::default(),
        }
    }

    pub(crate) fn from_env() -> Self {
        let seconds = std::env::var("Y_SWEET_JSON_REFUSAL_LOG_SECONDS").ok();
        let seconds = seconds.and_then(|v| v.trim().parse().ok());
        let interval = seconds.map_or(DEFAULT_INTERVAL, Duration::from_secs);
        tracing::info!("JSON refusals logged at most every {interval:?} per document");
        Self::new(interval)
    }

    /// Records the outcome of one JSON build. A refusal is logged unless a line for the same
    /// version, or for the same reason within the interval, went out for this document; a
    /// served build clears the document, so its next refusal is logged at once. The reason is
    /// the rule, the kind and the path without array positions.
    pub(crate) fn build_done(
        &self,
        doc_id: &str,
        version: u64,
        update_hash: &str,
        update_bytes: usize,
        refusal: Option<&Refusal>,
    ) {
        let mut logged = self.logged.lock().unwrap();
        let Some(refusal) = refusal else {
            logged.remove(doc_id);
            return;
        };
        let place = refusal.place();
        let now = Instant::now();
        if let Some(last) = logged.get_mut(doc_id) {
            let reason = (refusal.rule, refusal.kind, place.as_str());
            let same = (last.rule, last.kind, last.place.as_str()) == reason;
            if last.version == version || (same && now.duration_since(last.at) < self.interval) {
                last.held_back += 1;
                return;
            }
        }
        let held_back = logged.remove(doc_id).map_or(0, |last| last.held_back);
        if logged.len() >= MAX_DOCS {
            logged.retain(|_, last| now.duration_since(last.at) < self.interval);
            if logged.len() >= MAX_DOCS {
                logged.clear();
            }
        }
        let entry = Logged {
            version,
            rule: refusal.rule,
            kind: refusal.kind,
            place,
            at: now,
            held_back: 0,
        };
        logged.insert(doc_id.to_owned(), entry);
        drop(logged);
        // Ids, a size, a hash prefix and names from a fixed list only: never doc content.
        tracing::info!(
            doc_id,
            version,
            rule = refusal.rule.name(),
            kind = refusal.kind,
            path = %refusal.path(),
            update_bytes,
            update_hash8 = update_hash.get(..8).unwrap_or(update_hash),
            held_back,
            "as-json refused this doc version; readers fall back to as-update"
        );
    }
}

/// The lines of this log that tests emitted, read from a subscriber that formats them as the
/// server's own does.
#[cfg(test)]
pub(crate) mod captured {
    use std::io::Write;
    use std::sync::{Mutex, OnceLock};

    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    struct Line(Vec<u8>);

    impl Write for Line {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Line {
        fn drop(&mut self) {
            let line = String::from_utf8_lossy(&self.0).trim_end().to_string();
            LINES.lock().unwrap().push(line);
        }
    }

    /// Every captured line that holds `needle`, in the order they were logged.
    pub(crate) fn lines_with(needle: &str) -> Vec<String> {
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_env_filter("y_sweet::json_refusal_log=info")
                .with_writer(|| Line(Vec::new()))
                .finish();
            tracing::subscriber::set_global_default(subscriber).unwrap();
        });
        let lines = LINES.lock().unwrap();
        lines
            .iter()
            .filter(|l| l.contains(needle))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use y_sweet_core::doc_json::{decode, storage_json};
    use yrs::{Doc, Map, ReadTxn, Transact};

    fn refusal(value: f64) -> Refusal {
        let doc = Doc::new();
        let storage = doc.get_or_insert_map("storage");
        storage.insert(&mut doc.transact_mut(), "kundenWert", value);
        let txn = doc.transact();
        let update = txn.encode_state_as_update_v1(&Default::default());
        storage_json(&decode(&update).unwrap()).unwrap_err()
    }

    #[test]
    fn holds_back_a_repeat_until_the_interval_passes_or_the_reason_changes() {
        captured::lines_with("");
        let log = JsonRefusalLog::new(Duration::from_millis(200));
        let (nan, infinity) = (refusal(f64::NAN), refusal(f64::INFINITY));
        let doc = "log-unit-doc";
        let hash = "0123456789abcdef";
        log.build_done(doc, 1, hash, 10, Some(&nan));
        log.build_done(doc, 1, hash, 10, Some(&nan)); // same version
        log.build_done(doc, 2, hash, 10, Some(&nan)); // same reason, within the interval
        log.build_done(doc, 3, hash, 10, Some(&infinity)); // a new reason
        std::thread::sleep(Duration::from_millis(250));
        log.build_done(doc, 4, hash, 10, Some(&infinity)); // the interval has passed
        log.build_done(doc, 5, hash, 10, None); // served
        log.build_done(doc, 6, hash, 10, Some(&infinity)); // refused again
        let lines = captured::lines_with(doc);
        assert_eq!(lines.len(), 4, "{lines:#?}");
        let first = concat!(
            r#"version=1 rule="non-finite-number" kind="nan" path=*10 update_bytes=10 "#,
            r#"update_hash8="01234567" held_back=0"#
        );
        assert!(lines[0].contains(first), "{}", lines[0]);
        let has = |i: usize, text: &str| lines[i].contains(text);
        let infinity = r#"version=3 rule="non-finite-number" kind="infinity""#;
        assert!(has(1, infinity) && has(1, "held_back=2"));
        assert!(has(2, "version=4") && has(2, "held_back=0"));
        assert!(has(3, "version=6") && has(3, "held_back=0"));
        let clean = |l: &String| l.contains("INFO") && !l.contains("kundenWert");
        assert!(lines.iter().all(clean));
    }

    /// The refusal of a NaN in the node at `position` of `nodes`.
    fn refusal_in_node(position: usize) -> Refusal {
        use yrs::{Array, ArrayPrelim, MapPrelim};
        let doc = Doc::new();
        let storage = doc.get_or_insert_map("storage");
        let mut txn = doc.transact_mut();
        let nodes = storage.insert(&mut txn, "nodes", ArrayPrelim::default());
        for _ in 0..position {
            nodes.push_back(&mut txn, MapPrelim::default());
        }
        let node = nodes.push_back(&mut txn, MapPrelim::default());
        node.insert(&mut txn, "value", f64::NAN);
        drop(txn);
        let update = doc
            .transact()
            .encode_state_as_update_v1(&Default::default());
        storage_json(&decode(&update).unwrap()).unwrap_err()
    }

    #[test]
    fn a_value_that_only_moves_to_another_position_is_held_back() {
        captured::lines_with("");
        let log = JsonRefusalLog::new(Duration::from_secs(600));
        let doc = "log-moved-doc";
        let hash = "0123456789abcdef";
        log.build_done(doc, 1, hash, 10, Some(&refusal_in_node(20)));
        log.build_done(doc, 2, hash, 10, Some(&refusal_in_node(19))); // a node before it went
        log.build_done(doc, 3, hash, 10, Some(&refusal_in_node(21))); // a node before it came
        let lines = captured::lines_with(doc);
        assert_eq!(lines.len(), 1, "{lines:#?}");
        assert!(lines[0].contains("path=nodes[20].value "), "{}", lines[0]);
    }
}
