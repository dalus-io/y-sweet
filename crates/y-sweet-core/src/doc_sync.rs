#[cfg(feature = "sync")]
use crate::update_events::{observe_attributed_updates, UpdateCallback};
use crate::{
    auth::Actor,
    doc_connection::DOC_NAME,
    store::Store,
    sync::{actor_origin, awareness::Awareness},
    sync_kv::SyncKv,
};
use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use yrs::{updates::decoder::Decode, ReadTxn, StateVector, Subscription, Transact, Update};
use yrs_kvstore::DocOps;

pub struct DocWithSyncKv {
    awareness: Arc<RwLock<Awareness>>,
    sync_kv: Arc<SyncKv>,
    #[allow(unused)] // acts as RAII guard
    subscription: Subscription,
    #[cfg(feature = "sync")]
    #[allow(unused)] // acts as RAII guard
    update_subscription: Option<Subscription>,
    /// Changes whenever the document changes. Values come from one server-wide counter, so a
    /// value kept from a copy that has since unloaded never matches the copy loaded now.
    version: Arc<AtomicU64>,
    /// The last JSON build of the `storage` map; it goes away with this copy.
    storage_json: Arc<Mutex<Option<Arc<StorageJson>>>>,
}

/// One JSON build of a document's `storage` map: the document version it was taken from, the hex
/// SHA-256 of the update it decoded, and the JSON (`None` when it cannot be written exactly).
pub struct StorageJson {
    pub version: u64,
    pub update_hash: String,
    pub body: Option<bytes::Bytes>,
}

static NEXT_VERSION: AtomicU64 = AtomicU64::new(1);

fn next_version() -> u64 {
    NEXT_VERSION.fetch_add(1, Ordering::Relaxed)
}

impl DocWithSyncKv {
    pub fn awareness(&self) -> Arc<RwLock<Awareness>> {
        self.awareness.clone()
    }

    pub fn sync_kv(&self) -> Arc<SyncKv> {
        self.sync_kv.clone()
    }

    pub async fn new<F>(
        key: &str,
        store: Option<Arc<Box<dyn Store>>>,
        dirty_callback: F,
        skip_gc: bool,
        #[cfg(feature = "sync")] on_update: Option<UpdateCallback>,
    ) -> Result<Self>
    where
        F: Fn() + Send + Sync + 'static,
    {
        let sync_kv = SyncKv::new(store, key, dirty_callback)
            .await
            .context("Failed to create SyncKv")?;

        let sync_kv = Arc::new(sync_kv);
        let doc = yrs::Doc::with_options(yrs::Options {
            skip_gc,
            ..yrs::Options::default()
        });

        {
            let mut txn = doc.transact_mut();
            sync_kv
                .load_doc(DOC_NAME, &mut txn)
                .map_err(|_| anyhow!("Failed to load doc"))?;
        }

        let version = Arc::new(AtomicU64::new(next_version()));
        let storage_json: Arc<Mutex<Option<Arc<StorageJson>>>> = Arc::default();
        let subscription = {
            let sync_kv = sync_kv.clone();
            let (version, storage_json) = (version.clone(), storage_json.clone());
            doc.observe_update_v1(move |_, event| {
                // Runs under the document's write lock, and only when integrated content changes:
                // an update held back for a missing dependency does not get here until it arrives.
                // JSON reads integrated content only, so a build stays right while this holds.
                version.store(next_version(), Ordering::Relaxed);
                // The old build can no longer be served, so free it. Never wait for the slot
                // here; if it is busy, the new version alone stops the old build being served.
                if let Ok(mut kept) = storage_json.try_lock() {
                    *kept = None;
                }
                // Append only. Merging the log into the full state costs time in proportion to
                // the document size, so it runs before each save (SyncKv::compact) on a
                // blocking thread instead of here under the document write lock on every edit.
                sync_kv.push_update(DOC_NAME, &event.update).unwrap();
            })
            .map_err(|_| anyhow!("Failed to subscribe to updates"))?
        };

        // Registered after the initial load, so loading a doc from the store emits nothing.
        #[cfg(feature = "sync")]
        let update_subscription = match on_update {
            Some(on_update) => Some(
                observe_attributed_updates(&doc, key, on_update)
                    .map_err(|_| anyhow!("Failed to subscribe to attributed updates"))?,
            ),
            None => None,
        };

        let awareness = Arc::new(RwLock::new(Awareness::new(doc)));
        Ok(Self {
            awareness,
            sync_kv,
            subscription,
            #[cfg(feature = "sync")]
            update_subscription,
            version,
            storage_json,
        })
    }

    pub fn as_update(&self) -> Vec<u8> {
        state_as_update(&self.awareness)
    }

    /// The full update and the version of the state it encodes, read under one lock.
    pub fn as_update_with_version(&self) -> (Vec<u8>, u64) {
        let awareness_guard = self.awareness.read().unwrap();
        let version = self.version.load(Ordering::Relaxed);
        let txn = awareness_guard.doc.transact();
        (
            txn.encode_state_as_update_v1(&StateVector::default()),
            version,
        )
    }

    /// The kept JSON build if it is of the document's current version.
    pub fn kept_storage_json(&self) -> Option<Arc<StorageJson>> {
        let _guard = self.awareness.read().unwrap();
        let version = self.version.load(Ordering::Relaxed);
        let kept = self.storage_json.lock().unwrap();
        kept.as_ref().filter(|b| b.version == version).cloned()
    }

    pub fn storage_json(&self) -> Arc<Mutex<Option<Arc<StorageJson>>>> {
        self.storage_json.clone()
    }

    /// Applies a v1 update to the doc. When `actor` is given, the transaction is tagged with it
    /// so that update observers can attribute the change.
    pub fn apply_update(&self, update: &[u8], actor: Option<&Actor>) -> Result<()> {
        apply_update_to(&self.awareness, update, actor)
    }

    /// Retires the doc, so it can be dropped, if nothing but this struct holds its awareness:
    /// no connection, and no writer that took it with [DocWithSyncKv::awareness]. After this
    /// the doc's writes are no longer saved (see [SyncKv::shutdown]).
    ///
    /// The check and the retirement happen under the doc's write lock. A writer that holds the
    /// awareness and has seen [is_live] return `true` therefore cannot have the doc retired
    /// under it, and a writer that checks after retirement sees it.
    // The write lock is for exclusion: with a read lock, a writer's `is_live` check (a read
    // lock) could run between the count below and `shutdown`.
    pub fn retire_if_unused(&self) -> bool {
        let _guard = self.awareness.write().unwrap();
        if Arc::strong_count(&self.awareness) > 1 {
            return false;
        }
        self.sync_kv.shutdown();
        true
    }
}

/// The whole doc as one v1 update (see [DocWithSyncKv::as_update]), for a caller that holds
/// the doc's awareness rather than the doc.
pub fn state_as_update(awareness: &RwLock<Awareness>) -> Vec<u8> {
    let awareness_guard = awareness.read().unwrap();
    let doc = &awareness_guard.doc;

    let txn = doc.transact();

    txn.encode_state_as_update_v1(&StateVector::default())
}

/// Applies a v1 update to a doc through its awareness (see [DocWithSyncKv::apply_update]).
// The doc's write lock, as every writer takes it: it orders the write with other writers,
// readers of the doc, and retirement (see `retire_if_unused`).
pub fn apply_update_to(
    awareness: &RwLock<Awareness>,
    update: &[u8],
    actor: Option<&Actor>,
) -> Result<()> {
    compare_and_apply(awareness, update, actor, None).map(|_| ())
}

/// Applies the update only if the current revision matches. The comparison and
/// mutation share the document lock used by WebSocket writers.
pub fn apply_update_if_revision(
    awareness: &RwLock<Awareness>,
    update: &[u8],
    actor: Option<&Actor>,
    expected: &str,
) -> Result<bool> {
    compare_and_apply(awareness, update, actor, Some(expected))
}

#[allow(clippy::readonly_write_lock)]
fn compare_and_apply(
    awareness: &RwLock<Awareness>,
    update: &[u8],
    actor: Option<&Actor>,
    expected: Option<&str>,
) -> Result<bool> {
    let awareness_guard = awareness.write().unwrap();
    let doc = &awareness_guard.doc;

    let update: Update =
        Update::decode_v1(update).map_err(|_| anyhow!("Failed to decode update"))?;

    let mut txn = match actor {
        Some(actor) => doc.transact_mut_with(actor_origin(actor)),
        None => doc.transact_mut(),
    };
    if expected.is_some_and(|revision| document_revision(&txn) != revision) {
        return Ok(false);
    }
    txn.apply_update(update);

    Ok(true)
}

/// Matches the public Yjs fingerprint across encoders. A state vector alone
/// misses deletion-only edits.
fn document_revision(txn: &impl ReadTxn) -> String {
    let snapshot = txn.snapshot();
    let mut clocks: Vec<_> = snapshot.state_map.iter().collect();
    clocks.sort_unstable_by_key(|(&client, _)| client);
    let mut deletions: Vec<_> = snapshot.delete_set.iter().collect();
    deletions.sort_unstable_by_key(|(&client, _)| client);

    let clocks = clocks
        .iter()
        .map(|(client, clock)| format!("{client}:{clock}"))
        .collect::<Vec<_>>()
        .join(";");
    let deletions = deletions
        .iter()
        .map(|(client, ranges)| {
            let mut ranges: Vec<_> = ranges.iter().collect();
            ranges.sort_unstable_by_key(|range| range.start);
            let ranges = ranges
                .iter()
                .map(|range| format!("{}+{}", range.start, range.end - range.start))
                .collect::<Vec<_>>()
                .join(",");
            format!("{client}:{ranges}")
        })
        .collect::<Vec<_>>()
        .join(";");
    format!("{:x}", Sha256::digest(format!("{clocks}|{deletions}")))
}

/// Whether a doc still saves its writes: false once it was retired (see
/// [DocWithSyncKv::retire_if_unused]). Checked under the doc lock, so it is ordered with
/// retirement. A caller that holds `awareness` and gets `true` can write to the doc for as long
/// as it holds it.
pub fn is_live(awareness: &RwLock<Awareness>, sync_kv: &SyncKv) -> bool {
    let _guard = awareness.read().unwrap();
    !sync_kv.is_shutdown()
}

#[cfg(test)]
mod revision_tests {
    use super::*;
    use yrs::{Doc, Map};

    // Snapshots encoded by the JavaScript Yjs client. The second contains two
    // clients and a deletion. Fingerprints use Dalus's public revision format.
    const FIRST: &str = "01020b0028010773746f726167650772656d6f7665640177017828010773746f726167650872657461696e65640177017900";
    const SECOND: &str = "02020b0021010773746f726167650772656d6f7665640128010773746f726167650872657461696e65640177017901070028010773746f726167650561646465640177017a010b010001";
    const FIRST_REVISION: &str = "a27c624f54712805526960e68b1a11dfe3e45ac623526beb9743c81887c65ab6";
    const SECOND_REVISION: &str =
        "389ad575d31e89b481a263dd2fca18f5c1cc06a5ac60c5a9f43f8125f49b534c";

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn guarded_update_matches_the_public_revision_and_rejects_its_reuse() {
        let awareness = RwLock::new(Awareness::new(Doc::new()));
        apply_update_to(&awareness, &bytes(FIRST), None).unwrap();
        assert!(
            apply_update_if_revision(&awareness, &bytes(SECOND), None, FIRST_REVISION).unwrap()
        );
        assert!(
            !apply_update_if_revision(&awareness, &bytes(FIRST), None, FIRST_REVISION).unwrap()
        );
        let doc = &awareness.read().unwrap().doc;
        assert_eq!(document_revision(&doc.transact()), SECOND_REVISION);
    }

    #[test]
    fn a_deletion_without_a_new_client_clock_invalidates_the_revision() {
        let awareness = RwLock::new(Awareness::new(Doc::new()));
        apply_update_to(&awareness, &bytes(FIRST), None).unwrap();
        {
            let guard = awareness.write().unwrap();
            let root = guard.doc.get_or_insert_map("storage");
            let before = guard.doc.transact().state_vector();
            root.remove(&mut guard.doc.transact_mut(), "removed");
            assert_eq!(guard.doc.transact().state_vector(), before);
        }
        let before = state_as_update(&awareness);
        assert!(
            !apply_update_if_revision(&awareness, &bytes(SECOND), None, FIRST_REVISION).unwrap()
        );
        assert_eq!(state_as_update(&awareness), before);
    }
}
