use crate::{doc_connection::DOC_NAME, store::Store, sync::awareness::Awareness, sync_kv::SyncKv};
use anyhow::{anyhow, Context, Result};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use yrs::{updates::decoder::Decode, ReadTxn, StateVector, Subscription, Transact, Update};
use yrs_kvstore::DocOps;

pub struct DocWithSyncKv {
    awareness: Arc<RwLock<Awareness>>,
    sync_kv: Arc<SyncKv>,
    #[allow(unused)] // acts as RAII guard
    subscription: Subscription,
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

        let awareness = Arc::new(RwLock::new(Awareness::new(doc)));
        Ok(Self {
            awareness,
            sync_kv,
            subscription,
            version,
            storage_json,
        })
    }

    pub fn as_update(&self) -> Vec<u8> {
        self.as_update_with_version().0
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

    pub fn apply_update(&self, update: &[u8]) -> Result<()> {
        let awareness_guard = self.awareness.write().unwrap();
        let doc = &awareness_guard.doc;

        let update: Update =
            Update::decode_v1(update).map_err(|_| anyhow!("Failed to decode update"))?;

        let mut txn = doc.transact_mut();
        txn.apply_update(update);

        Ok(())
    }
}
