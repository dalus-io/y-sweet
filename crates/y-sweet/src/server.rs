use crate::json_refusal_log::JsonRefusalLog;
use crate::update_webhook::{self, UpdateWebhookConfig};
use crate::user_access::UserAccess;
use anyhow::{anyhow, Result};
use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket},
        DefaultBodyLimit, Path, Query, Request, State, WebSocketUpgrade,
    },
    http::{
        header::{HeaderMap, HeaderName, CONTENT_TYPE, ETAG, IF_NONE_MATCH},
        StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use axum_extra::typed_header::TypedHeader;
use dashmap::{
    mapref::{entry::Entry, one::MappedRef},
    DashMap,
};
use futures::{
    future::{BoxFuture, Shared},
    FutureExt, SinkExt, StreamExt,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    future::{Future, IntoFuture},
    pin::Pin,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::mpsc::{channel, Receiver},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::{span, Instrument, Level};
use url::Url;
use y_sweet_core::{
    api_types::{
        validate_doc_name, AuthDocRequest, Authorization, ClientToken, DocCreationRequest,
        NewDocResponse,
    },
    auth::{
        Actor, Authenticator, DocAccess, ExpirationTimeEpochMillis, DEFAULT_EXPIRATION_SECONDS,
    },
    doc_connection::{DocConnection, DOC_NAME},
    doc_json,
    doc_sync::{
        apply_update_if_revision, apply_update_to, is_live, state_as_update, DocWithSyncKv,
        StorageJson,
    },
    store::Store,
    sync::awareness::Awareness,
    sync_kv::SyncKv,
    update_events::UpdateCallback,
};

const PLANE_VERIFIED_USER_DATA_HEADER: &str = "x-verified-user-data";

// Every 20 seconds, we send a ping to the client.
const PING_EVERY: Duration = Duration::from_secs(20);
// If we haven't received a pong in the last 40 seconds, we close the connection.
// All modern browsers will respond to websocket pings with a pong message.
const PONG_TIMEOUT: Duration = Duration::from_secs(40);

/// The default of [ShutdownBudgets::total] (`Y_SWEET_SHUTDOWN_TIMEOUT_SECONDS`).
///
/// Sized against the stop timeout of the deployment it ships to: the Dalus ECS task gives the
/// container 120 s between the stop signal and `SIGKILL`, so 110 s leaves a margin for the
/// process to exit. A platform with a shorter grace period (Docker's default is 10 s, the
/// on-prem compose file sets 30 s) kills the process when its own period ends whatever this
/// says; until then the doc saves keep running, as they did upstream, which waited without limit.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(110);

/// Time limits of the shutdown (see [Server::serve]).
///
/// Saving docs is the stage that must not be cut short, so it gets everything: saves run until
/// `total` has passed since shutdown began. The other two stages are bounded so they cannot eat
/// that time: connections get `connections` at the start, and the webhook flush, which is
/// expendable, gets `webhook` at the end, starting when the saves are done or when only
/// `webhook` is left of `total`, whichever comes first (it then runs beside the saves).
#[derive(Clone, Copy, Debug)]
pub struct ShutdownBudgets {
    /// Finishing in-flight HTTP requests, closing websockets and closing the write gate.
    pub connections: Duration,
    /// The whole shutdown, and so the deadline of the final saves.
    pub total: Duration,
    /// The update webhook's final flush. Its own budget (5 s) applies inside; this bounds the
    /// stage as a whole.
    pub webhook: Duration,
}

impl Default for ShutdownBudgets {
    fn default() -> Self {
        Self::with_total(DEFAULT_SHUTDOWN_TIMEOUT)
    }
}

impl ShutdownBudgets {
    /// The budgets for a shutdown that may take `total` in all.
    pub fn with_total(total: Duration) -> Self {
        Self {
            connections: Duration::from_secs(5).min(total / 4),
            total,
            webhook: Duration::from_secs(7).min(total / 4),
        }
    }
}

/// How long a writer waits to get its doc (see [Server::live_doc]) before it gives up with
/// `503`: loading it, waiting behind another load of it, or waiting for a doc GC retired to be
/// dropped and loading it again. Giving up does not stop the load.
pub const DEFAULT_DOC_WAIT: Duration = Duration::from_secs(15);

/// How many times [Server::get_or_create_doc] loads a doc that is gone again by the time it
/// looks (GC dropped it). Bounds the lookup, which some callers make with no time limit.
const DOC_LOOKUP_ATTEMPTS: usize = 3;

/// A load of a doc that is under way. It runs in a task of its own; everyone who wants the doc
/// meanwhile waits on a clone of this, and gets the load's result (the error as text, so that
/// it can be shared).
type SharedLoad = Shared<BoxFuture<'static, Result<(), String>>>;

/// Removes a doc's entry from the map of loads under way when its load ends, however it ends.
struct LoadDone {
    loading: Arc<DashMap<String, SharedLoad>>,
    doc_id: String,
}

impl Drop for LoadDone {
    fn drop(&mut self) {
        self.loading.remove(&self.doc_id);
    }
}

/// What loading a doc needs of the server, owned, so that a load can run in a task that
/// outlives the request that started it.
struct DocLoader {
    docs: Arc<DashMap<String, DocWithSyncKv>>,
    store: Option<Arc<Box<dyn Store>>>,
    checkpoint_freq: Duration,
    doc_gc: bool,
    skip_gc: bool,
    on_update: Option<UpdateCallback>,
    doc_workers_token: CancellationToken,
    doc_worker_tracker: TaskTracker,
    suspect_window: Duration,
    suspect_resave: Duration,
}

/// Admission for writes to docs, closed once at shutdown before the final saves.
///
/// Closing has two parts. [WriteGate::close] stops admitting at once: every write that has not
/// yet been admitted is refused from then on, however long draining takes. [WriteGate::drained]
/// then waits for writes already admitted to finish applying. A write holds its admission only
/// while it applies, never across doc loading or store I/O, so draining is quick.
///
/// Draining is bounded, so a write can still be applying when the final saves start
/// ([WriteGate::seal]). Such a write may be missing from them; [Admission::in_time] tells it
/// so, and it is not acknowledged. (A websocket client's acknowledgement is the echo of a later
/// message, which the closed gate refuses.)
pub(crate) struct WriteGate {
    accepting: std::sync::atomic::AtomicBool,
    /// Set when the final saves start.
    sealed: std::sync::atomic::AtomicBool,
    /// Admitted writes hold this for reading; draining takes it for writing.
    in_progress: tokio::sync::RwLock<()>,
}

/// One admitted write. Hold it while applying.
pub(crate) struct Admission<'a> {
    _applying: tokio::sync::RwLockReadGuard<'a, ()>,
    sealed: &'a std::sync::atomic::AtomicBool,
}

impl Admission<'_> {
    /// Whether what this write has applied so far is in the final saves. Ask after applying,
    /// before acknowledging: false once the final saves have started without waiting for it.
    fn in_time(&self) -> bool {
        !self.sealed.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl WriteGate {
    fn new() -> Self {
        Self {
            accepting: std::sync::atomic::AtomicBool::new(true),
            sealed: std::sync::atomic::AtomicBool::new(false),
            in_progress: tokio::sync::RwLock::new(()),
        }
    }

    /// Admits one write: `None` once the gate is closed. Hold the admission while applying.
    async fn enter(&self) -> Option<Admission<'_>> {
        let guard = self.in_progress.read().await;
        // Checked after taking the read lock: a write admitted here is one `drained` waits for.
        self.accepting
            .load(std::sync::atomic::Ordering::SeqCst)
            .then_some(Admission {
                _applying: guard,
                sealed: &self.sealed,
            })
    }

    /// Marks the start of the final saves: a write that finishes applying after this is not
    /// in time ([Admission::in_time]).
    fn seal(&self) {
        self.sealed.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn close(&self) {
        self.accepting
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    async fn drained(&self) {
        let _ = self.in_progress.write().await;
    }
}

/// The dirty callback of a doc: wakes its persistence worker. It runs inside the doc's update
/// observer, under the doc write lock, so it must never block or panic. Once the worker has
/// exited (shutdown, or the doc was collected) the channel is closed; there is no one left to
/// wake, so the notification is dropped. A full channel means a wake-up is already pending.
fn dirty_callback(send: tokio::sync::mpsc::Sender<()>) -> impl Fn() + Send + Sync + 'static {
    move || {
        let _ = send.try_send(());
    }
}

fn current_time_epoch_millis() -> u64 {
    let now = std::time::SystemTime::now();
    let duration_since_epoch = now.duration_since(std::time::UNIX_EPOCH).unwrap();
    duration_since_epoch.as_millis() as u64
}

#[derive(Debug)]
pub struct AppError(StatusCode, anyhow::Error);
impl std::error::Error for AppError {}
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        (self.0, format!("Something went wrong: {}", self.1)).into_response()
    }
}
impl<E> From<(StatusCode, E)> for AppError
where
    E: Into<anyhow::Error>,
{
    fn from((status_code, err): (StatusCode, E)) -> Self {
        Self(status_code, err.into())
    }
}
impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Status code: {} {}", self.0, self.1)?;
        Ok(())
    }
}

/// A JSON build of an update this large waits for the build limit. Smaller ones build at once:
/// the limit bounds the memory of large builds, and a small read must not queue behind them.
const SMALL_JSON_BUILD: usize = 1 << 20;

/// A request's place in a per-document lock (see [Server::storage_json]). The lock table has an
/// entry for a document only while someone holds or waits on its lock; dropping this releases
/// the lock and removes the entry if nobody else holds or waits on it.
struct DocLock {
    doc_locks: Arc<DashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    doc_id: String,
    lock: Option<Arc<tokio::sync::Mutex<()>>>,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl DocLock {
    fn new(doc_locks: &Arc<DashMap<String, Arc<tokio::sync::Mutex<()>>>>, doc_id: &str) -> Self {
        let lock = doc_locks.entry(doc_id.to_string()).or_default().clone();
        Self {
            doc_locks: doc_locks.clone(),
            doc_id: doc_id.to_string(),
            lock: Some(lock),
            guard: None,
        }
    }

    /// Waits for the lock. No table guard is held meanwhile, only this `DocLock`'s own clone.
    async fn lock(&mut self) {
        if let Some(lock) = &self.lock {
            self.guard = Some(lock.clone().lock_owned().await);
        }
    }
}

impl Drop for DocLock {
    fn drop(&mut self) {
        self.guard = None;
        // Everyone drops their clone while holding the table entry, so whoever leaves last sees
        // only the table's clone and its own, and removes the entry.
        let lock = self.lock.take();
        if let Entry::Occupied(entry) = self.doc_locks.entry(self.doc_id.clone()) {
            let last = Arc::strong_count(entry.get()) == 2;
            drop(lock);
            if last {
                entry.remove();
            }
        }
    }
}

pub struct Server {
    docs: Arc<DashMap<String, DocWithSyncKv>>,
    /// One lock per document id, held while a JSON build of that document runs.
    json_build_locks: Arc<DashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Large JSON builds that may decode at once (`Y_SWEET_JSON_BUILDS`, 1 to 64, default 2),
    /// each holding a second copy of its document in memory.
    json_builds: Arc<tokio::sync::Semaphore>,
    /// Logs why a document version cannot be served as JSON (`Y_SWEET_JSON_REFUSAL_LOG_SECONDS`).
    json_refusals: Arc<JsonRefusalLog>,
    doc_worker_tracker: TaskTracker,
    store: Option<Arc<Box<dyn Store>>>,
    checkpoint_freq: Duration,
    authenticator: Option<Authenticator>,
    url_prefix: Option<Url>,
    cancellation_token: CancellationToken,
    /// Whether to garbage collect docs that are no longer in use.
    /// Disabled for single-doc mode, since we only have one doc.
    doc_gc: bool,
    max_body_size: Option<usize>,
    /// Whether to skip garbage collection in Yrs documents.
    skip_gc: bool,
    /// Whether the mint endpoint binds the requested actor into the tokens it issues.
    /// Off by default: binaries that predate attributed tokens reject them.
    attributed_tokens: bool,
    /// Receives every update applied to a doc when the update webhook is configured.
    on_update: Option<UpdateCallback>,
    /// Websocket connections, which outlive the HTTP request that upgraded them, so the HTTP
    /// server's graceful shutdown does not wait for them.
    connection_tracker: TaskTracker,
    /// Every write to a doc is admitted through this while it applies; shutdown closes it
    /// before the final saves, so nothing is applied after them.
    write_gate: Arc<WriteGate>,
    /// Stops the persistence and GC workers. Cancelled by `serve` only once no write can be
    /// applied any more, not by `cancellation_token`.
    doc_workers_token: CancellationToken,
    /// The update webhook dispatcher, stopped last so it carries every update applied.
    webhook_tracker: TaskTracker,
    webhook_token: CancellationToken,
    shutdown_budgets: ShutdownBudgets,
    /// See [DEFAULT_DOC_WAIT].
    doc_wait: Duration,
    /// The loads under way, one per doc, so that concurrent requests load a doc once and a
    /// load survives the requests waiting for it (see [Server::load_doc]).
    loading: Arc<DashMap<String, SharedLoad>>,
    /// How long a doc stays suspect after a save of it may still land, at least, and how
    /// often it is saved again meanwhile without having changed (see [SyncKv::is_suspect]).
    suspect_window: Duration,
    suspect_resave: Duration,
    /// Whether doc tokens are bound to users and their revocation generation, and users can
    /// be suspended (see [Server::with_user_suspension]).
    user_suspension: bool,
    /// The revocation state of users. Only consulted with `user_suspension` on.
    user_access: Arc<UserAccess>,
    /// Whether a doc token that can write must expire, and a websocket ends when the token
    /// it authenticated with does (see [Server::with_token_expiry_enforcement]).
    enforce_token_expiry: bool,
}

/// What a request may do to a doc, and for how long.
struct Access {
    doc: DocAccess,
    /// Cancelled when the user the token is bound to is suspended or restored. Never, for a
    /// token that is bound to no user.
    cancellation: CancellationToken,
    /// When a websocket opened with the token must end, in milliseconds since the epoch.
    deadline: Option<u64>,
    /// The activity guard of the user the token is bound to (see [StillGranted]).
    activity: Option<Arc<tokio::sync::RwLock<()>>>,
}

impl From<DocAccess> for Access {
    /// Access that is tied to no user and has no end.
    fn from(doc: DocAccess) -> Self {
        Self {
            doc,
            cancellation: CancellationToken::new(),
            deadline: None,
            activity: None,
        }
    }
}

/// Proof that an access was still good at the moment of acting on it. Hold it until the read
/// or write it covers is done.
///
/// It holds the user's activity guard, which the suspension endpoint takes exclusively before
/// it answers. A request therefore either gets this before the suspension, and the endpoint
/// waits for it to finish, or asks after it, and is refused: once a suspension is
/// acknowledged, nothing of that user is applied or read any more. It is taken after the doc
/// is in hand and held across in-memory work only, never across a doc load or store IO.
///
/// The deadline is checked at the same moment. An action that passes with the deadline close
/// may complete just after it, by the time it takes to get the doc lock and apply.
struct StillGranted(#[allow(dead_code)] Option<tokio::sync::OwnedRwLockReadGuard<()>>);

/// Why [still_granted] refused.
enum NoLongerGranted {
    Suspended,
    Expired,
}

impl From<NoLongerGranted> for AppError {
    fn from(reason: NoLongerGranted) -> Self {
        let reason = match reason {
            NoLongerGranted::Suspended => anyhow!("User access denied"),
            NoLongerGranted::Expired => anyhow!("The token is expired"),
        };
        AppError(StatusCode::UNAUTHORIZED, reason)
    }
}

/// See [StillGranted].
async fn still_granted(
    activity: &Option<Arc<tokio::sync::RwLock<()>>>,
    cancellation: &CancellationToken,
    deadline: Option<u64>,
) -> Result<StillGranted, NoLongerGranted> {
    // Waits out a suspension that is being acknowledged right now, then sees it below.
    let guard = match activity {
        Some(activity) => Some(activity.clone().read_owned().await),
        None => None,
    };
    if cancellation.is_cancelled() {
        return Err(NoLongerGranted::Suspended);
    }
    if deadline.is_some_and(|deadline| current_time_epoch_millis() >= deadline) {
        return Err(NoLongerGranted::Expired);
    }
    Ok(StillGranted(guard))
}

impl Access {
    async fn still_granted(&self) -> Result<StillGranted, NoLongerGranted> {
        still_granted(&self.activity, &self.cancellation, self.deadline).await
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuspensionRequest {
    suspended: bool,
}

impl Server {
    // The signature is upstream's; kept so the fork stays easy to merge.
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        store: Option<Box<dyn Store>>,
        checkpoint_freq: Duration,
        authenticator: Option<Authenticator>,
        url_prefix: Option<Url>,
        cancellation_token: CancellationToken,
        doc_gc: bool,
        max_body_size: Option<usize>,
        skip_gc: bool,
    ) -> Result<Self> {
        let json_builds = std::env::var("Y_SWEET_JSON_BUILDS").ok();
        let json_builds = json_builds.and_then(|v| v.parse().ok()).filter(|&n| n > 0);
        let json_builds = json_builds.map_or(2, |n: usize| n.min(64));
        tracing::info!("JSON builds limited to {json_builds} at once");
        Ok(Self {
            docs: Arc::new(DashMap::new()),
            doc_worker_tracker: TaskTracker::new(),
            store: store.map(Arc::new),
            json_build_locks: Arc::new(DashMap::new()),
            json_builds: Arc::new(tokio::sync::Semaphore::new(json_builds)),
            json_refusals: Arc::new(JsonRefusalLog::from_env()),
            checkpoint_freq,
            authenticator,
            url_prefix,
            cancellation_token,
            doc_gc,
            max_body_size,
            skip_gc,
            attributed_tokens: false,
            on_update: None,
            connection_tracker: TaskTracker::new(),
            write_gate: Arc::new(WriteGate::new()),
            doc_workers_token: CancellationToken::new(),
            webhook_tracker: TaskTracker::new(),
            webhook_token: CancellationToken::new(),
            shutdown_budgets: ShutdownBudgets::default(),
            doc_wait: DEFAULT_DOC_WAIT,
            loading: Arc::new(DashMap::new()),
            suspect_window: y_sweet_core::sync_kv::DEFAULT_SUSPECT_WINDOW,
            suspect_resave: y_sweet_core::sync_kv::DEFAULT_SUSPECT_RESAVE_INTERVAL,
            user_suspension: false,
            user_access: Arc::default(),
            enforce_token_expiry: false,
        })
    }

    pub fn with_shutdown_budgets(mut self, shutdown_budgets: ShutdownBudgets) -> Self {
        self.shutdown_budgets = shutdown_budgets;
        self
    }

    /// Sets whether `POST /doc/:doc_id/auth` mints attributed tokens when the request names a
    /// `userId` or a `writer`. Verification of attributed tokens is always on.
    pub fn with_attributed_tokens(mut self, attributed_tokens: bool) -> Self {
        self.attributed_tokens = attributed_tokens;
        self
    }

    /// Turns user suspension on or off (off unless called; `y-sweet serve` turns it on by
    /// default for a server with auth and a store that does not enforce token expiry).
    ///
    /// On, the server works as the Dalus production build with the user-suspension patch does:
    ///
    /// - `POST /doc/:doc_id/auth` mints managed tokens. One minted with a `userId` is bound to
    ///   that user and the user's current revocation generation; minting for a suspended
    ///   user is refused.
    /// - Every doc endpoint accepts only the server token and managed tokens, and checks a
    ///   bound token against the user's state. Tokens of any other kind are refused, so their
    ///   holders authenticate again.
    /// - `POST /users/:user_id/suspension` (server token) suspends or restores a user. Either
    ///   moves the user to a new generation, durably, before it is acknowledged, and closes
    ///   the websockets opened with tokens of the old one.
    /// - A websocket ends when the token it was opened with expires.
    ///
    /// It needs an authenticator: without one there are no tokens to bind.
    pub fn with_user_suspension(mut self, user_suspension: bool) -> Result<Self> {
        if user_suspension && self.authenticator.is_none() {
            return Err(anyhow!("User suspension requires --auth"));
        }
        self.user_suspension = user_suspension;
        Ok(self)
    }

    /// Turns token expiry enforcement on or off (off by default; the on-prem appliance runs
    /// with it on).
    ///
    /// On, a doc token with full access is accepted only if it expires (the server token
    /// stays unbounded, for trusted internal clients), a websocket ends when the token it was
    /// opened with expires, and no frame received after that moment is applied.
    pub fn with_token_expiry_enforcement(mut self, enforce_token_expiry: bool) -> Result<Self> {
        if enforce_token_expiry && self.authenticator.is_none() {
            return Err(anyhow!("Token expiry enforcement requires --auth"));
        }
        self.enforce_token_expiry = enforce_token_expiry;
        Ok(self)
    }

    /// Delivers every update applied to a doc loaded from now on to the configured webhook.
    ///
    /// Spawns the dispatcher, so it must be called from within a Tokio runtime. `serve` stops
    /// it as the last shutdown stage and waits for its final flush.
    pub fn with_update_webhook(mut self, config: UpdateWebhookConfig) -> Result<Self> {
        self.enable_update_webhook(config)?;
        Ok(self)
    }

    /// [Server::with_update_webhook] for a caller that wants to keep the server when the
    /// webhook cannot be set up (the webhook is optional; serving docs is not).
    pub fn enable_update_webhook(&mut self, config: UpdateWebhookConfig) -> Result<()> {
        let (on_update, dispatcher) = update_webhook::start(config, self.webhook_token.clone())?;
        self.webhook_tracker
            .spawn(dispatcher.instrument(span!(Level::INFO, "update_webhook")));
        self.on_update = Some(on_update);
        Ok(())
    }

    /// The doc for a JSON build, loading it if needed, within [Server::doc_wait] (`503` after).
    /// A load given up on carries on (see [Server::load_doc]).
    async fn doc_for_json(
        &self,
        doc_id: &str,
    ) -> Result<MappedRef<'_, String, DocWithSyncKv, DocWithSyncKv>, AppError> {
        match tokio::time::timeout(self.doc_wait, self.get_or_create_doc(doc_id)).await {
            Ok(Ok(doc)) => Ok(doc),
            Ok(Err(e)) => Err(AppError(StatusCode::INTERNAL_SERVER_ERROR, e)),
            Err(_) => Err(AppError(
                StatusCode::SERVICE_UNAVAILABLE,
                anyhow!("The doc is not available yet; try again."),
            )),
        }
    }

    /// The JSON of the document as it is now: the kept build when it is for the current version,
    /// otherwise a new one. Builds of one document run one at a time, so requests that arrive
    /// together for the same version build it once.
    async fn storage_json(&self, doc_id: &str) -> Result<Arc<StorageJson>, AppError> {
        let internal = |e: anyhow::Error| AppError(StatusCode::INTERNAL_SERVER_ERROR, e);
        if let Some(built) = self.doc_for_json(doc_id).await?.kept_storage_json() {
            return Ok(built);
        }
        let mut lock = DocLock::new(&self.json_build_locks, doc_id);
        lock.lock().await;
        let mut permit = None;
        let (slot, update, version) = loop {
            // Checked again after each wait: a build this one waited for may be of the same
            // version. Encoding holds the document lock exactly as long as as-update does. Reading
            // the live document would give keys in arrival order, unlike a fresh decode.
            let (slot, update, version) = {
                // Bounded: after a wait for the build limit this holds a permit, and a doc that
                // was dropped meanwhile may take as long as the store to load again.
                let doc = self.doc_for_json(doc_id).await?;
                if let Some(built) = doc.kept_storage_json() {
                    return Ok(built);
                }
                let (update, version) = doc.as_update_with_version();
                (doc.storage_json(), update, version)
            };
            if update.len() >= SMALL_JSON_BUILD && permit.is_none() {
                permit = self.json_builds.clone().try_acquire_owned().ok();
                if permit.is_none() {
                    // Waiting holds no copy of the document; it is encoded again afterwards.
                    drop(update);
                    let acquired = self.json_builds.clone().acquire_owned().await;
                    permit = Some(acquired.map_err(|e| internal(e.into()))?);
                    continue;
                }
            }
            break (slot, update, version);
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (refusals, doc_id) = (self.json_refusals.clone(), doc_id.to_owned());
        tokio::task::spawn_blocking(move || {
            let update_hash = doc_json::update_hash(&update);
            let doc = doc_json::decode(&update);
            let body = doc
                .as_ref()
                .map_err(Clone::clone)
                .and_then(doc_json::storage_json);
            let (body, refusal) = match body {
                Ok(body) => (Some(Bytes::from(body)), None),
                Err(refusal) => (None, Some(refusal)),
            };
            // Before the answer, so a 204 is never seen before its line.
            let bytes = update.len();
            refusals.build_done(&doc_id, version, &update_hash, bytes, refusal.as_ref());
            let built = Arc::new(StorageJson {
                version,
                update_hash,
                body,
            });
            // Kept before it is sent, so the next read can use it even if this request went away.
            *slot.lock().unwrap() = Some(built.clone());
            let _ = tx.send(built);
            // Freeing a large document takes a while; the response does not wait for it, but
            // the next build does.
            drop((doc, permit));
        });
        rx.await.map_err(|e| internal(e.into()))
    }

    pub async fn doc_exists(&self, doc_id: &str) -> bool {
        if self.docs.contains_key(doc_id) {
            return true;
        }
        if let Some(store) = &self.store {
            store
                .exists(&format!("{}/data.ysweet", doc_id))
                .await
                .unwrap_or_default()
        } else {
            false
        }
    }

    pub async fn create_doc(&self) -> Result<String> {
        let doc_id = nanoid::nanoid!();
        self.load_doc(&doc_id).await?;
        tracing::info!(doc_id=?doc_id, "Created doc");
        Ok(doc_id)
    }

    /// Loads a doc into the map, unless it is there already.
    ///
    /// A doc is loaded once at a time: a request that finds a load under way waits for it and
    /// then uses the doc it loaded. A second load replacing the first would drop the first
    /// doc's persistence subscription while writers still hold it, losing their writes.
    ///
    /// The load runs in a task of its own, not in the caller: a caller that stops waiting (a
    /// writer gives up after [DEFAULT_DOC_WAIT], a client disconnects) does not cancel it. The
    /// load goes on, and whoever asks for the doc next finds it loaded, or joins the same
    /// load. Were it cancelled with its caller, a doc that takes longer to load than a writer
    /// waits could never be opened: every attempt would start over and be cut off again.
    pub async fn load_doc(&self, doc_id: &str) -> Result<()> {
        if self.docs.contains_key(doc_id) {
            return Ok(());
        }
        let load = match self.loading.entry(doc_id.to_string()) {
            Entry::Occupied(load) => load.get().clone(),
            Entry::Vacant(vacant) => {
                let loader = DocLoader {
                    docs: self.docs.clone(),
                    store: self.store.clone(),
                    checkpoint_freq: self.checkpoint_freq,
                    doc_gc: self.doc_gc,
                    skip_gc: self.skip_gc,
                    on_update: self.on_update.clone(),
                    doc_workers_token: self.doc_workers_token.clone(),
                    doc_worker_tracker: self.doc_worker_tracker.clone(),
                    suspect_window: self.suspect_window,
                    suspect_resave: self.suspect_resave,
                };
                // The entry goes when the task ends, also if it panics. That cannot happen
                // before the entry is in the map: removing it needs the shard lock held here.
                let done = LoadDone {
                    loading: self.loading.clone(),
                    doc_id: doc_id.to_string(),
                };
                let doc_id = doc_id.to_string();
                let task = tokio::spawn(
                    async move {
                        let _done = done;
                        // With its context, as text: the result is shared by all waiters.
                        loader.load(&doc_id).await.map_err(|e| format!("{e:#}"))
                    }
                    .in_current_span(),
                );
                let load = async move {
                    task.await
                        .unwrap_or_else(|e| Err(format!("The doc load did not finish: {e}")))
                }
                .boxed()
                .shared();
                vacant.insert(load.clone());
                load
            }
        };
        load.await.map_err(|e| anyhow!(e))
    }
}

impl DocLoader {
    /// Loads the doc and starts its workers, unless it is in the map already. Only ever run
    /// by one task per doc at a time (see [Server::load_doc]).
    async fn load(self, doc_id: &str) -> Result<()> {
        // A load that finished between the caller's look at the map and this task.
        if self.docs.contains_key(doc_id) {
            return Ok(());
        }
        let (send, recv) = channel(1024);

        let dwskv = DocWithSyncKv::new(
            doc_id,
            self.store.clone(),
            dirty_callback(send),
            self.skip_gc,
            self.on_update.clone(),
        )
        .await?;
        dwskv
            .sync_kv()
            .set_suspect_window(self.suspect_window, self.suspect_resave);

        dwskv
            .sync_kv()
            .persist()
            .await
            .map_err(|e| anyhow!("Error persisting: {:?}", e))?;

        {
            let sync_kv = dwskv.sync_kv();
            let checkpoint_freq = self.checkpoint_freq;
            let doc_id = doc_id.to_string();
            // Not the server's cancellation token: these stop only once nothing can write (see
            // `shut_down`). A child token per doc, so GC can also stop them once it dropped the
            // doc.
            let cancellation_token = self.doc_workers_token.child_token();
            // Set by GC when it has saved and dropped the doc: its worker must not save again.
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));

            // Spawn a task to save the document to the store when it changes.
            self.doc_worker_tracker.spawn(
                Server::doc_persistence_worker(
                    recv,
                    sync_kv,
                    checkpoint_freq,
                    doc_id.clone(),
                    cancellation_token.clone(),
                    dropped.clone(),
                )
                .instrument(span!(Level::INFO, "save_loop", doc_id=?doc_id)),
            );

            if self.doc_gc {
                self.doc_worker_tracker.spawn(
                    Server::doc_gc_worker(
                        self.docs.clone(),
                        doc_id.clone(),
                        checkpoint_freq,
                        cancellation_token,
                        dropped,
                    )
                    .instrument(span!(Level::INFO, "gc_loop", doc_id=?doc_id)),
                );
            }
        }

        // One load per doc at a time, so the entry is empty here; `or_insert` keeps it that way
        // should any other path have filled it, rather than replacing a doc writers may hold.
        self.docs.entry(doc_id.to_string()).or_insert(dwskv);
        Ok(())
    }
}

impl Server {
    async fn doc_gc_worker(
        docs: Arc<DashMap<String, DocWithSyncKv>>,
        doc_id: String,
        checkpoint_freq: Duration,
        // This doc's workers' token: cancelled at shutdown, and by this worker once it has
        // dropped the doc.
        cancellation_token: CancellationToken,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    ) {
        let mut checkpoints_without_refs = 0;

        loop {
            tokio::select! {
                _ = tokio::time::sleep(checkpoint_freq) => {
                    let (retired, sync_kv) = {
                        let Some(doc) = docs.get(&doc_id) else {
                            break;
                        };
                        let awareness = Arc::downgrade(&doc.awareness());
                        if awareness.strong_count() > 1 {
                            checkpoints_without_refs = 0;
                            tracing::debug!("doc is still alive - it has {} references", awareness.strong_count());
                        } else {
                            checkpoints_without_refs += 1;
                            tracing::info!("doc has only one reference, candidate for GC. checkpoints_without_refs: {}", checkpoints_without_refs);
                        }
                        // Retired only if, under the doc lock, nothing holds it: a writer that
                        // took the doc since the count above keeps it alive.
                        // Nor while an earlier save of it may still land: memory then holds
                        // the only copy known to be current (see `SyncKv::is_suspect`).
                        let retire = checkpoints_without_refs >= 2 && !doc.sync_kv().is_suspect();
                        (retire && doc.retire_if_unused(), doc.sync_kv())
                    };
                    if checkpoints_without_refs >= 2 && !retired {
                        // A writer got in first, or the doc is suspect.
                        checkpoints_without_refs = 0;
                    }
                    if !retired {
                        continue;
                    }

                    // The last save this copy gets (see `SyncKv::resave_now`).
                    sync_kv.resave_now();
                    // Save before dropping: a writer that finds the doc retired waits for it to
                    // go (see `live_doc`), and its reload must read everything. Never abandoned
                    // part-way: a write already sent cannot be recalled, and one that lands
                    // after a newer save would overwrite it. A store that hangs therefore holds
                    // up this doc's GC; writers stop waiting for the doc after `doc_wait` (503),
                    // and shutdown after its stage budget.
                    let saved = Self::compact_and_persist(&sync_kv).await;
                    match saved {
                        // A save by the persistence worker failed just before this one, in
                        // a way that may still land.
                        Ok(()) if sync_kv.is_unsettled() => {
                            tracing::warn!("an earlier save of the doc being collected may still land; keeping it loaded");
                        }
                        Ok(()) => {
                            tracing::info!("GCing doc");
                            docs.remove_if(&doc_id, |_, doc| doc.sync_kv().is_shutdown());
                            // The doc is gone, saved in full: its persistence worker has
                            // nothing left to do, and must not write this copy again (a fresh
                            // load may already hold newer state).
                            dropped.store(true, std::sync::atomic::Ordering::SeqCst);
                            cancellation_token.cancel();
                            break;
                        }
                        Err(error) => {
                            tracing::warn!(%error, "could not save the doc being collected; keeping it loaded");
                        }
                    }
                    // Not saved: the only copy of its latest state is this one. Keep it, writable,
                    // with its persistence worker, which retries the save; try again later.
                    sync_kv.resume();
                    checkpoints_without_refs = 0;
                }
                _ = cancellation_token.cancelled() => {
                    break;
                }
            };
        }
        tracing::info!("Exiting gc_loop");
    }

    /// One save of a doc, as every save path makes it (the periodic checkpoint, the final save
    /// at shutdown and each retry of it, GC's save of a doc it retires): merge the doc's
    /// pending update log into its state, then write the doc to the store.
    ///
    /// Both steps run under the doc's save lock, so two saves of a doc, or a save and a
    /// compaction, never interleave. Nothing here looks at a cancellation token: a save that
    /// was asked for is made in full.
    ///
    /// The merge is an optimisation, not what makes the save complete: `SyncKv::persist`
    /// writes the whole map, pending log included. So a merge that fails is logged and the save
    /// goes ahead. It runs on a blocking thread because it takes time in proportion to the doc.
    async fn compact_and_persist(sync_kv: &Arc<SyncKv>) -> Result<(), String> {
        let _saving = sync_kv.checkpoint_lock().lock().await;
        let kv = sync_kv.clone();
        match tokio::task::spawn_blocking(move || kv.compact(DOC_NAME)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::error!(?e, "Error compacting."),
            Err(e) => tracing::error!(?e, "Compaction task failed."),
        }
        // As text: the error cannot be held across an await by the callers.
        sync_kv.persist().await.map_err(|e| format!("{e:?}"))
    }

    async fn doc_persistence_worker(
        mut recv: Receiver<()>,
        sync_kv: Arc<SyncKv>,
        checkpoint_freq: Duration,
        doc_id: String,
        // Cancelled at shutdown, or by GC once it dropped the doc. Retirement alone does not
        // stop this worker: GC un-retires a doc it could not save, and this worker then keeps
        // retrying the save.
        cancellation_token: CancellationToken,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    ) {
        let mut last_save = std::time::Instant::now();

        loop {
            let is_done = tokio::select! {
                v = recv.recv() => v.is_none(),
                _ = cancellation_token.cancelled() => true,
                _ = tokio::time::sleep(checkpoint_freq) => false,
            };

            tracing::info!("Received signal. done: {}", is_done);
            let now = std::time::Instant::now();
            if !is_done && now - last_save < checkpoint_freq {
                let sleep = tokio::time::sleep(checkpoint_freq - (now - last_save));
                tokio::pin!(sleep);
                tracing::info!("Throttling.");

                loop {
                    tokio::select! {
                        _ = &mut sleep => {
                            break;
                        }
                        v = recv.recv() => {
                            tracing::info!("Received dirty while throttling.");
                            if v.is_none() {
                                break;
                            }
                        }
                        _ = cancellation_token.cancelled() => {
                            tracing::info!("Received cancellation while throttling.");
                            break;
                        }

                    }
                    tracing::info!("Done throttling.");
                }
            }
            if dropped.load(std::sync::atomic::Ordering::SeqCst) {
                // GC saved this doc and dropped it; this copy is no longer the doc.
                break;
            }
            tracing::info!("Persisting.");
            if is_done {
                // The last save: a suspect doc gets it whether or not its interval is up.
                sync_kv.resave_now();
            }
            let mut retry_in = Duration::from_millis(250);
            loop {
                let result = Self::compact_and_persist(&sync_kv).await;
                match result {
                    Ok(()) => {
                        tracing::info!("Done persisting.");
                        break;
                    }
                    Err(e) => tracing::error!(e, "Error persisting."),
                }
                if !is_done {
                    // The next checkpoint tries again.
                    break;
                }
                // The last save of this doc: there is no later one, so retry until it works.
                // Shutdown bounds this with its deadline, after which the process exits.
                tracing::warn!(
                    retry_in_ms = retry_in.as_millis() as u64,
                    "final save failed; retrying"
                );
                tokio::time::sleep(retry_in).await;
                retry_in = (retry_in * 2).min(Duration::from_secs(5));
            }
            last_save = std::time::Instant::now();

            if is_done {
                break;
            }
        }
        tracing::info!("Terminating loop for {}", doc_id);
    }

    /// The awareness and store of a doc that GC has not retired, loading the doc if needed.
    ///
    /// Holding the returned awareness keeps GC from retiring the doc, so writes made through it
    /// are saved. A doc that GC has retired but not yet dropped (it is still being saved) is
    /// waited out, so that a reload reads what was saved. The wait for all of it, loads
    /// included, is bounded by [DEFAULT_DOC_WAIT] and by shutdown; either ends it with `503`.
    /// A load being waited for is not cancelled by that: it carries on (see
    /// [Server::load_doc]), so a later attempt finds the doc.
    pub async fn live_doc(
        &self,
        doc_id: &str,
    ) -> Result<(Arc<RwLock<Awareness>>, Arc<SyncKv>), AppError> {
        let get = async {
            loop {
                let (awareness, sync_kv) = {
                    let doc = self
                        .get_or_create_doc(doc_id)
                        .await
                        .map_err(|e| AppError(StatusCode::INTERNAL_SERVER_ERROR, e))?;
                    (doc.awareness(), doc.sync_kv())
                };
                if is_live(&awareness, &sync_kv) {
                    return Ok((awareness, sync_kv));
                }
                drop(awareness);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            // A doc that is there at once is taken even during shutdown: requests in flight
            // are let finish (see `shut_down`). Only waiting for one is cut short.
            biased;
            got = tokio::time::timeout(self.doc_wait, get) => got.unwrap_or_else(|_| {
                Err(AppError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    anyhow!("The doc is not available yet; try again."),
                ))
            }),
            _ = self.cancellation_token.cancelled() => Err(AppError(
                StatusCode::SERVICE_UNAVAILABLE,
                anyhow!("The server is shutting down."),
            )),
        }
    }

    /// The doc, loading it if it is not in memory. One lookup decides: a doc GC drops after
    /// it is found is still handed over (the entry is held), and one dropped right after a
    /// load is loaded again, up to [DOC_LOOKUP_ATTEMPTS] loads, before it is reported missing.
    pub async fn get_or_create_doc(
        &self,
        doc_id: &str,
    ) -> Result<MappedRef<String, DocWithSyncKv, DocWithSyncKv>> {
        for _ in 0..DOC_LOOKUP_ATTEMPTS {
            if let Some(doc) = self.docs.get(doc_id) {
                return Ok(doc.map(|d| d));
            }
            tracing::info!(doc_id=?doc_id, "Loading doc");
            self.load_doc(doc_id).await?;
        }
        Ok(self
            .docs
            .get(doc_id)
            .ok_or_else(|| anyhow!("Failed to get-or-create doc"))?
            .map(|d| d))
    }

    pub fn check_auth(
        &self,
        auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
    ) -> Result<(), AppError> {
        if let Some(auth) = &self.authenticator {
            if let Some(TypedHeader(headers::Authorization(bearer))) = auth_header {
                if let Ok(()) =
                    auth.verify_server_token(bearer.token(), current_time_epoch_millis())
                {
                    return Ok(());
                }
            }
            Err((StatusCode::UNAUTHORIZED, anyhow!("Unauthorized.")))?
        } else {
            Ok(())
        }
    }

    pub async fn redact_error_middleware(req: Request, next: Next) -> impl IntoResponse {
        let resp = next.run(req).await;
        if resp.status().is_server_error() || resp.status().is_client_error() {
            // If we should redact errors, copy over only the status code and
            // not the response body.
            return resp.status().into_response();
        }
        resp
    }

    pub fn routes(self: &Arc<Self>) -> Router {
        let mut router = Router::new();
        if self.user_suspension {
            // Not there at all with the switch off, as on a build without the feature: a
            // caller must not take a 2xx from a server that suspends nobody.
            router = router.route("/users/:user_id/suspension", post(set_user_suspension));
        }
        router
            .route("/ready", get(ready))
            .route("/check_store", post(check_store))
            .route("/check_store", get(check_store_deprecated))
            .route("/doc/ws/:doc_id", get(handle_socket_upgrade_deprecated))
            .route("/doc/new", post(new_doc))
            .route("/doc/:doc_id/auth", post(auth_doc))
            .route("/doc/:doc_id/as-update", get(get_doc_as_update_deprecated))
            .route("/doc/:doc_id/update", post(update_doc_deprecated))
            .route("/d/:doc_id/as-update", get(get_doc_as_update))
            .route("/doc/:doc_id/as-json", get(get_doc_as_json))
            .route("/d/:doc_id/as-json", get(get_doc_as_json))
            .route("/d/:doc_id/update", post(update_doc))
            .route(
                "/d/:doc_id/update-if-revision",
                post(update_doc_if_revision),
            )
            .route(
                "/d/:doc_id/ws/:doc_id2",
                get(handle_socket_upgrade_full_path),
            )
            .with_state(self.clone())
    }

    pub fn single_doc_routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/ws/:doc_id", get(handle_socket_upgrade_single))
            .route("/as-update", get(get_doc_as_update_single))
            .route("/update", post(update_doc_single))
            .with_state(self.clone())
    }

    async fn serve_internal(
        self: Arc<Self>,
        listener: TcpListener,
        redact_errors: bool,
        routes: Router,
    ) -> Result<()> {
        let token = self.cancellation_token.clone();

        let mut app = if let Some(max_body_size) = self.max_body_size {
            routes.layer(DefaultBodyLimit::max(max_body_size))
        } else {
            routes
        };

        app = if redact_errors {
            app
        } else {
            app.layer(middleware::from_fn(Self::redact_error_middleware))
        };

        let serve = axum::serve(listener, app.into_make_service())
            .with_graceful_shutdown(token.clone().cancelled_owned())
            .into_future();
        tokio::pin!(serve);
        // Runs until the token is cancelled (or the server fails).
        let served = tokio::select! {
            result = &mut serve => Some(result),
            _ = token.cancelled() => None,
        };
        self.finish_serving(served, serve).await
    }

    /// Shuts down after the HTTP server either finished (`served` is its result) or was told
    /// to stop and is still draining (`served` is `None`, and `serve` is what to wait for).
    async fn finish_serving(
        &self,
        served: Option<std::io::Result<()>>,
        serve: Pin<&mut (dyn Future<Output = std::io::Result<()>> + Send)>,
    ) -> Result<()> {
        match served {
            // Still draining connections: shutdown waits for it, within its budget.
            None => self.shut_down(Some(serve)).await,
            // Already finished, which a graceful shutdown with nothing in flight can do before
            // this task sees the cancellation. It must not be polled again.
            Some(Ok(())) => self.shut_down(None).await,
            Some(Err(err)) => {
                self.shut_down(None).await;
                return Err(err.into());
            }
        }
        Ok(())
    }

    /// Stops the server in an order that loses no acknowledged write, each stage bounded by
    /// [ShutdownBudgets]:
    ///
    /// 1. (Already done by the cancelled token.) Stop accepting connections and tell every
    ///    websocket to close.
    /// 2. Let in-flight HTTP requests finish and websockets close, then close the write gate:
    ///    from here on a write is refused (`503`, or the websocket is dropped), never applied.
    /// 3. Stop the persistence workers; each makes a final save of its doc, retrying a save
    ///    that fails. The saves have until the end of the total budget; docs still unsaved
    ///    then are logged one by one.
    /// 4. Stop the update webhook, which flushes what the stages above produced. It starts
    ///    when the saves are done, or beside them when only its own budget is left.
    ///
    /// Stages 2 and 4 are logged and left behind if they overrun; they never take time from
    /// the saves.
    async fn shut_down(
        &self,
        http: Option<Pin<&mut (dyn Future<Output = std::io::Result<()>> + Send)>>,
    ) {
        let started = std::time::Instant::now();
        let shutdown_began = tokio::time::Instant::now();
        let budgets = self.shutdown_budgets;
        tracing::info!(
            budget_ms = budgets.total.as_millis() as u64,
            "shutdown started"
        );
        let stage_timed_out = |stage: &'static str, budget: Duration| {
            tracing::warn!(
                stage,
                budget_ms = budget.as_millis() as u64,
                "shutdown stage did not finish in time"
            );
        };

        // Stage 2. One budget for the whole stage.
        let deadline = shutdown_began + budgets.connections;
        if let Some(http) = http {
            match tokio::time::timeout_at(deadline, http).await {
                Ok(Err(err)) => tracing::error!(?err, "HTTP server failed while shutting down"),
                Ok(Ok(())) => {}
                Err(_) => stage_timed_out("http", budgets.connections),
            }
        }
        self.connection_tracker.close();
        if tokio::time::timeout_at(deadline, self.connection_tracker.wait())
            .await
            .is_err()
        {
            stage_timed_out("websockets", budgets.connections);
        }
        // Closed unconditionally, whatever the stages above did: no write is admitted from
        // here on, even one that was still loading its doc or receiving its body.
        self.write_gate.close();
        // Writes already admitted are mid-apply; wait for them. They hold the gate only while
        // applying, so this is short, but bounded all the same: the floor keeps it from being
        // skipped when the stages above used up the deadline.
        let drain_deadline = deadline.max(tokio::time::Instant::now() + Duration::from_millis(500));
        if tokio::time::timeout_at(drain_deadline, self.write_gate.drained())
            .await
            .is_err()
        {
            // A write admitted before the close may land after the final save below; the seal
            // keeps it from being acknowledged.
            stage_timed_out("write_gate", budgets.connections);
        }

        // Stage 3: the final saves. They have until the total deadline, and a save that fails
        // is retried until then (see `doc_persistence_worker`).
        let total_deadline = shutdown_began + budgets.total;
        // Before any final save reads its doc: a write that sees the gate unsealed after
        // applying is in the saves.
        self.write_gate.seal();
        self.doc_workers_token.cancel();
        self.doc_worker_tracker.close();
        let saves = self.doc_worker_tracker.wait();
        tokio::pin!(saves);
        // The flush starts when the saves are done, or when only its own budget is left; in
        // that case it runs beside the saves rather than instead of them.
        let flush_at = total_deadline
            .checked_sub(budgets.webhook)
            .unwrap_or(shutdown_began)
            .max(tokio::time::Instant::now());
        let saves_done = tokio::time::timeout_at(flush_at, &mut saves).await.is_ok();

        // Stage 4: the webhook flush. Nothing is applied any more, so what it flushes is
        // complete even while saves are still running.
        self.webhook_token.cancel();
        self.webhook_tracker.close();
        // Its own budget, but never past the end of the whole shutdown, however late it starts.
        let flush_deadline = (tokio::time::Instant::now() + budgets.webhook).min(total_deadline);
        let flush = async {
            if tokio::time::timeout_at(flush_deadline, self.webhook_tracker.wait())
                .await
                .is_err()
            {
                stage_timed_out("webhook", budgets.webhook);
            }
        };
        if saves_done {
            flush.await;
        } else {
            let (_, saved) =
                tokio::join!(flush, tokio::time::timeout_at(total_deadline, &mut saves));
            if saved.is_err() {
                // Out of time. Say exactly which docs the store may not have in full.
                let mut unsaved = 0usize;
                for doc in self.docs.iter() {
                    if doc.sync_kv().has_unsaved_changes() {
                        unsaved += 1;
                        tracing::error!(
                            doc_id = %doc.key(),
                            "doc not saved before the shutdown deadline; its changes since the last save are lost"
                        );
                    }
                }
                tracing::error!(
                    stage = "persist",
                    budget_ms = budgets.total.as_millis() as u64,
                    unsaved_docs = unsaved,
                    workers_left = self.doc_worker_tracker.len(),
                    "shutdown stage did not finish in time"
                );
            }
        }

        // Docs with a recent save that failed but may still land: the final save above stored
        // the current state, but nothing saves again after it, so an earlier write that the
        // store applies from here on would put an older copy back.
        let suspect_docs = self
            .docs
            .iter()
            .filter(|doc| doc.sync_kv().is_suspect())
            .count();
        if suspect_docs > 0 {
            tracing::warn!(
                suspect_docs,
                "shutting down with docs an earlier save of which may still be applied by the store"
            );
        }

        tracing::info!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            "shutdown finished"
        );
    }

    pub async fn serve(self, listener: TcpListener, redact_errors: bool) -> Result<()> {
        let s = Arc::new(self);
        let routes = s.routes();
        s.serve_internal(listener, redact_errors, routes).await
    }

    pub async fn serve_doc(self, listener: TcpListener, redact_errors: bool) -> Result<()> {
        let s = Arc::new(self);
        let routes = s.single_doc_routes();
        s.serve_internal(listener, redact_errors, routes).await
    }

    /// Verifies a doc token the way the server is configured to.
    ///
    /// - With user suspension: the server token and managed tokens only; a token bound to a
    ///   user is checked against that user's revocation state, and the returned cancellation
    ///   fires when that state changes.
    /// - With token expiry enforcement: a token with full access must expire.
    /// - With neither: as upstream, plus the actor of an attributed token; a server without
    ///   auth grants full access to anyone.
    ///
    /// The deadline is set whenever either switch is on and the token has one.
    async fn verify_doc_token(&self, token: Option<&str>, doc: &str) -> Result<Access, AppError> {
        let now = current_time_epoch_millis();
        if self.user_suspension {
            let auth = self.authenticator.as_ref().ok_or_else(|| {
                AppError(
                    StatusCode::UNAUTHORIZED,
                    anyhow!("Authenticated server required"),
                )
            })?;
            let managed = auth
                .verify_managed_doc_access(token.unwrap_or(""), doc, now)
                .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
            let mut deadline = managed.deadline;
            if self.enforce_token_expiry {
                deadline = y_sweet_core::auth::finite_deadline(deadline);
                // The server token stays unbounded, for trusted internal clients.
                if !managed.server_token {
                    y_sweet_core::auth::require_deadline_for_writes(
                        managed.access.authorization,
                        deadline,
                    )
                    .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
                }
            }
            let (cancellation, activity) = match &managed.user {
                Some((user, generation)) => {
                    let authorized = self
                        .user_access
                        .authorize_guarded(&self.store, user, *generation)
                        .await
                        .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
                    (authorized.cancellation, Some(authorized.activity))
                }
                None => (CancellationToken::new(), None),
            };
            return Ok(Access {
                doc: managed.access,
                cancellation,
                deadline,
                activity,
            });
        }

        let Some(authenticator) = &self.authenticator else {
            return Ok(DocAccess::full().into());
        };
        if self.enforce_token_expiry {
            let (doc, deadline) = authenticator
                .verify_expiring_doc_access(token.unwrap_or(""), doc, now)
                .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
            return Ok(Access {
                deadline,
                ..doc.into()
            });
        }
        let Some(token) = token else {
            return Err((StatusCode::UNAUTHORIZED, anyhow!("No token provided.")))?;
        };
        let access = authenticator
            .verify_doc_token(token, doc, now)
            .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
        Ok(access.into())
    }

    fn get_single_doc_id(&self) -> Result<String, AppError> {
        self.docs
            .iter()
            .next()
            .map(|entry| entry.key().clone())
            .ok_or_else(|| AppError(StatusCode::NOT_FOUND, anyhow!("No document found")))
    }
}

#[derive(Deserialize)]
struct HandlerParams {
    token: Option<String>,
}

async fn get_doc_as_update(
    State(server_state): State<Arc<Server>>,
    Path(doc_id): Path<String>,
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
) -> Result<Response, AppError> {
    // All authorization types allow reading the document.
    let token = get_token_from_header(auth_header);
    let access = server_state
        .verify_doc_token(token.as_deref(), &doc_id)
        .await?;

    let awareness = server_state
        .get_or_create_doc(&doc_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .awareness();

    // The doc may have taken a while to load. The token is checked again now that the doc is
    // here, and the doc is read under that check.
    let granted = access.still_granted().await?;
    let update = state_as_update(&awareness);
    drop(granted);
    drop(awareness);
    // The size only: doc content is never logged.
    tracing::debug!(doc_id = %doc_id, bytes = update.len(), "serving doc as update");
    Ok(update.into_response())
}

/// The `storage` map as JSON. `x-update-hash` and `ETag` carry the SHA-256 of the update it was
/// built from, and a request whose `If-None-Match` names that hash gets 304 without a body. 204
/// when there is no `storage` map or it cannot be written exactly as yjs reads it (the caller then
/// reads as-update instead); 404 when the document does not exist.
async fn get_doc_as_json(
    State(server_state): State<Arc<Server>>,
    Path(doc_id): Path<String>,
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
    request_headers: HeaderMap,
) -> Result<Response, AppError> {
    // All authorization types allow reading the document, as with as-update.
    let token = get_token_from_header(auth_header);
    let access = server_state
        .verify_doc_token(token.as_deref(), &doc_id)
        .await?;
    if !server_state.doc_exists(&doc_id).await {
        Err((StatusCode::NOT_FOUND, anyhow!("Doc {} not found", doc_id)))?;
    }

    let built = server_state.storage_json(&doc_id).await?;
    // The doc may have taken a while to load and build. The token is checked again before
    // anything of the doc is answered, and held until the response is made, as as-update does
    // (see [StillGranted]): a user suspended or a token expired meanwhile gets nothing.
    let _granted = access.still_granted().await?;
    let Some(body) = &built.body else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let hash = built.update_hash.clone();
    let headers = [
        (ETAG, format!("\"{hash}\"")),
        (HeaderName::from_static("x-update-hash"), hash),
    ];
    let known = request_headers
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    if known.map(|v| v.trim().trim_matches('"')) == Some(built.update_hash.as_str()) {
        return Ok((StatusCode::NOT_MODIFIED, headers).into_response());
    }
    let content_type = [(CONTENT_TYPE, "application/json")];
    Ok((headers, content_type, body.clone()).into_response())
}

async fn get_doc_as_update_deprecated(
    Path(doc_id): Path<String>,
    State(server_state): State<Arc<Server>>,
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
) -> Result<Response, AppError> {
    tracing::warn!("/doc/:doc_id/as-update is deprecated; call /doc/:doc_id/auth instead and then call as-update on the returned base URL.");
    get_doc_as_update(State(server_state), Path(doc_id), auth_header).await
}

async fn update_doc_deprecated(
    Path(doc_id): Path<String>,
    State(server_state): State<Arc<Server>>,
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
    body: Bytes,
) -> Result<Response, AppError> {
    tracing::warn!("/doc/:doc_id/update is deprecated; call /doc/:doc_id/auth instead and then call update on the returned base URL.");
    update_doc(Path(doc_id), State(server_state), auth_header, body).await
}

async fn get_doc_as_update_single(
    State(server_state): State<Arc<Server>>,
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
) -> Result<Response, AppError> {
    let doc_id = server_state.get_single_doc_id()?;
    get_doc_as_update(State(server_state), Path(doc_id), auth_header).await
}

async fn update_doc(
    Path(doc_id): Path<String>,
    State(server_state): State<Arc<Server>>,
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
    body: Bytes,
) -> Result<Response, AppError> {
    let token = get_token_from_header(auth_header);
    let access = server_state
        .verify_doc_token(token.as_deref(), &doc_id)
        .await?;
    update_doc_inner(doc_id, server_state, access, body, None).await
}

async fn update_doc_if_revision(
    Path(doc_id): Path<String>,
    State(server_state): State<Arc<Server>>,
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    let token = get_token_from_header(auth_header);
    let access = server_state
        .verify_doc_token(token.as_deref(), &doc_id)
        .await?;
    let revision = headers
        .get("x-y-sweet-expected-revision")
        .and_then(|value| value.to_str().ok())
        .filter(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
        .ok_or_else(|| {
            AppError(
                StatusCode::BAD_REQUEST,
                anyhow!("A valid expected document revision is required."),
            )
        })?;
    update_doc_inner(doc_id, server_state, access, body, Some(revision)).await
}

async fn update_doc_inner(
    doc_id: String,
    server_state: Arc<Server>,
    access: Access,
    body: Bytes,
    expected_revision: Option<&str>,
) -> Result<Response, AppError> {
    if !matches!(access.doc.authorization, Authorization::Full) {
        return Err(AppError(StatusCode::FORBIDDEN, anyhow!("Unauthorized.")));
    }

    // Load the doc first, outside the write gate: loading can wait on the store, and must not
    // hold up shutdown. The awareness held from here on keeps GC from retiring the doc, so the
    // update is applied to a doc whose writes are saved, and no lookup or load is needed
    // under admission.
    let (awareness, sync_kv) = server_state.live_doc(&doc_id).await?;

    // Admitted only while the gate is open, and held until the update is applied, so
    // shutdown's final save comes after it.
    let Some(admitted) = server_state.write_gate.enter().await else {
        return Err(AppError(
            StatusCode::SERVICE_UNAVAILABLE,
            anyhow!("The server is shutting down."),
        ));
    };
    // The user may have been suspended, or the token have expired, while the doc was
    // loading. Checked again under admission, and held until the update is applied (which
    // can wait for the doc lock): see [StillGranted].
    let granted = access.still_granted().await?;
    let actor = access.doc.actor.as_ref();
    let applied = match expected_revision {
        Some(revision) => apply_update_if_revision(&awareness, &body, actor, revision),
        None => apply_update_to(&awareness, &body, actor).map(|()| true),
    }
    .map_err(|err| {
        tracing::error!(?err, "Failed to apply update");
        AppError(StatusCode::INTERNAL_SERVER_ERROR, err)
    })?;
    if !applied {
        return Err(AppError(
            StatusCode::CONFLICT,
            anyhow!("The document revision changed."),
        ));
    }
    drop(granted);
    // Shutdown stopped waiting for this write and started the final saves, which may not hold
    // it: refuse it like any write after the gate closed. Resending an update is harmless.
    if !admitted.in_time() {
        return Err(AppError(
            StatusCode::SERVICE_UNAVAILABLE,
            anyhow!("The server is shutting down."),
        ));
    }
    drop(admitted);
    if expected_revision.is_some() && server_state.store.is_some() {
        // Finish the checkpoint even if the HTTP caller disconnects. Keep the doc live
        // and share the save lock with the checkpoint worker and the final shutdown save.
        return tokio::spawn(async move {
            let _live = awareness;
            if let Err(error) = Server::compact_and_persist(&sync_kv).await {
                tracing::error!(%error, "Failed to checkpoint a guarded update");
                return Err(AppError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    anyhow!("The guarded update could not be checkpointed."),
                ));
            }
            if sync_kv.is_unsettled() {
                return Err(AppError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    anyhow!("The guarded update's checkpoint could not be confirmed."),
                ));
            }
            Ok(StatusCode::OK.into_response())
        })
        .await
        .map_err(|error| AppError(StatusCode::SERVICE_UNAVAILABLE, error.into()))?;
    }
    drop(awareness);

    Ok(StatusCode::OK.into_response())
}

async fn update_doc_single(
    State(server_state): State<Arc<Server>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    let doc_id = server_state.get_single_doc_id()?;
    // the doc server is meant to be run in Plane, so we expect verified plane
    // headers to be used for authorization.
    let authorization = get_authorization_from_plane_header(headers)?;
    let access = DocAccess {
        authorization,
        actor: None,
    };
    update_doc_inner(doc_id, server_state, access.into(), body, None).await
}

async fn handle_socket_upgrade(
    ws: WebSocketUpgrade,
    Path(doc_id): Path<String>,
    access: Access,
    State(server_state): State<Arc<Server>>,
) -> Result<Response, AppError> {
    if !matches!(access.doc.authorization, Authorization::Full)
        && !server_state.docs.contains_key(&doc_id)
    {
        return Err(AppError(
            StatusCode::NOT_FOUND,
            anyhow!("Doc {} not found", doc_id),
        ));
    }

    // A doc GC has not retired; the connection holds its awareness, which keeps GC off it.
    let (awareness, _sync_kv) = server_state.live_doc(&doc_id).await?;
    let cancellation_token = server_state.cancellation_token.clone();
    let write_gate = server_state.write_gate.clone();
    let connection_tracker = server_state.connection_tracker.clone();
    let authorization_can_end = server_state.user_suspension || server_state.enforce_token_expiry;

    Ok(ws.on_upgrade(move |socket| {
        connection_tracker.track_future(handle_socket(
            socket,
            doc_id,
            awareness,
            access,
            cancellation_token,
            write_gate,
            authorization_can_end,
        ))
    }))
}

async fn handle_socket_upgrade_deprecated(
    ws: WebSocketUpgrade,
    Path(doc_id): Path<String>,
    Query(params): Query<HandlerParams>,
    State(server_state): State<Arc<Server>>,
) -> Result<Response, AppError> {
    tracing::warn!(
        "/doc/ws/:doc_id is deprecated; call /doc/:doc_id/auth instead and use the returned URL."
    );
    let access = server_state
        .verify_doc_token(params.token.as_deref(), &doc_id)
        .await?;
    handle_socket_upgrade(ws, Path(doc_id), access, State(server_state)).await
}

async fn handle_socket_upgrade_full_path(
    ws: WebSocketUpgrade,
    Path((doc_id, doc_id2)): Path<(String, String)>,
    Query(params): Query<HandlerParams>,
    State(server_state): State<Arc<Server>>,
) -> Result<Response, AppError> {
    if doc_id != doc_id2 {
        return Err(AppError(
            StatusCode::BAD_REQUEST,
            anyhow!("For Yjs compatibility, the doc_id appears twice in the URL. It must be the same in both places, but we got {} and {}.", doc_id, doc_id2),
        ));
    }
    let access = server_state
        .verify_doc_token(params.token.as_deref(), &doc_id)
        .await?;
    handle_socket_upgrade(ws, Path(doc_id), access, State(server_state)).await
}

async fn handle_socket_upgrade_single(
    ws: WebSocketUpgrade,
    Path(doc_id): Path<String>,
    headers: HeaderMap,
    State(server_state): State<Arc<Server>>,
) -> Result<Response, AppError> {
    let single_doc_id = server_state.get_single_doc_id()?;
    if doc_id != single_doc_id {
        return Err(AppError(
            StatusCode::NOT_FOUND,
            anyhow!("Document not found"),
        ));
    }

    // the doc server is meant to be run in Plane, so we expect verified plane
    // headers to be used for authorization.
    let authorization = get_authorization_from_plane_header(headers)?;
    if server_state.enforce_token_expiry && matches!(authorization, Authorization::Full) {
        return Err((
            StatusCode::UNAUTHORIZED,
            anyhow!("Expiring document tokens required; use multi-doc mode"),
        )
            .into());
    }
    let access = DocAccess {
        authorization,
        actor: None,
    };
    handle_socket_upgrade(ws, Path(single_doc_id), access.into(), State(server_state)).await
}

/// `authorization_can_end` is whether the server enforces user suspension or token expiry.
/// Off, this is PR #1's loop in what it does: nothing ends the connection but the peer, the
/// write gate and shutdown, and the sender task drains what is queued for the socket before
/// it lets go of it. On, it is the production builds' loop: the connection also ends with its
/// authorization, and the sender is stopped with it, so nothing more reaches the peer.
async fn handle_socket(
    socket: WebSocket,
    doc_id: String,
    awareness: Arc<RwLock<Awareness>>,
    access: Access,
    cancellation_token: CancellationToken,
    write_gate: Arc<WriteGate>,
    authorization_can_end: bool,
) {
    let Access {
        doc: DocAccess {
            authorization,
            actor,
        },
        cancellation: user_cancel,
        deadline,
        activity,
    } = access;
    let sender_cancel = user_cancel.clone();
    let callback_cancel = user_cancel.clone();
    let past_deadline = move || deadline.is_some_and(|d| current_time_epoch_millis() >= d);
    if let Some(actor) = &actor {
        // The writer kind only: user ids are never logged.
        tracing::debug!(
            doc_id = %doc_id,
            writer = actor.writer.as_deref(),
            has_user_id = actor.user_id.is_some(),
            "websocket opened with actor"
        );
    }

    let (mut sink, mut stream) = socket.split();
    let (send, mut recv) = channel(1024);

    let last_pong = Arc::new(RwLock::new(tokio::time::Instant::now()));
    let last_pong_clone = last_pong.clone();

    let sender = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(PING_EVERY);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = sender_cancel.cancelled(), if authorization_can_end => break,
                msg = recv.recv() => {
                    let Some(msg) = msg else {
                        break;
                    };
                    // Nothing more for a user who has been suspended, whichever branch won.
                    if authorization_can_end && sender_cancel.is_cancelled() {
                        break;
                    }
                    let _ = sink.send(Message::Binary(msg)).await;
                }
                _ = ticker.tick() => {
                    if last_pong_clone.read().expect("Failed to get read lock on last_pong").elapsed() > PONG_TIMEOUT {
                        tracing::info!("Pong timeout, closing connection");
                        break;
                    }
                    let _ = sink.send(Message::Ping(vec![])).await;
                }
            }
        }
    });

    let connection = DocConnection::new(awareness, authorization, actor, move |bytes| {
        // Nothing more of the doc is queued for a user who has been suspended.
        if callback_cancel.is_cancelled() {
            return;
        }
        if let Err(e) = send.try_send(bytes.to_vec()) {
            tracing::warn!(?e, "Error sending message");
        }
    });

    // The end of the token's life, when the server holds connections to it: with user
    // suspension or token expiry enforcement on. Otherwise there is no deadline.
    let expiry = async {
        match deadline {
            Some(deadline) => {
                tokio::time::sleep(Duration::from_millis(
                    deadline.saturating_sub(current_time_epoch_millis()),
                ))
                .await
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(expiry);

    // Not `biased`: with the switches off the branches are PR #1's, picked as PR #1 picks
    // them. With them on, a frame that wins over a suspension or the deadline is refused by
    // the check at the top of its branch, as the production builds' biased loop refused it.
    loop {
        tokio::select! {
            _ = user_cancel.cancelled(), if authorization_can_end => break,
            _ = &mut expiry, if deadline.is_some() => break,
            _ = cancellation_token.cancelled() => {
                tracing::debug!("Closing doc connection due to server cancel...");
                break;
            }
            msg = stream.next() => {
                // Check each frame as well: no queued update may be applied after the user
                // was suspended or the authenticated deadline passed, even when the runtime
                // is busy.
                if user_cancel.is_cancelled() || past_deadline() {
                    break;
                }
                let Some(msg) = msg else {
                    break;
                };
                let msg = match msg {
                    Ok(Message::Binary(bytes)) => bytes,
                    Ok(Message::Close(_)) => break,
                    Ok(Message::Pong(_)) => {
                        *last_pong.write().expect("Failed to get write lock on last_pong") = tokio::time::Instant::now();
                        continue;
                    }
                    Err(_e) => {
                        // The stream will complain about things like
                        // connections being lost without handshake.
                        continue;
                    }
                    msg => {
                        tracing::warn!(?msg, "Received non-binary message");
                        continue;
                    }
                };

                // Held while the message is applied, so shutdown's final save comes after it.
                // Once shutdown has closed the gate, the message is not applied and the
                // connection ends; the client keeps the edit and sends it again on reconnect.
                let Some(admitted) = write_gate.enter().await else {
                    break;
                };
                // Again under admission, and held until the frame is handled (which can wait
                // for the doc lock): see [StillGranted].
                let Ok(granted) = still_granted(&activity, &user_cancel, deadline).await else {
                    break;
                };
                if let Err(e) = connection.send(&msg).await {
                    tracing::warn!(?e, "Error handling message");
                }
                drop(granted);
                drop(admitted);
            }
        }
    }
    // Close the connection first: it unregisters from the doc under the doc lock, and after
    // that nothing more is queued for this socket.
    drop(connection);
    if authorization_can_end {
        // Drop both socket halves; leaving the sender alive would leave the peer
        // unaware that its authorization has ended until the next ping timeout.
        sender.abort();
    }
}

async fn set_user_suspension(
    State(server): State<Arc<Server>>,
    Path(user): Path<String>,
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
    Json(body): Json<SuspensionRequest>,
) -> Result<StatusCode, AppError> {
    if server.authenticator.is_none() {
        return Err(AppError(
            StatusCode::UNAUTHORIZED,
            anyhow!("Authenticated server required"),
        ));
    }
    server.check_auth(auth_header)?;
    server
        .user_access
        .set_suspended(&server.store, &user, body.suspended)
        .await
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
    // Not the user: user ids are never logged.
    tracing::info!(suspended = body.suspended, "user suspension changed");
    Ok(StatusCode::NO_CONTENT)
}

async fn check_store(
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
    State(server_state): State<Arc<Server>>,
) -> Result<Json<Value>, AppError> {
    server_state.check_auth(auth_header)?;

    if server_state.store.is_none() {
        return Ok(Json(json!({"ok": false, "error": "No store set."})));
    };

    // The check_store endpoint for the native server is kind of moot, since
    // the server will not start if store is not ok.
    Ok(Json(json!({"ok": true})))
}

async fn check_store_deprecated(
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
    State(server_state): State<Arc<Server>>,
) -> Result<Json<Value>, AppError> {
    tracing::warn!(
        "GET check_store is deprecated, use POST check_store with an empty body instead."
    );
    check_store(auth_header, State(server_state)).await
}

/// Always returns a 200 OK response, as long as we are listening.
async fn ready() -> Result<Json<Value>, AppError> {
    Ok(Json(json!({"ok": true})))
}

async fn new_doc(
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
    State(server_state): State<Arc<Server>>,
    Json(body): Json<DocCreationRequest>,
) -> Result<Json<NewDocResponse>, AppError> {
    server_state.check_auth(auth_header)?;

    let doc_id = if let Some(doc_id) = body.doc_id {
        if !validate_doc_name(doc_id.as_str()) {
            Err((StatusCode::BAD_REQUEST, anyhow!("Invalid document name")))?
        }

        server_state
            .get_or_create_doc(doc_id.as_str())
            .await
            .map_err(|e| {
                tracing::error!(?e, "Failed to create doc");
                (StatusCode::INTERNAL_SERVER_ERROR, e)
            })?;

        doc_id
    } else {
        server_state.create_doc().await.map_err(|d| {
            tracing::error!(?d, "Failed to create doc");
            (StatusCode::INTERNAL_SERVER_ERROR, d)
        })?
    };

    Ok(Json(NewDocResponse { doc_id }))
}

/// The body of an auth request. An empty body asks for the defaults (a full-access token), as
/// upstream allows. Any other body must be a JSON [AuthDocRequest]; one that is not is refused,
/// never read as the defaults, which would mint a full-access token for a request that may have
/// asked for read-only.
fn parse_auth_request(headers: &HeaderMap, body: &Bytes) -> Result<AuthDocRequest, AppError> {
    if body.is_empty() {
        return Ok(AuthDocRequest::default());
    }
    let is_json = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            let essence = value.split(';').next().unwrap_or("").trim();
            essence.eq_ignore_ascii_case("application/json")
                || (essence.starts_with("application/") && essence.ends_with("+json"))
        })
        .unwrap_or(false);
    if !is_json {
        return Err(AppError(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            anyhow!("Expected request with `Content-Type: application/json`"),
        ));
    }
    Json::<AuthDocRequest>::from_bytes(body)
        .map(|Json(request)| request)
        .map_err(|rejection| AppError(rejection.status(), anyhow!(rejection.body_text())))
}

async fn auth_doc(
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
    TypedHeader(host): TypedHeader<headers::Host>,
    State(server_state): State<Arc<Server>>,
    Path(doc_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<ClientToken>, AppError> {
    server_state.check_auth(auth_header)?;

    let AuthDocRequest {
        authorization,
        valid_for_seconds,
        user_id,
        writer,
    } = parse_auth_request(&headers, &body)?;

    // With user suspension, the user the token is bound to: the request's `userId`, always,
    // as in the production build. There is no way out: a token that names a user and outlived
    // their suspension would be the hole suspension exists to close.
    let scoped_user = user_id.clone().filter(|_| server_state.user_suspension);

    let actor_requested = user_id.is_some() || writer.is_some();
    let (user_id_bytes, writer_bytes) = (
        user_id.as_ref().map(String::len),
        writer.as_ref().map(String::len),
    );
    let actor = match Actor::from_request(user_id, writer) {
        Ok(actor) => actor,
        // With attributed tokens on, an oversize value would end up in the token: refuse it.
        Err(err) if server_state.attributed_tokens => {
            return Err(AppError(StatusCode::BAD_REQUEST, err.into()));
        }
        // With them off the fields are ignored, as in upstream Y-Sweet, so the request goes
        // through. Warn, because turning the switch on will start refusing it. Lengths only:
        // the values are user ids.
        Err(_) => {
            tracing::warn!(
                doc_id = %doc_id,
                user_id_bytes,
                writer_bytes,
                max_user_id_bytes = y_sweet_core::auth::MAX_ACTOR_USER_ID_BYTES,
                max_writer_bytes = y_sweet_core::auth::MAX_ACTOR_WRITER_BYTES,
                "auth request actor too long; ignored, would be rejected with attributed tokens on"
            );
            None
        }
    };

    if !server_state.doc_exists(&doc_id).await {
        Err((StatusCode::NOT_FOUND, anyhow!("Doc {} not found", doc_id)))?;
    }

    let valid_for_seconds = valid_for_seconds.unwrap_or(DEFAULT_EXPIRATION_SECONDS);
    let expiration_time =
        ExpirationTimeEpochMillis(current_time_epoch_millis() + valid_for_seconds * 1000);

    let requested_writer = actor.as_ref().and_then(|actor| actor.writer.clone());
    // Without the switch the actor is dropped and the token is the plain doc token every
    // earlier binary understands.
    let actor = actor.filter(|_| server_state.attributed_tokens);

    let token = if let Some(auth) = &server_state.authenticator {
        // The writer kind only: user ids and tokens are never logged.
        tracing::info!(
            doc_id = %doc_id,
            attributed = actor.is_some(),
            actor_requested,
            writer = requested_writer.as_deref(),
            "minted doc token"
        );
        let token = if server_state.user_suspension {
            let user = match scoped_user {
                Some(user) => {
                    let generation = server_state
                        .user_access
                        .generation(&server_state.store, &user)
                        .await
                        .map_err(|e| (StatusCode::FORBIDDEN, e))?;
                    Some((user, generation))
                }
                None => None,
            };
            auth.gen_managed_doc_token_with_actor(
                &doc_id,
                authorization,
                user,
                expiration_time,
                actor,
            )
        } else {
            auth.gen_doc_token_with_actor(&doc_id, authorization, expiration_time, actor)
        };
        Some(token)
    } else {
        None
    };

    let url = if let Some(url_prefix) = &server_state.url_prefix {
        let mut url = url_prefix.clone();
        let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
        url.set_scheme(scheme).unwrap();
        url = url.join(&format!("/d/{doc_id}/ws")).unwrap();
        url.to_string()
    } else {
        format!("ws://{host}/d/{doc_id}/ws")
    };

    let base_url = if let Some(url_prefix) = &server_state.url_prefix {
        let mut url_prefix = url_prefix.to_string();
        if !url_prefix.ends_with('/') {
            url_prefix = format!("{url_prefix}/");
        }

        format!("{url_prefix}d/{doc_id}")
    } else {
        format!("http://{host}/d/{doc_id}")
    };

    Ok(Json(ClientToken {
        url,
        base_url: Some(base_url),
        doc_id,
        token,
        authorization,
    }))
}

fn get_token_from_header(
    auth_header: Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>>,
) -> Option<String> {
    if let Some(TypedHeader(headers::Authorization(bearer))) = auth_header {
        Some(bearer.token().to_string())
    } else {
        None
    }
}

#[derive(Deserialize)]
struct PlaneVerifiedUserData {
    authorization: Authorization,
}

fn get_authorization_from_plane_header(headers: HeaderMap) -> Result<Authorization, AppError> {
    if let Some(token) = headers.get(HeaderName::from_static(PLANE_VERIFIED_USER_DATA_HEADER)) {
        let token_str = token.to_str().map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let user_data: PlaneVerifiedUserData =
            serde_json::from_str(token_str).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        Ok(user_data.authorization)
    } else {
        Err((StatusCode::UNAUTHORIZED, anyhow!("No token provided.")))?
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use y_sweet_core::api_types::Authorization;

    #[tokio::test]
    async fn test_auth_doc() {
        let server_state = Server::new(
            None,
            Duration::from_secs(60),
            None,
            None,
            CancellationToken::new(),
            true,
            None,
            false,
        )
        .await
        .unwrap();

        let doc_id = server_state.create_doc().await.unwrap();

        let token = auth_doc(
            None,
            TypedHeader(headers::Host::from(http::uri::Authority::from_static(
                "localhost",
            ))),
            State(Arc::new(server_state)),
            Path(doc_id.clone()),
            json_headers(),
            Bytes::from_static(br#"{"authorization": "full"}"#),
        )
        .await
        .unwrap();

        let expected_url = format!("ws://localhost/d/{doc_id}/ws");
        assert_eq!(token.url, expected_url);
        assert_eq!(token.doc_id, doc_id);
        assert!(token.token.is_none());
    }

    #[tokio::test]
    async fn test_auth_doc_with_prefix() {
        let prefix: Url = "https://foo.bar".parse().unwrap();
        let server_state = Server::new(
            None,
            Duration::from_secs(60),
            None,
            Some(prefix),
            CancellationToken::new(),
            true,
            None,
            false,
        )
        .await
        .unwrap();

        let doc_id = server_state.create_doc().await.unwrap();

        let token = auth_doc(
            None,
            TypedHeader(headers::Host::from(http::uri::Authority::from_static(
                "localhost",
            ))),
            State(Arc::new(server_state)),
            Path(doc_id.clone()),
            HeaderMap::new(),
            Bytes::new(),
        )
        .await
        .unwrap();

        let expected_url = format!("wss://foo.bar/d/{doc_id}/ws");
        assert_eq!(token.url, expected_url);
        assert_eq!(token.doc_id, doc_id);
        assert!(token.token.is_none());
    }

    const DOC_ID: &str = "doc123";

    fn localhost() -> TypedHeader<headers::Host> {
        TypedHeader(headers::Host::from(http::uri::Authority::from_static(
            "localhost",
        )))
    }

    fn bearer(
        token: &str,
    ) -> Option<TypedHeader<headers::Authorization<headers::authorization::Bearer>>> {
        Some(TypedHeader(headers::Authorization::bearer(token).unwrap()))
    }

    /// A server with auth and one doc, plus a second authenticator over the same key to mint
    /// server tokens and verify what the server mints.
    async fn server_with_auth(attributed_tokens: bool) -> (Server, Authenticator) {
        let authenticator = Authenticator::gen_key().unwrap();
        let verifier = Authenticator::new(&authenticator.private_key()).unwrap();
        let server = Server::new(
            None,
            Duration::from_secs(60),
            Some(authenticator),
            None,
            CancellationToken::new(),
            true,
            None,
            false,
        )
        .await
        .unwrap()
        .with_attributed_tokens(attributed_tokens);
        server.load_doc(DOC_ID).await.unwrap();
        (server, verifier)
    }

    async fn mint(
        server: &Arc<Server>,
        verifier: &Authenticator,
        request: Option<AuthDocRequest>,
    ) -> Result<DocAccess, StatusCode> {
        let response = auth_doc(
            bearer(&verifier.server_token()),
            localhost(),
            State(server.clone()),
            Path(DOC_ID.to_string()),
            json_headers(),
            Bytes::from(json_body(request).to_string()),
        )
        .await;
        match response {
            Ok(Json(client_token)) => Ok(verifier
                .verify_doc_token(
                    &client_token.token.expect("a token"),
                    DOC_ID,
                    current_time_epoch_millis(),
                )
                .unwrap()),
            Err(AppError(status, _)) => Err(status),
        }
    }

    fn json_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        headers
    }

    /// `request` as a client sends it; `None` is the empty object.
    fn json_body(request: Option<AuthDocRequest>) -> Value {
        let Some(request) = request else {
            return json!({});
        };
        json!({
            "authorization": request.authorization,
            "userId": request.user_id,
            "writer": request.writer,
            "validForSeconds": request.valid_for_seconds,
        })
    }

    fn request(user_id: Option<&str>, writer: Option<&str>) -> Option<AuthDocRequest> {
        Some(AuthDocRequest {
            authorization: Authorization::Full,
            user_id: user_id.map(str::to_string),
            writer: writer.map(str::to_string),
            valid_for_seconds: None,
        })
    }

    #[test]
    fn auth_request_accepts_user_id_and_writer() {
        let request: AuthDocRequest =
            serde_json::from_str(r#"{"userId": "user-1", "writer": "ui"}"#).unwrap();
        assert_eq!(request.user_id.as_deref(), Some("user-1"));
        assert_eq!(request.writer.as_deref(), Some("ui"));

        // What every existing client sends still parses.
        let request: AuthDocRequest = serde_json::from_str(r#"{"userId": "user-1"}"#).unwrap();
        assert_eq!(request.writer, None);
        let request: AuthDocRequest = serde_json::from_str("{}").unwrap();
        assert_eq!((request.user_id, request.writer), (None, None));
    }

    /// Posts `body` to the auth endpoint of a served server. Returns the status, and on `200`
    /// the authorization the minted token grants.
    async fn auth_over_http(
        content_type: Option<&str>,
        body: &'static str,
    ) -> (u16, Option<Authorization>) {
        let (server, verifier) = server_with_auth(true).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(server.serve(listener, false));

        let mut request = reqwest::Client::new()
            .post(format!("http://{addr}/doc/{DOC_ID}/auth"))
            .bearer_auth(verifier.server_token())
            .body(body);
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        if status != 200 {
            return (status, None);
        }
        let token: ClientToken = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        let access = verifier
            .verify_doc_token(&token.token.unwrap(), DOC_ID, current_time_epoch_millis())
            .unwrap();
        (status, Some(access.authorization))
    }

    #[tokio::test]
    async fn auth_without_a_body_mints_a_full_token() {
        // What upstream accepts, e.g. `curl -X POST` with no body.
        assert_eq!(
            auth_over_http(None, "").await,
            (200, Some(Authorization::Full))
        );
        assert_eq!(
            auth_over_http(Some("application/json"), "{}").await,
            (200, Some(Authorization::Full))
        );
        assert_eq!(
            auth_over_http(
                Some("application/json"),
                r#"{"authorization": "read-only"}"#
            )
            .await,
            (200, Some(Authorization::ReadOnly))
        );
    }

    #[tokio::test]
    async fn auth_with_a_malformed_body_is_refused_not_defaulted_to_full() {
        // Each asks for read-only; none may come back with a token, least of all a full one.
        let json = Some("application/json");
        let cases: [(Option<&str>, &'static str, u16); 6] = [
            (json, r#"{"authorization": "read-only", "userId": 7}"#, 422),
            (
                json,
                r#"{"authorization": "read-only", "writer": {"kind": "ui"}}"#,
                422,
            ),
            (json, r#"{"authorization": "read-only-ish"}"#, 422),
            (json, r#"{"authorization": "read-only""#, 400),
            (Some("text/plain"), r#"{"authorization": "read-only"}"#, 415),
            (None, r#"{"authorization": "read-only"}"#, 415),
        ];
        for (content_type, body, status) in cases {
            assert_eq!(
                auth_over_http(content_type, body).await,
                (status, None),
                "{content_type:?} {body}"
            );
        }
    }

    #[tokio::test]
    async fn mint_with_switch_off_ignores_the_actor() {
        let (server, verifier) = server_with_auth(false).await;
        let server = Arc::new(server);

        let access = mint(&server, &verifier, request(Some("user-1"), Some("ui")))
            .await
            .unwrap();
        assert_eq!(access, DocAccess::full());
    }

    #[tokio::test]
    async fn mint_with_switch_on_binds_the_actor() {
        let (server, verifier) = server_with_auth(true).await;
        let server = Arc::new(server);

        let access = mint(&server, &verifier, request(Some("user-1"), Some("ui")))
            .await
            .unwrap();
        assert_eq!(
            access.actor,
            Some(Actor {
                user_id: Some("user-1".to_string()),
                writer: Some("ui".to_string()),
            })
        );

        // Either field alone is enough.
        let access = mint(&server, &verifier, request(None, Some("agent")))
            .await
            .unwrap();
        assert_eq!(
            access.actor,
            Some(Actor {
                user_id: None,
                writer: Some("agent".to_string()),
            })
        );

        // A request that names no one still gets the plain doc token.
        let access = mint(&server, &verifier, request(None, None)).await.unwrap();
        assert_eq!(access, DocAccess::full());
        let access = mint(&server, &verifier, None).await.unwrap();
        assert_eq!(access, DocAccess::full());
    }

    #[tokio::test]
    async fn oversize_actor_fields_are_rejected_only_with_the_switch_on() {
        let max_user_id = "u".repeat(128);
        let max_writer = "w".repeat(64);
        let long_user_id = format!("{max_user_id}u");
        let long_writer = format!("{max_writer}w");

        for attributed_tokens in [false, true] {
            let (server, verifier) = server_with_auth(attributed_tokens).await;
            let server = Arc::new(server);

            assert!(mint(
                &server,
                &verifier,
                request(Some(&max_user_id), Some(&max_writer))
            )
            .await
            .is_ok());

            for oversize in [
                request(Some(&long_user_id), None),
                request(None, Some(&long_writer)),
                request(Some(&long_user_id), Some(&long_writer)),
            ] {
                let minted = mint(&server, &verifier, oversize).await;
                if attributed_tokens {
                    assert_eq!(minted, Err(StatusCode::BAD_REQUEST));
                } else {
                    // As upstream: the fields are ignored and a plain doc token is minted.
                    assert_eq!(minted, Ok(DocAccess::full()));
                }
            }
        }
    }

    #[tokio::test]
    async fn http_update_is_attributed_to_the_bearer_token() {
        use std::sync::Mutex;
        use y_sweet_core::update_events::AttributedUpdate;
        use yrs::{Doc, Text, Transact};

        let (mut server, verifier) = server_with_auth(true).await;
        let events: Arc<Mutex<Vec<AttributedUpdate>>> = Arc::default();
        server.on_update = Some({
            let events = events.clone();
            Arc::new(
                move |event: y_sweet_core::update_events::ObservedUpdate<'_>| {
                    events.lock().unwrap().push(event.to_owned())
                },
            )
        });
        // Docs pick the observer up when they are loaded.
        server.docs.remove(DOC_ID);
        server.load_doc(DOC_ID).await.unwrap();
        let server = Arc::new(server);

        let client = Doc::with_client_id(1);
        let text = client.get_or_insert_text("t");
        let edit = |chunk: &str| {
            let mut txn = client.transact_mut();
            text.push(&mut txn, chunk);
            Bytes::from(txn.encode_update_v1())
        };

        let alice = Actor {
            user_id: Some("alice".to_string()),
            writer: Some("server-fallback".to_string()),
        };
        let expiration = ExpirationTimeEpochMillis(current_time_epoch_millis() + 60_000);
        let attributed_token = verifier.gen_doc_token_with_actor(
            DOC_ID,
            Authorization::Full,
            expiration,
            Some(alice.clone()),
        );
        let plain_token = verifier.gen_doc_token(DOC_ID, Authorization::Full, expiration);

        for token in [attributed_token, plain_token, verifier.server_token()] {
            update_doc(
                Path(DOC_ID.to_string()),
                State(server.clone()),
                bearer(&token),
                edit("x"),
            )
            .await
            .unwrap();
        }

        let actors: Vec<_> = events
            .lock()
            .unwrap()
            .iter()
            .map(|event| (event.doc_id.clone(), event.actor.clone()))
            .collect();
        assert_eq!(
            actors,
            vec![
                (DOC_ID.to_string(), Some(alice)),
                (DOC_ID.to_string(), None),
                (DOC_ID.to_string(), None),
            ]
        );
    }

    type Events = Arc<std::sync::Mutex<Vec<y_sweet_core::update_events::AttributedUpdate>>>;

    /// A server with auth and attributed tokens, serving on a local port, whose docs report
    /// their updates into `events`.
    struct Served {
        addr: std::net::SocketAddr,
        events: Events,
        verifier: Authenticator,
        token: CancellationToken,
        task: tokio::task::JoinHandle<Result<()>>,
    }

    impl Served {
        async fn start() -> Self {
            let authenticator = Authenticator::gen_key().unwrap();
            let verifier = Authenticator::new(&authenticator.private_key()).unwrap();
            let token = CancellationToken::new();
            let mut server = Server::new(
                None,
                Duration::from_secs(60),
                Some(authenticator),
                None,
                token.clone(),
                true,
                None,
                false,
            )
            .await
            .unwrap()
            .with_attributed_tokens(true);
            let events = Events::default();
            server.on_update = Some({
                let events = events.clone();
                Arc::new(
                    move |event: y_sweet_core::update_events::ObservedUpdate<'_>| {
                        events.lock().unwrap().push(event.to_owned())
                    },
                )
            });
            server.load_doc(DOC_ID).await.unwrap();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(server.serve(listener, false));
            Self {
                addr,
                events,
                verifier,
                token,
                task,
            }
        }

        fn doc_token(&self, authorization: Authorization, actor: Option<Actor>) -> String {
            let expiration = ExpirationTimeEpochMillis(current_time_epoch_millis() + 60_000);
            self.verifier
                .gen_doc_token_with_actor(DOC_ID, authorization, expiration, actor)
        }

        fn actors(&self) -> Vec<Option<Actor>> {
            self.events
                .lock()
                .unwrap()
                .iter()
                .map(|event| event.actor.clone())
                .collect()
        }

        async fn wait_for_events(&self, count: usize) {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while self.events.lock().unwrap().len() < count {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for {count} update events"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        async fn stop(self) {
            self.token.cancel();
            tokio::time::timeout(Duration::from_secs(10), self.task)
                .await
                .expect("server did not stop")
                .unwrap()
                .unwrap();
        }
    }

    /// The incremental update of one edit by a client that types into the text `t`.
    fn edit(client: &yrs::Doc, chunk: &str) -> Vec<u8> {
        use yrs::{Text, Transact};
        let text = client.get_or_insert_text("t");
        let mut txn = client.transact_mut();
        text.push(&mut txn, chunk);
        txn.encode_update_v1()
    }

    #[tokio::test]
    async fn websocket_updates_are_attributed_to_the_token_they_connected_with() {
        use tokio_tungstenite::tungstenite::Message as WsMessage;
        use y_sweet_core::sync::{Message as SyncProtocolMessage, SyncMessage};
        use yrs::updates::encoder::Encode;

        let served = Served::start().await;
        let alice = Actor {
            user_id: Some("alice".to_string()),
            writer: Some("ui".to_string()),
        };
        let client = yrs::Doc::with_client_id(1);

        for (expected, actor) in [(1, Some(alice.clone())), (2, None)] {
            let token = served.doc_token(Authorization::Full, actor);
            let url = format!("ws://{}/d/{DOC_ID}/ws/{DOC_ID}?token={token}", served.addr);
            let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
            let message = SyncProtocolMessage::Sync(SyncMessage::Update(edit(&client, "x")));
            socket
                .send(WsMessage::Binary(message.encode_v1()))
                .await
                .unwrap();
            served.wait_for_events(expected).await;
            socket.close(None).await.unwrap();
        }

        assert_eq!(served.actors(), vec![Some(alice), None]);
        served.stop().await;
    }

    #[tokio::test]
    async fn http_update_with_a_read_only_token_is_forbidden_and_emits_nothing() {
        let served = Served::start().await;
        let client = yrs::Doc::with_client_id(1);
        let alice = Actor {
            user_id: Some("alice".to_string()),
            writer: Some("http".to_string()),
        };
        let http = reqwest::Client::new();
        let post = |token: String, body: Vec<u8>| {
            http.post(format!("http://{}/d/{DOC_ID}/update", served.addr))
                .bearer_auth(token)
                .body(body)
                .send()
        };

        let read_only = served.doc_token(Authorization::ReadOnly, Some(alice.clone()));
        let response = post(read_only, edit(&client, "x")).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // A full token goes through the same route, so the 403 was the token's doing; and the
        // only event is the full token's. (Another client: an edit by the first one would
        // depend on the rejected "x", and yrs would hold it back as pending.)
        let full = served.doc_token(Authorization::Full, Some(alice.clone()));
        let response = post(full, edit(&yrs::Doc::with_client_id(2), "y"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        served.wait_for_events(1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(served.actors(), vec![Some(alice)]);

        served.stop().await;
    }

    #[tokio::test]
    async fn serve_runs_the_update_webhook_flush_on_shutdown() {
        // The receiver answers slowly, so `serve` returning before it answered would show.
        let received: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
        let receiver = {
            let received = received.clone();
            Router::new().route(
                "/updates",
                post(move |body: Bytes| {
                    let received = received.clone();
                    async move {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        received
                            .lock()
                            .unwrap()
                            .push(serde_json::from_slice(&body).unwrap());
                        StatusCode::NO_CONTENT
                    }
                }),
            )
        };
        let receiver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let receiver_url: Url =
            format!("http://{}/updates", receiver_listener.local_addr().unwrap())
                .parse()
                .unwrap();
        tokio::spawn(async move { axum::serve(receiver_listener, receiver).await.unwrap() });

        let token = CancellationToken::new();
        let server = Server::new(
            None,
            Duration::from_secs(60),
            None,
            None,
            token.clone(),
            true,
            None,
            false,
        )
        .await
        .unwrap()
        .with_update_webhook(UpdateWebhookConfig {
            // Only the shutdown flush can close this batch.
            batch_window: Duration::from_secs(3600),
            ..UpdateWebhookConfig::new(receiver_url, "secret".to_string())
        })
        .unwrap();
        server.load_doc(DOC_ID).await.unwrap();
        server
            .docs
            .get(DOC_ID)
            .unwrap()
            .apply_update(&edit(&yrs::Doc::with_client_id(1), "x"), None)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let serving = tokio::spawn(server.serve(listener, false));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(received.lock().unwrap().is_empty());

        token.cancel();
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("serve did not return")
            .unwrap()
            .unwrap();

        // Already there when `serve` returns: it waited for the flush.
        let received = received.lock().unwrap();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0]["doc_id"], DOC_ID);
        assert_eq!(received[0]["events"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn guarded_http_update_checkpoints_before_acknowledging() {
        use std::sync::atomic::Ordering;

        let cancellation = CancellationToken::new();
        let store = TestStore::default();
        let server = Arc::new(server_with_store(&store, &cancellation).await);
        let update = edit(&yrs::Doc::with_client_id(1), "guarded");
        let revision = "cbe5cfdf7c2118a9c3d78ef1d684f3afa089201352886449a06a6511cfef74a7";

        let response = update_doc_inner(
            DOC_ID.to_string(),
            server.clone(),
            DocAccess::full().into(),
            Bytes::from(update.clone()),
            Some(revision),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(store.sets.load(Ordering::SeqCst), 1);

        store.fail_sets.store(true, Ordering::SeqCst);
        let result = update_doc_inner(
            "other-doc".to_owned(),
            server,
            DocAccess::full().into(),
            Bytes::from(update),
            Some(revision),
        )
        .await;
        assert_eq!(result.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(store.sets.load(Ordering::SeqCst), 1);
        cancellation.cancel();
    }

    // --- Shutdown ---------------------------------------------------------------------------

    /// An in-memory store whose writes can be made to hang, and whose reads of one key wait
    /// until the test releases them.
    #[derive(Clone)]
    struct TestStore {
        data: Arc<DashMap<String, Vec<u8>>>,
        slow: Arc<std::sync::atomic::AtomicBool>,
        held_key: Arc<std::sync::Mutex<Option<String>>>,
        held_get_entered: Arc<tokio::sync::Notify>,
        held_get_release: Arc<tokio::sync::Semaphore>,
        /// How many reads of the held key started.
        held_gets: Arc<std::sync::atomic::AtomicUsize>,
        /// Every read takes this long, in milliseconds.
        get_delay_ms: Arc<std::sync::atomic::AtomicU64>,
        /// How many reads started, of any key.
        gets: Arc<std::sync::atomic::AtomicUsize>,
        /// Writes fail while set.
        fail_sets: Arc<std::sync::atomic::AtomicBool>,
        /// The next write times out as far as the caller can tell, but the store has all
        /// of it: it is kept in `stale_write`, to be applied late by `land_stale_write`.
        time_out_next_set: Arc<std::sync::atomic::AtomicBool>,
        stale_write: Arc<std::sync::Mutex<Option<StoredWrite>>>,
        /// When that write was failed: taken by the store as it returns the error, so it is
        /// never later than the moment the server learns of the failure.
        timed_out_at: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
        /// How many writes were stored.
        sets: Arc<std::sync::atomic::AtomicUsize>,
        /// Every write takes this long, in milliseconds.
        set_delay_ms: Arc<std::sync::atomic::AtomicU64>,
        /// Writes wait for `set_release` while set.
        hold_sets: Arc<std::sync::atomic::AtomicBool>,
        /// The next write is sent and then cannot be recalled: it runs on, and lands once
        /// `set_release` allows, even if the caller stops waiting for it (like an S3 PUT).
        detach_next_set: Arc<std::sync::atomic::AtomicBool>,
        set_entered: Arc<tokio::sync::Notify>,
        set_release: Arc<tokio::sync::Semaphore>,
    }

    impl Default for TestStore {
        fn default() -> Self {
            Self {
                data: Default::default(),
                slow: Default::default(),
                held_key: Default::default(),
                held_get_entered: Default::default(),
                held_get_release: Arc::new(tokio::sync::Semaphore::new(0)),
                held_gets: Default::default(),
                get_delay_ms: Default::default(),
                gets: Default::default(),
                fail_sets: Default::default(),
                time_out_next_set: Default::default(),
                stale_write: Default::default(),
                timed_out_at: Default::default(),
                sets: Default::default(),
                set_delay_ms: Default::default(),
                hold_sets: Default::default(),
                detach_next_set: Default::default(),
                set_entered: Default::default(),
                set_release: Arc::new(tokio::sync::Semaphore::new(0)),
            }
        }
    }

    #[async_trait::async_trait]
    impl Store for TestStore {
        async fn init(&self) -> y_sweet_core::store::Result<()> {
            Ok(())
        }
        async fn get(&self, key: &str) -> y_sweet_core::store::Result<Option<Vec<u8>>> {
            self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let delay = self.get_delay_ms.load(std::sync::atomic::Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            let held = self.held_key.lock().unwrap().as_deref() == Some(key);
            if held {
                self.held_gets
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.held_get_entered.notify_one();
                self.held_get_release.acquire().await.unwrap().forget();
            }
            Ok(self.data.get(key).map(|v| v.clone()))
        }
        async fn set(&self, key: &str, value: Vec<u8>) -> y_sweet_core::store::Result<()> {
            use std::sync::atomic::Ordering::SeqCst;
            if self.slow.load(SeqCst) {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
            let delay = self.set_delay_ms.load(SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if self.detach_next_set.swap(false, SeqCst) {
                let store = self.clone();
                let key = key.to_string();
                let write = tokio::spawn(async move {
                    store.set_entered.notify_one();
                    store.set_release.acquire().await.unwrap().forget();
                    store.data.insert(key, value);
                });
                write.await.unwrap();
                return Ok(());
            }
            if self.hold_sets.load(SeqCst) {
                self.set_entered.notify_one();
                self.set_release.acquire().await.unwrap().forget();
            }
            if self.time_out_next_set.swap(false, SeqCst) {
                *self.stale_write.lock().unwrap() = Some((key.to_string(), value));
                *self.timed_out_at.lock().unwrap() = Some(std::time::Instant::now());
                return Err(y_sweet_core::store::StoreError::Timeout {
                    limit: Duration::from_millis(1),
                    what: "waiting for",
                });
            }
            if self.fail_sets.load(SeqCst) {
                return Err(y_sweet_core::store::StoreError::ConnectionError(
                    "test failure".to_string(),
                ));
            }
            self.sets.fetch_add(1, SeqCst);
            self.data.insert(key.to_string(), value);
            Ok(())
        }
        async fn remove(&self, key: &str) -> y_sweet_core::store::Result<()> {
            self.data.remove(key);
            Ok(())
        }
        async fn exists(&self, key: &str) -> y_sweet_core::store::Result<bool> {
            Ok(self.data.contains_key(key))
        }
    }

    impl TestStore {
        /// The store applies the write that timed out, over whatever was saved since.
        /// Returns the bytes it stored.
        fn land_stale_write(&self) -> Vec<u8> {
            let (key, value) = self.stale_write.lock().unwrap().take().unwrap();
            self.data.insert(key, value.clone());
            value
        }
    }

    /// A key and the value written to it.
    type StoredWrite = (String, Vec<u8>);

    /// The server's docs, the task serving it, and when the save timed out.
    type TimedOutSave = (
        Arc<DashMap<String, DocWithSyncKv>>,
        tokio::task::JoinHandle<Result<()>>,
        std::time::Instant,
    );

    /// A served server with a 50 ms checkpoint and GC, no doc loaded, whose next store write
    /// times out. Returns once a save of `doc_id` holding edit 1 has timed out and a later
    /// save, holding edits 1 and 2, has succeeded.
    async fn server_after_a_timed_out_save(
        store: &TestStore,
        token: &CancellationToken,
        doc_id: &str,
        suspect_window: Duration,
    ) -> TimedOutSave {
        let mut server = Server::new(
            Some(Box::new(store.clone())),
            Duration::from_millis(50),
            None,
            None,
            token.clone(),
            true,
            None,
            false,
        )
        .await
        .unwrap();
        server.suspect_window = suspect_window;
        server.suspect_resave = Duration::from_millis(250);
        let docs = server.docs.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        store
            .time_out_next_set
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            post_update(addr, doc_id, map_edit(1)).await.unwrap(),
            Some(200)
        );
        eventually("a save times out", || {
            store.stale_write.lock().unwrap().is_some()
        })
        .await;
        // The store's own record of the moment, not the time this test noticed: the suspect
        // window is counted from the failure, and the checks below compare against it to
        // the millisecond (GC can collect the doc within moments of the window's end).
        let timed_out_at = store
            .timed_out_at
            .lock()
            .unwrap()
            .expect("set with the write");
        assert_eq!(
            post_update(addr, doc_id, map_edit(2)).await.unwrap(),
            Some(200)
        );
        wait_for_stored_key(store, doc_id, "2").await;
        (docs, serving, timed_out_at)
    }

    async fn wait_for_stored_key(store: &TestStore, doc_id: &str, key: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !stored_keys_of(store, doc_id).await.contains(key) {
            assert!(
                std::time::Instant::now() < deadline,
                "key {key} of {doc_id} was never stored"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn a_timed_out_save_that_lands_late_is_saved_over_and_the_doc_kept_meanwhile() {
        const DOC: &str = "suspect-doc";
        let store = TestStore::default();
        let token = CancellationToken::new();
        // Long against what the test does inside it (well under a second on an idle machine),
        // so that a loaded machine still gets its checks in before the window ends.
        let window = Duration::from_millis(4000);
        let (docs, serving, timed_out_at) =
            server_after_a_timed_out_save(&store, &token, DOC, window).await;
        assert!(
            timed_out_at.elapsed() < window / 2,
            "the test ran too slowly to check anything"
        );
        let unsaved = || docs.get(DOC).unwrap().sync_kv().has_unsaved_changes();

        // (a) The save that succeeded did not leave the doc clean...
        assert!(unsaved());
        // ...so when the store now applies the write that timed out, over the newer save,
        let stale = store.land_stale_write();
        assert!(
            !stored_keys_of(&store, DOC).await.contains("2") || {
                // (unless a checkpoint has already saved over it)
                *store.data.get(&format!("{DOC}/data.ysweet")).unwrap() != stale
            }
        );
        // the next checkpoint puts the current state back.
        wait_for_stored_key(&store, DOC, "2").await;

        // (b) GC leaves the doc alone for as long as it is suspect, idle though it is: here
        // for ten checkpoints, where two would do otherwise.
        let mut checked = 0;
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            // Looked at only while the window is certainly still open, with a margin for
            // the time the three lines take themselves.
            if timed_out_at.elapsed() < window - Duration::from_millis(500) {
                assert!(docs.contains_key(DOC), "collected while suspect");
                assert!(!is_retired(&docs, DOC), "retired while suspect");
                assert!(unsaved());
                checked += 1;
            }
        }
        assert!(
            checked >= 5,
            "the test ran too slowly: only {checked} looks inside the window"
        );

        // (c) After the window a save clears the doc, and GC collects it.
        eventually("GC collects the doc after the window", || {
            !docs.contains_key(DOC)
        })
        .await;
        // Not a moment before the window, counted from the failure itself, had passed.
        assert!(timed_out_at.elapsed() >= window);
        // Meanwhile it was saved every 250 ms or so, not at each of the eighty checkpoints.
        let saves = store.sets.load(std::sync::atomic::Ordering::SeqCst);
        assert!((4..40).contains(&saves), "{saves} saves");
        let stored = stored_keys_of(&store, DOC).await;
        assert!(stored.contains("1") && stored.contains("2"), "{stored:?}");

        token.cancel();
        serving.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn shutdown_saves_a_suspect_doc_and_does_not_wait_out_its_window() {
        const DOC: &str = "suspect-doc";
        let store = TestStore::default();
        let token = CancellationToken::new();
        let (docs, serving, _) =
            server_after_a_timed_out_save(&store, &token, DOC, Duration::from_secs(3600)).await;
        let doc = docs.get(DOC).unwrap();
        apply_update_to(&doc.awareness(), &map_edit(3), None).unwrap();
        drop(doc);

        token.cancel();
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .expect("shutdown waited for the suspect doc")
            .unwrap()
            .unwrap();
        let stored = stored_keys_of(&store, DOC).await;
        assert!(stored.contains("3"), "{stored:?}");
        assert!(docs.get(DOC).unwrap().sync_kv().is_suspect());
    }

    async fn server_with_store(store: &TestStore, token: &CancellationToken) -> Server {
        // Long enough that only shutdown saves, and GC never runs.
        server_with_checkpoints(store, token, Duration::from_secs(3600)).await
    }

    async fn server_with_checkpoints(
        store: &TestStore,
        token: &CancellationToken,
        checkpoint_freq: Duration,
    ) -> Server {
        server_with_gc(store, token, checkpoint_freq, DEFAULT_DOC_WAIT).await
    }

    async fn server_with_gc(
        store: &TestStore,
        token: &CancellationToken,
        checkpoint_freq: Duration,
        doc_wait: Duration,
    ) -> Server {
        let mut server = Server::new(
            Some(Box::new(store.clone())),
            checkpoint_freq,
            None,
            None,
            token.clone(),
            true,
            None,
            false,
        )
        .await
        .unwrap();
        server.doc_wait = doc_wait;
        server.load_doc(DOC_ID).await.unwrap();
        server
    }

    /// An update that sets key `id` in the map `m`, from a client of its own, so that updates
    /// are independent of each other.
    fn map_edit(id: u64) -> Vec<u8> {
        use yrs::{Map, Transact};
        let client = yrs::Doc::with_client_id(id);
        let map = client.get_or_insert_map("m");
        let mut txn = client.transact_mut();
        map.insert(&mut txn, id.to_string(), true);
        txn.encode_update_v1()
    }

    /// The keys of map `m` in the doc as the store holds it.
    async fn stored_keys(store: &TestStore) -> std::collections::HashSet<String> {
        stored_keys_of(store, DOC_ID).await
    }

    async fn stored_keys_of(store: &TestStore, doc_id: &str) -> std::collections::HashSet<String> {
        use yrs::{Map, ReadTxn, Transact};
        let doc = DocWithSyncKv::new(
            doc_id,
            Some(Arc::new(Box::new(store.clone()) as Box<dyn Store>)),
            || {},
            false,
            None,
        )
        .await
        .unwrap();
        let awareness = doc.awareness();
        let awareness = awareness.read().unwrap();
        let txn = awareness.doc().transact();
        match txn.get_map("m") {
            Some(map) => map.keys(&txn).map(str::to_string).collect(),
            None => Default::default(),
        }
    }

    #[test]
    fn dirty_callback_does_not_panic_on_a_full_or_closed_channel() {
        let (send, recv) = tokio::sync::mpsc::channel(1);
        let notify = dirty_callback(send);
        notify();
        notify(); // full
        drop(recv);
        notify(); // closed
    }

    #[tokio::test]
    async fn an_edit_after_the_persistence_worker_stopped_does_not_panic() {
        let token = CancellationToken::new();
        let server = server_with_store(&TestStore::default(), &token).await;

        // The doc's persistence worker exits, closing its channel, as at shutdown.
        server.doc_workers_token.cancel();
        server.doc_worker_tracker.close();
        server.doc_worker_tracker.wait().await;

        // The first edit marks the doc dirty and notifies the gone worker, under the doc lock.
        // That used to panic and poison the lock.
        let doc = server.docs.get(DOC_ID).unwrap();
        doc.apply_update(&map_edit(1), None).unwrap();
        doc.apply_update(&map_edit(2), None).unwrap();
    }

    #[tokio::test]
    async fn an_update_in_flight_when_shutdown_starts_is_saved() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // An update whose body is still arriving when shutdown starts. Before the fix, the
        // doc's persistence worker made its final save right away and exited; the update was
        // then applied and acknowledged, and never saved (or the dirty notification to the
        // gone worker panicked). It must be acknowledged and saved, or refused.
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        let body = map_edit(42);
        let (first, rest) = body.split_at(body.len() / 2);
        let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        socket
            .write_all(
                format!(
                    "POST /d/{DOC_ID}/update HTTP/1.1\r\nHost: test\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        socket.write_all(first).await.unwrap();
        // Let the server take the request in.
        tokio::time::sleep(Duration::from_millis(100)).await;

        token.cancel();
        // Give shutdown every chance to run ahead of the request.
        tokio::time::sleep(Duration::from_millis(300)).await;
        socket.write_all(rest).await.unwrap();

        let mut response = Vec::new();
        socket.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        tokio::time::timeout(Duration::from_secs(30), serving)
            .await
            .expect("serve did not return")
            .unwrap()
            .unwrap();

        let stored = stored_keys(&store).await;
        if response.starts_with("HTTP/1.1 200") {
            assert!(stored.contains("42"), "acknowledged but not saved");
        } else {
            assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        }
        // With the in-flight request allowed to finish, it is in fact acknowledged.
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    /// A stress version of the above: writers posting continuously through the shutdown.
    #[tokio::test]
    async fn edits_racing_shutdown_are_persisted_or_rejected() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/d/{DOC_ID}/update",
            listener.local_addr().unwrap()
        );
        let serving = tokio::spawn(server.serve(listener, false));

        // Writers that keep posting through the shutdown, each update from its own client.
        let next_id = Arc::new(AtomicU64::new(1));
        let writers: Vec<_> = (0..8)
            .map(|_| {
                let (url, next_id) = (url.clone(), next_id.clone());
                tokio::spawn(async move {
                    let http = reqwest::Client::new();
                    let mut outcomes = Vec::new();
                    loop {
                        let id = next_id.fetch_add(1, Ordering::SeqCst);
                        let status = http
                            .post(&url)
                            .body(map_edit(id))
                            .send()
                            .await
                            .map(|r| r.status().as_u16())
                            .ok();
                        outcomes.push((id, status));
                        if status != Some(200) {
                            return outcomes;
                        }
                    }
                })
            })
            .collect();

        tokio::time::sleep(Duration::from_millis(200)).await;
        token.cancel();
        tokio::time::timeout(Duration::from_secs(30), serving)
            .await
            .expect("serve did not return")
            .unwrap()
            .unwrap();

        let mut acked = Vec::new();
        for writer in writers {
            let outcomes = tokio::time::timeout(Duration::from_secs(10), writer)
                .await
                .expect("a writer kept going after shutdown")
                .unwrap();
            for (id, status) in outcomes {
                match status {
                    Some(200) => acked.push(id),
                    // Refused at the write gate, or no connection: rejected, not acknowledged.
                    Some(503) | None => {}
                    Some(other) => panic!("unexpected status {other}"),
                }
            }
        }
        assert!(!acked.is_empty());

        let stored = stored_keys(&store).await;
        let lost: Vec<_> = acked
            .iter()
            .filter(|id| !stored.contains(&id.to_string()))
            .collect();
        assert!(lost.is_empty(), "acknowledged but not persisted: {lost:?}");
    }

    #[tokio::test]
    async fn a_slow_store_does_not_push_shutdown_past_its_budget() {
        let store = TestStore::default();
        store.slow.store(true, std::sync::atomic::Ordering::SeqCst);
        let token = CancellationToken::new();
        let budgets = ShutdownBudgets {
            connections: Duration::from_millis(200),
            total: Duration::from_millis(600),
            webhook: Duration::from_millis(100),
        };
        let server = server_with_store(&store, &token)
            .await
            .with_shutdown_budgets(budgets);
        // A pending edit, so the final save has something to write, and hangs on it.
        server
            .docs
            .get(DOC_ID)
            .unwrap()
            .apply_update(&map_edit(1), None)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let serving = tokio::spawn(server.serve(listener, false));
        tokio::time::sleep(Duration::from_millis(50)).await;

        let started = std::time::Instant::now();
        token.cancel();
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("serve did not return")
            .unwrap()
            .unwrap();
        let took = started.elapsed();
        assert!(took >= budgets.total, "{took:?}");
        assert!(took < Duration::from_secs(3), "{took:?}");
    }

    #[tokio::test]
    async fn shutdown_saves_pending_edits_before_returning() {
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        server
            .docs
            .get(DOC_ID)
            .unwrap()
            .apply_update(&map_edit(7), None)
            .unwrap();
        // The checkpoint interval is an hour, so nothing has been saved yet.
        assert!(stored_keys(&store).await.is_empty());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let serving = tokio::spawn(server.serve(listener, false));
        token.cancel();
        serving.await.unwrap().unwrap();

        assert!(stored_keys(&store).await.contains("7"));
    }

    #[tokio::test]
    async fn an_http_server_that_already_finished_is_not_polled_again() {
        // The branch `serve` takes when the HTTP server finished its graceful shutdown before
        // `serve` saw the cancellation. It once polled the finished future again, which panics
        // (here: `Ready` polled after completion) and skipped the saves.
        use futures::FutureExt;

        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        server
            .docs
            .get(DOC_ID)
            .unwrap()
            .apply_update(&map_edit(5), None)
            .unwrap();

        let finished = std::future::ready(Ok(()));
        tokio::pin!(finished);
        let result = finished.as_mut().now_or_never().unwrap();
        token.cancel();
        server.finish_serving(Some(result), finished).await.unwrap();
        assert!(stored_keys(&store).await.contains("5"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_with_nothing_in_flight_still_saves() {
        // A stress version of the above through the real server: with no request in flight,
        // which branch `select!` takes in `serve` is a race, so run it many times.
        for round in 0..200 {
            let store = TestStore::default();
            let token = CancellationToken::new();
            let server = server_with_store(&store, &token).await;
            server
                .docs
                .get(DOC_ID)
                .unwrap()
                .apply_update(&map_edit(round), None)
                .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let serving = tokio::spawn(server.serve(listener, false));
            tokio::time::sleep(Duration::from_millis(5)).await;

            token.cancel();
            tokio::time::timeout(Duration::from_secs(10), serving)
                .await
                .expect("serve did not return")
                .expect("serve panicked")
                .unwrap();
            assert!(
                stored_keys(&store).await.contains(&round.to_string()),
                "round {round}: the pending edit was not saved"
            );
        }
    }

    #[tokio::test]
    async fn a_write_that_outlives_the_connection_budget_is_refused_not_lost() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // One request is stuck loading a doc from a slow store, so the connection stage runs
        // out of time. Another, for an already-loaded doc, is still receiving its body. Shutdown
        // must close the gate anyway: once the loaded doc has made its final save, the second
        // request may not be applied and acknowledged.
        let store = TestStore::default();
        *store.held_key.lock().unwrap() = Some("slow-doc/data.ysweet".to_string());
        let token = CancellationToken::new();
        let budgets = ShutdownBudgets {
            connections: Duration::from_millis(300),
            total: Duration::from_secs(5),
            webhook: Duration::from_secs(1),
        };
        let server = server_with_store(&store, &token)
            .await
            .with_shutdown_budgets(budgets);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        // The slow load.
        let slow = tokio::spawn(async move {
            reqwest::Client::new()
                .post(format!("http://{addr}/d/slow-doc/update"))
                .body(map_edit(1))
                .send()
                .await
                .map(|r| r.status().as_u16())
        });
        store.held_get_entered.notified().await;

        // The request still receiving its body.
        let body = map_edit(2);
        let (first, rest) = body.split_at(body.len() / 2);
        let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        socket
            .write_all(
                format!(
                    "POST /d/{DOC_ID}/update HTTP/1.1\r\nHost: test\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        socket.write_all(first).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Shutdown runs out its connection budget, closes the gate and saves the loaded doc.
        token.cancel();
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("serve did not return")
            .unwrap()
            .unwrap();

        // Both requests now complete, after the final save. Neither may be acknowledged.
        socket.write_all(rest).await.unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");

        store.held_get_release.add_permits(1);
        let slow = slow.await.unwrap();
        assert_eq!(slow.ok(), Some(503));

        *store.held_key.lock().unwrap() = None;
        assert!(!stored_keys(&store).await.contains("2"));
    }

    #[tokio::test]
    async fn a_write_still_applying_when_the_drain_times_out_is_not_acknowledged() {
        // Admitted before the gate closes, and still applying when the drain limit passes, so
        // the final saves start without it. Whatever it applies from then on may not be in
        // them: it must not be acknowledged. (The admission is held here the way a handler
        // holds it; a handler stuck on the doc lock would block a runtime thread.)
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token)
            .await
            .with_shutdown_budgets(ShutdownBudgets {
                connections: Duration::from_millis(300),
                total: Duration::from_secs(5),
                webhook: Duration::from_secs(1),
            });
        let (gate, docs) = (server.write_gate.clone(), server.docs.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        // A write that applies while the gate is open is in time.
        let admitted = gate.enter().await.expect("the gate is open");
        docs.get(DOC_ID)
            .unwrap()
            .apply_update(&map_edit(1), None)
            .unwrap();
        assert!(admitted.in_time());
        drop(admitted);

        let stuck = gate.enter().await.expect("the gate is open");
        token.cancel();
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("serve did not return")
            .unwrap()
            .unwrap();
        // The final saves are done; the stuck write applies now.
        docs.get(DOC_ID)
            .unwrap()
            .apply_update(&map_edit(7), None)
            .unwrap();
        let stored = stored_keys(&store).await;
        assert!(stored.contains("1") && !stored.contains("7"), "{stored:?}");
        assert!(!stuck.in_time(), "acknowledged but not saved");
    }

    /// Posts `body` to `/d/{doc_id}/update` and returns the status, or `None` if the request
    /// failed.
    fn post_update(
        addr: std::net::SocketAddr,
        doc_id: &str,
        body: Vec<u8>,
    ) -> tokio::task::JoinHandle<Option<u16>> {
        let url = format!("http://{addr}/d/{doc_id}/update");
        tokio::spawn(async move {
            reqwest::Client::new()
                .post(url)
                .body(body)
                .send()
                .await
                .map(|r| r.status().as_u16())
                .ok()
        })
    }

    /// What GC does to a doc it finds without references, as `doc_gc_worker` does it.
    fn try_retire(docs: &DashMap<String, DocWithSyncKv>, doc_id: &str) -> bool {
        docs.get(doc_id).unwrap().retire_if_unused()
    }

    #[tokio::test]
    async fn gc_cannot_collect_a_doc_between_a_writers_load_and_its_admission() {
        // The writer has loaded its doc and is waiting for admission when GC looks at the doc,
        // and shutdown then starts. The writer must not need to load the doc again under
        // admission (which could finish after the final saves); its edit must be saved.
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token)
            .await
            .with_shutdown_budgets(ShutdownBudgets {
                connections: Duration::from_millis(300),
                total: Duration::from_secs(5),
                webhook: Duration::from_secs(1),
            });
        let (gate, docs) = (server.write_gate.clone(), server.docs.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        // Hold admission so the writer stops right after loading its doc.
        let holding_admission = gate.in_progress.write().await;
        let response = post_update(addr, "late-doc", map_edit(9));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !docs.contains_key("late-doc") {
            assert!(
                std::time::Instant::now() < deadline,
                "the doc was never loaded"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        // GC finds the doc unreferenced in the map, but the writer holds it: no retirement.
        assert!(!try_retire(&docs, "late-doc"));
        // Any further load of the doc would hang.
        *store.held_key.lock().unwrap() = Some("late-doc/data.ysweet".to_string());

        drop(holding_admission);
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Admitted, the writer applied to the doc it holds: it did not go back to the store.
        assert_eq!(
            store.held_gets.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the doc was loaded again under admission"
        );
        token.cancel();
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("serve did not return")
            .unwrap()
            .unwrap();
        store.held_get_release.add_permits(1);

        assert_eq!(response.await.unwrap(), Some(200));
        *store.held_key.lock().unwrap() = None;
        assert!(stored_keys_of(&store, "late-doc").await.contains("9"));
    }

    #[tokio::test]
    async fn gc_cannot_retire_a_doc_an_http_write_is_applying_to() {
        // The handler has its doc and is about to apply when GC checks the doc. Upstream GC
        // retired it anyway (its map reference does not count), after which the doc ignored
        // the write's dirty mark and the acknowledged write was never saved.
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let (gate, docs) = (server.write_gate.clone(), server.docs.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        let holding_admission = gate.in_progress.write().await;
        let response = post_update(addr, DOC_ID, map_edit(3));
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert!(!try_retire(&docs, DOC_ID));

        drop(holding_admission);
        assert_eq!(response.await.unwrap(), Some(200));
        token.cancel();
        serving.await.unwrap().unwrap();
        assert!(stored_keys(&store).await.contains("3"));
    }

    #[tokio::test]
    async fn a_write_to_a_retired_doc_waits_for_it_and_goes_to_a_fresh_one() {
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let docs = server.docs.clone();
        docs.get(DOC_ID)
            .unwrap()
            .apply_update(&map_edit(1), None)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        // GC retires the doc...
        assert!(try_retire(&docs, DOC_ID));
        // ...and a write arriving now waits while the retired doc is still in the map...
        let response = post_update(addr, DOC_ID, map_edit(2));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!response.is_finished());

        // ...until GC has saved it and dropped it; then it goes to a fresh load.
        save_and_drop_retired(&docs, DOC_ID).await;
        assert_eq!(response.await.unwrap(), Some(200));
        token.cancel();
        serving.await.unwrap().unwrap();
        let stored = stored_keys(&store).await;
        assert!(stored.contains("1") && stored.contains("2"), "{stored:?}");
    }

    /// What GC does once it has retired a doc: save it the way every save is made, then drop
    /// it from the map.
    async fn save_and_drop_retired(docs: &DashMap<String, DocWithSyncKv>, doc_id: &str) {
        let sync_kv = docs.get(doc_id).unwrap().sync_kv();
        Server::compact_and_persist(&sync_kv).await.unwrap();
        docs.remove_if(doc_id, |_, doc| doc.sync_kv().is_shutdown());
    }

    /// Waits until `condition` holds, for up to 10 s.
    async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting: {what}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn is_retired(docs: &DashMap<String, DocWithSyncKv>, doc_id: &str) -> bool {
        docs.get(doc_id)
            .is_some_and(|doc| doc.sync_kv().is_shutdown())
    }

    #[tokio::test]
    async fn gc_drops_a_doc_only_after_saving_it_and_a_later_write_reloads_it() {
        use std::sync::atomic::Ordering::SeqCst;

        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_checkpoints(&store, &token, Duration::from_millis(50)).await;
        let docs = server.docs.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        // Every save of the doc is held until the test lets it through.
        store.hold_sets.store(true, SeqCst);
        assert_eq!(
            post_update(addr, DOC_ID, map_edit(1)).await.unwrap(),
            Some(200)
        );
        store.set_entered.notified().await;
        eventually("GC retires the doc", || is_retired(&docs, DOC_ID)).await;

        // While the save is held, the doc is not dropped and a writer cannot reload it.
        let response = post_update(addr, DOC_ID, map_edit(2));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(docs.contains_key(DOC_ID), "dropped before it was saved");
        assert!(
            !response.is_finished(),
            "the writer did not wait for the save"
        );
        assert!(!stored_keys(&store).await.contains("1"));

        // Once saved, GC drops it and the writer reloads it, with the saved edit.
        store.hold_sets.store(false, SeqCst);
        store.set_release.add_permits(100);
        assert_eq!(response.await.unwrap(), Some(200));
        token.cancel();
        serving.await.unwrap().unwrap();
        let stored = stored_keys(&store).await;
        assert!(stored.contains("1") && stored.contains("2"), "{stored:?}");
    }

    #[tokio::test]
    async fn gc_keeps_a_doc_it_could_not_save() {
        use std::sync::atomic::Ordering::SeqCst;

        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_checkpoints(&store, &token, Duration::from_millis(50)).await;
        let docs = server.docs.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        // The store refuses every write; the acknowledged edit exists only in memory.
        store.fail_sets.store(true, SeqCst);
        assert_eq!(
            post_update(addr, DOC_ID, map_edit(1)).await.unwrap(),
            Some(200)
        );
        // Many GC rounds: each retires the doc, fails to save it, and must keep it.
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(
            docs.contains_key(DOC_ID),
            "GC dropped a doc it could not save"
        );
        assert!(!stored_keys(&store).await.contains("1"));
        // It is still writable.
        assert_eq!(
            post_update(addr, DOC_ID, map_edit(2)).await.unwrap(),
            Some(200)
        );

        // The store recovers: the doc is saved (and then collected), with both edits.
        store.fail_sets.store(false, SeqCst);
        eventually("GC drops the doc once saved", || !docs.contains_key(DOC_ID)).await;
        let stored = stored_keys(&store).await;
        assert!(stored.contains("1") && stored.contains("2"), "{stored:?}");
        token.cancel();
        serving.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_doc_gc_fails_to_save_during_shutdown_gets_its_final_save() {
        use std::sync::atomic::Ordering::SeqCst;

        // GC has retired the doc and is saving it when shutdown starts; that save fails. GC
        // keeps the doc, and the persistence worker's final save must still store the edit
        // (and not skip it as a copy GC dropped).
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_checkpoints(&store, &token, Duration::from_millis(50)).await;
        let docs = server.docs.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        store.hold_sets.store(true, SeqCst);
        assert_eq!(
            post_update(addr, DOC_ID, map_edit(1)).await.unwrap(),
            Some(200)
        );
        // The checkpoint's save is held; GC retires the doc and waits to save it.
        store.set_entered.notified().await;
        eventually("GC retires the doc", || is_retired(&docs, DOC_ID)).await;

        token.cancel();
        store.fail_sets.store(true, SeqCst);
        // The checkpoint's save fails; then GC's, made after shutdown began.
        store.set_release.add_permits(1);
        store.set_entered.notified().await;
        store.set_release.add_permits(1);
        eventually("GC keeps the doc", || !is_retired(&docs, DOC_ID)).await;
        assert!(!stored_keys(&store).await.contains("1"));

        // The store recovers while the final save is being retried.
        store.fail_sets.store(false, SeqCst);
        store.hold_sets.store(false, SeqCst);
        store.set_release.add_permits(100);
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("serve did not return")
            .unwrap()
            .unwrap();
        assert!(stored_keys(&store).await.contains("1"));
    }

    #[tokio::test]
    async fn a_hung_save_makes_writers_fail_fast_and_shutdown_stays_bounded() {
        use std::sync::atomic::Ordering::SeqCst;

        let store = TestStore::default();
        let token = CancellationToken::new();
        let doc_wait = Duration::from_millis(500);
        let budgets = ShutdownBudgets {
            connections: Duration::from_millis(300),
            total: Duration::from_millis(800),
            webhook: Duration::from_millis(100),
        };
        let server = server_with_gc(&store, &token, Duration::from_millis(50), doc_wait)
            .await
            .with_shutdown_budgets(budgets);
        let docs = server.docs.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        // Every store write now hangs, so GC's save of the retired doc never finishes. GC does
        // not abandon it (a sent write cannot be recalled), so the doc stays retired.
        store.slow.store(true, SeqCst);
        assert_eq!(
            post_update(addr, DOC_ID, map_edit(1)).await.unwrap(),
            Some(200)
        );
        eventually("GC retires the doc", || is_retired(&docs, DOC_ID)).await;

        // A writer is not stuck behind it: it gives up after `doc_wait`.
        let started = std::time::Instant::now();
        let status = tokio::time::timeout(
            Duration::from_secs(5),
            post_update(addr, DOC_ID, map_edit(2)),
        )
        .await
        .expect("the writer is stuck behind the hung save")
        .unwrap();
        assert_eq!(status, Some(503));
        assert!(started.elapsed() >= doc_wait);
        assert!(docs.contains_key(DOC_ID), "dropped without being saved");

        // Shutdown does not wait for the hung save past its budgets.
        let started = std::time::Instant::now();
        token.cancel();
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("serve did not return")
            .unwrap()
            .unwrap();
        assert!(started.elapsed() < budgets.total + Duration::from_secs(2));
    }

    #[tokio::test]
    async fn a_write_sent_by_gc_cannot_land_over_a_newer_save() {
        // GC sends the retired doc's snapshot, and the write is slow to land. It must not
        // give up on it and let the doc be written to and saved again meanwhile: the old write
        // would then land last and overwrite the newer state.
        let store = TestStore::default();
        let token = CancellationToken::new();
        // No GC worker of its own acts (an hour between checkpoints); the test runs one.
        let mut server = server_with_store(&store, &token).await;
        server.doc_wait = Duration::from_millis(500);
        let docs = server.docs.clone();
        docs.get(DOC_ID)
            .unwrap()
            .apply_update(&map_edit(1), None)
            .unwrap();

        store
            .detach_next_set
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let gc_token = CancellationToken::new();
        let gc = tokio::spawn(Server::doc_gc_worker(
            docs.clone(),
            DOC_ID.to_string(),
            Duration::from_millis(50),
            gc_token.clone(),
            Arc::default(),
        ));
        // GC has retired the doc and sent snapshot {1}, which has not landed.
        store.set_entered.notified().await;
        tokio::time::sleep(Duration::from_millis(500)).await;

        // A writer, and the persistence worker's next save.
        let acknowledged = match server.live_doc(DOC_ID).await {
            Ok((awareness, sync_kv)) => {
                apply_update_to(&awareness, &map_edit(2), None).unwrap();
                sync_kv.persist().await.unwrap();
                true
            }
            Err(AppError(status, _)) => {
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
                false
            }
        };

        // The old write lands.
        store.set_release.add_permits(1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        gc_token.cancel();
        gc.await.unwrap();

        if acknowledged {
            assert!(
                stored_keys(&store).await.contains("2"),
                "an acknowledged edit was overwritten by an older save"
            );
        }
        assert!(stored_keys(&store).await.contains("1"));
    }

    #[tokio::test]
    async fn the_map_of_loads_is_emptied_after_concurrent_and_abandoned_loads() {
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = Arc::new(server_with_store(&store, &token).await);

        // Two concurrent loads of one doc.
        *store.held_key.lock().unwrap() = Some("a/data.ysweet".to_string());
        let loads: Vec<_> = (0..2)
            .map(|_| {
                let server = server.clone();
                tokio::spawn(async move { server.load_doc("a").await.unwrap() })
            })
            .collect();
        store.held_get_entered.notified().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        store.held_get_release.add_permits(1);
        for load in loads {
            load.await.unwrap();
        }
        assert!(
            server.loading.is_empty(),
            "left behind after concurrent loads"
        );

        // A load whose callers both stop waiting, while it waits on the store.
        *store.held_key.lock().unwrap() = Some("b/data.ysweet".to_string());
        let first = tokio::spawn({
            let server = server.clone();
            async move { server.load_doc("b").await }
        });
        store.held_get_entered.notified().await;
        let second = tokio::spawn({
            let server = server.clone();
            async move { server.load_doc("b").await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        first.abort();
        second.abort();
        let _ = first.await;
        let _ = second.await;

        // The load is still under way: it belongs to no caller. When the store answers, the
        // doc is there and the entry is gone.
        assert!(server.loading.contains_key("b"));
        assert!(!server.docs.contains_key("b"));
        store.held_get_release.add_permits(1);
        eventually("the abandoned load completes", || {
            server.docs.contains_key("b")
        })
        .await;
        eventually("its entry is removed", || server.loading.is_empty()).await;
        assert_eq!(
            store.held_gets.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "one read per doc"
        );
    }

    #[tokio::test]
    async fn a_failed_load_is_reported_to_every_waiter_and_can_be_retried() {
        /// A store whose reads fail while `failing` is set.
        struct FailingStore {
            inner: TestStore,
            failing: Arc<std::sync::atomic::AtomicBool>,
        }
        #[async_trait::async_trait]
        impl Store for FailingStore {
            async fn init(&self) -> y_sweet_core::store::Result<()> {
                Ok(())
            }
            async fn get(&self, key: &str) -> y_sweet_core::store::Result<Option<Vec<u8>>> {
                let result = self.inner.get(key).await;
                if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(y_sweet_core::store::StoreError::ConnectionError(
                        "test failure".to_string(),
                    ));
                }
                result
            }
            async fn set(&self, key: &str, value: Vec<u8>) -> y_sweet_core::store::Result<()> {
                self.inner.set(key, value).await
            }
            async fn remove(&self, key: &str) -> y_sweet_core::store::Result<()> {
                self.inner.remove(key).await
            }
            async fn exists(&self, key: &str) -> y_sweet_core::store::Result<bool> {
                self.inner.exists(key).await
            }
        }

        let inner = TestStore::default();
        let failing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        *inner.held_key.lock().unwrap() = Some("a/data.ysweet".to_string());
        let server = Arc::new(
            Server::new(
                Some(Box::new(FailingStore {
                    inner: inner.clone(),
                    failing: failing.clone(),
                })),
                Duration::from_secs(3600),
                None,
                None,
                CancellationToken::new(),
                true,
                None,
                false,
            )
            .await
            .unwrap(),
        );

        let loads: Vec<_> = (0..2)
            .map(|_| {
                let server = server.clone();
                tokio::spawn(async move { server.load_doc("a").await })
            })
            .collect();
        inner.held_get_entered.notified().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        inner.held_get_release.add_permits(1);
        for load in loads {
            let error = load.await.unwrap().expect_err("the load failed");
            assert!(format!("{error:#}").contains("test failure"), "{error:#}");
        }
        eventually("the failed load's entry is removed", || {
            server.loading.is_empty()
        })
        .await;
        assert!(!server.docs.contains_key("a"));

        // The next request starts a load of its own.
        failing.store(false, std::sync::atomic::Ordering::SeqCst);
        inner.held_get_release.add_permits(1);
        server.load_doc("a").await.unwrap();
        assert!(server.docs.contains_key("a"));
    }

    #[tokio::test]
    async fn a_doc_that_loads_slower_than_a_writer_waits_can_still_be_opened() {
        use std::sync::atomic::Ordering::SeqCst;

        // Reading the doc from the store takes several times longer than a writer waits.
        let doc_wait = Duration::from_millis(200);
        let load_time = Duration::from_millis(900);
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_gc(&store, &token, Duration::from_secs(3600), doc_wait).await;
        let docs = server.docs.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));
        store
            .get_delay_ms
            .store(load_time.as_millis() as u64, SeqCst);
        let reads_before = store.gets.load(SeqCst);

        // The first writer gives up, as it must.
        let started = std::time::Instant::now();
        assert_eq!(
            post_update(addr, "slow-doc", map_edit(1)).await.unwrap(),
            Some(503)
        );
        assert!(started.elapsed() < load_time);

        // Its load carries on without it, so retrying gets through once the load is done. If
        // each attempt started the load over, none ever would.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut attempt = 1;
        loop {
            attempt += 1;
            let status = post_update(addr, "slow-doc", map_edit(attempt))
                .await
                .unwrap();
            if status == Some(200) {
                break;
            }
            assert_eq!(status, Some(503));
            assert!(
                std::time::Instant::now() < deadline,
                "the doc could not be opened after {attempt} attempts"
            );
        }
        assert!(docs.contains_key("slow-doc"));
        assert_eq!(
            store.gets.load(SeqCst) - reads_before,
            1,
            "the doc was read from the store more than once"
        );

        token.cancel();
        serving.await.unwrap().unwrap();
        store.get_delay_ms.store(0, SeqCst);
        assert!(stored_keys_of(&store, "slow-doc")
            .await
            .contains(&attempt.to_string()));
    }

    #[tokio::test]
    async fn a_writer_waits_for_a_retired_doc_only_so_long() {
        let store = TestStore::default();
        let token = CancellationToken::new();
        // No GC (an hour between checkpoints): nothing will drop or un-retire the doc.
        let mut server = server_with_store(&store, &token).await;
        server.doc_wait = Duration::from_millis(300);
        let docs = server.docs.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));
        assert!(try_retire(&docs, DOC_ID));

        // Bounded while the retired doc stays...
        let started = std::time::Instant::now();
        assert_eq!(
            post_update(addr, DOC_ID, map_edit(1)).await.unwrap(),
            Some(503)
        );
        assert!(started.elapsed() < Duration::from_secs(3));

        // ...and while its replacement load hangs, once GC dropped it.
        *store.held_key.lock().unwrap() = Some(format!("{DOC_ID}/data.ysweet"));
        docs.remove_if(DOC_ID, |_, doc| doc.sync_kv().is_shutdown());
        let started = std::time::Instant::now();
        assert_eq!(
            post_update(addr, DOC_ID, map_edit(2)).await.unwrap(),
            Some(503)
        );
        assert!(started.elapsed() < Duration::from_secs(3));

        // ...and by shutdown.
        let response = post_update(addr, DOC_ID, map_edit(3));
        tokio::time::sleep(Duration::from_millis(50)).await;
        token.cancel();
        let status = tokio::time::timeout(Duration::from_secs(2), response)
            .await
            .expect("the writer did not notice the shutdown")
            .unwrap();
        assert!(matches!(status, Some(503) | None), "{status:?}");
        serving.await.unwrap().unwrap();
        store.held_get_release.add_permits(10);
    }

    #[tokio::test]
    async fn concurrent_first_loads_of_a_doc_share_one_doc() {
        // Two writers load the same absent doc at once; the first load finishes first and its
        // writer has the doc. A second load must not then replace it: the first writer's edit
        // would go to a doc no longer saved.
        let store = TestStore::default();
        *store.held_key.lock().unwrap() = Some("race-doc/data.ysweet".to_string());
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let (gate, docs) = (server.write_gate.clone(), server.docs.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        let holding_admission = gate.in_progress.write().await;
        let first = post_update(addr, "race-doc", map_edit(1));
        store.held_get_entered.notified().await;
        let second = post_update(addr, "race-doc", map_edit(2));
        tokio::time::sleep(Duration::from_millis(100)).await;

        // The first load finishes; its writer takes the doc and waits for admission.
        store.held_get_release.add_permits(1);
        eventually("the first load completes", || docs.contains_key("race-doc")).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        // A second load, had one started, finishes now.
        store.held_get_release.add_permits(1);
        tokio::time::sleep(Duration::from_millis(100)).await;

        drop(holding_admission);
        assert_eq!(first.await.unwrap(), Some(200));
        assert_eq!(second.await.unwrap(), Some(200));
        token.cancel();
        serving.await.unwrap().unwrap();

        *store.held_key.lock().unwrap() = None;
        let stored = stored_keys_of(&store, "race-doc").await;
        assert!(stored.contains("1") && stored.contains("2"), "{stored:?}");
    }

    // --- Shutdown budget ----------------------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn the_default_budget_saves_many_dirty_docs_through_a_slow_store() {
        // A deploy while the store is slow: every save takes 30 s. (A paused clock: the test
        // does not really wait.) Upstream waited for these without limit; a 10 s cap on the
        // save stage abandoned all of them.
        let store = TestStore::default();
        store
            .set_delay_ms
            .store(30_000, std::sync::atomic::Ordering::SeqCst);
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let doc_ids: Vec<String> = (0..50).map(|i| format!("doc-{i}")).collect();
        for (i, doc_id) in doc_ids.iter().enumerate() {
            server.load_doc(doc_id).await.unwrap();
            server
                .docs
                .get(doc_id)
                .unwrap()
                .apply_update(&map_edit(i as u64 + 1), None)
                .unwrap();
        }

        let started = tokio::time::Instant::now();
        token.cancel();
        server.shut_down(None).await;
        let took = started.elapsed();
        assert!(took >= Duration::from_secs(30), "{took:?}");
        assert!(took < DEFAULT_SHUTDOWN_TIMEOUT, "{took:?}");

        store
            .set_delay_ms
            .store(0, std::sync::atomic::Ordering::SeqCst);
        for (i, doc_id) in doc_ids.iter().enumerate() {
            assert!(
                stored_keys_of(&store, doc_id)
                    .await
                    .contains(&(i + 1).to_string()),
                "{doc_id} was not saved"
            );
            assert!(!server
                .docs
                .get(doc_id)
                .unwrap()
                .sync_kv()
                .has_unsaved_changes());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_final_save_that_fails_is_retried_while_budget_remains() {
        use std::sync::atomic::Ordering::SeqCst;

        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        server
            .docs
            .get(DOC_ID)
            .unwrap()
            .apply_update(&map_edit(1), None)
            .unwrap();

        // The store refuses writes for the first 20 s of the shutdown, then recovers.
        store.fail_sets.store(true, SeqCst);
        tokio::spawn({
            let store = store.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(20)).await;
                store.fail_sets.store(false, SeqCst);
            }
        });

        let started = tokio::time::Instant::now();
        token.cancel();
        server.shut_down(None).await;
        let took = started.elapsed();
        // It kept trying, with a backoff of at most 5 s, and stopped once saved.
        assert!(took >= Duration::from_secs(20), "{took:?}");
        assert!(took <= Duration::from_secs(26), "{took:?}");
        assert!(stored_keys(&store).await.contains("1"));
    }

    #[tokio::test(start_paused = true)]
    async fn the_webhook_flush_does_not_take_time_from_the_saves() {
        // Saves that need almost the whole budget still get it: the flush stage starts beside
        // them when only its own share is left, not instead of them.
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token)
            .await
            .with_shutdown_budgets(ShutdownBudgets::with_total(Duration::from_secs(60)));
        server
            .docs
            .get(DOC_ID)
            .unwrap()
            .apply_update(&map_edit(1), None)
            .unwrap();
        store
            .set_delay_ms
            .store(58_000, std::sync::atomic::Ordering::SeqCst);

        token.cancel();
        server.shut_down(None).await;
        assert!(stored_keys(&store).await.contains("1"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_webhook_flush_ends_with_the_shutdown_deadline() {
        let store = TestStore::default();
        let token = CancellationToken::new();
        let budgets = ShutdownBudgets {
            connections: Duration::from_secs(10),
            total: Duration::from_secs(12),
            webhook: Duration::from_secs(7),
        };
        let server = server_with_store(&store, &token)
            .await
            .with_shutdown_budgets(budgets);
        // A write that never finishes applying keeps the connection stage busy to its limit,
        // so the flush starts with 2 s left; and the webhook never finishes flushing.
        let gate = server.write_gate.clone();
        let _applying = gate.enter().await.unwrap();
        server.webhook_tracker.spawn(std::future::pending::<()>());

        let started = tokio::time::Instant::now();
        token.cancel();
        server.shut_down(None).await;
        let took = started.elapsed();
        assert!(took >= Duration::from_secs(10), "{took:?}");
        assert!(took <= budgets.total, "{took:?}");
    }

    // --- Websockets through shutdown, GC and the write gate -----------------------------------

    type TestSocket = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    async fn ws_connect(
        addr: std::net::SocketAddr,
        doc_id: &str,
    ) -> std::result::Result<TestSocket, tokio_tungstenite::tungstenite::Error> {
        tokio_tungstenite::connect_async(format!("ws://{addr}/d/{doc_id}/ws/{doc_id}"))
            .await
            .map(|(socket, _)| socket)
    }

    /// The websocket message that carries `update`.
    fn ws_update(update: Vec<u8>) -> tokio_tungstenite::tungstenite::Message {
        use y_sweet_core::sync::{Message as SyncProtocolMessage, SyncMessage};
        use yrs::updates::encoder::Encode;
        tokio_tungstenite::tungstenite::Message::Binary(
            SyncProtocolMessage::Sync(SyncMessage::Update(update)).encode_v1(),
        )
    }

    /// The keys of map `m` in the doc as the server holds it in memory.
    fn memory_keys(
        docs: &DashMap<String, DocWithSyncKv>,
        doc_id: &str,
    ) -> std::collections::HashSet<String> {
        use yrs::{Map, ReadTxn, Transact};
        let awareness = docs.get(doc_id).unwrap().awareness();
        let awareness = awareness.read().unwrap();
        let txn = awareness.doc().transact();
        match txn.get_map("m") {
            Some(map) => map.keys(&txn).map(str::to_string).collect(),
            None => Default::default(),
        }
    }

    #[tokio::test]
    async fn websocket_edits_racing_shutdown_are_saved_or_not_applied() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let docs = server.docs.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        // Clients that keep sending edits until the server closes their socket.
        let next_id = Arc::new(AtomicU64::new(1));
        let (connected_tx, mut connected) = tokio::sync::mpsc::channel(6);
        let clients: Vec<_> = (0..6)
            .map(|_| {
                let (next_id, connected_tx) = (next_id.clone(), connected_tx.clone());
                tokio::spawn(async move {
                    let mut socket = ws_connect(addr, DOC_ID).await.unwrap();
                    connected_tx.send(()).await.unwrap();
                    loop {
                        let id = next_id.fetch_add(1, Ordering::SeqCst);
                        if socket.send(ws_update(map_edit(id))).await.is_err() {
                            return;
                        }
                        tokio::task::yield_now().await;
                    }
                })
            })
            .collect();

        // Shutdown starts only once every client is connected and edits are landing, however
        // slow the machine.
        for _ in 0..6 {
            tokio::time::timeout(Duration::from_secs(30), connected.recv())
                .await
                .expect("a client never connected")
                .unwrap();
        }
        eventually("the first edit is applied", || {
            !memory_keys(&docs, DOC_ID).is_empty()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        token.cancel();
        tokio::time::timeout(Duration::from_secs(30), serving)
            .await
            .expect("serve did not return")
            .unwrap()
            .unwrap();
        for client in clients {
            tokio::time::timeout(Duration::from_secs(10), client)
                .await
                .expect("a client's socket was never closed")
                .unwrap();
        }

        // A websocket edit has no acknowledgement to check, so the invariant is on the doc:
        // nothing was applied to it that the store does not have.
        let applied = memory_keys(&docs, DOC_ID);
        assert!(!applied.is_empty());
        assert_eq!(applied, stored_keys(&store).await);
    }

    #[tokio::test]
    async fn a_websocket_message_after_the_gate_closed_is_not_applied() {
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let (gate, docs) = (server.write_gate.clone(), server.docs.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        let mut socket = ws_connect(addr, DOC_ID).await.unwrap();
        socket.send(ws_update(map_edit(1))).await.unwrap();
        eventually("the first edit is applied", || {
            memory_keys(&docs, DOC_ID).contains("1")
        })
        .await;

        // The gate closes, as in shutdown after its connection stage, with the socket open.
        gate.close();
        socket.send(ws_update(map_edit(2))).await.unwrap();
        // The server drops the connection rather than apply the message.
        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(Ok(message)) = socket.next().await {
                if message.is_close() {
                    break;
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "the connection stayed open");
        assert!(!memory_keys(&docs, DOC_ID).contains("2"));

        token.cancel();
        serving.await.unwrap().unwrap();
        let stored = stored_keys(&store).await;
        assert!(stored.contains("1") && !stored.contains("2"), "{stored:?}");
    }

    /// With user suspension and token expiry enforcement both off, the socket loop is PR #1's:
    /// when a connection ends (here because the write gate closed, as in shutdown), what was
    /// already queued for the socket is still delivered, because the sender task drains its
    /// queue before it lets go of the socket. Only ending an authorization (a suspension, a
    /// token's deadline) may cut that short.
    #[tokio::test]
    async fn with_both_switches_off_an_ending_socket_still_gets_what_was_queued_for_it() {
        use y_sweet_core::sync::{Message as SyncProtocolMessage, SyncMessage};
        use yrs::{updates::decoder::Decode, Map, ReadTxn, Transact};

        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let (gate, docs) = (server.write_gate.clone(), server.docs.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        // Edits far larger than socket buffers hold, while the observer reads nothing: most of
        // them wait in its queue.
        const EDITS: u64 = 48;
        let big_edit = |id: u64| {
            let client = yrs::Doc::with_client_id(id);
            let map = client.get_or_insert_map("m");
            let mut txn = client.transact_mut();
            map.insert(&mut txn, id.to_string(), "x".repeat(512 * 1024));
            txn.encode_update_v1()
        };
        let mut observer = ws_connect(addr, DOC_ID).await.unwrap();
        let mut writer = ws_connect(addr, DOC_ID).await.unwrap();
        for id in 1..=EDITS {
            writer.send(ws_update(big_edit(id))).await.unwrap();
        }
        eventually("every edit is applied", || {
            memory_keys(&docs, DOC_ID).len() == EDITS as usize
        })
        .await;

        // The observer's connection ends: its next frame finds the gate closed.
        gate.close();
        observer.send(ws_update(map_edit(1000))).await.unwrap();

        let received = yrs::Doc::new();
        let read_all = async {
            while let Some(Ok(message)) = observer.next().await {
                let tokio_tungstenite::tungstenite::Message::Binary(bytes) = message else {
                    continue;
                };
                if let Ok(SyncProtocolMessage::Sync(SyncMessage::Update(update))) =
                    SyncProtocolMessage::decode_v1(&bytes)
                {
                    received
                        .transact_mut()
                        .apply_update(yrs::Update::decode_v1(&update).unwrap());
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(30), read_all)
            .await
            .expect("the socket was never closed");
        let txn = received.transact();
        let got = txn.get_map("m").map_or(0, |map| map.len(&txn));
        assert_eq!(
            got, EDITS as u32,
            "edits queued for the socket were dropped"
        );
        drop(txn);

        token.cancel();
        serving.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn gc_does_not_retire_a_doc_with_an_open_websocket() {
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_checkpoints(&store, &token, Duration::from_millis(50)).await;
        let docs = server.docs.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        // Many GC rounds pass with the socket open: the doc stays, and stays writable.
        let mut socket = ws_connect(addr, DOC_ID).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(docs.contains_key(DOC_ID) && !is_retired(&docs, DOC_ID));
        assert!(!try_retire(&docs, DOC_ID));
        socket.send(ws_update(map_edit(1))).await.unwrap();
        eventually("the edit is applied", || {
            docs.get(DOC_ID).is_some() && memory_keys(&docs, DOC_ID).contains("1")
        })
        .await;

        // Once it closes, GC saves the doc and drops it.
        socket.close(None).await.unwrap();
        drop(socket);
        eventually("GC drops the doc", || !docs.contains_key(DOC_ID)).await;
        assert!(stored_keys(&store).await.contains("1"));
        token.cancel();
        serving.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_websocket_connecting_to_a_retiring_doc_waits_for_a_fresh_one() {
        let store = TestStore::default();
        let token = CancellationToken::new();
        let mut server = server_with_store(&store, &token).await;
        server.doc_wait = Duration::from_secs(2);
        let docs = server.docs.clone();
        docs.get(DOC_ID)
            .unwrap()
            .apply_update(&map_edit(1), None)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(server.serve(listener, false));

        // GC has retired the doc and is saving it: the connection is not established on it.
        assert!(try_retire(&docs, DOC_ID));
        let connecting = tokio::spawn(async move { ws_connect(addr, DOC_ID).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!connecting.is_finished());

        // Saved and dropped: the connection gets a fresh load, with what was saved.
        save_and_drop_retired(&docs, DOC_ID).await;
        let mut socket = connecting.await.unwrap().unwrap();
        socket.send(ws_update(map_edit(2))).await.unwrap();
        eventually("the edit is applied to the fresh doc", || {
            docs.get(DOC_ID).is_some() && memory_keys(&docs, DOC_ID).contains("2")
        })
        .await;
        assert!(memory_keys(&docs, DOC_ID).contains("1"));

        // A doc that stays retired refuses the connection after the bounded wait.
        socket.close(None).await.unwrap();
        drop(socket);
        eventually("the connection is gone", || try_retire(&docs, DOC_ID)).await;
        let refused = ws_connect(addr, DOC_ID).await;
        match refused {
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE)
            }
            other => panic!("expected a 503, got {other:?}"),
        }

        token.cancel();
        serving.await.unwrap().unwrap();
    }

    // --- Compaction on every save path --------------------------------------------------------

    /// How many updates wait un-merged in the doc's log, in memory.
    fn pending_log_len(docs: &DashMap<String, DocWithSyncKv>, doc_id: &str) -> usize {
        use yrs_kvstore::{
            keys::{key_oid, key_update},
            KVStore,
        };
        let sync_kv = docs.get(doc_id).unwrap().sync_kv();
        let oid_key: Vec<u8> = key_oid(DOC_NAME.as_bytes()).into();
        let Some(oid) = sync_kv.get(&oid_key).unwrap() else {
            return 0;
        };
        let oid = u32::from_be_bytes(oid.as_slice().try_into().unwrap());
        let from: Vec<u8> = key_update(oid, 0).into();
        let to: Vec<u8> = key_update(oid, u32::MAX).into();
        sync_kv.iter_range(&from, &to).unwrap().count()
    }

    #[tokio::test]
    async fn every_save_path_compacts_the_update_log() {
        // The final save at shutdown.
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let docs = server.docs.clone();
        for id in 1..=3 {
            docs.get(DOC_ID)
                .unwrap()
                .apply_update(&map_edit(id), None)
                .unwrap();
        }
        assert_eq!(pending_log_len(&docs, DOC_ID), 3);
        token.cancel();
        server.shut_down(None).await;
        assert_eq!(pending_log_len(&docs, DOC_ID), 0);
        assert_eq!(stored_keys(&store).await.len(), 3);

        // The periodic checkpoint.
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_checkpoints(&store, &token, Duration::from_millis(50)).await;
        let docs = server.docs.clone();
        // Held, so GC leaves the doc alone.
        let (held, sync_kv) = server.live_doc(DOC_ID).await.unwrap();
        apply_update_to(&held, &map_edit(1), None).unwrap();
        eventually("the checkpoint saves and compacts", || {
            !sync_kv.has_unsaved_changes() && pending_log_len(&docs, DOC_ID) == 0
        })
        .await;
        assert!(stored_keys(&store).await.contains("1"));
        drop(held);
        token.cancel();
        server.shut_down(None).await;

        // GC's save of the doc it retires, with nothing else saving the doc: the server's own
        // workers checkpoint once an hour, so the doc's persistence worker stays throttled and
        // the only save is the one made by the GC worker run here.
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let docs = server.docs.clone();
        for id in 1..=2 {
            docs.get(DOC_ID)
                .unwrap()
                .apply_update(&map_edit(id), None)
                .unwrap();
        }
        assert_eq!(pending_log_len(&docs, DOC_ID), 2);
        assert!(!store.data.contains_key(&format!("{DOC_ID}/data.ysweet")));

        let gc = tokio::spawn(Server::doc_gc_worker(
            docs.clone(),
            DOC_ID.to_string(),
            Duration::from_millis(50),
            CancellationToken::new(),
            Arc::default(),
        ));
        tokio::time::timeout(Duration::from_secs(10), gc)
            .await
            .expect("GC never dropped the doc")
            .unwrap();
        assert!(!docs.contains_key(DOC_ID));

        // What GC wrote holds both edits, merged: no pending updates in the stored map.
        assert_eq!(stored_keys(&store).await.len(), 2);
        let stored: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = bincode_stored(&store);
        let oid_key: Vec<u8> = yrs_kvstore::keys::key_oid(DOC_NAME.as_bytes()).into();
        let oid = u32::from_be_bytes(stored[&oid_key].as_slice().try_into().unwrap());
        let from: Vec<u8> = yrs_kvstore::keys::key_update(oid, 0).into();
        let to: Vec<u8> = yrs_kvstore::keys::key_update(oid, u32::MAX).into();
        assert_eq!(
            stored.range(from..to).count(),
            0,
            "GC saved the doc without merging its update log"
        );
    }

    #[tokio::test]
    async fn a_dropped_docs_worker_does_not_save_over_its_successor() {
        // GC saved and dropped a doc; a fresh load of it then took newer edits and saved them.
        // The dropped copy's worker, stopping, must not write its older state on top.
        let store = TestStore::default();
        let token = CancellationToken::new();
        let server = server_with_store(&store, &token).await;
        let docs = server.docs.clone();
        docs.get(DOC_ID)
            .unwrap()
            .apply_update(&map_edit(1), None)
            .unwrap();
        let old = docs.get(DOC_ID).unwrap().sync_kv();

        let (send, recv) = channel(1);
        let worker_token = CancellationToken::new();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker = tokio::spawn(Server::doc_persistence_worker(
            recv,
            old.clone(),
            Duration::from_secs(3600),
            DOC_ID.to_string(),
            worker_token.clone(),
            dropped.clone(),
        ));

        // GC: retire, save (here without merging the log, as when the merge failed), drop.
        assert!(try_retire(&docs, DOC_ID));
        old.persist().await.unwrap();
        docs.remove_if(DOC_ID, |_, doc| doc.sync_kv().is_shutdown());

        // The successor takes an edit and saves it.
        let (awareness, sync_kv) = server.live_doc(DOC_ID).await.unwrap();
        apply_update_to(&awareness, &map_edit(2), None).unwrap();
        Server::compact_and_persist(&sync_kv).await.unwrap();

        // Now the dropped copy's worker is stopped, as GC stops it.
        dropped.store(true, std::sync::atomic::Ordering::SeqCst);
        worker_token.cancel();
        worker.await.unwrap();
        drop(send);

        let stored = stored_keys(&store).await;
        assert!(stored.contains("1") && stored.contains("2"), "{stored:?}");
    }

    /// The doc's kv map as the store holds it.
    fn bincode_stored(store: &TestStore) -> std::collections::BTreeMap<Vec<u8>, Vec<u8>> {
        let snapshot = store
            .data
            .get(&format!("{DOC_ID}/data.ysweet"))
            .unwrap()
            .clone();
        bincode::deserialize(&snapshot).unwrap()
    }

    // --- User suspension and token expiry -----------------------------------------------------

    /// A served server with auth, a store, and the given switches, driven over real HTTP and
    /// websockets as the application drives it.
    struct Deployed {
        addr: std::net::SocketAddr,
        verifier: Authenticator,
        store: TestStore,
        events: Events,
        docs: Arc<DashMap<String, DocWithSyncKv>>,
        user_access: Arc<UserAccess>,
        /// The server's limit on large JSON builds, so a test can hold a build back.
        json_builds: Arc<tokio::sync::Semaphore>,
        /// The server's JSON build locks: a doc's entry is there once a read of it has passed
        /// its token check and the fast path, and is building or waiting to.
        json_build_locks: Arc<DashMap<String, Arc<tokio::sync::Mutex<()>>>>,
        token: CancellationToken,
        task: tokio::task::JoinHandle<Result<()>>,
        http: reqwest::Client,
    }

    #[derive(Clone, Copy, Default)]
    struct Switches {
        suspension: bool,
        expiry: bool,
        attribution: bool,
    }

    impl Deployed {
        async fn start(switches: Switches) -> Self {
            let authenticator = Authenticator::gen_key().unwrap();
            let verifier = Authenticator::new(&authenticator.private_key()).unwrap();
            let token = CancellationToken::new();
            let store = TestStore::default();
            let mut server = Server::new(
                Some(Box::new(store.clone())),
                Duration::from_secs(3600),
                Some(authenticator),
                None,
                token.clone(),
                true,
                None,
                false,
            )
            .await
            .unwrap()
            .with_attributed_tokens(switches.attribution)
            .with_user_suspension(switches.suspension)
            .unwrap()
            .with_token_expiry_enforcement(switches.expiry)
            .unwrap();
            let events = Events::default();
            server.on_update = Some({
                let events = events.clone();
                Arc::new(
                    move |event: y_sweet_core::update_events::ObservedUpdate<'_>| {
                        events.lock().unwrap().push(event.to_owned())
                    },
                )
            });
            server.load_doc(DOC_ID).await.unwrap();
            let docs = server.docs.clone();
            let user_access = server.user_access.clone();
            let json_builds = server.json_builds.clone();
            let json_build_locks = server.json_build_locks.clone();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(server.serve(listener, false));
            Self {
                addr,
                verifier,
                store,
                events,
                docs,
                user_access,
                json_builds,
                json_build_locks,
                token,
                task,
                http: reqwest::Client::new(),
            }
        }

        fn root(&self) -> String {
            self.verifier.server_token()
        }

        /// `POST /doc/:doc_id/auth` with the server token: the token, or the status.
        async fn mint(&self, request: Value) -> std::result::Result<String, u16> {
            let response = self
                .http
                .post(format!("http://{}/doc/{DOC_ID}/auth", self.addr))
                .bearer_auth(self.root())
                .header("content-type", "application/json")
                .body(request.to_string())
                .send()
                .await
                .unwrap();
            if !response.status().is_success() {
                return Err(response.status().as_u16());
            }
            let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
            Ok(body["token"].as_str().expect("a token").to_string())
        }

        async fn suspend(&self, user: &str, suspended: bool, bearer: &str) -> u16 {
            self.http
                .post(format!("http://{}/users/{user}/suspension", self.addr))
                .bearer_auth(bearer)
                .header("content-type", "application/json")
                .body(json!({ "suspended": suspended }).to_string())
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }

        /// `POST /d/:doc_id/update` with `token`: the status.
        async fn update(&self, token: &str, edit: Vec<u8>) -> u16 {
            self.http
                .post(format!("http://{}/d/{DOC_ID}/update", self.addr))
                .bearer_auth(token)
                .body(edit)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }

        async fn read(&self, token: &str) -> u16 {
            self.http
                .get(format!("http://{}/d/{DOC_ID}/as-update", self.addr))
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }

        /// Opens a websocket with `token`: the socket, or the status the upgrade was
        /// refused with.
        async fn connect(&self, token: &str) -> std::result::Result<TestSocket, u16> {
            use tokio_tungstenite::tungstenite::Error;
            let url = format!("ws://{}/d/{DOC_ID}/ws/{DOC_ID}?token={token}", self.addr);
            match tokio_tungstenite::connect_async(url).await {
                Ok((socket, _)) => Ok(socket),
                Err(Error::Http(response)) => Err(response.status().as_u16()),
                Err(other) => panic!("{other}"),
            }
        }

        fn keys(&self) -> std::collections::HashSet<String> {
            memory_keys(&self.docs, DOC_ID)
        }

        /// Waits until a connection with `token`, whose socket the server has just closed
        /// for its deadline, is refused. The socket is closed by a timer and the token is
        /// judged by the wall clock, which may be a little behind the timer (it is, at
        /// times, in a VM): until it catches up a reconnect is let in and closed again.
        async fn refuses_once_expired(&self, token: &str) {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                match self.connect(token).await {
                    Err(status) => return assert_eq!(status, 401),
                    Ok(mut socket) => {
                        assert!(
                            closed_by_server(&mut socket, Duration::from_secs(2)).await,
                            "a connection on an expired token stayed open"
                        );
                    }
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "an expired token was never refused"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        async fn stop(self) {
            self.token.cancel();
            tokio::time::timeout(Duration::from_secs(10), self.task)
                .await
                .expect("server did not stop")
                .unwrap()
                .unwrap();
        }
    }

    /// Whether the server ends the connection within `within` (reading whatever it sends
    /// before that).
    async fn closed_by_server(socket: &mut TestSocket, within: Duration) -> bool {
        use tokio_tungstenite::tungstenite::Message as WsMessage;
        let closed = async {
            loop {
                match socket.next().await {
                    None | Some(Err(_)) | Some(Ok(WsMessage::Close(_))) => return,
                    Some(Ok(_)) => {}
                }
            }
        };
        tokio::time::timeout(within, closed).await.is_ok()
    }

    async fn send_edit(socket: &mut TestSocket, id: u64) {
        socket.send(ws_update(map_edit(id))).await.unwrap();
    }

    #[tokio::test]
    async fn the_switches_need_an_authenticator() {
        let server = || async {
            Server::new(
                None,
                Duration::from_secs(60),
                None,
                None,
                CancellationToken::new(),
                true,
                None,
                false,
            )
            .await
            .unwrap()
        };
        let error = server().await.with_user_suspension(true).err().unwrap();
        assert_eq!(error.to_string(), "User suspension requires --auth");
        let error = server()
            .await
            .with_token_expiry_enforcement(true)
            .err()
            .unwrap();
        assert_eq!(
            error.to_string(),
            "Token expiry enforcement requires --auth"
        );
        // Off, neither asks for anything.
        server()
            .await
            .with_user_suspension(false)
            .unwrap()
            .with_token_expiry_enforcement(false)
            .unwrap();
    }

    #[tokio::test]
    async fn without_the_switch_there_is_no_suspension_and_managed_tokens_are_refused() {
        let deployed = Deployed::start(Switches::default()).await;
        assert_eq!(
            deployed.suspend("member", true, &deployed.root()).await,
            404
        );

        // A plain token, as before, whatever the request says about users.
        let token = deployed
            .mint(json!({ "userId": "member", "userScoped": true }))
            .await
            .unwrap();
        assert_eq!(deployed.update(&token, map_edit(1)).await, 200);
        let mut socket = deployed.connect(&token).await.unwrap();
        send_edit(&mut socket, 2).await;
        eventually("the websocket edit is applied", || {
            deployed.keys().contains("2")
        })
        .await;

        // A token a suspension-enforcing server minted for this key cannot be honoured here.
        let expiry = ExpirationTimeEpochMillis(current_time_epoch_millis() + 60_000);
        let managed = deployed.verifier.gen_managed_doc_token(
            DOC_ID,
            Authorization::Full,
            Some(("member".to_string(), 0)),
            expiry,
        );
        assert_eq!(deployed.update(&managed, map_edit(3)).await, 401);
        assert_eq!(deployed.read(&managed).await, 401);
        assert_eq!(deployed.connect(&managed).await.err(), Some(401));
        assert!(!deployed.keys().contains("3"));
        deployed.stop().await;
    }

    /// The protocol the application's suspension test drives against the production build
    /// (`scripts/test-y-sweet-user-suspension.mjs` in the app repo): an active writer, a
    /// second device, unaffected peers, old-token reconnect and HTTP denial, unauthorized
    /// restoration, and fresh-token restoration with the doc's data preserved.
    #[tokio::test]
    async fn suspension_closes_a_users_sockets_and_retires_their_tokens() {
        let deployed = Deployed::start(Switches {
            suspension: true,
            ..Default::default()
        })
        .await;
        let root = deployed.root();

        let before = deployed.mint(json!({ "userId": "target" })).await.unwrap();
        let read_only = deployed
            .mint(json!({ "userId": "target", "authorization": "read-only" }))
            .await
            .unwrap();
        let peer_token = deployed
            .mint(json!({ "userId": "observer" }))
            .await
            .unwrap();
        let unscoped = deployed.mint(json!({})).await.unwrap();
        let mut writer = deployed.connect(&before).await.unwrap();
        let mut second_device = deployed.connect(&read_only).await.unwrap();
        let mut peer = deployed.connect(&peer_token).await.unwrap();
        let mut job = deployed.connect(&unscoped).await.unwrap();

        send_edit(&mut writer, 1).await;
        eventually("the writer's edit is applied", || {
            deployed.keys().contains("1")
        })
        .await;

        // Only the server token may suspend.
        assert_eq!(deployed.suspend("target", true, &before).await, 401);
        assert_eq!(deployed.suspend("target", true, &root).await, 204);

        // Both of the user's connections end; nobody else's does.
        assert!(closed_by_server(&mut writer, Duration::from_secs(3)).await);
        assert!(closed_by_server(&mut second_device, Duration::from_secs(3)).await);
        assert!(!closed_by_server(&mut peer, Duration::from_millis(300)).await);
        assert!(!closed_by_server(&mut job, Duration::from_millis(100)).await);
        send_edit(&mut peer, 2).await;
        send_edit(&mut job, 3).await;
        eventually("the others' edits are applied", || {
            deployed.keys().contains("2") && deployed.keys().contains("3")
        })
        .await;

        // The old tokens are dead for everything, and no new one is minted.
        for token in [&before, &read_only] {
            assert_eq!(deployed.connect(token).await.err(), Some(401));
            assert_eq!(deployed.read(token).await, 401);
        }
        assert_eq!(deployed.update(&before, map_edit(4)).await, 401);
        assert!(!deployed.keys().contains("4"));
        assert_eq!(deployed.mint(json!({ "userId": "target" })).await, Err(403));
        // Other users, tokens bound to no user and the server token are untouched.
        assert_eq!(deployed.update(&peer_token, map_edit(5)).await, 200);
        assert_eq!(deployed.update(&unscoped, map_edit(6)).await, 200);
        assert_eq!(deployed.update(&root, map_edit(7)).await, 200);

        // Restoring needs the server token too, and does not revive the old tokens.
        assert_eq!(deployed.suspend("target", false, &peer_token).await, 401);
        assert_eq!(deployed.suspend("target", false, &root).await, 204);
        assert_eq!(deployed.update(&before, map_edit(8)).await, 401);
        assert_eq!(deployed.connect(&before).await.err(), Some(401));
        let after = deployed.mint(json!({ "userId": "target" })).await.unwrap();
        let mut restored = deployed.connect(&after).await.unwrap();
        send_edit(&mut restored, 9).await;
        eventually("the restored user's edit is applied", || {
            deployed.keys().contains("9")
        })
        .await;
        // Nothing written before was lost, and nothing refused was applied.
        let keys = deployed.keys();
        for kept in ["1", "2", "3", "5", "6", "7", "9"] {
            assert!(keys.contains(kept), "{kept} missing from {keys:?}");
        }
        assert!(!keys.contains("4") && !keys.contains("8"), "{keys:?}");

        // A user id that could leave the revocation directory is refused, not stored.
        assert_eq!(deployed.suspend("..%2Fescape", true, &root).await, 503);
        assert_eq!(
            deployed.mint(json!({ "userId": "not/valid" })).await,
            Err(403)
        );
        // The body is exactly `{"suspended": bool}`.
        let malformed = deployed
            .http
            .post(format!("http://{}/users/target/suspension", deployed.addr))
            .bearer_auth(&root)
            .header("content-type", "application/json")
            .body(json!({ "suspended": true, "reason": "x" }).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(malformed.status().as_u16(), 422);
        // The revocation is in the store, where a restart finds it.
        assert!(deployed
            .store
            .data
            .contains_key("__dalus_auth/users/target.json"));
        deployed.stop().await;
    }

    #[tokio::test]
    async fn a_suspension_server_accepts_only_managed_tokens() {
        let deployed = Deployed::start(Switches {
            suspension: true,
            ..Default::default()
        })
        .await;
        let expiry = ExpirationTimeEpochMillis(current_time_epoch_millis() + 60_000);
        // Tokens with no revocation generation: upstream's, and an attributed one minted
        // before the switch was turned on. Their holders have to authenticate again.
        let legacy = deployed
            .verifier
            .gen_doc_token(DOC_ID, Authorization::Full, expiry);
        let attributed = deployed.verifier.gen_doc_token_with_actor(
            DOC_ID,
            Authorization::Full,
            expiry,
            Some(Actor {
                user_id: Some("member".to_string()),
                writer: Some("ui".to_string()),
            }),
        );
        for token in [legacy.as_str(), attributed.as_str(), "", "garbage"] {
            assert_eq!(deployed.update(token, map_edit(1)).await, 401);
            assert_eq!(deployed.read(token).await, 401);
            assert_eq!(deployed.connect(token).await.err(), Some(401));
        }
        assert!(deployed.keys().is_empty());

        // A token minted at a generation the user has since left.
        let stale = deployed.verifier.gen_managed_doc_token(
            DOC_ID,
            Authorization::Full,
            Some(("member".to_string(), 5)),
            expiry,
        );
        assert_eq!(deployed.update(&stale, map_edit(2)).await, 401);
        // The production build's own mint: bound to the user's generation, here 0.
        let token = deployed.mint(json!({ "userId": "member" })).await.unwrap();
        assert_eq!(
            deployed
                .verifier
                .verify_managed_doc_token(&token, DOC_ID, 0)
                .map(|(authorization, user, _)| (authorization, user)),
            Ok((Authorization::Full, Some(("member".to_string(), 0))))
        );
        assert_eq!(deployed.update(&token, map_edit(3)).await, 200);
        deployed.stop().await;
    }

    /// What the app asks for a signed-in browser (`userId`, writer `ui`, an hour). With the
    /// server's attributed tokens off, as every deployment has them, the answer is the
    /// production build's own token, bit for bit (`gen_managed_doc_token` is pinned to that
    /// build's bytes in `each_mint_function_produces_its_pinned_token`), so rolling back to that
    /// build leaves every outstanding token valid. With them on it is the combined token
    /// (index 4), which that build cannot decode: see the operator page on rolling back.
    #[tokio::test]
    async fn the_apps_browser_token_is_the_production_builds_unless_attribution_is_on() {
        let request = json!({ "userId": "member", "writer": "ui", "validForSeconds": 3600 });
        for attribution in [false, true] {
            let deployed = Deployed::start(Switches {
                suspension: true,
                attribution,
                ..Default::default()
            })
            .await;
            let token = deployed.mint(request.clone()).await.unwrap();
            let minted = deployed
                .verifier
                .verify_managed_doc_access(&token, DOC_ID, 0)
                .unwrap();
            let production = deployed.verifier.gen_managed_doc_token(
                DOC_ID,
                Authorization::Full,
                Some(("member".to_string(), 0)),
                ExpirationTimeEpochMillis(minted.deadline.unwrap()),
            );
            assert_eq!(
                token == production,
                !attribution,
                "attribution {attribution}"
            );
            assert_eq!(minted.access.actor.is_some(), attribution);
            deployed.stop().await;
        }
    }

    #[tokio::test]
    async fn a_managed_websocket_ends_when_its_token_expires() {
        // As the production build does: with suspension, a socket lives as long as its token.
        let deployed = Deployed::start(Switches {
            suspension: true,
            ..Default::default()
        })
        .await;
        let token = deployed
            .mint(json!({ "userId": "member", "validForSeconds": 1 }))
            .await
            .unwrap();
        let mut socket = deployed.connect(&token).await.unwrap();
        send_edit(&mut socket, 1).await;
        eventually("the edit is applied", || deployed.keys().contains("1")).await;
        assert!(closed_by_server(&mut socket, Duration::from_secs(4)).await);
        deployed.refuses_once_expired(&token).await;
        deployed.stop().await;
    }

    #[tokio::test]
    async fn with_attribution_every_token_that_names_a_user_is_bound_to_them() {
        let deployed = Deployed::start(Switches {
            suspension: true,
            attribution: true,
            ..Default::default()
        })
        .await;
        let root = deployed.root();
        let actor = |user: Option<&str>, writer: &str| {
            Some(Actor {
                user_id: user.map(str::to_string),
                writer: Some(writer.to_string()),
            })
        };

        // A browser token and two tokens of server-side writers acting for the same user, one
        // of which asks not to be scoped to the user. The production build ignores fields it
        // does not know and binds every token minted with a `userId`; so does this one. A
        // writer that names no user is bound to nobody.
        let browser = deployed
            .mint(json!({ "userId": "member", "writer": "ui" }))
            .await
            .unwrap();
        let copilot = deployed
            .mint(json!({ "userId": "member", "writer": "copilot" }))
            .await
            .unwrap();
        let opted_out = deployed
            .mint(json!({ "userId": "member", "writer": "import", "userScoped": false }))
            .await
            .unwrap();
        let job = deployed.mint(json!({ "writer": "import" })).await.unwrap();
        let bound_to = |token: &str| {
            let managed = deployed
                .verifier
                .verify_managed_doc_access(token, DOC_ID, 0)
                .unwrap();
            (managed.access.actor, managed.user)
        };
        let member = Some(("member".to_string(), 0));
        assert_eq!(
            bound_to(&browser),
            (actor(Some("member"), "ui"), member.clone())
        );
        assert_eq!(
            bound_to(&copilot),
            (actor(Some("member"), "copilot"), member.clone())
        );
        assert_eq!(
            bound_to(&opted_out),
            (actor(Some("member"), "import"), member)
        );
        assert_eq!(bound_to(&job), (actor(None, "import"), None));

        let mut sockets = Vec::new();
        for token in [&browser, &copilot, &opted_out] {
            sockets.push(deployed.connect(token).await.unwrap());
        }
        let mut job_socket = deployed.connect(&job).await.unwrap();
        assert_eq!(deployed.update(&copilot, map_edit(1)).await, 200);
        assert_eq!(deployed.update(&opted_out, map_edit(2)).await, 200);

        assert_eq!(deployed.suspend("member", true, &root).await, 204);

        // Every token that names the user: sockets closed, HTTP writes and new mints refused.
        for socket in &mut sockets {
            assert!(closed_by_server(socket, Duration::from_secs(3)).await);
        }
        for (token, edit) in [(&browser, 3), (&copilot, 4), (&opted_out, 5)] {
            assert_eq!(deployed.update(token, map_edit(edit)).await, 401);
        }
        for request in [
            json!({ "userId": "member", "writer": "copilot" }),
            json!({ "userId": "member", "writer": "import", "userScoped": false }),
        ] {
            assert_eq!(deployed.mint(request).await, Err(403));
        }
        // The writer bound to nobody carries on.
        assert!(!closed_by_server(&mut job_socket, Duration::from_millis(300)).await);
        send_edit(&mut job_socket, 6).await;
        assert_eq!(deployed.update(&job, map_edit(7)).await, 200);
        eventually("the unbound writer's edits are applied", || {
            deployed.keys().contains("6") && deployed.keys().contains("7")
        })
        .await;
        let keys = deployed.keys();
        for refused in ["3", "4", "5"] {
            assert!(!keys.contains(refused), "{keys:?}");
        }
        deployed.stop().await;
    }

    #[tokio::test]
    async fn an_update_whose_user_is_suspended_while_its_doc_loads_is_not_applied() {
        let deployed = Deployed::start(Switches {
            suspension: true,
            ..Default::default()
        })
        .await;
        let token = deployed.mint(json!({ "userId": "member" })).await.unwrap();

        // The doc is not in memory and its load hangs: the update has passed the token check
        // and waits for the doc.
        deployed.docs.remove(DOC_ID);
        *deployed.store.held_key.lock().unwrap() = Some(format!("{DOC_ID}/data.ysweet"));
        let update = tokio::spawn({
            let (http, addr, token) = (deployed.http.clone(), deployed.addr, token.clone());
            async move {
                http.post(format!("http://{addr}/d/{DOC_ID}/update"))
                    .bearer_auth(token)
                    .body(map_edit(1))
                    .send()
                    .await
                    .unwrap()
                    .status()
                    .as_u16()
            }
        });
        deployed.store.held_get_entered.notified().await;

        // The suspension is acknowledged while it waits...
        assert_eq!(
            deployed.suspend("member", true, &deployed.root()).await,
            204
        );
        // ...so when the doc arrives, the update is refused.
        deployed.store.held_get_release.add_permits(1);
        assert_eq!(update.await.unwrap(), 401);
        assert!(deployed.docs.contains_key(DOC_ID));
        assert!(deployed.keys().is_empty());
        deployed.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn suspending_a_user_with_many_sockets_while_others_connect_leaves_the_doc_usable() {
        // Every closing socket unregisters from the doc under the doc lock while the
        // observer's sockets register: the pairing that used to freeze a doc for good.
        let deployed = Arc::new(
            Deployed::start(Switches {
                suspension: true,
                ..Default::default()
            })
            .await,
        );
        let target = deployed.mint(json!({ "userId": "target" })).await.unwrap();
        let observer = deployed
            .mint(json!({ "userId": "observer" }))
            .await
            .unwrap();
        let mut sockets = Vec::new();
        for _ in 0..40 {
            sockets.push(deployed.connect(&target).await.unwrap());
        }

        let churn = tokio::spawn({
            let (deployed, observer) = (deployed.clone(), observer.clone());
            async move {
                for _ in 0..60 {
                    let socket = deployed.connect(&observer).await.unwrap();
                    drop(socket);
                }
            }
        });
        assert_eq!(
            deployed.suspend("target", true, &deployed.root()).await,
            204
        );
        for socket in &mut sockets {
            assert!(closed_by_server(socket, Duration::from_secs(5)).await);
        }
        tokio::time::timeout(Duration::from_secs(20), churn)
            .await
            .expect("connecting froze")
            .unwrap();

        // The doc still takes writes and reads.
        let update = tokio::time::timeout(
            Duration::from_secs(5),
            deployed.update(&observer, map_edit(1)),
        )
        .await
        .expect("the doc is frozen");
        assert_eq!(update, 200);
        eventually("every connection is gone from the doc", || {
            Arc::strong_count(&deployed.docs.get(DOC_ID).unwrap().awareness()) == 2
        })
        .await;
        Arc::try_unwrap(deployed).ok().unwrap().stop().await;
    }

    #[tokio::test]
    async fn with_expiry_enforced_a_websocket_ends_with_its_token() {
        let deployed = Deployed::start(Switches {
            expiry: true,
            attribution: true,
            ..Default::default()
        })
        .await;
        let now = current_time_epoch_millis;
        let alice = Actor {
            user_id: Some("alice".to_string()),
            writer: Some("ui".to_string()),
        };

        // An attributed token that lives for a second: its edits are applied and attributed,
        // and the connection ends when the token does.
        let token = deployed
            .mint(json!({ "userId": "alice", "writer": "ui", "validForSeconds": 1 }))
            .await
            .unwrap();
        let opened = std::time::Instant::now();
        let mut socket = deployed.connect(&token).await.unwrap();
        send_edit(&mut socket, 1).await;
        eventually("the edit is applied", || deployed.keys().contains("1")).await;
        assert!(closed_by_server(&mut socket, Duration::from_secs(4)).await);
        assert!(opened.elapsed() >= Duration::from_millis(900));
        assert_eq!(
            deployed.events.lock().unwrap()[0].actor,
            Some(alice.clone())
        );
        // Expired: no reconnect, no HTTP write.
        deployed.refuses_once_expired(&token).await;
        assert_eq!(deployed.update(&token, map_edit(2)).await, 401);

        // A token that can write must expire...
        for unbounded in [
            deployed.verifier.gen_doc_token(
                DOC_ID,
                Authorization::Full,
                ExpirationTimeEpochMillis::max(),
            ),
            deployed.verifier.gen_doc_token_with_actor(
                DOC_ID,
                Authorization::Full,
                ExpirationTimeEpochMillis::max(),
                Some(alice.clone()),
            ),
        ] {
            assert_eq!(deployed.connect(&unbounded).await.err(), Some(401));
            assert_eq!(deployed.update(&unbounded, map_edit(3)).await, 401);
            assert_eq!(deployed.read(&unbounded).await, 401);
        }
        assert_eq!(deployed.connect("").await.err(), Some(401));
        // ...a read-only one need not, and the server token stays unbounded.
        let read_only = deployed.verifier.gen_doc_token(
            DOC_ID,
            Authorization::ReadOnly,
            ExpirationTimeEpochMillis::max(),
        );
        let mut reader = deployed.connect(&read_only).await.unwrap();
        let mut trusted = deployed.connect(&deployed.root()).await.unwrap();
        assert!(!closed_by_server(&mut reader, Duration::from_millis(200)).await);
        send_edit(&mut trusted, 4).await;
        eventually("the server token's edit is applied", || {
            deployed.keys().contains("4")
        })
        .await;
        // A bounded token works over HTTP for as long as it lives.
        let bounded = deployed.verifier.gen_doc_token(
            DOC_ID,
            Authorization::Full,
            ExpirationTimeEpochMillis(now() + 60_000),
        );
        assert_eq!(deployed.update(&bounded, map_edit(5)).await, 200);
        let keys = deployed.keys();
        assert!(!keys.contains("2") && !keys.contains("3"), "{keys:?}");
        deployed.stop().await;
    }

    #[tokio::test]
    async fn without_expiry_enforcement_a_websocket_outlives_its_token() {
        // Upstream's behaviour, and this fork's with both switches off.
        let deployed = Deployed::start(Switches::default()).await;
        let token = deployed
            .mint(json!({ "validForSeconds": 1 }))
            .await
            .unwrap();
        let mut socket = deployed.connect(&token).await.unwrap();
        assert!(!closed_by_server(&mut socket, Duration::from_millis(1600)).await);
        send_edit(&mut socket, 1).await;
        eventually("the edit is applied", || deployed.keys().contains("1")).await;
        deployed.stop().await;
    }

    #[tokio::test]
    async fn suspension_and_expiry_enforcement_apply_together() {
        let deployed = Deployed::start(Switches {
            suspension: true,
            expiry: true,
            ..Default::default()
        })
        .await;
        let member = Some(("member".to_string(), 0));
        // A managed token that can write and never expires is refused; a bounded one and the
        // server token are not.
        let unbounded = deployed.verifier.gen_managed_doc_token(
            DOC_ID,
            Authorization::Full,
            member.clone(),
            ExpirationTimeEpochMillis::max(),
        );
        assert_eq!(deployed.update(&unbounded, map_edit(1)).await, 401);
        assert_eq!(deployed.connect(&unbounded).await.err(), Some(401));
        let unscoped_unbounded = deployed.verifier.gen_managed_doc_token(
            DOC_ID,
            Authorization::Full,
            None,
            ExpirationTimeEpochMillis::max(),
        );
        assert_eq!(deployed.update(&unscoped_unbounded, map_edit(2)).await, 401);
        let bounded = deployed.mint(json!({ "userId": "member" })).await.unwrap();
        assert_eq!(deployed.update(&bounded, map_edit(3)).await, 200);
        assert_eq!(deployed.update(&deployed.root(), map_edit(4)).await, 200);
        // And the bounded one still answers to suspension.
        assert_eq!(
            deployed.suspend("member", true, &deployed.root()).await,
            204
        );
        assert_eq!(deployed.update(&bounded, map_edit(5)).await, 401);
        deployed.stop().await;
    }

    #[tokio::test]
    async fn a_read_whose_user_is_suspended_while_its_doc_loads_is_refused() {
        let deployed = Deployed::start(Switches {
            suspension: true,
            ..Default::default()
        })
        .await;
        let token = deployed.mint(json!({ "userId": "member" })).await.unwrap();
        assert_eq!(deployed.update(&token, map_edit(1)).await, 200);

        // The doc is not in memory and its load hangs: the read has passed the token check
        // and waits for the doc.
        deployed.docs.remove(DOC_ID);
        *deployed.store.held_key.lock().unwrap() = Some(format!("{DOC_ID}/data.ysweet"));
        let read = tokio::spawn({
            let (http, addr, token) = (deployed.http.clone(), deployed.addr, token.clone());
            async move {
                let response = http
                    .get(format!("http://{addr}/d/{DOC_ID}/as-update"))
                    .bearer_auth(token)
                    .send()
                    .await
                    .unwrap();
                (
                    response.status().as_u16(),
                    response.bytes().await.unwrap().len(),
                )
            }
        });
        deployed.store.held_get_entered.notified().await;

        // The suspension is acknowledged while it waits, so the doc is not handed over.
        assert_eq!(
            deployed.suspend("member", true, &deployed.root()).await,
            204
        );
        deployed.store.held_get_release.add_permits(1);
        let (status, _) = read.await.unwrap();
        assert_eq!(status, 401);
        deployed.stop().await;
    }

    #[tokio::test]
    async fn a_users_write_holds_the_guard_the_suspension_waits_for_while_it_is_applied() {
        // The suspension endpoint answers only after taking the user's activity guard for
        // writing (see `user_access`). So "no write of the user is applied after the answer"
        // comes down to this: a write holds that guard for reading from its last check
        // until it has been applied, the wait for the doc lock included. The observer below
        // runs inside the apply, under the doc lock, and looks.
        let deployed = Deployed::start(Switches {
            suspension: true,
            ..Default::default()
        })
        .await;
        let token = deployed.mint(json!({ "userId": "member" })).await.unwrap();
        let unscoped = deployed.mint(json!({})).await.unwrap();
        let store: Option<Arc<Box<dyn Store>>> = Some(Arc::new(Box::new(deployed.store.clone())));
        let activity = deployed
            .user_access
            .authorize_guarded(&store, "member", 0)
            .await
            .unwrap()
            .activity;

        let held_during_apply: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let _subscription = {
            let (held, activity) = (held_during_apply.clone(), activity.clone());
            let awareness = deployed.docs.get(DOC_ID).unwrap().awareness();
            let awareness = awareness.read().unwrap();
            awareness
                .doc()
                .observe_update_v1(move |_, _| {
                    held.lock().unwrap().push(activity.try_write().is_err())
                })
                .unwrap()
        };
        let observed = || held_during_apply.lock().unwrap().clone();

        // Over HTTP, and over a websocket.
        assert_eq!(deployed.update(&token, map_edit(1)).await, 200);
        assert_eq!(observed(), [true]);
        let mut socket = deployed.connect(&token).await.unwrap();
        send_edit(&mut socket, 2).await;
        eventually("the websocket edit is applied", || observed().len() == 2).await;
        assert_eq!(observed(), [true, true]);
        // Nobody holds it between writes, or a suspension would never be answered.
        assert!(activity.try_write().is_ok());
        // A token bound to no user has no such guard to hold.
        assert_eq!(deployed.update(&unscoped, map_edit(3)).await, 200);
        assert_eq!(observed(), [true, true, false]);
        deployed.stop().await;
    }

    /// The tests main added with "Keep one copy of a document in memory while it loads and
    /// unloads" (dalus-io/y-sweet#3), on this branch's mechanism: one shared load per doc
    /// (`loading`), and GC that saves a doc before it drops it while writers wait for a
    /// retired doc in `live_doc`. Main's per-doc lock is not here, so its lock-table checks
    /// are checks of `loading`, and its lock wait is `doc_wait`.
    mod one_copy_per_doc {
        use super::*;

        /// In-memory store whose reads and writes can be held back, so a test can fix the
        /// order in which loads, saves and unloads meet.
        #[derive(Clone)]
        pub(super) struct HeldStore {
            data: Arc<DashMap<String, Vec<u8>>>,
            reads: Arc<std::sync::atomic::AtomicUsize>,
            read_gate: Arc<tokio::sync::Semaphore>,
            write_gate: Arc<tokio::sync::Semaphore>,
        }

        impl HeldStore {
            pub(super) fn new(reads_open: bool, writes_open: bool) -> Self {
                let gate = |open: bool| {
                    Arc::new(tokio::sync::Semaphore::new(if open {
                        tokio::sync::Semaphore::MAX_PERMITS
                    } else {
                        0
                    }))
                };
                Self {
                    data: Default::default(),
                    reads: Default::default(),
                    read_gate: gate(reads_open),
                    write_gate: gate(writes_open),
                }
            }

            fn open_reads(&self) {
                self.read_gate.add_permits(1 << 20);
            }

            fn open_writes(&self) {
                self.write_gate.add_permits(1 << 20);
            }

            fn reads(&self) -> usize {
                self.reads.load(std::sync::atomic::Ordering::SeqCst)
            }
        }

        #[async_trait::async_trait]
        impl Store for HeldStore {
            async fn init(&self) -> y_sweet_core::store::Result<()> {
                Ok(())
            }

            async fn get(&self, key: &str) -> y_sweet_core::store::Result<Option<Vec<u8>>> {
                self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _open = self.read_gate.acquire().await.unwrap();
                let value = self.data.get(key).map(|v| v.clone());
                Ok(value)
            }

            async fn set(&self, key: &str, value: Vec<u8>) -> y_sweet_core::store::Result<()> {
                let _open = self.write_gate.acquire().await.unwrap();
                self.data.insert(key.to_owned(), value);
                Ok(())
            }

            async fn remove(&self, key: &str) -> y_sweet_core::store::Result<()> {
                self.data.remove(key);
                Ok(())
            }

            async fn exists(&self, key: &str) -> y_sweet_core::store::Result<bool> {
                Ok(self.data.contains_key(key))
            }
        }

        pub(super) async fn server_on(store: &HeldStore, checkpoint_freq: Duration) -> Server {
            Server::new(
                Some(Box::new(store.clone())),
                checkpoint_freq,
                None,
                None,
                CancellationToken::new(),
                true,
                None,
                false,
            )
            .await
            .unwrap()
        }

        /// Stops the server the way a shutdown does, final saves included.
        async fn stop(server: &Server) {
            server.cancellation_token.cancel();
            server.shut_down(None).await;
        }

        async fn wait_until(done: impl Fn() -> bool, what: &str) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while !done() {
                assert!(tokio::time::Instant::now() < deadline, "never {what}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        fn push_item(awareness: &Arc<RwLock<Awareness>>, item: &str) {
            use yrs::{Array, Transact};
            let guard = awareness.write().unwrap();
            let list = guard.doc.get_or_insert_array("list");
            let mut txn = guard.doc.transact_mut();
            list.push_back(&mut txn, item);
        }

        fn items(awareness: &Arc<RwLock<Awareness>>) -> Vec<String> {
            use yrs::{Array, Transact};
            let guard = awareness.read().unwrap();
            let list = guard.doc.get_or_insert_array("list");
            let txn = guard.doc.transact();
            list.iter(&txn).map(|v| v.to_string(&txn)).collect()
        }

        async fn saved_items(store: &HeldStore) -> Vec<String> {
            let server = server_on(store, Duration::from_secs(60)).await;
            let items = items(&server.get_or_create_doc("doc").await.unwrap().awareness());
            stop(&server).await;
            items
        }

        #[tokio::test]
        async fn concurrent_requests_for_an_unloaded_doc_share_one_copy() {
            let store = HeldStore::new(false, true);
            let server = server_on(&store, Duration::from_secs(60)).await;

            let requests = (0..8)
                .map(|_| async { server.get_or_create_doc("doc").await.unwrap().awareness() });
            let mut requests = Box::pin(futures::future::join_all(requests));
            // Every request is now waiting, either on the store read or behind the one load.
            assert!(futures::poll!(&mut requests).is_pending());
            store.open_reads();
            let copies = requests.await;

            assert_eq!(
                store.reads(),
                1,
                "the document was read from the store more than once"
            );
            assert!(copies.iter().all(|c| Arc::ptr_eq(c, &copies[0])));
            stop(&server).await;
        }

        #[tokio::test]
        async fn edits_through_concurrent_requests_are_all_saved() {
            let store = HeldStore::new(false, true);
            let server = server_on(&store, Duration::from_secs(60)).await;

            let requests = (0..2)
                .map(|_| async { server.get_or_create_doc("doc").await.unwrap().awareness() });
            let mut requests = Box::pin(futures::future::join_all(requests));
            assert!(futures::poll!(&mut requests).is_pending());
            store.open_reads();
            let copies = requests.await;

            push_item(&copies[0], "first");
            push_item(&copies[1], "second");
            drop(copies);
            stop(&server).await;

            assert_eq!(saved_items(&store).await, vec!["first", "second"]);
        }

        #[tokio::test]
        async fn reload_during_unload_waits_for_the_last_save() {
            let store = HeldStore::new(true, false);
            let server = server_on(&store, Duration::from_millis(20)).await;

            push_item(
                &server.get_or_create_doc("doc").await.unwrap().awareness(),
                "before unload",
            );
            // The save of that edit is held in the store while GC retires the idle doc. Here
            // GC drops a doc only once saved, so the doc is retired, not yet gone.
            wait_until(|| is_retired(&server.docs, "doc"), "retired").await;

            let (reloaded, ()) =
                tokio::join!(async { server.live_doc("doc").await.unwrap().0 }, async {
                    // A reload that does not wait for the last save has read the store by now.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    store.open_writes();
                });

            assert_eq!(items(&reloaded), vec!["before unload"]);

            push_item(&reloaded, "after reload");
            drop(reloaded);
            stop(&server).await;

            assert_eq!(
                saved_items(&store).await,
                vec!["before unload", "after reload"]
            );
        }

        #[tokio::test]
        async fn doc_in_use_stays_loaded_and_unloads_once_released() {
            let store = HeldStore::new(true, true);
            let server = server_on(&store, Duration::from_millis(20)).await;

            let socket = server.get_or_create_doc("doc").await.unwrap().awareness();
            assert!(
                server.loading.is_empty(),
                "load entry kept after the load returned"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(server.docs.contains_key("doc"), "a doc in use was unloaded");

            drop(socket);
            wait_until(|| !server.docs.contains_key("doc"), "unloaded").await;
            assert!(server.loading.is_empty(), "load entry kept after unload");

            server.get_or_create_doc("doc").await.unwrap();
            assert_eq!(store.reads(), 2);
            stop(&server).await;
        }

        #[tokio::test]
        async fn request_dropped_while_loading_leaves_no_entry_behind_and_its_load_is_reused() {
            let store = HeldStore::new(false, true);
            let server = server_on(&store, Duration::from_secs(60)).await;

            {
                let request = server.get_or_create_doc("doc");
                tokio::pin!(request);
                assert!(futures::poll!(&mut request).is_pending());
                wait_until(|| store.reads() == 1, "read the store").await;
                // The client goes away while the store read is still running.
            }
            // The load is not the request's: it carries on (see `Server::load_doc`).
            assert!(server.loading.contains_key("doc"));

            store.open_reads();
            wait_until(|| server.loading.is_empty(), "removed the load entry").await;
            server.get_or_create_doc("doc").await.unwrap();
            assert_eq!(store.reads(), 1, "the abandoned load was not reused");
            stop(&server).await;
        }

        /// Unloads an idle doc with a 2 s save interval and returns how long a request made
        /// right after the unload takes to get the doc back. The first save is held until 1 s
        /// before the unload (the second idle check, 4 s after loading), so the save loop's
        /// throttle runs until 1 s after it. With `edit_while_throttled`, a second edit 0.2 s
        /// after that save puts the save loop inside its throttle at the unload; without it,
        /// the save loop is idle.
        async fn reload_time_after_unload(edit_while_throttled: bool) -> Duration {
            let store = HeldStore::new(true, false);
            let server = server_on(&store, Duration::from_secs(2)).await;
            let loaded = tokio::time::Instant::now();
            push_item(
                &server.get_or_create_doc("doc").await.unwrap().awareness(),
                "first",
            );

            tokio::time::sleep_until(loaded + Duration::from_secs(3)).await;
            store.open_writes();
            if edit_while_throttled {
                tokio::time::sleep(Duration::from_millis(200)).await;
                push_item(
                    &server.get_or_create_doc("doc").await.unwrap().awareness(),
                    "second",
                );
            }

            let wait_for_unload = async {
                while server.docs.contains_key("doc") {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), wait_for_unload)
                .await
                .expect("never unloaded");
            let start = tokio::time::Instant::now();
            server.live_doc("doc").await.unwrap();
            let elapsed = start.elapsed();
            stop(&server).await;
            elapsed
        }

        #[tokio::test]
        async fn reload_right_after_unload_does_not_wait_for_the_save_interval() {
            let (idle, throttled) = tokio::join!(
                reload_time_after_unload(false),
                reload_time_after_unload(true)
            );
            assert!(
                idle < Duration::from_millis(500),
                "save loop idle at unload: reload took {idle:?}"
            );
            assert!(
                throttled < Duration::from_millis(500),
                "save loop throttling at unload: reload took {throttled:?}"
            );
        }

        #[tokio::test]
        async fn request_for_doc_with_stuck_last_save_fails_after_the_wait_and_loads_once_saved() {
            let store = HeldStore::new(true, false);
            let mut server = server_on(&store, Duration::from_millis(20)).await;
            server.doc_wait = Duration::from_millis(200);

            push_item(
                &server.get_or_create_doc("doc").await.unwrap().awareness(),
                "before unload",
            );
            // The save of that edit is stuck in the store while GC retires the idle doc.
            wait_until(|| is_retired(&server.docs, "doc"), "retired").await;

            let failed = tokio::time::timeout(Duration::from_secs(10), async {
                matches!(
                    server.live_doc("doc").await,
                    Err(AppError(StatusCode::SERVICE_UNAVAILABLE, _))
                )
            })
            .await;
            assert_eq!(failed, Ok(true), "the request did not fail after the wait");
            assert_eq!(store.reads(), 1, "a copy was loaded before the last save");

            // Other documents load as usual meanwhile.
            server.live_doc("other").await.unwrap();

            store.open_writes();
            wait_until(|| !server.docs.contains_key("doc"), "dropped the saved doc").await;
            let reloaded = server.live_doc("doc").await.unwrap().0;
            assert_eq!(items(&reloaded), vec!["before unload"]);
            drop(reloaded);
            stop(&server).await;
        }
    }

    /// The tests main added with "Serve a document's storage map as JSON, kept per version"
    /// (dalus-io/y-sweet#6), with this branch's store helpers and `apply_update` signature.
    mod storage_json {
        use super::one_copy_per_doc::{server_on, HeldStore};
        use super::*;

        fn edit(client: &yrs::Doc, key: &str, value: &str) -> Vec<u8> {
            use yrs::{Map, ReadTxn, Transact};
            let before = client.transact().state_vector();
            let storage = client.get_or_insert_map("storage");
            storage.insert(&mut client.transact_mut(), key, value);
            client.transact().encode_state_as_update_v1(&before)
        }

        fn apply(server: &Server, id: &str, update: &[u8]) {
            server
                .docs
                .get(id)
                .unwrap()
                .apply_update(update, None)
                .unwrap();
        }

        /// Status, `x-update-hash` and body of as-json, sending `known` as `If-None-Match`.
        async fn as_json(
            server: &Arc<Server>,
            token: Option<&str>,
            id: &str,
            known: &str,
        ) -> (StatusCode, String, String) {
            let auth = token.map(|t| TypedHeader(headers::Authorization::bearer(t).unwrap()));
            let known =
                HeaderMap::from_iter([(IF_NONE_MATCH, format!("\"{known}\"").parse().unwrap())]);
            let res = get_doc_as_json(State(server.clone()), Path(id.into()), auth, known);
            let res = res.await.unwrap_or_else(|e| e.0.into_response());
            let hash = res.headers().get("x-update-hash");
            let hash = hash.map_or("", |h| h.to_str().unwrap()).to_string();
            let ok = res.status() == StatusCode::OK;
            assert!(!ok || res.headers()[CONTENT_TYPE] == "application/json");
            let (status, body) = (res.status(), axum::body::to_bytes(res.into_body(), 1 << 20));
            let body = String::from_utf8(body.await.unwrap().to_vec()).unwrap();
            (status, hash, body)
        }

        #[tokio::test]
        async fn test_get_doc_as_json() {
            let mut server = server_on(&HeldStore::new(true, true), Duration::from_secs(60)).await;
            let auth = Authenticator::gen_key().unwrap();
            let token = auth.server_token();
            server.authenticator = Some(auth);
            let (server, token) = (Arc::new(server), Some(token.as_str()));
            let id = server.create_doc().await.unwrap();
            let empty = as_json(&server, token, &id, "").await.0;
            let missing = as_json(&server, token, "missing", "").await.0;
            let no_token = as_json(&server, None, &id, "").await.0;
            let statuses = [
                StatusCode::NO_CONTENT,
                StatusCode::NOT_FOUND,
                StatusCode::UNAUTHORIZED,
            ];
            assert_eq!([empty, missing, no_token], statuses);
            apply(&server, &id, &edit(&yrs::Doc::new(), "b", "x"));
            let (status, hash, body) = as_json(&server, token, &id, "").await;
            assert_eq!((status, hash.len()), (StatusCode::OK, 64));
            assert_eq!(body, r#"{"b":"x"}"#);
            let not_modified = (StatusCode::NOT_MODIFIED, hash.clone(), String::new());
            assert_eq!(as_json(&server, token, &id, &hash).await, not_modified);
        }

        #[tokio::test]
        async fn json_is_kept_until_the_doc_changes() {
            use yrs::{updates::decoder::Decode, Transact, Update};
            let server = server_on(&HeldStore::new(true, true), Duration::from_secs(60)).await;
            let id = server.create_doc().await.unwrap();
            let (one, two) = (yrs::Doc::with_client_id(1), yrs::Doc::with_client_id(2));
            let first = edit(&one, "a", "x");
            apply(&server, &id, &first);
            let (built, again) = tokio::join!(server.storage_json(&id), server.storage_json(&id));
            let built = built.unwrap();
            assert!(Arc::ptr_eq(&built, &again.unwrap()), "built twice");
            // Client 2 writes twice; only its second write reaches the server, which holds it back
            // until the first arrives.
            two.transact_mut()
                .apply_update(Update::decode_v1(&first).unwrap());
            let missing = edit(&two, "b", "x");
            apply(&server, &id, &edit(&two, "c", "x"));
            let kept = server.storage_json(&id).await.unwrap();
            assert!(Arc::ptr_eq(&built, &kept), "rebuilt for a held-back update");
            apply(&server, &id, &missing);
            let slot = server.docs.get(&id).unwrap().storage_json();
            assert!(slot.lock().unwrap().is_none(), "kept after a write");
            let now = server.storage_json(&id).await.unwrap();
            // A fresh yjs decode integrates higher client ids first.
            let body_now = &br#"{"b":"x","c":"x","a":"x"}"#[..];
            assert_eq!(now.body.as_deref(), Some(body_now));
            assert_ne!(now.update_hash, built.update_hash);
        }

        #[tokio::test]
        async fn large_json_builds_wait_for_the_build_limit() {
            let server =
                Arc::new(server_on(&HeldStore::new(true, true), Duration::from_secs(60)).await);
            let (builds, mut reads, mut ids) = (server.json_builds.clone(), Vec::new(), Vec::new());
            let (permits, large) = (builds.available_permits(), "x".repeat(SMALL_JSON_BUILD));
            let held = builds.clone().acquire_many_owned(permits as u32).await;
            for _ in 0..8 {
                let (s, id) = (server.clone(), server.create_doc().await.unwrap());
                apply(&server, &id, &edit(&yrs::Doc::new(), "a", &large));
                ids.push(id.clone());
                reads.push(tokio::spawn(async move { s.storage_json(&id).await }));
            }
            let small = server.create_doc().await.unwrap(); // no storage map yet
            let small = tokio::time::timeout(Duration::from_secs(10), server.storage_json(&small));
            assert!(small.await.expect("waited").unwrap().body.is_none());
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(reads.iter().all(|r| !r.is_finished()), "over the limit");
            // A waiting build encodes the document once it has a permit, so it has this write.
            apply(&server, &ids[0], &edit(&yrs::Doc::new(), "b", "x"));
            drop(held);
            for (i, read) in reads.into_iter().enumerate() {
                let body = read.await.unwrap().unwrap().body.clone().unwrap();
                let has_write = body.windows(7).any(|w| w == br#""b":"x""#);
                assert_eq!(has_write, i == 0, "read {i}");
            }
            assert_eq!(builds.available_permits(), permits);
        }

        /// Starts a JSON build of `id`, drops its request once the build runs, and waits for
        /// the build to end.
        async fn drop_a_read_mid_build(server: &Arc<Server>, id: &str) {
            let permits = server.json_builds.available_permits();
            let (s, id2) = (server.clone(), id.to_owned());
            let read = tokio::spawn(async move { s.storage_json(&id2).await });
            while server.json_builds.available_permits() == permits {
                tokio::task::yield_now().await;
            }
            read.abort(); // mid-build
            while server.json_builds.available_permits() < permits {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        #[tokio::test]
        async fn a_build_is_kept_when_its_request_goes_away() {
            let server =
                Arc::new(server_on(&HeldStore::new(true, true), Duration::from_secs(60)).await);
            let id = server.create_doc().await.unwrap();
            let large = "x".repeat(SMALL_JSON_BUILD);
            apply(&server, &id, &edit(&yrs::Doc::new(), "a", &large));
            drop_a_read_mid_build(&server, &id).await;
            assert!(server.docs.get(&id).unwrap().kept_storage_json().is_some());
        }

        #[tokio::test]
        async fn a_refusal_is_logged_when_its_request_goes_away() {
            use crate::json_refusal_log::captured;
            use yrs::Map;
            captured::lines_with("");
            let server =
                Arc::new(server_on(&HeldStore::new(true, true), Duration::from_secs(60)).await);
            let large = "x".repeat(SMALL_JSON_BUILD);
            let id = doc_with(&server, |t, storage| {
                storage.insert(t, "a", large);
                storage.insert(t, "b", f64::NAN);
            })
            .await;
            drop_a_read_mid_build(&server, &id).await;
            let kept = server.docs.get(&id).unwrap().kept_storage_json();
            assert!(kept.unwrap().body.is_none(), "kept as refused");
            assert_eq!(captured::lines_with(&id).len(), 1);
        }

        /// The update a client makes when `write` edits its `storage` map.
        fn write_storage(
            client: &yrs::Doc,
            write: impl FnOnce(&mut yrs::TransactionMut, yrs::MapRef),
        ) -> Vec<u8> {
            use yrs::{ReadTxn, Transact};
            let before = client.transact().state_vector();
            let storage = client.get_or_insert_map("storage");
            write(&mut client.transact_mut(), storage);
            client.transact().encode_state_as_update_v1(&before)
        }

        /// A new doc on `server` holding what `write` puts in its `storage` map.
        async fn doc_with(
            server: &Server,
            write: impl FnOnce(&mut yrs::TransactionMut, yrs::MapRef),
        ) -> String {
            let id = server.create_doc().await.unwrap();
            apply(server, &id, &write_storage(&yrs::Doc::new(), write));
            id
        }

        /// A model whose second node holds script output with a key that a customer chose.
        fn script_output(t: &mut yrs::TransactionMut, storage: yrs::MapRef) {
            use yrs::{Any, Array, ArrayPrelim, Map, MapPrelim};
            let nodes = storage.insert(t, "nodes", ArrayPrelim::default());
            nodes.push_back(t, MapPrelim::default());
            let node = nodes.push_back(t, MapPrelim::default());
            let data = node.insert(t, "data", MapPrelim::default());
            let output = r#"{"Kunde-Triebwerk-Daten":{"schub":1,"masse":2}}"#;
            data.insert(t, "lastExecutionResult", Any::from_json(output).unwrap());
        }

        fn nan_variable(t: &mut yrs::TransactionMut, storage: yrs::MapRef) {
            use yrs::{Map, MapPrelim};
            let variables = storage.insert(t, "variables", MapPrelim::default());
            let v1 = variables.insert(t, "v1", MapPrelim::default());
            v1.insert(t, "value", f64::NAN);
        }

        fn undefined_edge(t: &mut yrs::TransactionMut, storage: yrs::MapRef) {
            use yrs::{Any, Array, ArrayPrelim, Map};
            let edges = storage.insert(t, "edges", ArrayPrelim::default());
            edges.push_back(t, Any::Undefined);
        }

        fn undefined_top_level_entry(t: &mut yrs::TransactionMut, storage: yrs::MapRef) {
            use yrs::{Any, Map};
            storage.insert(t, "kunde1", Any::Undefined);
        }

        fn xml_documents(t: &mut yrs::TransactionMut, storage: yrs::MapRef) {
            use yrs::{Map, XmlFragmentPrelim};
            storage.insert(t, "documents", XmlFragmentPrelim::default());
        }

        fn proto_key(t: &mut yrs::TransactionMut, storage: yrs::MapRef) {
            use yrs::Map;
            storage.insert(t, "__proto__", "x");
        }

        fn new_title(t: &mut yrs::TransactionMut, storage: yrs::MapRef) {
            use yrs::Map;
            storage.insert(t, "title", "x");
        }

        /// The part of a refusal line that names the rule, the kind and the path.
        fn reason(rule: &str, kind: &str, path: &str) -> String {
            format!(r#"rule="{rule}" kind="{kind}" path={path} "#)
        }

        #[tokio::test]
        async fn a_refused_version_is_logged_once_with_its_rule_kind_and_masked_path() {
            use crate::json_refusal_log::{captured, JsonRefusalLog};
            type Write = fn(&mut yrs::TransactionMut, yrs::MapRef);
            captured::lines_with("");
            let mut server = server_on(&HeldStore::new(true, true), Duration::from_secs(60)).await;
            server.json_refusals = Arc::new(JsonRefusalLog::new(Duration::ZERO));
            let server = Arc::new(server);
            let writes: [Write; 6] = [
                script_output,
                nan_variable,
                undefined_edge,
                undefined_top_level_entry,
                xml_documents,
                proto_key,
            ];
            let mut docs = Vec::new();
            for write in writes {
                docs.push(doc_with(&server, write).await);
            }
            // The last doc has no storage map.
            docs.push(server.create_doc().await.unwrap());
            // Rule, kind and path; the doc without a storage map has no path.
            let expected = [
                "multi-key-object object nodes[1].data.lastExecutionResult.*21",
                "non-finite-number nan variables.*2.*5",
                "unsupported-plain-value undefined edges[0]",
                "undefined-entry undefined *6",
                "unsupported-type y-xml-fragment documents",
                "proto-key string *9",
                "no-storage-map missing ",
            ];
            for id in &docs {
                for _ in 0..3 {
                    let status = as_json(&server, None, id, "").await.0;
                    assert_eq!(status, StatusCode::NO_CONTENT);
                }
            }
            for (id, expected) in docs.iter().zip(expected) {
                let lines = captured::lines_with(id);
                assert_eq!(lines.len(), 1, "one line for one version: {lines:#?}");
                let line = &lines[0];
                let (rule, kind_path) = expected.split_once(' ').unwrap();
                let (kind, path) = kind_path.split_once(' ').unwrap_or((kind_path, ""));
                let expected = reason(rule, kind, path);
                assert!(line.contains(&expected), "{expected} in {line}");
                assert!(line.contains("held_back=0"), "{line}");
                for word in ["Kunde", "Triebwerk", "schub", "masse", "kunde1"] {
                    assert!(!line.contains(word), "{word} in {line}");
                }
            }
            // A new version of the first doc, refused for the same reason, gets its own line.
            let edit = write_storage(&yrs::Doc::new(), new_title);
            apply(&server, &docs[0], &edit);
            let status = as_json(&server, None, &docs[0], "").await.0;
            assert_eq!(status, StatusCode::NO_CONTENT);
            let all = captured::lines_with(&docs[0]);
            assert_eq!(all.len(), 2, "{all:#?}");
        }

        #[tokio::test]
        async fn a_served_doc_and_a_refused_repeat_log_nothing() {
            use crate::json_refusal_log::captured;
            captured::lines_with("");
            let server =
                Arc::new(server_on(&HeldStore::new(true, true), Duration::from_secs(60)).await);
            let served = doc_with(&server, new_title).await;
            assert_eq!(as_json(&server, None, &served, "").await.0, StatusCode::OK);
            assert!(captured::lines_with(&served).is_empty());
            // With the default interval, a new version refused for the same reason is held back.
            let refused = doc_with(&server, script_output).await;
            let status = as_json(&server, None, &refused, "").await.0;
            assert_eq!(status, StatusCode::NO_CONTENT);
            let edit = write_storage(&yrs::Doc::new(), new_title);
            apply(&server, &refused, &edit);
            let status = as_json(&server, None, &refused, "").await.0;
            assert_eq!(status, StatusCode::NO_CONTENT);
            assert_eq!(captured::lines_with(&refused).len(), 1);
        }

        /// `GET /d/:doc_id/as-json` on a deployed server: the status, `x-update-hash` and body.
        async fn read_json(deployed: &Deployed, token: &str) -> (u16, String, String) {
            let response = deployed
                .http
                .get(format!("http://{}/d/{DOC_ID}/as-json", deployed.addr))
                .bearer_auth(token)
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let hash = response.headers().get("x-update-hash");
            let hash = hash.map_or("", |h| h.to_str().unwrap()).to_string();
            (status, hash, response.text().await.unwrap())
        }

        /// as-json on this branch's server, with a build already kept: an attributed write over
        /// HTTP and one over a websocket each replace it (new body, new hash), each write is
        /// delivered to the webhook once with its actor, reading delivers nothing, and the JSON
        /// is refused to a user once suspended, as as-update is.
        #[tokio::test]
        async fn as_json_with_attributed_writes_the_webhook_and_suspension() {
            let deployed = Deployed::start(Switches {
                suspension: true,
                attribution: true,
                ..Default::default()
            })
            .await;
            let alice = deployed
                .mint(json!({ "userId": "alice", "writer": "ui" }))
                .await
                .unwrap();
            let root = deployed.root();
            let actors = || -> Vec<Option<Actor>> {
                let events = deployed.events.lock().unwrap();
                events.iter().map(|e| e.actor.clone()).collect()
            };
            let alice_actor = Some(Actor {
                user_id: Some("alice".to_string()),
                writer: Some("ui".to_string()),
            });

            // The build is kept: a second read is the same version.
            let client = yrs::Doc::with_client_id(1);
            assert_eq!(deployed.update(&root, edit(&client, "a", "x")).await, 200);
            let (status, first, body) = read_json(&deployed, &alice).await;
            assert_eq!((status, body.as_str()), (200, r#"{"a":"x"}"#));
            assert_eq!(read_json(&deployed, &alice).await.1, first);

            // An attributed HTTP write replaces it.
            assert_eq!(deployed.update(&alice, edit(&client, "b", "y")).await, 200);
            let (status, second, body) = read_json(&deployed, &alice).await;
            assert_eq!((status, body.as_str()), (200, r#"{"a":"x","b":"y"}"#));
            assert_ne!(second, first);

            // So does an attributed websocket write.
            let mut socket = deployed.connect(&alice).await.unwrap();
            socket
                .send(ws_update(edit(&client, "c", "z")))
                .await
                .unwrap();
            eventually("the websocket edit is applied", || actors().len() == 3).await;
            let (status, third, body) = read_json(&deployed, &alice).await;
            let now = r#"{"a":"x","b":"y","c":"z"}"#;
            assert_eq!((status, body.as_str()), (200, now));
            assert_ne!(third, second);
            drop(socket);

            // Each write delivered once, with its actor; the reads delivered nothing.
            let expected = vec![None, alice_actor.clone(), alice_actor];
            assert_eq!(actors(), expected);

            // Suspended: alice's token reads nothing, the server token still does.
            assert_eq!(deployed.suspend("alice", true, &root).await, 204);
            assert_eq!(read_json(&deployed, &alice).await.0, 401);
            assert_eq!(deployed.read(&alice).await, 401);
            assert_eq!(read_json(&deployed, &root).await, (200, third, now.into()));
            deployed.stop().await;
        }

        /// A doc dropped from memory (as GC drops one) by the time its load finishes is loaded
        /// again, not reported missing: as-json and as-update read through this.
        #[tokio::test]
        async fn a_doc_dropped_during_lookup_is_loaded_again() {
            use futures::FutureExt;
            let token = CancellationToken::new();
            let server = server_with_store(&TestStore::default(), &token).await;
            server.docs.remove(DOC_ID);
            // A load under way that finishes without the doc, as if GC dropped it straight
            // after; the next load is a real one.
            let load: SharedLoad = {
                let loading = server.loading.clone();
                async move {
                    loading.remove(DOC_ID);
                    Ok(())
                }
                .boxed()
                .shared()
            };
            server.loading.insert(DOC_ID.to_string(), load);
            let found = server.get_or_create_doc(DOC_ID).await.map(|_| ());
            assert!(found.is_ok(), "{found:?}");
        }

        /// A doc that is gone again every time its load finishes is reported missing after
        /// [DOC_LOOKUP_ATTEMPTS] loads, rather than looked for without end.
        #[tokio::test]
        async fn a_doc_gone_after_every_load_gives_up() {
            use futures::FutureExt;
            use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
            /// Loads that finish without the doc, each putting a fresh one in its place, so
            /// every lookup runs one. After `last` of them a real load follows: a lookup with
            /// no limit then finds the doc instead of spinning, and the test fails, not hangs.
            fn gone(
                loading: Arc<DashMap<String, SharedLoad>>,
                runs: Arc<AtomicUsize>,
            ) -> SharedLoad {
                let last = DOC_LOOKUP_ATTEMPTS * 3;
                async move {
                    if runs.fetch_add(1, SeqCst) + 1 < last {
                        let next = gone(loading.clone(), runs.clone());
                        loading.insert(DOC_ID.to_string(), next);
                    } else {
                        loading.remove(DOC_ID);
                    }
                    tokio::task::yield_now().await;
                    Ok(())
                }
                .boxed()
                .shared()
            }

            let token = CancellationToken::new();
            let server = server_with_store(&TestStore::default(), &token).await;
            server.docs.remove(DOC_ID);
            let runs = Arc::new(AtomicUsize::new(0));
            let load = gone(server.loading.clone(), runs.clone());
            server.loading.insert(DOC_ID.to_string(), load);
            let found = server.get_or_create_doc(DOC_ID).await.map(|_| ());
            assert_eq!(runs.load(SeqCst), DOC_LOOKUP_ATTEMPTS, "loads run");
            let error = found.expect_err("the doc is not there");
            assert_eq!(error.to_string(), "Failed to get-or-create doc");
        }

        /// A large build that waited for the build limit fetches its doc again; if the doc was
        /// dropped meanwhile and its reload hangs, the read gives up after `doc_wait` (503)
        /// and the build slot is freed, rather than held for as long as the store hangs.
        #[tokio::test]
        async fn a_build_waiting_on_a_hung_reload_gives_up_and_frees_its_slot() {
            let store = TestStore::default();
            let token = CancellationToken::new();
            let server = server_with_gc(
                &store,
                &token,
                Duration::from_secs(3600),
                Duration::from_millis(300),
            )
            .await;
            let server = Arc::new(server);
            let large = "x".repeat(SMALL_JSON_BUILD);
            apply(&server, DOC_ID, &edit(&yrs::Doc::new(), "a", &large));
            let builds = server.json_builds.clone();
            let permits = builds.available_permits();
            let held = builds.clone().acquire_many_owned(permits as u32).await;

            let read = tokio::spawn({
                let server = server.clone();
                async move { server.storage_json(DOC_ID).await }
            });
            // Single-threaded runtime: once the read holds the build lock it runs on to the
            // build limit and parks there before this test runs again.
            let locks = server.json_build_locks.clone();
            eventually("the read waits to build", || locks.contains_key(DOC_ID)).await;
            tokio::task::yield_now().await;
            assert!(!read.is_finished());

            // Dropped from memory, as GC drops a doc, and any reload of it hangs.
            server.docs.remove(DOC_ID);
            *store.held_key.lock().unwrap() = Some(format!("{DOC_ID}/data.ysweet"));
            drop(held);

            let read = tokio::time::timeout(Duration::from_secs(5), read).await;
            let read = read.expect("the read held its build slot with no limit");
            let error = read.unwrap().err().expect("no doc, so no JSON");
            assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(builds.available_permits(), permits);
            *store.held_key.lock().unwrap() = None;
            store.held_get_release.add_permits(1);
        }

        /// A user suspended while a JSON build of theirs waits or runs gets nothing of it: the
        /// token is checked again once the build is done, as as-update checks it once the doc
        /// is loaded.
        #[tokio::test]
        async fn as_json_refuses_a_user_suspended_during_the_build() {
            let deployed = Deployed::start(Switches {
                suspension: true,
                attribution: true,
                ..Default::default()
            })
            .await;
            let alice = deployed.mint(json!({ "userId": "alice" })).await.unwrap();
            let root = deployed.root();
            let large = "x".repeat(SMALL_JSON_BUILD);
            let write = edit(&yrs::Doc::with_client_id(1), "a", &large);
            assert_eq!(deployed.update(&root, write).await, 200);

            let builds = deployed.json_builds.clone();
            let held = builds.available_permits() as u32;
            let held = builds.acquire_many_owned(held).await.unwrap();
            let suspend_meanwhile = async {
                // The read has its doc's build lock, so it is past its first token check, and
                // it cannot build before `held` goes.
                let locks = &deployed.json_build_locks;
                eventually("the read waits to build", || locks.contains_key(DOC_ID)).await;
                assert_eq!(deployed.suspend("alice", true, &root).await, 204);
                drop(held);
            };
            let (read, ()) = tokio::join!(read_json(&deployed, &alice), suspend_meanwhile);
            assert_eq!(read.0, 401);
            deployed.stop().await;
        }
    }
}
