# Attributed updates and the update webhook

This fork of Y-Sweet can do two things upstream cannot:

1. **Attribute writes.** A doc token can carry an *actor* (an opaque user id and an opaque writer
   kind). Every update applied through that token is tagged with the actor.
2. **Report writes.** A configured HTTP endpoint receives every update applied to a doc, with
   its actor, batched per doc, in order per doc, signed, with at-least-once delivery and a signal
   when something was lost (see [Gaps](#gaps) for what the receiver must do with it).

The two are independent and both are off by default. Two further switches, user suspension and
token expiry enforcement, are described under
[User suspension and token expiry](#user-suspension-and-token-expiry).

### Differences from upstream with both switches off

With `Y_SWEET_ATTRIBUTED_TOKENS` off and no webhook URL, no attributed token is minted, no update
observer runs and nothing is sent anywhere. The binary still differs from upstream Y-Sweet in
these ways:

- **It verifies attributed tokens.** A token minted by a server with the switch on is accepted
  (upstream rejects it with `401`). This is what makes a rolling deploy safe.
- **Graceful shutdown on `SIGTERM`.** Upstream `serve` handles only Ctrl+C (`SIGINT`); `SIGTERM`
  kills it at once. Here both run the ordered shutdown described under [Shutdown](#shutdown).
  That also changes what happens on `SIGINT`, the signal the Dalus deployments stop Y-Sweet
  with: requests in flight are finished before docs are saved, writes arriving after that are
  refused with `503`, and a final save that fails is retried. Upstream waited for the final
  saves without limit; here they have until `Y_SWEET_SHUTDOWN_TIMEOUT_SECONDS` (default 110)
  after the signal, and docs still unsaved then are named in the log. A stop signal during
  startup exits cleanly.
- **New log lines.** `minted doc token` (info) on every mint when auth is set, and, when an auth
  request carries an oversize `userId` or `writer`, `auth request actor too long` (warn). The
  debug line for `as-update` logs the size of the update instead of its contents.
- **New CLI flags** (`--attributed-tokens`, `--update-webhook-*`). An upstream binary refuses to
  start with them; the environment-variable forms are simply ignored by it.
- **A doc edit no longer panics** when its persistence worker has already stopped (upstream
  `unwrap`s a send on the closed channel, under the doc lock).
- **Edits are not lost to doc garbage collection or checkpoints.** Upstream can unload an idle
  doc while an HTTP write to it is being applied (the write is then acknowledged and never
  saved), and a checkpoint that is still writing can clear the unsaved mark of an edit made
  meanwhile. Here an unloaded doc is saved before it is dropped, and kept (and retried) if that
  save fails; a save already sent is never abandoned, so an older snapshot cannot land over a
  newer one. A doc being written to is not unloaded. A writer waits at most 15 s for its doc
  (loading it, or waiting for one being unloaded), else `503`, so a hung store makes writes to
  that doc fail fast rather than hang. The `503` means "try again": the load is not tied to
  the request and carries on, so a doc that takes longer than 15 s to load answers `503`
  until it is loaded and is then served; it is read from the store once, however many
  requests gave up meanwhile. Two requests
  that load the same doc at once share one load; upstream could let the second replace the
  first while it was being written to, losing those writes.

- **Connections opening and closing at once cannot freeze a doc.** Upstream unregisters a
  closing websocket's observers without the doc lock. The yrs version in use (0.19) can then
  spin for ever in a connection that is opening at that moment, with the doc locked: nothing
  reads, writes or saves that doc again, and the thread is lost. Here a connection is closed
  under the doc lock, so the two never overlap. This matters more with attribution on, since a
  client then reconnects whenever its actor changes.
- **A new way for one doc to be unavailable, for a while.** The price of the point above:
  while the store write that saves an idle doc before it is unloaded is stalled, that doc
  stays "being unloaded", and every HTTP update and websocket connection for it is answered
  `503` after a 15 s wait. It ends when the write completes or fails; the doc is then usable
  again. With an S3 store a stalled write fails after the request timeout (60 s by default,
  see [Store timeouts](#store-timeouts)), so this lasts about a minute, not until a restart.
  Other docs are unaffected. Upstream never waited: it dropped the doc at once, losing
  whatever was not saved.
- **S3 requests time out.** Upstream's S3 client waits on a request without limit. Here a
  request the endpoint does not answer fails, and whatever made it retries (see
  [Store timeouts](#store-timeouts)).

The request and response formats of every endpoint are unchanged. `userId` and `writer` in the
auth request are accepted and ignored, as upstream does (upstream ignores `writer` as an unknown
field), whatever their length.

This page is for whoever runs the server or writes the receiver.

## Configuration

All of these apply to `y-sweet serve` only. `serve-doc` has neither feature.

| Variable | Flag | Default | Meaning |
| --- | --- | --- | --- |
| `Y_SWEET_SHUTDOWN_TIMEOUT_SECONDS` | `--shutdown-timeout-seconds` | `110` | How long a graceful shutdown may take in all; docs are saved until then. Applies whether or not the two features are on. See [Shutdown](#shutdown). |
| `Y_SWEET_S3_REQUEST_TIMEOUT_SECONDS` | (none) | `60` | How long the S3 store waits on a request before failing it. Applies to every command that uses an S3 store, whether or not the two features are on. See [Store timeouts](#store-timeouts). |
| `Y_SWEET_ATTRIBUTED_TOKENS` | `--attributed-tokens [true\|false]` | `false` | Mint tokens that carry the actor of the auth request. |
| `Y_SWEET_UPDATE_WEBHOOK_URL` | `--update-webhook-url` | unset | Where update batches are POSTed. Unset means no observer and no dispatcher. Must be `http` or `https`. |
| `Y_SWEET_UPDATE_WEBHOOK_SECRET` | `--update-webhook-secret` | unset | HMAC secret. Required when the URL is set; without it the webhook stays off (see below). |
| `Y_SWEET_UPDATE_WEBHOOK_BATCH_MS` | `--update-webhook-batch-ms` | `1000` | How long one doc's updates are collected before a batch is sent. |
| `Y_SWEET_UPDATE_WEBHOOK_MAX_BYTES` | `--update-webhook-max-bytes` | `268435456` | Upper bound on the memory held by updates awaiting delivery, across all docs, as estimated per update; see [Sizing](#sizing). |
| `Y_SWEET_UPDATE_WEBHOOK_CONCURRENCY` | `--update-webhook-concurrency` | `16` | How many webhook requests may be in flight at once, across all docs. From 1 to 1024. |
| `Y_SWEET_UPDATE_WEBHOOK_CA_FILE` | `--update-webhook-ca-file` | unset | PEM file of extra CA certificates to trust for the webhook URL, in addition to the bundled public roots. For a receiver behind a private CA. If the file cannot be read or holds no certificate the webhook stays off (see below). |

A variable that is set but empty, or holds only whitespace, counts as unset for every setting
in this table, so passing the variables through an environment that does not define them (an
env file, a compose file) is safe. Whitespace around a value is ignored, except in the secret
(below).

`Y_SWEET_ATTRIBUTED_TOKENS` accepts exactly these values, in any letter case: `true`, `1`,
`yes`, `on` for on; `false`, `0`, `no`, `off` for off. Anything else is a startup error: the
switch decides what tokens are minted, so a typo must not silently pick one.

`Y_SWEET_SHUTDOWN_TIMEOUT_SECONDS` and `Y_SWEET_S3_REQUEST_TIMEOUT_SECONDS` are whole numbers
of seconds, kept within 1 and 86400. A value that is not a number does not stop the server: it
logs one error, `timeout setting is not a whole number of seconds; using the default` (with
the variable's name as `setting`), and runs with the default. For the shutdown timeout, the
`attributed updates configuration` line shows the value in use.

**A mistake in the webhook settings does not stop the server.** The webhook is optional, and
this server is the only copy of the sync service, so a malformed URL, a URL without a secret, a
`..._BATCH_MS`, `..._MAX_BYTES` or `..._CONCURRENCY` that is not a valid number, or a CA file
that cannot be used makes the server log one error,
`update webhook configuration is invalid; starting with the update webhook DISABLED` (with the
reason, never the URL or the secret), and start without the webhook. Check for that line, or for
`update_webhook_enabled=false` on the `attributed updates configuration` line, after changing
these settings. Prefer the environment
variable for the secret: a flag is visible in the process list. On the command line,
`--attributed-tokens` reads the next argument as its value: `--attributed-tokens false` is off,
`--attributed-tokens=true` and `--attributed-tokens true` are on, and a bare `--attributed-tokens`
is on only as the last argument. `--attributed-tokens /data` is an error (it would otherwise be
ambiguous between "on, store `/data`" and a typo); write `--attributed-tokens=true /data`. The secret is used as the HMAC key
exactly as given, including any leading or trailing whitespace; whitespace only decides whether
it counts as set.

Example:

```sh
docker run --rm -p 8080:8080 \
  -e Y_SWEET_AUTH="<private key from y-sweet gen-auth>" \
  -e Y_SWEET_ATTRIBUTED_TOKENS=true \
  -e Y_SWEET_UPDATE_WEBHOOK_URL="https://app.example.com/api/internal/y-sweet/updates" \
  -e Y_SWEET_UPDATE_WEBHOOK_SECRET="<shared secret>" \
  y-sweet-fork:dev-1839 \
  y-sweet serve --host 0.0.0.0 --prod /data
```

### Store timeouts

The S3 store gives up on a request the endpoint does not answer, so that a stalled connection
turns into an error that is retried instead of a save or a load that never ends:

- **Connecting** (TCP and TLS): 10 s.
- **Until the response starts**: `Y_SWEET_S3_REQUEST_TIMEOUT_SECONDS` (default 60), plus one
  second for every MiB of request body. A save of a 200 MiB doc therefore has 260 s; a link
  to the store slower than 1 MiB/s needs a higher setting to save docs larger than it can
  upload in the base time.
- **Reading a response** (loading a doc): the same setting for each chunk, so a download may
  take any time as long as it keeps moving.

A request that times out fails like any other store error: a checkpoint save is tried again at
the next checkpoint, the final save at shutdown is retried within the shutdown timeout, a doc
that could not be saved before being unloaded stays loaded and writable, and a load answers
`500` and is started afresh by the next request. The log line is the usual one for a failed
save (`Error persisting.`, or `could not save the doc being collected; keeping it loaded`),
with `Timed out after ... ms waiting for the store.` as the error.

Timing out closes the request's connection, so nothing of an abandoned save is still being
sent when the next one starts, and saves of one doc never overlap: each begins only when the
one before has succeeded or failed, and holds a newer copy of the whole doc.

**A failed save may still land.** A save has an unknown outcome when it fails after the
request may have reached the store: it timed out, the connection broke after the request was
sent, or the store answered with a `5xx`. The store may hold the write in full and apply it
later: after a newer save, putting an older copy of the doc back. Nothing can recall that
write (and conditional writes are not available on every S3-compatible store), so the server
assumes it can happen. A failure that cannot have left a write behind does not count: the
connection could not be made (refused, DNS, TLS, the connect timeout), or the store refused the
request (`401`, `403`, `404`). After a failure that counts, the doc is *suspect* for a window:

- The window is 5 minutes from the failure, or 5 times the time that request was given if
  that is longer (a higher `Y_SWEET_S3_REQUEST_TIMEOUT_SECONDS`, or a large doc). This holds
  for a reset or a `5xx` as for a timeout: the request failed sooner, but the store may hold
  it as long. Another such failure inside the window extends it.
- A successful save of a suspect doc does not count as having saved it. The doc is saved
  again **every 60 s** during the window although nothing in it changed, so a stale write
  that lands is overwritten with the current state within a minute. A doc that does change
  is saved at the next checkpoint as always, and that save takes the place of the next
  60 s one. After an S3 brownout this means every affected doc is rewritten in full about
  five times, not at each of the thirty checkpoints in the window.
- A suspect doc is not unloaded, however idle: memory holds the only copy known to be
  current. GC logs `an earlier save of the doc being collected may still land; keeping it
  loaded` (warn) if it finds this out part-way.
- One more save is made once the window has passed. It is the first that cannot be
  overtaken by the stale write, and it clears the doc, which can then be unloaded.

**What remains.** Only a stale write that the store applies *after the last save this process
makes*:

- after the final save at shutdown, when the process stops inside a doc's window. Every
  suspect doc gets a final save, changed or not, and it holds the current state; the server
  then logs one warning, `shutting down with docs an earlier save of which may still be
  applied by the store`, with the number as `suspect_docs`. If the store applies the earlier
  write after that, the stored doc is the older copy: it lacks whatever was written between
  the failed save and the shutdown, until a client that still holds those edits reconnects
  and sends them again;
- after the window, should a store sit on a write for more than 5 minutes (5 request
  timeouts) and then apply it;
- for up to 60 s at a time during the window (between the stale write landing and the next
  save), if the process is killed just then.

The filesystem store has no timeout. Neither has the Cloudflare worker build, where the
platform bounds requests.

### Sizing

`Y_SWEET_UPDATE_WEBHOOK_MAX_BYTES` is a budget for memory, not for update bytes. Every update
held anywhere in the pipeline is charged an estimate of the most it occupies there:

- 4/3 of its size, because it is sent as base64 (while it waits it is held raw, which is less);
- the lengths of its doc id and of its actor's `user_id` and `writer`;
- a fixed 320 bytes for the structures around it and its JSON framing (enough to cover a whole
  batch's envelope when the batch holds only this event).

So a 1-byte edit is charged about 325 bytes and a 1 MiB update about 1.33 MiB, and the budget
tracks real memory whether the receiver is behind on a few large updates or on hours of tiny
ones.

The charge is a bound on what is kept, in each form an update takes:

- **Waiting** (in the channel, in an open or queued batch): the raw update, its strings and
  about 110 bytes of structure. Less than the charge.
- **In flight** (its batch serialized, being sent or waiting to be retried, for up to
  10 minutes with the receiver down): only the request body, allocated at exactly its
  length. The body of a batch is at most the sum of its events' charges; where it is not,
  because a `userId`, `writer` or doc id needs JSON escaping, the charge is raised to the
  body's length when the batch is serialized (this can take the total over the budget by up
  to about 1 KiB per such event).

**Worst case.** With the budget full and the receiver down, the pipeline keeps at most the
configured value, plus:

- one batch being serialized: its raw and encoded forms coexist for that moment, at most
  about 19 MiB (an 8 MiB update and its 10.7 MiB body). One at a time, whatever the
  concurrency setting;
- empty gap batches, which carry no events and are not charged: at most 4096 (the gap-only
  cap below counts every doc with one waiting or in flight, and one is created only for a doc
  with nothing else waiting or in flight; a reset drops every one in flight and frees its body
  at once). Each body is about 160 bytes plus
  the doc id as JSON, so about 0.8 MiB with short doc ids, 4096 × (160 + doc id length) in
  general. The shutdown flush adds at most one more per concurrent delivery while it runs,
  because it serializes each batch only as it sends it;
- allocator overhead, about 15% in practice.

So give the container the budget plus about 15% plus 20 MiB, on top of what the server needs
for its docs: roughly 320 MiB for the default 256 MiB. The default holds about 190 MiB of
large updates, or about 800,000 small edits. To fit a smaller container, lower the budget; a
receiver outage then turns into gaps sooner, which costs attribution, not correctness, as long
as the receiver resyncs (see [Gaps](#gaps)).

The other limits (8 MiB per update, 1 MiB per batch) and the `bytes` field in the logs remain in
update bytes; `held_bytes` in the logs is in budget units.

### Private CA

The webhook client trusts the public roots bundled into the binary, not the operating system's
store. A receiver whose certificate is issued by a private CA (on-prem, internal PKI) fails every
delivery with `error_kind=connect` until that CA is added with `Y_SWEET_UPDATE_WEBHOOK_CA_FILE`
(one or more PEM certificates in one file). The bundled roots stay trusted alongside it. The file
is read once, at startup.

## Attributed tokens

`POST /doc/:doc_id/auth` accepts two optional fields that describe who the token is for:

```json
{ "authorization": "full", "userId": "user_123", "writer": "ui" }
```

- `userId`: opaque, at most 128 bytes.
- `writer`: opaque, at most 64 bytes. The application owns the taxonomy (`ui`, `agent`, ...).

A longer value is rejected with `400` when the switch is on. With the switch off the fields are
ignored, as upstream does, and the request succeeds with a plain token; the server logs
`auth request actor too long` (warn, with the lengths only, never the values) so that the
problem shows up before the switch is turned on. The response (`ClientToken`) is unchanged.

A body that is not a valid request is refused, whatever the switch: `415` without
`Content-Type: application/json`, `400` for JSON that does not parse, `422` for a field of the
wrong type or an unknown `authorization` (a numeric `userId`, an object as `writer`). Upstream
read any of these as an empty request and minted a full-access token, even for a request that
asked for `read-only`. An empty body is still the default request (full access), as upstream.

What gets minted:

| `Y_SWEET_ATTRIBUTED_TOKENS` | Request has `userId` or `writer` | Token |
| --- | --- | --- |
| off | either | plain doc token, as before; the fields are ignored |
| on | no | plain doc token, as before |
| on | yes | attributed doc token |

Every write through an attributed token is tagged with its actor: websocket `Update` and
`SyncStep2` messages, and `POST /d/:doc_id/update` with the token as the bearer. Writes with the
server token, with a plain doc token, or on a server without auth are unattributed (`actor: null`).

### Token formats this build knows

| Index | Variant | Minted | Accepted |
| --- | --- | --- | --- |
| 1 | `Doc` | upstream; here when the request names no actor or attributed tokens are off | unless user suspension is on |
| 2 | `ManagedDoc` (user id and revocation generation) | here with user suspension on, and by the Dalus production build of fork revision 4f1909b plus its patch: same bytes | only with user suspension on |
| 3 | `AttributedDoc` | here, with attributed tokens on | unless user suspension is on |
| 4 | `ManagedAttributedDoc` (both) | here, with user suspension and attributed tokens on, when the request names an actor | only with user suspension on |

A server that does not enforce suspension answers a managed token with `401` (`The token is of
a kind this server does not accept`): it cannot check the generation the token is bound to, and
must not ignore it. A server that does enforce it answers every unmanaged token with `401`, as
the production build does, so their holders authenticate again. Builds of this branch up to
649406a used index 2 for `AttributedDoc`; attributed tokens they minted are rejected by later
builds until they expire. See [User suspension and token expiry](#user-suspension-and-token-expiry).

### Turning it on and off

A binary without this feature cannot decode an attributed token and rejects it with `401`. So:

- **On:** only set `Y_SWEET_ATTRIBUTED_TOKENS=true` once every Y-Sweet instance that might
  verify the tokens runs a version with this feature. Old tokens keep verifying; nobody has to
  reconnect.
- **Off / rollback:** an older image cannot decode attributed tokens. Deploying it while
  attributed tokens are outstanding rejects **every** one of them with `401` until it expires:
  every browser tab and server connection minted while the switch was on is locked out. The safe
  order is:
  1. Unset `Y_SWEET_ATTRIBUTED_TOKENS` (or set it to `false`) and deploy that. New tokens are
     plain again; outstanding attributed tokens still verify on this image.
  2. Wait out the longest token lifetime in use: the largest `validForSeconds` any client mints
     with (Dalus mints browser tokens for up to 3600 s; the server default is one hour too).
  3. Only then deploy the older image.

  Turning the webhook off needs no such care: unset the URL and restart.

## User suspension and token expiry

Two more switches replace the patches the Dalus images used to apply to fork revision 4f1909b
at build time. One binary now serves production (suspension), the on-prem appliance (token
expiry) and attribution, in any combination.

| Variable | Flag | Default | Meaning |
| --- | --- | --- | --- |
| `Y_SWEET_USER_SUSPENSION` | `--user-suspension [true\|false]` | on with `Y_SWEET_AUTH` and a store, unless token expiry is enforced; else off | Bind doc tokens to users, and let users be suspended. Needs `Y_SWEET_AUTH`, and a store for any token that names a user. |
| `Y_SWEET_ENFORCE_TOKEN_EXPIRY` | `--enforce-token-expiry [true\|false]` | `false` | A doc token that can write must expire, and a websocket ends with its token. Needs `Y_SWEET_AUTH`. |

**Why suspension defaults to on.** The production build (4f1909b with `user-suspension.patch`)
had no switch: it always enforced suspension. Its deployment sets `Y_SWEET_AUTH` and an S3
store and nothing about suspension, so swapping that image for this one must keep suspension
on with the same settings; with an off default the endpoint would answer `404`, the web app's
suspend action would fail, and a suspended user's open socket would stay writable. The
appliance image sets `Y_SWEET_ENFORCE_TOKEN_EXPIRY=true` and its build had no suspension, so
there the default is off, as it is for a server without auth (nothing to bind) or without a
store (nowhere to keep a suspension), such as local development with the stock settings. A
value that is set always wins: `Y_SWEET_USER_SUSPENSION=false` turns it off on a hosted
server, `true` turns it on beside token expiry. The startup line reports the outcome as
`user_suspension` and whether it came from the default as `user_suspension_default`.

Both read their value like `Y_SWEET_ATTRIBUTED_TOKENS` (`true`/`1`/`yes`/`on`,
`false`/`0`/`no`/`off`, any letter case; empty is unset). A value that is neither, or a switch
turned on without `Y_SWEET_AUTH`, is a startup error (`User suspension requires --auth`,
`Token expiry enforcement requires --auth`): these switches decide who gets in, and a server
that silently enforced nothing would be worse than one that does not start. The
`attributed updates configuration` line reports both (`user_suspension`,
`enforce_token_expiry`).

### User suspension

With user suspension on (by default or with `Y_SWEET_USER_SUSPENSION=true`) the server
behaves as the production build with `user-suspension.patch` did:

- **Minting.** `POST /doc/:doc_id/auth` mints managed tokens. A request with a `userId` gets a
  token bound to that user and the user's current *generation*; a request without one gets a
  token bound to nobody. The user id must be 1 to 128 characters of `A-Z a-z 0-9 - _`. Minting
  for a suspended user, for an invalid user id, or with a `userId` on a server without a store
  is refused with `403`.
- **Verifying.** Every doc endpoint (`as-update`, `update`, the websocket) accepts only the
  server token and managed tokens. A token bound to a user is accepted only while that user is
  not suspended and is still at the token's generation; otherwise `401`. Tokens of any other
  kind get `401`, so after the switch is turned on every client authenticates again.
- **Suspending.** `POST /users/:user_id/suspension` with the server token and the body
  `{"suspended": true}` or `{"suspended": false}` (nothing else: an unknown field is `422`)
  answers `204` once the change is stored. Either direction moves the user to a new
  generation, so every token minted before it is dead for good, also after the user is
  restored; a restored user needs new tokens. The user's open websockets are closed at once.
  A storage failure answers `503` and changes nothing; the call can be repeated. Without the
  server token: `401`. With the switch off the route does not exist (`404`).
- **Token lifetime.** A websocket opened with a managed token is closed when the token
  expires.
- **State.** Small JSON objects under `__dalus_auth/users/` in the store; include them in
  backups. Reads and writes of them have a 3 s limit each, and a suspension or restore has a
  6 s limit in all, waiting for another change of the same user included: the web app aborts
  the request after 8 s and then treats the change as not made, so the server answers first
  (`503` when the limit is reached). A call that is abandoned part way, at that limit or
  because the request went away, counts its started writes as possibly landed, like failed
  ones (see below). A user's state is read once and
  then kept in memory, which is one more reason this server must be the only one on its
  store. See [Revocation records](#revocation-records).

**What the `204` means.** When the suspension endpoint has answered, nothing of that user is
applied or read any more: not an HTTP update, not a websocket frame, not an `as-update`
read. A request is checked when it arrives and again at the moment it acts, once its doc is
in memory; from that second check until it is done it holds a per-user guard, and the endpoint
takes that guard exclusively before it answers. So a request that got in before the
suspension is finished before the `204`, and one that asks after it is refused (`401`), also
if it had been waiting for its doc to load or for the doc lock. The endpoint therefore waits
for the user's writes that are in progress, which is in-memory work on a doc and normally
takes milliseconds. A response already being sent when the user is suspended is not recalled.

#### Revocation records

Every suspension or restore is a new *generation* of the user, stored as a record of its own
at the end of the user's chain: `__dalus_auth/users/<user>/1.json`, `2.json`, and so on, each
holding a generation and whether the user is suspended. The user's state is the last record
of the chain. The chain always starts at `1.json`. A position is written only once every
position before it is stored, and none is ever removed, so the server finds the end by
doubling and then halving: about two reads per doubling of the length plus one for the single
object (21 reads for 1000 changes), once per user per process.

The chain is never compacted. Each change adds one object of about 50 bytes (two when it is
the user's first change in a process, which also stores a settling record), kept for good:
for an account suspended and restored a hundred times, about 200 objects and 10 KB. Removing
the old records would mean either a chain that no longer starts at a fixed key or a mutable
pointer to its start, and a mutable object read at recovery is exactly what a late write can
corrupt (see below); so they stay. Deleting a user's directory by hand is not a way to reset
them: it restores a suspended user.

Records are never overwritten with a different acknowledged state, for this reason: a write
to the store can time out for the server and be applied by the store later. With one object
per user, overwritten on every change (which is how the production build with the patch
stores it), such a late write can replace a state that was acknowledged after it: a restore
that timed out, landing after a later suspension, un-suspends the user at the next restart.
Here a late write lands on a position that is no longer the last, and changes nothing. Two
rules make that hold:

- A change whose write failed is never retried on the same position. The next change first
  stores a record that keeps the current state on the position that may have been used,
  then stores itself on the one after.
- The first change of a user after the server started does the same, because the server
  cannot know whether the previous process left such a write behind.

So a change takes one or two generations and up to three writes. The record that settles a
position keeps the state and also the generation the user's tokens are bound to (`"keeps"`),
so it changes nothing for the user: tokens are bound to the generation of the last real
change, not of the last record. That is what makes a failed call harmless. The app treats any
answer but `204` as "not completed" (it rolls its own change back and the admin retries), and
a call that fails leaves the user as they were: no socket is closed, every token keeps
working, here and after a restart. The one exception is inherent in a write of unknown
outcome: if the change's own write timed out but reached the store, the call answers `503`,
this process carries on with the old state, and the change takes effect at the next restart
unless a later change outranks it. Repeating the call is safe and settles it.

**The single object of earlier builds** (`__dalus_auth/users/<user>.json`) can raise a user's
state but never lower it:

- It is written first in every change, before the chain, with the change's generation; the
  change is acknowledged only once both are stored. If it cannot be written the call answers
  `503`, writes nothing more, and this process keeps the old state (the next change settles the
  generation the failed write may have used). So a build that knows only that object (the
  production build, during a rolling deploy or after a rollback) sees every acknowledged change,
  and the object is never behind the chain's last change. If the object was written but the
  chain write then fails, the call also answers `503` and this process keeps the old state, but
  the change is stored: a restart, or the production build, finds it. That is the same as a write
  of unknown outcome, and a retry settles it.
- It is read, and it counts only when its generation is higher than the generation the chain's
  last record binds tokens to (its `keeps`, or its own generation for a real change). That is
  the case for everything the production build wrote before this build first saw the user, and
  for any change the production build makes during a rollback: it writes one generation on from
  what it read there, which is at least the generation of this build's last change. It wins also
  when this build's last record is a settling one at the same or a higher generation (a change
  of this build that failed half way before the rollback): the production build's change is the
  newer one.
- When it counts, it is copied to the end of the chain at once (the first time this build looks
  the user up, be it for a mint that is then refused), with the generation tokens are bound to
  kept from it, and a record generation above the chain's if it is not already. From then on it
  is part of the chain, and nothing written to the single object afterwards with a generation at
  or below that matters. In particular a write of the earlier build that timed out before the
  upgrade and lands after it, such as a restore landing on top of a later suspension, is
  ignored. If the copy cannot be stored, the lookup still succeeds with the same state, and the
  user's next change puts it in the chain.

What this cannot cover: a late write of an earlier build that lands before this build has
ever looked that user up is indistinguishable from the state that build meant to leave, and
is taken as it. A write of this build that timed out and lands only after a rollback, on the
single object, overwrites what the production build stored there for its own reading (this
build, rolled forward, still decides by the chain). And a build that knows only the single
object, running at the same time as this one, can still overwrite that object with an older
state that it alone will read; two servers on one store are forbidden for this among other
reasons.

#### Rolling back to the production build

The production build is 4f1909b with `user-suspension.patch`. What it does with what this build
leaves behind:

- **Tokens.** It decodes the server token and `ManagedDoc` (index 2) only. With
  `Y_SWEET_ATTRIBUTED_TOKENS` off, which is how every Dalus deployment runs today (the Terraform
  variable `y_sweet_attributed_tokens` defaults to `false` and nothing in the app repository
  sets it), this build mints exactly the tokens that build mints: the same bytes for the same
  request, the browser's `userId` plus `writer: "ui"` included, since the writer is dropped with
  the switch off. A rollback then leaves every outstanding token decodable, and valid: both
  builds bind tokens to the generation in the single object for the user's current state (this
  build writes it with every acknowledged change and mints at it). With the switch on, every mint that names an actor gets `ManagedAttributedDoc` (index 4), and with
  suspension off `AttributedDoc` (index 3). The production build cannot decode either: after a
  rollback, every request and websocket upgrade with such a token gets `401` until its holder
  mints a new token through the app (which the production build then mints as index 2), for up
  to the token's lifetime (3600 s for Dalus browser tokens, 300 s on the appliance). No format
  that build can decode carries an actor, so the cure is the order under
  [Turning it on and off](#turning-it-on-and-off): switch attribution off, deploy, wait out the
  longest token lifetime, then roll back.

- **Suspensions and restores.** Every change this build acknowledges is in the single object,
  so the production build enforces it after a rollback, and tokens this build minted for a
  restored user stay valid there. Every change the production build acknowledges during a
  rollback is honoured by this build when it is deployed again, whatever this build left behind
  (see the single object under [Revocation records](#revocation-records)). Tests emulate the
  production build's reads and writes for both directions, after histories that end in a call
  that failed at each of its writes.

#### Suspension and attribution together

Both features read the `userId` of the mint request. With both switches on, a token for a
request that names an actor carries the actor *and* the binding (`ManagedAttributedDoc`), and
the binding follows the same rule as without attribution: **a `userId` binds the token to that
user.** That is what the production build does with such a request today (it ignores `writer`
and binds on `userId`). The consequence is new for the application, though: with attribution
on, its server-side writers (REST, Copilot, imports, action runs) send the acting user's id
where they used to send none, so their tokens become bound too. When that user is suspended:

- their open server-side connections are closed, like the user's browser connections;
- HTTP updates with those tokens, and reconnects, get `401`;
- new tokens for that `userId` are refused with `403`, for every writer kind, until the user is
  restored.

There is no way out of the binding for a request that names a user: the production build
ignores any field it does not know and binds on `userId`, and so does this one (an earlier
revision of this port read `"userScoped": false` as an opt-out; it is ignored now, like any
unknown field). A writer that must keep working for a suspended user has to be minted without a
`userId`, which also means without attribution to that user: a token with a `writer` and no
`userId` is attributed to the writer kind and bound to nobody. Which server-side writers
should stop for a suspended user is the application's decision, made by whether it sends the
`userId`; the server does not know writer kinds and treats every request alike. With
suspension on, a `userId` that is fine for attribution alone (any bytes, up to 128) is refused
with `403` unless it fits the stricter character set above.

### Token expiry

With `Y_SWEET_ENFORCE_TOKEN_EXPIRY=true` the server behaves as the appliance build with
`token-expiry.patch` did:

- A doc token with full access is accepted only if it expires: one minted without an expiry,
  or with the maximum one, gets `401`. Read-only tokens and the server token are not required
  to expire. This applies to HTTP and websocket requests alike. Tokens this server mints
  always expire (`validForSeconds`, default one hour).
- A websocket is closed when the token it was opened with expires, and a frame that arrives
  after that moment is not applied. The deadline is checked when a frame or an HTTP request
  arrives and again at the moment it acts. A write that passes that second check just before
  the deadline can complete just after it, by the time it waits for the doc lock and is
  applied (normally well under a millisecond); nothing that starts after the deadline is
  applied. The socket itself is closed by a timer set when it opens, while a token is judged
  by the wall clock; where the two drift apart (a clock being corrected), a socket can be
  closed slightly before the token stops verifying, and a reconnect in that gap is accepted
  and closed again at the deadline.
- Attributed tokens are held to the same rule and keep their actor. (The patch predates them
  and would have rejected them.)
- In single-doc mode (`serve-doc`), which has no tokens, the switch is a startup error.

With both switches on, a managed token that can write must expire as well.

With neither switch on, a websocket outlives the token it was opened with, as upstream.

### Logs

`user suspension changed` (info, `suspended`) on each successful call of the suspension
endpoint. The user id is not logged, there or anywhere.

## The update webhook

### Request

`POST` to the configured URL, `Content-Type: application/json`:

```json
{
  "doc_id": "my-doc",
  "instance_id": "V1StGXR8_Z5jdHi6B-myT",
  "instance_started_at_ms": 1794312000000,
  "seq_start": 41,
  "seq_end": 42,
  "gap_before": false,
  "events": [
    {
      "seq": 41,
      "actor": { "user_id": "user_123", "writer": "ui" },
      "update": "AAEC...",
      "occurred_at": "2026-11-10T12:00:00.000Z"
    },
    { "seq": 42, "actor": null, "update": "...", "occurred_at": "2026-11-10T12:00:00.250Z" }
  ]
}
```

- `instance_id`: random. It changes on every process start, and can also change while the
  process runs (see [Gaps](#gaps)). Never assume one id per process.
- `instance_started_at_ms`: when this `instance_id` was minted, as an integer number of
  milliseconds since the Unix epoch (the server's wall clock). Every batch sent under one id
  carries the same value, retries and empty gap batches included. **Ids do not arrive in the
  order they were minted**: a batch prepared before the id changed keeps retrying under the old
  id and its old time, and can be delivered after batches of the new id, so the receiver can
  see an old id for the first time after the new one. Order instances by this value, never by
  when their batches arrived. The value is guaranteed to increase only **within one process**:
  an id that replaces another in the same process always has a strictly greater value, even if
  the clock stood still or went back. Across a restart, or between two servers, it relies on
  their wall clocks and nothing else (see the limit under rule 2 in [Gaps](#gaps)). A batch
  without the field comes from an older server: its start
  time is unknown (see rule 2 under [Gaps](#gaps)).
- `seq`: unique per `instance_id`, increasing within a doc, **not contiguous** within a doc
  (one counter serves all docs). `(instance_id, seq)` is the idempotency key.
- `seq_start` / `seq_end`: first and last `seq` in `events`; both `null` when `events` is empty.
- `actor`: `null` for an unattributed write. Otherwise an object with both keys always present;
  either value may be `null`.
- `update`: standard base64 (with padding) of a Yjs **v1** update. It is what the transaction
  changed, as re-encoded by the server, not the bytes the client sent: anything the server
  already held is absent, and a write that changed nothing produces no event at all.
- `occurred_at`: when the server applied the update, UTC, millisecond precision.
- Updates in a batch are never merged, so each keeps its own actor.

A batch closes after the batch window, at 256 events, or at 1 MiB of update bytes. An update
larger than 1 MiB travels alone; one larger than 8 MiB is not delivered at all (the doc is
gapped instead). The largest possible body is therefore one 8 MiB update, about 11 MiB as JSON:
**the receiver must accept bodies of 12 MiB.**

### Verifying the signature

Two headers accompany every request:

- `X-Y-Sweet-Timestamp`: unix seconds at the time of *this attempt*.
- `X-Y-Sweet-Signature`: `sha256=` followed by the lowercase hex HMAC-SHA256, keyed with the
  secret, of the timestamp, a `.`, and the raw request body.

```ts
import { createHmac, timingSafeEqual } from 'node:crypto';

function verify(secret: string, timestamp: string, signature: string, rawBody: Buffer): boolean {
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false; // replay window
  const expected =
    'sha256=' + createHmac('sha256', secret).update(`${timestamp}.`).update(rawBody).digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(signature);
  return a.length === b.length && timingSafeEqual(a, b);
}
```

Verify against the raw bytes, before any JSON parsing. A retried batch has the same body but a
fresh timestamp and signature, so a batch that has been retrying for minutes still falls inside
the receiver's tolerance.

### Responses and retries

| Receiver answers | Server does |
| --- | --- |
| any `2xx` | Batch is acknowledged. |
| timeout (10 s), connection error, `408`, `429`, any `5xx` | Retries the same batch: 0.5 s, 1 s, 2 s, ... capped at 30 s, for up to 10 minutes. Then drops it. |
| anything else (`3xx`, other `4xx`) | Drops the batch immediately. Redirects are not followed. |

A `429` or `503` may carry `Retry-After`, as delta-seconds (`Retry-After: 30`) or an HTTP-date.
When it asks for longer than the backoff would wait, the server waits that long instead, but
never beyond the 10 minute retry limit: a batch told to wait past it gets one last attempt when
the limit is reached and is dropped if that fails too. `Retry-After` applies to the batch that
received it; other docs keep their own schedule.

One batch per doc is in flight at a time, so a doc's batches arrive in order; different docs are
delivered concurrently and do not block each other. While a doc's batch is retrying, up to 64
later batches wait behind it; beyond that the oldest waiting batch is dropped.

Across docs, at most `Y_SWEET_UPDATE_WEBHOOK_CONCURRENCY` (default 16) requests are open at once.
This matters when the receiver comes back after an outage: every doc with a backlog is ready to
send, and without a cap they would all POST at once, each body up to 12 MiB. With the default, the
receiver sees at most 16 concurrent requests from one server, so at most about 16 x 12 MiB of
request bodies in flight; size its body buffering and worker count for that, times the number of
Y-Sweet servers. A batch waiting for a slot is still in flight as far as its doc is concerned, so
ordering is unaffected; the wait counts toward its 10 minute retry limit, so a batch that cannot
get a slot in time is dropped (and its doc gapped) like one that kept failing. The slot is held for the request only, not while a batch waits out its
retry delay, so docs that are backing off do not hold up the others.

Delivery is at-least-once: a batch whose `2xx` was lost on the way back is sent again. Deduplicate
on `(instance_id, seq)`.

### Gaps

Nothing is spooled to disk. When the server has to give up on updates, it tries to tell the
receiver instead of pretending. But the record of what was lost lives in memory too, and can be
lost with everything else. There are two signals, and they mean different things:

- **`gap_before: true`** on a batch means: since the last batch the server saw you acknowledge
  for this doc, you **may have missed** updates to *this doc*, and they will not be sent again.
  Resync it. It is a possible gap, not proof of a loss: the server raises it whenever it gives
  up on a delivery, including one you applied but whose `2xx` never reached the server before
  its retries ran out, and an empty gap batch you already processed but that a reset (below)
  aborted. A resync in those cases finds nothing missing, which is harmless.
- **An `instance_id` the receiver has not seen before, that is newer than every id it knows**
  (by `instance_started_at_ms`) means: the server lost its in-memory state, through a restart
  or a reset of its gap tracking (below). It may have lost gaps for **any** doc, not just the
  one in this batch. A doc whose gap was lost is not told about it separately, and if it is
  never written again it gets no batch at all.
- **A batch whose `instance_id` is older than another id the receiver already knows** (by
  `instance_started_at_ms`), whether or not that older id was seen before, is a late batch: it
  was prepared before a reset and kept being retried under the old id while batches of the new
  id went out. The newer id stays the current one, but the late batch's doc still needs a
  resync (rule 2).

Where `gap_before` lands: on the **next batch for that doc whose delivery starts after the server
records the loss**, whatever that batch is. A batch whose delivery had already started (prepared
earlier) does not carry it, and may still be acknowledged with `gap_before: false` after the loss;
the flag comes on the batch after it. If the doc has later updates, the flag rides on the batch
carrying them. The flag says only that this doc lost something; it says nothing about **where**
among the events: the lost update may be older or newer than events in the very batch that
carries the flag (two updates wait in the channel, a third overflows it, and the first two then
go out together with `gap_before: true`). Treat it as "resync this doc", never as "the events
in this batch follow the gap". If the doc has nothing else to send, the server sends an **empty
batch** (`"events": []`) just to carry the flag, after one batch window (below). Either way the
flag rides on exactly one acknowledged batch; if that batch is rejected or dropped, the flag moves
on to the next one.

So the receiver contract is:

1. On `gap_before: true`, resync that doc.
2. **On every batch (not only the first one of an id), compare its `instance_started_at_ms`
   with the ids the receiver already knows:**
   - If a known, live id has a **greater** value, the batch's id is **superseded**: the batch
     is a late one from before a reset. Keep the newer id as current and **resync this batch's
     doc**. Do this for every non-duplicate batch from a superseded id, not only the first one
     seen: the old id can have had batches in flight for several docs, each of which arrives
     late on its own and each of whose docs needs its own resync.
   - Otherwise, if the id is one the receiver has not seen before, it is the newest instance:
     **treat every doc it has received batches for under any older `instance_id` as possibly
     gapped, and resync each of them**, not only the doc in the batch that carried the new id.
     The set is cumulative: every doc known under **any** older id, not just the immediately
     previous one, and including docs the receiver first learned of from a late batch of an
     id that was already superseded. A receiver that keeps only the previous instance's docs
     misses those. A simple way to keep it right: when a late batch arrives, resync its doc
     and record the doc under the **current** instance's set, so the next new instance
     resyncs it too. Resyncing a doc that had no gap is harmless.
   - If the batch's id or the id it is compared with lacks the field (an older server), the
     order is unknown: fall back to arrival order and treat an id not seen before as the newest.

   **This ordering assumes one logical sender per ordering scope**: one Y-Sweet server (one
   dispatcher) whose instances replace each other. Two independent servers that send to the
   same receiver are both current at once, and comparing their ids would make the one that
   started earlier look permanently superseded, so every one of its batches would force a
   resync. Give each server its own ordering scope (for example its own webhook route, or a
   scope keyed by which server sent it) and apply this rule within a scope only.

   Never decide which id is current from arrival order when both values are present. Within
   one process the value strictly increases with every new id. **Across a restart, or between
   servers, it relies on wall clocks only.** If the clock steps back across a restart, the
   restarted server's new id can carry a smaller value than the id it replaced, and the
   receiver classifies it as superseded. Because a superseded batch still resyncs its own doc,
   that costs a resync of each doc the new instance sends a batch for, which is the right doc.
   What it does not do is resync the docs known under the id the receiver wrongly believes is
   newer: gaps the restart lost for those docs go unnoticed until the receiver reconciles them
   some other way (below). That is the limit of ordering by wall clock.

Resync means: fetch the doc's full state from `GET /d/:doc_id/as-update` and reconcile.
Attribution for the missed span is lost. Do not try to infer gaps from `seq`; it is not
contiguous.

Even with that contract one blind spot remains: the receiver learns of a restart or reset only
when a batch **prepared under the new `instance_id`** is delivered, for any doc. A batch
prepared before the reset still carries the old id. A new write is not the only source of such
a batch: one already queued is prepared under the new id once the batch ahead of it for that
doc is acknowledged. But until some batch prepared under the new id is delivered (for example,
the server restarts and nothing is written or queued anywhere, or the receiver keeps rejecting
everything), the receiver does not know. A receiver that needs a bound on
how long a lost update can go unnoticed must also reconcile on its own: for example resync a doc
when it is next opened, or on a schedule.

A second blind spot is a doc the receiver **has never seen**. If a doc's first updates are lost
before any batch for it is delivered, and its gap state is then discarded by a reset, its next
batch arrives under the new id with `gap_before: false`. It is in no doc set the receiver keeps
(it was never delivered under any id), so rule 2 does not resync it either, and nothing in the
payload says its history is incomplete. A receiver that needs a doc's complete state must
therefore bootstrap a doc it sees for the first time from the document itself
(`GET /d/:doc_id/as-update`), not assume the first batch starts at the doc's beginning.

What causes a gap:

| Cause | In the log |
| --- | --- |
| An update larger than 8 MiB | `oversize` count on `events dropped` |
| The byte budget (`..._MAX_BYTES`) is exhausted | `budget` count on `events dropped` |
| The dispatcher is not keeping up (4096 events buffered) | `channel_full` count on `events dropped` |
| More than 64 batches waiting for one doc | `reason=queue_overflow` on `batch dropped` |
| The receiver rejected a batch | `reason=status` on `batch dropped` |
| A batch kept failing for 10 minutes | `reason=retry_age` on `batch dropped` |

If a doc is gapped and nobody edits it again, the server sends a batch with `"events": []`,
`"seq_start": null`, `"seq_end": null` and `"gap_before": true` after one batch window, so the
receiver learns of the gap without waiting for the next edit. If that batch is rejected too, the
server keeps trying with the retry backoff (up to one attempt per 30 s per gapped doc) until one
is acknowledged, or until the process stops or resets its gap tracking.

That bookkeeping is bounded. While the receiver rejects everything, or the server keeps
dropping updates (budget, oversize, channel overflow), every doc that loses one ends up remembered as "gapped, nothing else to send". A doc whose empty gap batch is still in
flight stays in that count even after new updates queue behind it. Once more than 4096 docs are
in that state the server forgets the ones with nothing else to send, aborts every empty-batch
delivery (freeing their bodies), and switches to a fresh
`instance_id`, with a strictly greater `instance_started_at_ms`, for every batch it prepares
from then on. A batch already prepared and being retried (a doc with real updates in flight)
keeps the old id and the old `instance_started_at_ms`, and can be delivered after batches of
the new id; rule 2 above tells it apart by the timestamp and resyncs its doc. **This drops the per-doc gap signal for those
docs**: none of them gets `gap_before: true` or an empty gap batch afterwards. What is left is the
new `instance_id` on the next newly prepared batch for any doc, which is why rule 2 above says to resync
every doc, not just the one in that batch. `seq` keeps counting across the switch. Docs with
updates the dispatcher already holds (open, queued or in flight) keep their state and their own
`gap_before` (a doc whose empty batch was aborted gets the flag back on its next batch); their
later batches carry the new id. That covers only updates the dispatcher had taken in by then.
An update still in its input channel at the reset does not count: if its doc had nothing else,
the doc is forgotten with the rest, and the batch that update later goes out in carries the new
id with `gap_before: false`. For that doc too, the new id is the signal (rule 2). The server logs `update webhook gap tracking reset` when this happens.

The receiver must therefore accept: an empty `events` array, `null` sequence bounds, `actor: null`,
an `instance_id` it has never seen, batches (first or later) from an id older than one it already
knows, and a batch without `instance_started_at_ms`.

### Shutdown

`y-sweet serve` shuts down gracefully on `SIGINT` (Ctrl+C; also what the Dalus images and the
on-prem compose file set as the stop signal) and on `SIGTERM` (what `docker stop` and ECS send by
default). Either one runs these stages:

| Stage | What happens | Time limit |
| --- | --- | --- |
| 1 | Stop accepting connections; tell every websocket to close. | (immediate) |
| 2 | Let in-flight HTTP requests finish and websockets close, then close the write gate, whether or not they did: from here on a write is refused (`503` on HTTP; a websocket is dropped without applying the message, and the client resends on reconnect), including one that was still loading its doc or receiving its body. Writes already applying finish first, within the stage's limit (at least 0.5 s); one still applying after that is not acknowledged either (`503`), because the final saves may not hold it. No write is acknowledged after this point. | 5 s |
| 3 | Stop every doc's persistence worker; each makes a final save to the store, retrying a save that fails (after 0.25 s, 0.5 s, ... up to every 5 s). | until the shutdown timeout |
| 4 | Stop the update webhook; it flushes everything applied above. Starts when the saves are done, or beside them once only 7 s of the shutdown timeout are left. | 7 s (the flush itself has 5 s) |

**The shutdown timeout** is `Y_SWEET_SHUTDOWN_TIMEOUT_SECONDS`, default **110 s**, counted from
the stop signal. Saving docs is the stage that must not be cut short, so it gets all of it; the
connection stage and the webhook flush are the bounded, expendable ones and never take time from
the saves. Set the timeout a little below what the platform allows between the stop signal and
killing the process:

- The default fits the Dalus ECS task, whose `stopTimeout` is 120 s: 110 s for the saves, 10 s
  to exit.
- Where the platform allows less (Docker's default is 10 s; the on-prem compose file sets
  `stop_grace_period: 30s`), the platform kills the process at its own limit whatever this
  setting says. Until then the saves keep running, exactly as upstream's did, so the default
  loses nothing there; but lower the setting (to 25 for a 30 s grace period) to get the webhook
  flush and the log lines below before the kill. Better still, raise the platform's limit.
- With stages 2 and 4 at their limits, the short timeouts leave little for saving: at 30 s the
  saves have the whole 30 s, the flush runs in the last 7 s of it.

If the timeout is reached with saves unfinished (a store that is down or very slow), the server
logs one error per doc, `doc not saved before the shutdown deadline; its changes since the last
save are lost` with its `doc_id`, then `shutdown stage did not finish in time` with
`stage=persist` and `unsaved_docs`, and exits. A failed attempt logs `final save failed;
retrying`. The other stages log `shutdown stage did not finish in time` (warn) with their `stage`
(`http`, `websockets`, `write_gate` or `webhook`) and `budget_ms` when they overrun, and the next
stage starts anyway. `shutdown started` (with `budget_ms`) and `shutdown finished` (with
`elapsed_ms`) bracket the whole thing.

The flush stops accepting new updates into the pipeline, stops retrying, closes every open batch
and makes one delivery attempt per undelivered batch, in order per doc, within the concurrency
cap. The whole flush, including serializing the batches, has five seconds. Whatever does not
make it is lost; the receiver learns of it only through the new `instance_id` after the restart
(rule 2 under [Gaps](#gaps)). It never delays or shortens the doc saves.

A signal that arrives during startup, for example while the store is still being initialised,
abandons startup and exits at once; nothing has been served yet, so there is nothing to save or
flush. A `SIGKILL`, or a stop timeout shorter than the flush, skips all of this.

### What `actor` means, and where it is not the author

`actor` is **the token that delivered the update to this server process**. That is usually the
author. It is not proof of authorship, and in these cases it differs:

- **After an unclean restart.** If the server stopped without saving (a crash, a `SIGKILL`, a
  shutdown that ran out of time), edits it had acknowledged are gone from it but still held by
  the clients that saw them. Whichever client reconnects first sends everything the server
  lacks in its `SyncStep2`, including other users' edits it had received before the restart.
  The server reports all of it under that client's actor. And if those updates had already
  been delivered to the receiver before the restart, they are delivered again, as new events
  (new `instance_id`, new `seq`) with a different actor. A receiver that keeps attribution
  should treat an event whose content it already has as a duplicate, not as a new write by the
  new actor.
- **An update with a missing dependency.** An update that depends on something the server has
  not received yet is held back, and is integrated by whichever later write supplies the
  missing piece. It is then reported in *that* write's event, under *that* write's actor. This
  needs out-of-order delivery across writers and is rare.
- **A full-state push over HTTP.** A writer that falls back to `POST /d/:doc_id/update` with
  its whole doc state (as the Dalus server connection does for unacknowledged updates) is
  reported as the actor of everything in that state the server did not have yet, whoever made
  it.
- **A reconnecting client's own offline edits** are attributed to it, which is right; they are
  the ordinary case of the first point. The parts the server already had produce nothing.

## Logs

Everything below is emitted with `tracing` as structured fields. The message text is stable and
is the thing to filter on. Update bytes, user ids, tokens and the secret are never logged, at any
level; the webhook URL appears only as its host.

| Level | Message | Fields |
| --- | --- | --- |
| info | `attributed updates configuration` | `attributed_tokens`, `shutdown_timeout_seconds`, `update_webhook_enabled`, `update_webhook_host`, `update_webhook_batch_ms`, `update_webhook_max_bytes`, `update_webhook_concurrency`, `update_webhook_ca_file` (whether one is set; the last five only when enabled). Once, at startup. |
| info | `update webhook dispatcher starting` | `instance_id`, `instance_started_at_ms` |
| info | `minted doc token` | `doc_id`, `attributed`, `actor_requested`, `writer` |
| debug | `websocket opened with actor` | `doc_id`, `writer`, `has_user_id` |
| info | `update webhook batch sent` | `doc_id`, `seq_start`, `seq_end`, `events`, `bytes`, `attempt`, `status`, `gap_before` |
| warn | `update webhook batch retry` | `doc_id`, `seq_start`, `seq_end`, `events`, `bytes`, `attempt`, `status`, `error_kind`, `age_ms`, `retry_after_ms`, `retry_in_ms` |
| warn | `update webhook batch dropped` | `doc_id`, `reason`, `seq_start`, `seq_end`, `events`, `bytes`, `attempt`, `status`, `age_ms` |
| warn | `update webhook events dropped` | `oversize`, `budget`, `channel_full`, `closed`, `dropped_events_total`, `held_bytes` |
| warn | `update webhook gap tracking reset` | `discarded_docs` (forgotten: nothing else to send), `aborted_kept_docs` (kept for their updates; only their empty gap batch was dropped), `instance_id` and `instance_started_at_ms` (the new instance's) |
| warn | `auth request actor too long` (full message: `auth request actor too long; ignored, would be rejected with attributed tokens on`) | `doc_id`, `user_id_bytes`, `writer_bytes`, `max_user_id_bytes`, `max_writer_bytes`. Only with the switch off. |
| info | `shutdown started` / `shutdown finished` | `budget_ms` on the first, `elapsed_ms` on the second |
| warn / error | `shutdown stage did not finish in time` | `stage`, `budget_ms`; for `persist` (error): `unsaved_docs`, `workers_left` |
| error | `doc not saved before the shutdown deadline` (full message continues `; its changes since the last save are lost`) | `doc_id`. One per unsaved doc. |
| warn | `shutting down with docs an earlier save of which may still be applied by the store` | `suspect_docs` (a count). See [Store timeouts](#store-timeouts). |
| warn | `an earlier save of the doc being collected may still land; keeping it loaded` | In the `gc_loop` span, which carries the `doc_id`. |
| warn | `final save failed; retrying` | `retry_in_ms`; in the `save_loop` span, which carries the `doc_id` |
| error | `update webhook configuration is invalid; starting with the update webhook DISABLED` | `error` (the reason; never the URL or the secret) |
| error | `timeout setting is not a whole number of seconds; using the default` | `setting` (the variable's name), `default_seconds`. The rejected value is not logged. |
| info | `update webhook shutdown: nothing to flush` / `update webhook shutdown flush done` | `docs`, `batches`, `delivered` |
| warn | `update webhook shutdown flush incomplete` | `docs`, `batches`, `delivered`, `timed_out` |

Field notes:

- `bytes` is update bytes (before base64), the unit the limits and the budget are expressed in.
- `seq_start` / `seq_end` are absent on an empty gap batch.
- `status` is the HTTP status; absent when there was no response, in which case `error_kind` is
  `timeout`, `connect` or `request`. A `connect` error against an `https` receiver that is
  reachable usually means its certificate is not trusted (see [Private CA](#private-ca)).
- `retry_after_ms` is the receiver's `Retry-After`, when a `429` or `503` sent one;
  `retry_in_ms` is the delay actually used.
- `reason` on a dropped **batch**: `status`, `retry_age`, `queue_overflow`, `shutdown`.
  `attempt`, `status` and `age_ms` are absent for `queue_overflow` (the batch was never sent).
- `update webhook events dropped` is one line per dispatcher tick (at most every 250 ms) in which
  updates were dropped before reaching a batch. `oversize`, `budget`, `channel_full` and `closed`
  count the drops since the previous such line, by cause; `dropped_events_total` is the total
  since the process started. The line has no `doc_id`: the code that drops an update runs while
  the doc is locked and must not write logs. The affected docs show up as `gap_before=true` on
  their next `update webhook batch sent` line. (`closed` counts updates that arrived after the
  dispatcher shut down; nothing is left to report those, so expect it to be 0.)
- `actor_requested` on `minted doc token` is true when the request carried `userId` or `writer`.
  `actor_requested=true attributed=false` means the app is asking for attribution and the switch
  is off.
- Dispatcher lines are inside the `update_webhook` span.

What to watch:

- **Is it on?** The `attributed updates configuration` line at startup.
- **Are tokens attributed?** `minted doc token` with `attributed=true`.
- **Is delivery healthy?** `update webhook batch sent` with `attempt=1` and `gap_before=false`.
  A rising `attempt`, or any `update webhook batch retry`, means the receiver is slow or failing.
- **Is anything being lost?** Any `update webhook batch dropped`, `update webhook events dropped`
  or `update webhook gap tracking reset`.
  `reason=status` points at the receiver (check the `status`: `401` is a secret mismatch, `413` a
  body limit below 12 MiB). `reason=budget` or `channel_full` means the receiver has been down or
  slow long enough to fill the server's memory bound; `held_bytes` shows how full it is.
  `update webhook gap tracking reset` means more than 4096 docs were waiting to report a gap,
  which is more than the server tracks: docs with nothing else to send, plus docs whose empty
  gap batch was still in flight with updates queued behind it. The threshold is on their sum,
  `discarded_docs + aborted_kept_docs` > 4096, not on `discarded_docs` alone. It does not by itself mean
  the receiver rejected them: the server's own drops fill the same count. Look at what came
  before it: `update webhook batch dropped` with `reason=status` (the receiver rejected
  batches), `reason=retry_age` (a delivery used up its 10-minute retry age: the receiver was unreachable,
  answered `5xx`/`408`/`429` throughout, or the batch waited that long for a concurrency slot;
  the drop line's `attempt` and `status` and the `error_kind` and `status` on the `update webhook
  batch retry` lines before it tell which) or `reason=queue_overflow`,
  and the `oversize`, `budget` and `channel_full` counts on `update webhook events dropped`
  (updates the server dropped itself; `held_bytes` shows how full the budget was). Its two
  counts differ: `discarded_docs` are docs the server forgot, whose per-doc
  gap signals are **gone for good**, so only the new `instance_id` tells the receiver to resync
  them (rule 2 under [Gaps](#gaps)); `aborted_kept_docs` are docs kept for their waiting
  updates, which lost only an empty gap batch: their gap flag is kept and rides on their next
  batch as `gap_before: true`, so nothing is lost for them.

To see the debug line, raise the level for this crate, e.g. `RUST_LOG=info,y_sweet=debug`.
