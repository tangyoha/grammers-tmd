# grammers-mtsender downstream behavior

See [TMD patches](../TMD_PATCHES.md) for provenance, tests and upstream sync.

In `src/sender.rs`, the visibility of
`Sender::enqueue_body` changes from `pub(crate)` to `pub` so a file-only
connection can have multiple outstanding requests and initialize its first
request with `upload.getFile`. The caller validates the serialized body
size before enqueuing.

`Sender::step` reports an exhausted receive buffer as invalid data before
reading from the socket. Otherwise a read into an empty slice could be counted
as a peer EOF. The new branch uses the same pending-request cleanup as other
read failures.

In `src/sender_pool.rs`, a caller can register a one-shot receiver with
`SenderPoolRunner::initial_home_dc_options` before starting the runner.
After the first successful home DC configuration update, the runner moves
the original DC options into the channel. This lets the download pool
reuse the negotiated media routes without an extra configuration RPC.
The session's persistent address selection is unchanged.

The runner can also register a shared `RequestGate` and an optional
`grammers_mtproto::mtp::SaltStore`. The gate is installed before the first
authorization request on fresh keys, including the existing 404 fallback.
Connection creation is deferred while the gate is closed. The encrypted
control and media sessions use the same login-bound salt store.

The sender observes decoded errors even when a receiver has been dropped
or an internal service request has no saved application request. It checks
the gate before serializing, sending the first byte of a frame, and
generating a keepalive. It continues reading during a pause and finishes
partially sent frames. A loopback test covers handshake 429, an unsent
frame across a pause, and a service RPC with no registered receiver.

The downloader opts into a second, process-wide rate check at the first
write attempt of a file frame. The sender recognizes a direct
`upload.getFile` by constructor. The media client marks its wrapped first
request with `enqueue_file_body`. Paced senders put at most one file RPC in
a frame, including reserialization after a protocol correction. They keep
reading while waiting for the shared deadline. Partially written frames
finish without a second charge. A race into WouldBlock can conservatively
consume an extra slot. The downloader separates file RPCs even at full
speed, since another connection could signal a pause after serialization
and before the first byte is written. Normal mode has no delay outside
post-wait recovery. Library users without this gate retain upstream batching.

In `src/net/tcp.rs`, set TCP_NODELAY after opening a direct TCP stream
or completing the SOCKS5 handshake. This avoids waiting for an earlier
packet to be acknowledged before sending a small RPC or acknowledgement.

`Sender::last_input` reports the complete and incomplete byte counts for
each successful read. Using both sizes distinguishes a read spanning a
packet boundary from a socket that did not move. A write or timer returns
no sample. This does not change how RPCs are delivered.
