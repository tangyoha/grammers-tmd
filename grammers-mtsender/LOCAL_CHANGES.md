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

## Connection lifecycle

`watch_first_setup` observes the first setup attempt. Direct, proxy and key
exchange stages are separate, including a single fresh-key fallback when
GetConfig rejects a saved key with transport status 404. A gate deadline in the
past allows setup. A current pause blocks the fallback. No application request
has been issued at this point.

Proxy validation runs before DNS. Missing credentials and invalid URL errors
omit the proxy URL. Resolver failures propagate as I/O errors. The
`proxy_failure_stage` helper classifies SOCKS errors before cloning can erase
their types. Generic setup failures, including DNS, share `proxy_setup`.

The runner discards expired queued calls and stops connection setup when the
last waiting caller leaves. A session write already in progress must finish.
`PoolWatch` and `pool_step` let a caller opt into retiring a silent connection.
A changed route, such as a switched VPN, leaves the old socket open without
any error. The silence runs while a request is partly or completely sent. Any
received byte restarts it, and so does progress on a frame that needs more
than one write. An outbound ping does not. Past the limit the connection
closes, and every waiting caller receives an I/O error. Keepalives leave every
5 seconds (`PING_DELAY`) instead of 60. The rest of the limit is the time a
working connection has to answer one, even while an RPC takes longer. The
limit is read again on each step, so the owner can grant more time to a call
that must not be repeated. Setting up a connection may take 30 seconds,
because the pool serves no other request meanwhile.
An RPC racing a closing channel receives an I/O error. The existing retry
policy controls any new attempt. Application requests preserve their order
when completed entries are removed. Only internal keepalives may pass a
backlog of paced files, subject to the same write gate.

The standalone tests enable the host `critical-section` implementation through
a dev dependency for the proxy DNS resolver. The application supplies its
own implementation for its executable.
