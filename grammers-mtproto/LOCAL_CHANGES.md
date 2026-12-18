# grammers-mtproto downstream behavior

See [TMD patches](../TMD_PATCHES.md) for provenance, tests and upstream sync.

`State::buffered_input_len` reports the number of unconsumed transport
bytes for a bounded stall check. It exposes no packet content and does
not change decoding or acknowledgement.

* `src/connection.rs` exposes whether the first byte of a frame has already
  gone out. The sender uses this to hold complete unsent frames during a
  server wait without splitting an in-progress frame.
* `src/mtp/encrypted.rs` and `src/mtp/mod.rs` expose an optional `SaltStore`.
  A fresh session may reuse a server-issued schedule for the same auth key.
  It still generates a fresh session ID and sequence state. The cache never
  receives key material. The host supplies a validated time estimate and
  a revision for conditional invalidation.
* Store only correlated `future_salts` replies. A conflicting salt invalidates
  only the version used by that session. Coalesce duplicate corrections,
  skip expired periods after suspension, and preserve matching schedules
  across `new_session_created`. An expired schedule falls back to negotiation.
* Send internal salt refreshes outside application containers. On a service
  RPC error release the pending marker, propagate the error to the sender,
  and defer another refresh. The shared server deadline still applies.
