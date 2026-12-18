# TMD downstream patches

This public branch starts from the [Grammers](https://codeberg.org/Lonami/grammers) snapshot at `e61cf8585e1e9969ab81eda9fb4725a1500e2d86` (0.12.0, TL layer 233). It retains both licenses and replaces one token-like example in the login documentation with a placeholder. Codeberg hosts the complete upstream history. Each subsequent TMD patch has its own commit. The application, Python package, transfer policy and IPC live in the separate `tmd-grammers` repository, which pins this fork as a submodule.

The original revision IDs and checkpoints below refer to local development history. The `Upstream-source` and `Downstream-source` trailers in the public Git log identify the corresponding original commits. For future updates, prepare the upstream changes in an isolated checkout and apply the reviewed changes on top of the public tip, retaining the documentation placeholder.

## Reproduce the original port

The initial patches came from `tmd-grammers` commit `35394c579658c8ab531b5e7c5e5d711fad325ca9`. At this fork's `checkpoint/v26-port` (`7c40990`) the eight changed Rust blobs are identical to their former `vendor/` paths at that checkpoint. The original registry archives were checked against this upstream baseline. Later adjustments are separate commits.

See the [MTProto changes](grammers-mtproto/LOCAL_CHANGES.md) and [sender changes](grammers-mtsender/LOCAL_CHANGES.md) for behavioral details.

| Archive | SHA-256 |
|---|---|
| grammers-mtproto 0.12.0 | `fc95dd02ac37101d8121e5098706a9c9b342e855ca7d7b8b5daa91ec7b119649` |
| grammers-mtsender 0.12.0 | `9a6339a64b7b70ae4447ae4ae7b1b5a1e2e15649882bf26550df356e7a8bb1a4` |

| Commit | Purpose | What to check during a rebase |
|---|---|---|
| `b3ef575` | Root test lockfile and the std critical-section provider for proxy-enabled test binaries | Keep the application lockfile separate. Run both default and proxy builds |
| `84453a8` | MTProto stream progress, frame state and optional salt reuse | Preserve fresh session identifiers, validated salt lifetimes and conditional invalidation |
| `b3ccb0a` | TCP_NODELAY for direct and SOCKS5 connections | Upstream `11e13a9` already enables both. On that base omit this commit and document the change from propagating errors to best effort |
| `7c40990` | Sender admission, cancellation, setup and transport observations | Preserve proxy failure classification without emitting secrets, wait gates and cleanup of abandoned requests |
| `63ecdc7` | Redact proxy URLs on missing host or port, use the standard I/O error constructor and relocate test modules | Keep the credential regression test. The public connection functions have identical bodies |
| `3dbeb74` | Preserve source provenance, text normalization and patch notes | Reconcile the patch table with each new base |
| `e21c188` | Report the socket stage before DH, validate proxy options, handle a wrapped 404 during initialization | Key replacement applies only to a saved key, at most once, subject to the shared gate |
| `1dee8ac` | Surface a closed dispatch channel and let internal heartbeats pass a paced backlog | Keep one file per frame and leave retries to the caller |
| `f386d57` | Preserve pending order, release expired gate deadlines and reject unknown proxy schemes early | Retain regression cases for normal, corrected and rejected messages |
| `ee2878b` | Add focused tests for partial frames, a full receive buffer and media route isolation | Test against the real state machine on loopback |

## Test locally

Use the same toolchain as the application. With the dependencies cached these commands require no Telegram connection.

```sh
cargo test --locked --offline -p grammers-mtproto -p grammers-mtsender --lib
cargo test --locked --offline -p grammers-mtproto -p grammers-mtsender --lib --features grammers-mtsender/proxy
cargo test --locked --offline -p grammers-mtproto -p grammers-mtsender --doc --features grammers-mtsender/proxy
cargo clippy --locked --offline -p grammers-mtproto -p grammers-mtsender --lib --tests --features grammers-mtsender/proxy -- -D warnings
cargo test --locked --offline -p grammers-mtsender --features proxy --lib sender_pool::cancellation_tests::silent_socket_real_time -- --exact --ignored --nocapture
```

Running the upstream integration target `grammers-mtsender/tests/lib.rs` makes network calls. Keep it separate from the offline checks. If the host exhausts local test sockets, run the unit tests with `-- --test-threads=2`.

## Synchronize upstream

1. Fetch `upstream`, inspect the changelog and diff the proposed commit against the current baseline. Start a new `codex/` candidate branch at that exact upstream commit. Preserve the last released branch and tag.
2. Reapply any still-needed commits in order. Review conflicts by behavior. Retain the diagnostic helper, URL redaction, early proxy validation and fallible resolver setup in `net/tcp.rs` even if upstream already supplies TCP_NODELAY. Carry this document forward with the new baseline and patch map.
3. Resolve and review this workspace's lockfile on the candidate branch. Run the offline checks above and compare changes to the TL layer, generated types and public interfaces.
4. In a clean application candidate, pin the tested fork commit, review its dependency graph, test the application and exercise a newly built wheel. Keep the old application commit and its submodule pin available for rollback. Publish the fork commit before referring to it in any shared application release.
