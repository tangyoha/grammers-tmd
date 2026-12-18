//! End-to-end checks for the pool's read deadline. Use loopback sockets and
//! move just the deadline so the same tests run without a simulated clock.
use super::*;
use grammers_mtproto::transport::{Error::BadStatus, Full};
use std::sync::{Mutex, atomic::AtomicBool};
use tokio::io::AsyncWriteExt;
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(2);
const SILENCE: Duration = Duration::from_secs(64);

#[derive(Default)]
struct Watch {
    stopped: AtomicBool,
    total: Mutex<Duration>,
    limited: AtomicBool,
}

impl RequestGate for Watch {
    fn observe(&self, error: &InvocationError) {
        if matches!(
            error,
            InvocationError::Transport(BadStatus { status: 429 })
                | InvocationError::Deserialize(mtp::DeserializeError::Transport(BadStatus {
                    status: 429
                }))
        ) {
            self.limited.store(true, Ordering::SeqCst);
        }
    }
    fn blocked_until(&self) -> Option<Instant> {
        self.stopped
            .load(Ordering::SeqCst)
            .then(|| Instant::now() + Duration::from_secs(60))
    }
    fn pool_watch(&self) -> PoolWatch {
        if self.stopped.load(Ordering::SeqCst) {
            PoolWatch::Stopped
        } else {
            PoolWatch::Running {
                silence: SILENCE,
                total_pause: *self.total.lock().unwrap(),
                paused_until: None,
            }
        }
    }
}

type LocalSender = Sender<Full, mtp::Plain>;

async fn local_pair() -> (LocalSender, TcpStream, Arc<Watch>) {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ServerAddr::Tcp {
        address: server.local_addr().unwrap(),
    };
    let mut sender = Sender::connect(Full::new(), mtp::Plain::new(), addr)
        .await
        .unwrap();
    let (peer, _) = server.accept().await.unwrap();
    let check = Arc::new(Watch::default());
    sender.set_request_gate(check.clone());
    (sender, peer, check)
}

async fn step(sender: &mut LocalSender, deadline: &mut Option<ReceiveDeadline>) {
    timeout(LIMIT, sender.pool_step(deadline))
        .await
        .unwrap()
        .unwrap();
}

async fn read_one_frame(peer: &mut TcpStream) {
    timeout(LIMIT, async {
        let n = peer.read_u32_le().await.unwrap() as usize;
        assert!((12..4096).contains(&n));
        peer.read_exact(&mut vec![0; n - 4]).await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fresh_rpc_during_recheck_is_rejected_before_serialization() {
    let (mut sender, mut peer, _watch) = local_pair().await;
    let (tx, active) = oneshot::channel();
    sender.enqueue_from_pool(vec![0; 4], tx);
    let mut timer = None;
    step(&mut sender, &mut timer).await;
    read_one_frame(&mut peer).await;

    // The receiver goes away just after a recheck. A new caller then
    // queues a fresh RPC before the four-second check would have fired.
    let elapsed = Instant::now();
    timer.as_mut().unwrap().at = elapsed;
    assert!(
        timeout(Duration::from_millis(20), sender.pool_step(&mut timer))
            .await
            .is_err()
    );
    assert_eq!(timer.as_ref().unwrap().at, elapsed);
    drop(active);
    let (tx, fresh) = oneshot::channel();
    sender.enqueue_from_pool(vec![0; 4], tx);
    let result = timeout(LIMIT, sender.pool_step(&mut timer)).await;
    assert!(matches!(result, Ok(Err(ReadError::Io(err))) if err.kind() == io::ErrorKind::TimedOut));
    assert!(
        matches!(fresh.await.unwrap(), Err(InvocationError::Io(err)) if err.kind() == io::ErrorKind::TimedOut)
    );
    assert_eq!(
        peer.try_read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn overlapping_calls_cannot_keep_sending_on_an_expired_socket() {
    for recovers in [false, true] {
        let (mut sender, mut peer, _watch) = local_pair().await;
        let mut timer = None;
        let (tx, previous) = oneshot::channel();
        sender.enqueue_from_pool(vec![0; 4], tx);
        step(&mut sender, &mut timer).await;
        read_one_frame(&mut peer).await;
        let (tx, active) = oneshot::channel();
        sender.enqueue_from_pool(vec![0; 4], tx);
        step(&mut sender, &mut timer).await;
        read_one_frame(&mut peer).await;
        drop(previous);

        // One earlier RPC still has a live receiver. A stream of new
        // calls must not turn into a stream of fresh sent requests.
        timer.as_mut().unwrap().at = Instant::now();
        let (tx, fresh) = oneshot::channel();
        sender.enqueue_from_pool(vec![0; 4], tx);
        assert!(
            timeout(Duration::from_millis(20), sender.pool_step(&mut timer))
                .await
                .is_err()
        );
        assert!(matches!(
            sender.requests.last().unwrap().state,
            RequestState::NotSerialized
        ));
        assert_eq!(
            peer.try_read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(active);
        if recovers {
            peer.write_all(&[64]).await.unwrap();
            timeout(LIMIT, sender.stream.split().0.readable())
                .await
                .unwrap()
                .unwrap();
            step(&mut sender, &mut timer).await;
            step(&mut sender, &mut timer).await;
            read_one_frame(&mut peer).await;
        } else {
            assert!(
                matches!(timeout(LIMIT, sender.pool_step(&mut timer)).await.unwrap(),
                Err(ReadError::Io(err)) if err.kind() == io::ErrorKind::TimedOut)
            );
            assert!(matches!(fresh.await.unwrap(), Err(InvocationError::Io(_))));
        }
    }
}

#[tokio::test]
async fn terminal_gate_cannot_extend_a_silent_connection_forever() {
    let (mut sender, _peer, gate) = local_pair().await;
    let mut timer = None;
    sender.on_ping_timeout();
    step(&mut sender, &mut timer).await;
    gate.stopped.store(true, Ordering::SeqCst);
    timer.as_mut().unwrap().at = Instant::now();
    let result = timeout(LIMIT, sender.pool_step(&mut timer)).await;
    assert!(
        matches!(result, Ok(Err(ReadError::Io(err))) if err.kind() == io::ErrorKind::ConnectionAborted)
    );
}

#[tokio::test]
async fn ready_transport_limit_beats_retirement_and_a_new_request() {
    let (mut sender, mut peer, gate) = local_pair().await;
    let mut timer = None;
    sender.on_ping_timeout();
    step(&mut sender, &mut timer).await;
    read_one_frame(&mut peer).await;
    peer.write_all(&(-429_i32).to_le_bytes()).await.unwrap();
    // Ensure readiness is visible before making both paths eligible.
    timeout(LIMIT, sender.stream.split().0.readable())
        .await
        .unwrap()
        .unwrap();
    timer.as_mut().unwrap().at = Instant::now();
    let (tx, fresh) = oneshot::channel();
    sender.enqueue_from_pool(vec![0; 4], tx);
    let result = timeout(LIMIT, sender.pool_step(&mut timer)).await.unwrap();
    assert!(matches!(result, Err(ReadError::Deserialize(_))));
    assert!(gate.limited.load(Ordering::SeqCst));
    assert!(fresh.await.unwrap().is_err());
    assert_eq!(
        peer.try_read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn server_waits_and_partial_reads_extend_silence_but_outbound_pings_do_not() {
    let (mut sender, mut peer, gate) = local_pair().await;
    let (tx, active) = oneshot::channel();
    sender.enqueue_from_pool(vec![0; 4], tx);
    let mut deadline = None;
    step(&mut sender, &mut deadline).await;
    let first = deadline.as_ref().unwrap().at;
    sender.on_ping_timeout();
    step(&mut sender, &mut deadline).await;
    assert_eq!(deadline.as_ref().unwrap().at, first);
    drop(active);

    // Model a timer firing after overlapping waits extended the shared
    // pause by 15 seconds in total. Charge the extension once.
    *gate.total.lock().unwrap() = Duration::from_secs(15);
    let fired = Instant::now();
    deadline.as_mut().unwrap().at = fired;
    assert!(
        timeout(Duration::from_millis(20), sender.pool_step(&mut deadline))
            .await
            .is_err()
    );
    let extended = deadline.as_ref().unwrap();
    assert_eq!(extended.at, fired + Duration::from_secs(15));
    assert_eq!(extended.counted, Duration::from_secs(15));

    // Even the first byte of an incomplete packet counts as input.
    let before = Instant::now();
    peer.write_all(&[64]).await.unwrap();
    step(&mut sender, &mut deadline).await;
    let refreshed = deadline.as_ref().unwrap();
    assert!(refreshed.at >= before + SILENCE);
    assert_eq!(refreshed.counted, Duration::from_secs(15));
    deadline.as_mut().unwrap().at = Instant::now();
    assert!(
        matches!(timeout(LIMIT, sender.pool_step(&mut deadline)).await.unwrap(),
        Err(ReadError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
    );
}
