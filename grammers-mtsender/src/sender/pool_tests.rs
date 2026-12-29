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

struct Watch {
    silence: Mutex<Duration>,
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
                silence: *self.silence.lock().unwrap(),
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
    let check = Arc::new(Watch {
        silence: SILENCE.into(),
        stopped: false.into(),
        total: Duration::ZERO.into(),
        limited: false.into(),
    });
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
async fn full_receive_buffer_fails_the_pending_call_without_reporting_eof() {
    let (mut sender, _peer, _watch) = local_pair().await;
    let (tx, rx) = oneshot::channel();
    sender.enqueue_from_pool(vec![0; 4], tx);
    let len = sender.state.io_buffers().0.len();
    sender.state.handle_net_read(len).unwrap();
    let step = timeout(LIMIT, sender.step()).await.unwrap();
    assert!(matches!(step, Err(ReadError::Io(e)) if e.kind() == io::ErrorKind::InvalidData));
    assert!(
        matches!(rx.await.unwrap(), Err(InvocationError::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
    );
    assert!(sender.requests.is_empty());
}

#[tokio::test]
async fn a_partial_frame_finishes_across_a_pause_without_another_file_charge() {
    struct Paused;
    impl RequestGate for Paused {
        fn observe(&self, _: &InvocationError) {}
        fn blocked_until(&self) -> Option<Instant> {
            Some(Instant::now() + SILENCE)
        }
        fn pace_file_frames(&self) -> bool {
            true
        }
        fn file_deadline(&self, _: bool) -> Option<Instant> {
            panic!("a partially sent frame has already been charged")
        }
    }

    let (mut sender, mut peer, _watch) = local_pair().await;
    let (tx, _rx) = oneshot::channel();
    sender.enqueue_file_body(vec![0; 8], tx);
    sender.try_fill_write();
    let frame = sender.state.io_buffers().1.to_vec();
    sender
        .stream
        .split()
        .1
        .write_all(&frame[..1])
        .await
        .unwrap();
    sender.on_net_write(1);
    assert!(sender.state.frame_started());
    sender.set_request_gate(Arc::new(Paused));
    timeout(LIMIT, async {
        while sender.state.frame_started() {
            sender.step().await.unwrap();
        }
        let mut actual = vec![0; frame.len()];
        peer.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, frame);
    })
    .await
    .unwrap();
    assert!(matches!(sender.requests[0].state, RequestState::Sent(_)));
}

#[tokio::test]
async fn an_overdue_socket_fails_its_callers_without_sending_a_queued_request() {
    let (mut sender, mut peer, gate) = local_pair().await;
    let (tx, active) = oneshot::channel();
    sender.enqueue_from_pool(vec![0; 4], tx);
    let mut timer = None;
    step(&mut sender, &mut timer).await;
    read_one_frame(&mut peer).await;

    // The owner can grant more time while a call is already waiting.
    timer.as_mut().unwrap().since = Instant::now() - SILENCE + Duration::from_millis(20);
    let (waited, ()) = tokio::join!(sender.pool_step(&mut timer), async {
        *gate.silence.lock().unwrap() = SILENCE * 2;
    });
    assert!(waited.unwrap().is_empty());
    *gate.silence.lock().unwrap() = SILENCE;
    let (tx, fresh) = oneshot::channel();
    sender.enqueue_from_pool(vec![0; 4], tx);
    let result = timeout(LIMIT, sender.pool_step(&mut timer)).await;
    assert!(matches!(result, Ok(Err(ReadError::Io(err))) if err.kind() == io::ErrorKind::TimedOut));
    for call in [active, fresh] {
        assert!(
            matches!(call.await.unwrap(), Err(InvocationError::Io(err)) if err.kind() == io::ErrorKind::TimedOut)
        );
    }
    assert_eq!(
        peer.try_read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn a_half_written_request_is_timed_from_its_last_progress() {
    let (mut sender, _, _gate) = local_pair().await;
    // Small buffers, so the request does not fit into the system's.
    let server = tokio::net::TcpSocket::new_v4().unwrap();
    server.set_recv_buffer_size(4096).unwrap();
    server.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let server = server.listen(1).unwrap();
    let client = tokio::net::TcpSocket::new_v4().unwrap();
    client.set_send_buffer_size(4096).unwrap();
    let client = client.connect(server.local_addr().unwrap()).await.unwrap();
    sender.stream = NetStream::Tcp(client);
    let (mut peer, _) = server.accept().await.unwrap();

    let (tx, call) = oneshot::channel();
    sender.enqueue_from_pool(vec![0; 512 * 1024], tx);
    let mut timer = None;
    while timeout(Duration::from_millis(50), sender.pool_step(&mut timer))
        .await
        .is_ok()
    {}
    assert!(matches!(
        sender.requests[0].state,
        RequestState::Serialized(_)
    ));
    let early = Instant::now() - SILENCE / 2;
    timer.as_mut().unwrap().since = early;
    let mut part = vec![0; 128 * 1024];
    let received = timeout(LIMIT, peer.read_exact(&mut part));
    tokio::pin!(received);
    loop {
        tokio::select! {
            read = &mut received => {
                read.unwrap().unwrap();
                break;
            }
            moved = sender.pool_step(&mut timer) => {
                moved.unwrap();
            }
        }
    }
    assert!(timer.as_ref().unwrap().since > early);

    timer.as_mut().unwrap().since = Instant::now() - SILENCE;
    let result = timeout(LIMIT, sender.pool_step(&mut timer)).await;
    assert!(matches!(result, Ok(Err(ReadError::Io(err))) if err.kind() == io::ErrorKind::TimedOut));
    assert!(call.await.unwrap().is_err());
}

#[tokio::test]
async fn terminal_gate_cannot_extend_a_silent_connection_forever() {
    let (mut sender, _peer, gate) = local_pair().await;
    let mut timer = None;
    sender.on_ping_timeout();
    step(&mut sender, &mut timer).await;
    gate.stopped.store(true, Ordering::SeqCst);
    timer.as_mut().unwrap().since = Instant::now() - SILENCE;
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
    timer.as_mut().unwrap().since = Instant::now() - SILENCE;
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
    let first = deadline.as_ref().unwrap().since;
    sender.on_ping_timeout();
    step(&mut sender, &mut deadline).await;
    assert_eq!(deadline.as_ref().unwrap().since, first);
    drop(active);

    // Model a timer firing after overlapping waits extended the shared
    // pause by 15 seconds in total. Charge the extension once.
    *gate.total.lock().unwrap() = Duration::from_secs(15);
    let fired = Instant::now() - SILENCE;
    deadline.as_mut().unwrap().since = fired;
    assert!(
        timeout(Duration::from_millis(20), sender.pool_step(&mut deadline))
            .await
            .is_err()
    );
    let extended = deadline.as_ref().unwrap();
    assert_eq!(extended.since, fired + Duration::from_secs(15));
    assert_eq!(extended.counted, Duration::from_secs(15));

    // Even the first byte of an incomplete packet counts as input.
    let before = Instant::now();
    peer.write_all(&[64]).await.unwrap();
    step(&mut sender, &mut deadline).await;
    let refreshed = deadline.as_ref().unwrap();
    assert!(refreshed.since >= before);
    assert_eq!(refreshed.counted, Duration::from_secs(15));
    deadline.as_mut().unwrap().since = Instant::now() - SILENCE;
    assert!(
        matches!(timeout(LIMIT, sender.pool_step(&mut deadline)).await.unwrap(),
        Err(ReadError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
    );
}
