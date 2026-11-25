//! TCP CONNECT relay over one HTTP/2 stream.

use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use h2::Reason;
use h2::server::SendResponse;
use http::{Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::OwnedSemaphorePermit;
use tracing::{info, warn};

use super::ConnectionContext;
use super::support::{
    Activity, TunnelMetricsGuard, send_data, send_error, until_reset, wait_until_idle,
};
use crate::metrics::TunnelProtocol;
use crate::tunnel::tcp::{TcpSetupFailure, resolve_and_connect};
use crate::uri::TcpTarget;

const READ_CHUNK_SIZE: usize = 64 * 1024;

fn take_response_chunk(buf: &mut BytesMut) -> Bytes {
    // h2 charges the queued payload length. Hand off the slab directly when
    // the payload accounts for at least half of it so Bytes stays unshared
    // Vec storage; copy short reads so the slab remains reusable.
    if buf.len() >= READ_CHUNK_SIZE / 2 {
        std::mem::take(buf).freeze()
    } else {
        let data = Bytes::copy_from_slice(buf);
        buf.clear();
        data
    }
}

pub(super) async fn serve(
    stream_id: u32,
    target: TcpTarget,
    mut body: h2::RecvStream,
    mut respond: SendResponse<Bytes>,
    context: ConnectionContext,
    _tunnel_slot: OwnedSemaphorePermit,
) -> anyhow::Result<()> {
    let setup = resolve_and_connect(
        target,
        &context.tcp_policy,
        Duration::from_secs(context.config.tcp_proxy.connect_timeout_secs),
        &context.resolver,
    );
    let Some(result) = until_reset(&mut respond, setup).await else {
        return Ok(());
    };
    let (stream, target_addr) = match result {
        Ok(connected) => connected,
        Err(TcpSetupFailure { status, reason }) => {
            warn!(stream_id, %reason, "HTTP/2 TCP target setup failed");
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            send_error(&mut respond, status)?;
            return Ok(());
        }
    };

    let response = Response::builder().status(StatusCode::OK).body(())?;
    let mut send = respond.send_response(response, false)?;
    info!(stream_id, %target_addr, transport = "http2", "TCP tunnel established");
    let _metrics = TunnelMetricsGuard::new(Arc::clone(&context.metrics), TunnelProtocol::Tcp);
    let activity = Arc::new(Activity::new());
    let (mut target_read, mut target_write) = stream.into_split();

    let client_to_target = async {
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            target_write.write_all(&chunk).await?;
            body.flow_control().release_capacity(chunk.len())?;
            activity.touch();
        }
        target_write.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let relay = async {
        tokio::pin!(client_to_target);
        {
            let target_to_client = async {
                let mut buf = BytesMut::with_capacity(READ_CHUNK_SIZE);
                loop {
                    if buf.capacity() < READ_CHUNK_SIZE {
                        buf = BytesMut::with_capacity(READ_CHUNK_SIZE);
                    }
                    let mut chunk = (&mut buf).limit(READ_CHUNK_SIZE);
                    let read = tokio::select! {
                        // The request body stops reporting resets after upload FIN.
                        biased;
                        reset = poll_fn(|cx| send.poll_reset(cx)) => {
                            return Err(h2::Error::from(reset?).into());
                        }
                        read = target_read.read_buf(&mut chunk) => read?,
                    };
                    if read == 0 {
                        send_data(&mut send, Bytes::new(), true).await?;
                        return Ok::<_, anyhow::Error>(());
                    }
                    let mut eof = false;
                    let mut pending_error = None;
                    while buf.len() < READ_CHUNK_SIZE {
                        let remaining = READ_CHUNK_SIZE - buf.len();
                        let mut tail = (&mut buf).limit(remaining);
                        match target_read.try_read_buf(&mut tail) {
                            Ok(0) => {
                                eof = true;
                                break;
                            }
                            Ok(_) => {}
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                                continue;
                            }
                            Err(error) => {
                                pending_error = Some(error);
                                break;
                            }
                        }
                    }
                    activity.touch();
                    send_data(&mut send, take_response_chunk(&mut buf), eof).await?;
                    if let Some(error) = pending_error {
                        return Err(error.into());
                    }
                    if eof {
                        return Ok::<_, anyhow::Error>(());
                    }
                }
            };
            tokio::pin!(target_to_client);
            tokio::select! {
                result = &mut client_to_target => {
                    result?;
                    return target_to_client.await;
                }
                result = &mut target_to_client => result?,
            }
        }

        // After response FIN the upload may still be blocked writing to TCP.
        // Keep polling the reset until that remaining direction finishes.
        tokio::select! {
            biased;
            reset = poll_fn(|cx| send.poll_reset(cx)) => Err(h2::Error::from(reset?).into()),
            result = client_to_target => result,
        }
    };

    tokio::select! {
        result = relay => result?,
        _ = wait_until_idle(Arc::clone(&activity), Duration::from_secs(context.config.server.idle_timeout_secs)) => {
            send.send_reset(Reason::CANCEL);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_short_reads_leave_the_slab_available_for_bulk_reads() {
        let mut buf = BytesMut::with_capacity(READ_CHUNK_SIZE);
        let slab = buf.as_ptr();
        let mut queued = Vec::new();
        for (byte, len) in [(1, 1), (2, 64), (3, READ_CHUNK_SIZE / 2 - 1)] {
            buf.reserve(READ_CHUNK_SIZE);
            buf.resize(len, byte);
            queued.push(take_response_chunk(&mut buf));
            assert!(buf.is_empty());
            assert_eq!(buf.as_ptr(), slab);
            assert_eq!(buf.capacity(), READ_CHUNK_SIZE);
        }

        buf.resize(READ_CHUNK_SIZE, 4);
        let bulk = take_response_chunk(&mut buf);
        assert_eq!(buf.capacity(), 0);
        assert_eq!(bulk.as_ptr(), slab);
        assert_eq!(bulk.len(), READ_CHUNK_SIZE);
        assert_eq!(&queued[0][..], &[1]);
        assert_eq!(&queued[1][..], &[2; 64]);
        assert_eq!(&queued[2][..], &[3; READ_CHUNK_SIZE / 2 - 1]);
    }
}
