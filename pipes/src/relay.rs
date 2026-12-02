use crate::{PipeHandle, PipeReceiver, PipeRequest, PipeSender};
use mtp_common::PipeError;
use mtp_core::{TransportRecvStream, TransportSendStream};
use tokio::io::AsyncWriteExt;

/// Forward an authorized incoming pipe to an outgoing pipe without opening its records.
/// The relay's caller selects the destination and controls admission.
pub async fn relay_pipe<S, R, P, D, Q>(
    incoming: PipeRequest<S, R, P>,
    outgoing: PipeHandle<D, Q>,
) -> Result<(), PipeError>
where
    S: PipeSender,
    R: PipeReceiver<P>,
    P: TransportRecvStream + 'static,
    D: PipeSender,
    D::Writer: TransportSendStream,
    Q: tokio::io::AsyncRead + crate::PlatformSend + Unpin + 'static,
{
    let outgoing = outgoing
        .wait()
        .await
        .and_then(|writer| writer.ok_or(PipeError::Rejected));
    let mut writer = match outgoing {
        Ok(writer) => writer,
        Err(error) => {
            if let Err(deny_error) = incoming.deny().await {
                tracing::debug!(error = %deny_error, "failed to deny incoming relay pipe");
            }
            return Err(error);
        }
    };
    let mut reader = match incoming.accept().await {
        Ok(reader) => reader,
        Err(error) => {
            return Err(abort_writer(&mut writer, error));
        }
    };
    if let Err(error) = tokio::io::copy(&mut reader, &mut writer).await {
        if let Err(stop_error) = reader.stop(0) {
            tracing::debug!(%stop_error, "failed to stop incoming relay pipe");
        }
        return Err(abort_writer(
            &mut writer,
            PipeError::IoError(error.to_string()),
        ));
    }
    if let Err(error) = writer.shutdown().await {
        return Err(abort_writer(
            &mut writer,
            PipeError::IoError(error.to_string()),
        ));
    }
    Ok(())
}

fn abort_writer<S: TransportSendStream>(
    writer: &mut mtp_core::PipeWriter<S>,
    error: PipeError,
) -> PipeError {
    if let Err(reset_error) = writer.abort() {
        tracing::debug!(%reset_error, "failed to reset outgoing relay pipe");
    }
    error
}

#[cfg(feature = "encrypted")]
use crate::{PipeSessionError, PipeSessionParameters};
#[cfg(feature = "encrypted")]
use mtp_common::PipeId;

/// End-to-end session parameters for two relayed pipe directions.
/// Both endpoints must obtain the same fresh session ID and endpoint identities
/// through authenticated signaling and resolve one another's trusted keys.
#[cfg(feature = "encrypted")]
pub struct RelayPipeSession {
    forward: PipeSessionParameters,
    reverse: PipeSessionParameters,
}

#[cfg(feature = "encrypted")]
impl RelayPipeSession {
    pub fn new(
        session_id: [u8; 32],
        initiator_id: u64,
        responder_id: u64,
        purpose: u8,
    ) -> Result<Self, PipeSessionError> {
        const LOGICAL_PIPE_ID: PipeId = PipeId::new(1).expect("1 is a non-zero pipe ID");
        const DOMAIN: &[u8] = b"MTP-PIPE-RELAY-1";
        let mut scoped_id = [0; DOMAIN.len() + 32];
        scoped_id[..DOMAIN.len()].copy_from_slice(DOMAIN);
        scoped_id[DOMAIN.len()..].copy_from_slice(&session_id);
        Ok(Self {
            forward: PipeSessionParameters::new_id(
                scoped_id,
                LOGICAL_PIPE_ID,
                initiator_id,
                responder_id,
                purpose,
                0,
            )?,
            reverse: PipeSessionParameters::new_id(
                scoped_id,
                LOGICAL_PIPE_ID,
                responder_id,
                initiator_id,
                purpose,
                1,
            )?,
        })
    }

    pub fn forward(&self) -> &PipeSessionParameters {
        &self.forward
    }

    pub fn reverse(&self) -> &PipeSessionParameters {
        &self.reverse
    }
}
