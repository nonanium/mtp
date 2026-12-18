use crate::CommunicationError;

/// Stream prefix that marks an eager pipe; frame encoders never emit it as a length.
pub const EAGER_PIPE_PREAMBLE: u32 = 0xFFFF_FFFE;

/// Stream stop code for an eager pipe the receiver did not accept; browsers send only codes up to 0xff.
pub const EAGER_PIPE_REJECTED_CODE: u32 = 0x45;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstFrameDisposition {
    Message,
    Pipe(u32),
}

/// Classify the first frame of a stream; `eager` means the stream began with [`EAGER_PIPE_PREAMBLE`].
pub fn classify_first_frame(
    is_pipe_request: bool,
    pipe_id: Option<u32>,
    pipe_is_expected: bool,
    eager: bool,
) -> Result<FirstFrameDisposition, CommunicationError> {
    if !is_pipe_request {
        if eager {
            return Err(CommunicationError::ProtocolViolation(
                "eager pipe stream must start with a PipeRequest".into(),
            ));
        }
        return Ok(FirstFrameDisposition::Message);
    }
    let pipe_id = pipe_id.filter(|id| *id != 0).ok_or_else(|| {
        CommunicationError::Other("PipeRequest frame must contain a non-zero id".into())
    })?;
    if eager || pipe_is_expected {
        Ok(FirstFrameDisposition::Pipe(pipe_id))
    } else {
        Ok(FirstFrameDisposition::Message)
    }
}

/// I/O error payload for a send stream the peer stopped with an application code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamStopped(pub u32);

impl std::fmt::Display for StreamStopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer stopped the stream with code {:#x}", self.0)
    }
}

impl std::error::Error for StreamStopped {}

impl From<StreamStopped> for std::io::Error {
    fn from(stopped: StreamStopped) -> Self {
        std::io::Error::new(std::io::ErrorKind::ConnectionReset, stopped)
    }
}

/// Read the peer's stop code from a pipe write error, such as [`EAGER_PIPE_REJECTED_CODE`].
pub fn stream_stop_code(error: &std::io::Error) -> Option<u32> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<StreamStopped>())
        .map(|stopped| stopped.0)
}

const WEBTRANSPORT_FIRST_HTTP_CODE: u64 = 0x52e4_a40f_a8db;

/// Map an application code to the QUIC code a browser's WebTransport stack expects.
pub fn webtransport_http_code(code: u32) -> u64 {
    WEBTRANSPORT_FIRST_HTTP_CODE + code as u64 + code as u64 / 0x1e
}

/// Convert a QUIC stop code to an application code, undoing the browser's WebTransport mapping.
pub fn webtransport_stop_code(code: u64) -> Option<u32> {
    let Some(shifted) = code.checked_sub(WEBTRANSPORT_FIRST_HTTP_CODE) else {
        return u32::try_from(code).ok();
    };
    // Every 0x1f-th HTTP/3 code is a reserved greasing value with no application code.
    if (code - 0x21).is_multiple_of(0x1f) {
        return None;
    }
    u32::try_from(shifted - shifted / 0x1f).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webtransport_codes_round_trip() {
        for code in [0, 0x1d, 0x1e, EAGER_PIPE_REJECTED_CODE, u32::MAX] {
            assert_eq!(
                webtransport_stop_code(webtransport_http_code(code)),
                Some(code)
            );
        }
        assert_eq!(webtransport_stop_code(0x4550), Some(0x4550));
    }
}
