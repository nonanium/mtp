use crate::{EncryptedPipeError, EncryptedPipeReader, EncryptedPipeWriter, PipeCancellation};
use std::fmt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::io::{AsyncRead, AsyncWrite};

/// Use this purpose when establishing an encrypted session for a media track.
pub const MEDIA_PIPE_PURPOSE: u8 = 0x42;
/// Maximum payload size for an encoded audio frame.
pub const MAX_AUDIO_FRAME_SIZE: usize = 64 * 1024;
/// Maximum payload size for an encoded video frame.
pub const MAX_VIDEO_FRAME_SIZE: usize = 4 * 1024 * 1024;
/// Maximum size of the optional codec initialization data.
pub const MAX_DECODER_CONFIG_SIZE: usize = 64 * 1024;

const TRACK_HEADER: &[u8] = b"MTP-MEDIA-1";
const MAX_CODEC_LEN: u8 = 64;
/// Maximum plaintext size of the initial track descriptor record.
pub const MAX_MEDIA_TRACK_RECORD: usize =
    TRACK_HEADER.len() + 2 + MAX_CODEC_LEN as usize + MAX_DECODER_CONFIG_SIZE;
const FRAME: u8 = 0;
const MUTE: u8 = 1;
const FRAME_HEADER_SIZE: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Audio,
    Video,
}

impl MediaKind {
    const fn frame_limit(self) -> usize {
        match self {
            Self::Audio => MAX_AUDIO_FRAME_SIZE,
            Self::Video => MAX_VIDEO_FRAME_SIZE,
        }
    }

    /// Maximum plaintext size of a record after the track descriptor.
    pub const fn max_record_size(self) -> usize {
        self.frame_limit() + FRAME_HEADER_SIZE
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaTrack {
    pub kind: MediaKind,
    /// Codec identifier with 1 to 64 ASCII letters, digits, dots, hyphens, or underscores.
    pub codec: String,
    /// Codec-specific initialization data, if the decoder requires it.
    pub decoder_config: Vec<u8>,
}

impl MediaTrack {
    /// Encode the first plaintext record of a media track.
    pub fn encode(&self) -> Result<Vec<u8>, MediaError> {
        let codec_len = checked_codec_len(&self.codec)?;
        if self.decoder_config.len() > MAX_DECODER_CONFIG_SIZE {
            return Err(MediaError::InvalidTrack);
        }
        let kind = match self.kind {
            MediaKind::Audio => 0,
            MediaKind::Video => 1,
        };
        let mut header = Vec::with_capacity(
            TRACK_HEADER.len() + 2 + self.codec.len() + self.decoder_config.len(),
        );
        header.extend_from_slice(TRACK_HEADER);
        header.extend_from_slice(&[kind, codec_len]);
        header.extend_from_slice(self.codec.as_bytes());
        header.extend_from_slice(&self.decoder_config);
        Ok(header)
    }

    /// Decode the first authenticated plaintext record of a media track.
    pub fn decode(record: &[u8]) -> Result<Self, MediaError> {
        let Some([kind, codec_size, body @ ..]) = record.strip_prefix(TRACK_HEADER) else {
            return Err(MediaError::InvalidTrack);
        };
        let kind = match kind {
            0 => MediaKind::Audio,
            1 => MediaKind::Video,
            _ => return Err(MediaError::InvalidTrack),
        };
        let (codec, decoder_config) = body
            .split_at_checked(usize::from(*codec_size))
            .ok_or(MediaError::InvalidTrack)?;
        let codec = std::str::from_utf8(codec).map_err(|_| MediaError::InvalidTrack)?;
        checked_codec_len(codec)?;
        if decoder_config.len() > MAX_DECODER_CONFIG_SIZE {
            return Err(MediaError::InvalidTrack);
        }
        Ok(Self {
            kind,
            codec: codec.to_owned(),
            decoder_config: decoder_config.to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaFrame {
    /// Presentation time in microseconds on the call's media timeline.
    pub timestamp_us: u64,
    /// Whether a video frame can be decoded independently of previous frames.
    pub keyframe: bool,
    pub data: Vec<u8>,
}

impl MediaFrame {
    /// Encode a frame for writing as an encrypted pipe record.
    pub fn encode(&self, kind: MediaKind) -> Result<Vec<u8>, MediaError> {
        if self.data.is_empty() || self.data.len() > kind.frame_limit() {
            return Err(MediaError::InvalidFrameSize(self.data.len()));
        }
        let mut record = Vec::with_capacity(FRAME_HEADER_SIZE + self.data.len());
        record.extend_from_slice(&[FRAME, u8::from(self.keyframe)]);
        record.extend_from_slice(&self.timestamp_us.to_be_bytes());
        record.extend_from_slice(&self.data);
        Ok(record)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaEvent {
    Frame(MediaFrame),
    Muted(bool),
}

impl MediaEvent {
    /// Encode a mute transition for writing as an encrypted pipe record.
    pub const fn encode_mute(muted: bool) -> [u8; 2] {
        [MUTE, muted as u8]
    }

    /// Decode an authenticated plaintext record after the track descriptor.
    pub fn decode(kind: MediaKind, mut record: Vec<u8>) -> Result<Self, MediaError> {
        let [FRAME, flags, rest @ ..] = record.as_slice() else {
            return match record.as_slice() {
                [MUTE, muted @ (0 | 1)] => Ok(Self::Muted(*muted != 0)),
                _ => Err(MediaError::InvalidRecord),
            };
        };
        let keyframe = match flags {
            0 => false,
            1 => true,
            _ => return Err(MediaError::InvalidRecord),
        };
        let (timestamp, data) = rest
            .split_first_chunk::<8>()
            .ok_or(MediaError::InvalidRecord)?;
        if data.is_empty() || data.len() > kind.frame_limit() {
            return Err(MediaError::InvalidFrameSize(data.len()));
        }
        let timestamp_us = u64::from_be_bytes(*timestamp);
        record.drain(..FRAME_HEADER_SIZE);
        Ok(Self::Frame(MediaFrame {
            timestamp_us,
            keyframe,
            data: record,
        }))
    }
}

/// Local playback control that can be shared with an audio reader's receive loop.
#[derive(Clone, Default)]
pub struct MediaDeafen(Arc<AtomicBool>);

impl MediaDeafen {
    pub fn set_deafened(&self, deafened: bool) {
        self.0.store(deafened, Ordering::Relaxed);
    }

    pub fn is_deafened(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug)]
pub enum MediaError {
    Pipe(EncryptedPipeError),
    WrongPurpose,
    InvalidTrack,
    InvalidFrameSize(usize),
    InvalidRecord,
    ReaderFailed,
}

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pipe(error) => write!(f, "media pipe: {error}"),
            Self::WrongPurpose => f.write_str("encrypted pipe has the wrong media purpose"),
            Self::InvalidTrack => f.write_str("invalid media track descriptor"),
            Self::InvalidFrameSize(size) => write!(f, "invalid media frame size: {size}"),
            Self::InvalidRecord => f.write_str("invalid media record or track state"),
            Self::ReaderFailed => f.write_str("media track reader has failed"),
        }
    }
}

impl std::error::Error for MediaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pipe(error) => Some(error),
            _ => None,
        }
    }
}

impl From<EncryptedPipeError> for MediaError {
    fn from(error: EncryptedPipeError) -> Self {
        Self::Pipe(error)
    }
}

fn checked_codec_len(codec: &str) -> Result<u8, MediaError> {
    let len = u8::try_from(codec.len()).map_err(|_| MediaError::InvalidTrack)?;
    if !(1..=MAX_CODEC_LEN).contains(&len)
        || !codec
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(MediaError::InvalidTrack);
    }
    Ok(len)
}

fn cancelled_error() -> MediaError {
    EncryptedPipeError::Io(std::io::Error::new(
        std::io::ErrorKind::Interrupted,
        "media track was cancelled",
    ))
    .into()
}

/// Sends one track on an independently authenticated encrypted pipe.
///
/// Writes apply transport backpressure directly. Submit frames in codec decode order.
pub struct MediaTrackWriter<S> {
    pipe: Option<EncryptedPipeWriter<S>>,
    cancellation: PipeCancellation,
    kind: MediaKind,
    muted: bool,
}

impl<S: AsyncWrite + Unpin> MediaTrackWriter<S> {
    /// Open a track by writing its encrypted descriptor.
    pub async fn open(
        mut pipe: EncryptedPipeWriter<S>,
        track: &MediaTrack,
    ) -> Result<Self, MediaError> {
        if pipe.context().purpose() != MEDIA_PIPE_PURPOSE {
            return Err(MediaError::WrongPurpose);
        }
        if pipe.sequence() != 0 {
            return Err(MediaError::InvalidRecord);
        }
        pipe.write_record(&track.encode()?).await?;
        Ok(Self {
            pipe: Some(pipe),
            cancellation: PipeCancellation::default(),
            kind: track.kind,
            muted: false,
        })
    }

    /// Share a handle that cancels the track and wakes a pending write or finish.
    pub fn cancellation(&self) -> PipeCancellation {
        self.cancellation.clone()
    }

    fn check_cancelled(&mut self) -> Result<(), MediaError> {
        if self.cancellation.is_cancelled() {
            self.pipe.take();
            return Err(cancelled_error());
        }
        Ok(())
    }

    async fn write(&mut self, record: &[u8]) -> Result<(), MediaError> {
        let pipe = self.pipe.as_mut().ok_or_else(cancelled_error)?;
        match self.cancellation.run(pipe.write_record(record)).await {
            Some(result) => result.map_err(Into::into),
            None => {
                self.pipe.take();
                Err(cancelled_error())
            }
        }
    }

    /// Apply a sender mute in order with frames already sent on the track.
    pub async fn set_muted(&mut self, muted: bool) -> Result<(), MediaError> {
        self.check_cancelled()?;
        if self.muted != muted {
            self.write(&MediaEvent::encode_mute(muted)).await?;
            self.muted = muted;
        }
        Ok(())
    }

    /// Send an encoded frame. Returns false when the track is muted and drops the frame.
    pub async fn send_frame(&mut self, frame: &MediaFrame) -> Result<bool, MediaError> {
        self.check_cancelled()?;
        if self.muted {
            return Ok(false);
        }
        let record = frame.encode(self.kind)?;
        self.write(&record).await?;
        Ok(true)
    }

    /// Send an authenticated end of track.
    pub async fn finish(self) -> Result<(), MediaError> {
        let pipe = self.pipe.ok_or_else(cancelled_error)?;
        self.cancellation
            .run(pipe.finish())
            .await
            .ok_or_else(cancelled_error)??;
        Ok(())
    }
}

/// Receives one track on an independently authenticated encrypted pipe.
pub struct MediaTrackReader<R> {
    pipe: Option<EncryptedPipeReader<R>>,
    cancellation: PipeCancellation,
    track: MediaTrack,
    muted: bool,
    deafen: MediaDeafen,
}

impl<R: AsyncRead + Unpin> MediaTrackReader<R> {
    /// Read the encrypted track descriptor before handing frames to a decoder.
    pub async fn open(mut pipe: EncryptedPipeReader<R>) -> Result<Self, MediaError> {
        if pipe.context().purpose() != MEDIA_PIPE_PURPOSE {
            return Err(MediaError::WrongPurpose);
        }
        if pipe.sequence() != 0 {
            return Err(MediaError::InvalidRecord);
        }
        let header = pipe
            .read_record_with_limit(MAX_MEDIA_TRACK_RECORD)
            .await?
            .ok_or(MediaError::InvalidTrack)?;
        Ok(Self {
            pipe: Some(pipe),
            cancellation: PipeCancellation::default(),
            track: MediaTrack::decode(&header)?,
            muted: false,
            deafen: MediaDeafen::default(),
        })
    }

    pub fn track(&self) -> &MediaTrack {
        &self.track
    }

    /// Share a handle that cancels the track and wakes a pending read.
    pub fn cancellation(&self) -> PipeCancellation {
        self.cancellation.clone()
    }

    /// Share a local deafen switch across the call's receive loops.
    pub fn with_deafen(mut self, deafen: MediaDeafen) -> Self {
        self.deafen = deafen;
        self
    }

    /// Read the next frame or sender mute event, or return None after an authenticated close.
    ///
    /// While deafened, audio frames are authenticated and discarded without pausing reads.
    /// Flush any audio already buffered in the playback device when enabling deafen.
    pub async fn next_event(&mut self) -> Result<Option<MediaEvent>, MediaError> {
        let result = self.read_event().await;
        if result.is_err() {
            self.pipe = None;
        }
        result
    }

    async fn read_event(&mut self) -> Result<Option<MediaEvent>, MediaError> {
        let pipe = self.pipe.as_mut().ok_or(MediaError::ReaderFailed)?;
        while let Some(record) = self
            .cancellation
            .run(pipe.read_record_with_limit(self.track.kind.max_record_size()))
            .await
            .ok_or_else(cancelled_error)??
        {
            let event = MediaEvent::decode(self.track.kind, record)?;
            match event {
                MediaEvent::Muted(muted) => {
                    self.muted = muted;
                    return Ok(Some(MediaEvent::Muted(muted)));
                }
                MediaEvent::Frame(frame) if !self.muted => {
                    if self.track.kind != MediaKind::Audio || !self.deafen.is_deafened() {
                        return Ok(Some(MediaEvent::Frame(frame)));
                    }
                }
                _ => return Err(MediaError::InvalidRecord),
            }
        }
        Ok(None)
    }
}
