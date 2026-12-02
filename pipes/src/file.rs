//! Native file transfer over two authenticated encrypted pipes.

use crate::{EncryptedPipeError, EncryptedPipeReader, EncryptedPipeWriter, PipeProtectionContext};
use mtp_crypto::{Sha256Hasher, sha256};
use std::{fmt, io};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

/// Application purpose for both directions of a file transfer.
pub const FILE_PIPE_PURPOSE: u8 = 0x41;
/// Direction from the file sender to the receiver.
pub const FILE_DATA_DIRECTION: u8 = 0;
/// Direction from the receiver to the sender.
pub const FILE_CONTROL_DIRECTION: u8 = 1;

const FILE_V1: &[u8; 10] = b"MTP-FILE-1";
const FILE_V2: &[u8; 10] = b"MTP-FILE-2";
const SEGMENT_SIZE: usize = 1024 * 1024;
const PIPELINE_SEGMENTS: usize = u8::BITS as usize;
const HASH_SIZE: usize = 32;
const MAX_SEGMENT_REQUESTS: usize = 3;
const V1_REJECT_SEGMENT: u8 = 2;
const FILE_VERIFIED: &[u8] = &[3];

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileVersion {
    V1,
    V2,
}

impl FileVersion {
    fn magic(self) -> &'static [u8; FILE_V1.len()] {
        match self {
            Self::V1 => FILE_V1,
            Self::V2 => FILE_V2,
        }
    }

    fn window_length(self, remaining: u64) -> usize {
        let maximum = match self {
            Self::V1 => SEGMENT_SIZE,
            Self::V2 => SEGMENT_SIZE * PIPELINE_SEGMENTS,
        };
        remaining.min(maximum as u64) as usize
    }
}

/// Size and SHA-256 digest of the completed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSummary {
    pub length: u64,
    pub sha256: [u8; HASH_SIZE],
}

/// An error during an authenticated file transfer.
#[derive(Debug)]
pub enum FileTransferError {
    SessionMismatch,
    InvalidProtocol(&'static str),
    FileTooLarge { length: u64, limit: u64 },
    SegmentRepairLimit { offset: u64 },
    FileHashMismatch,
    FileIo(io::Error),
    Pipe(EncryptedPipeError),
}

impl fmt::Display for FileTransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionMismatch => f.write_str("encrypted pipes do not form one file session"),
            Self::InvalidProtocol(reason) => write!(f, "invalid file transfer: {reason}"),
            Self::FileTooLarge { length, limit } => {
                write!(f, "file length {length} exceeds the limit of {limit} bytes")
            }
            Self::SegmentRepairLimit { offset } => {
                write!(
                    f,
                    "file segment at offset {offset} failed verification after retries"
                )
            }
            Self::FileHashMismatch => f.write_str("file SHA-256 verification failed"),
            Self::FileIo(error) => write!(f, "file transfer I/O error: {error}"),
            Self::Pipe(error) => write!(f, "file transfer pipe error: {error}"),
        }
    }
}

impl std::error::Error for FileTransferError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::FileIo(error) => Some(error),
            Self::Pipe(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for FileTransferError {
    fn from(error: io::Error) -> Self {
        Self::FileIo(error)
    }
}

impl From<EncryptedPipeError> for FileTransferError {
    fn from(error: EncryptedPipeError) -> Self {
        Self::Pipe(error)
    }
}

/// Send a complete seekable file using the v1 protocol.
///
/// Establish both encrypted pipes with the same fresh session ID and with the
/// sender and receiver authenticated in their respective directions. Keep the
/// source unchanged for the duration of the transfer.
pub async fn send_file<F, W, R>(
    source: &mut F,
    data: EncryptedPipeWriter<W>,
    control: EncryptedPipeReader<R>,
) -> Result<FileSummary, FileTransferError>
where
    F: AsyncRead + AsyncSeek + Unpin,
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    send_file_version(source, data, control, FileVersion::V1).await
}

/// Send a seekable file in windows of up to eight 1 MiB segments.
///
/// Use this after establishing that the receiver supports the v2 protocol.
/// The pipe authentication and source requirements match [`send_file`].
pub async fn send_file_pipelined<F, W, R>(
    source: &mut F,
    data: EncryptedPipeWriter<W>,
    control: EncryptedPipeReader<R>,
) -> Result<FileSummary, FileTransferError>
where
    F: AsyncRead + AsyncSeek + Unpin,
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    send_file_version(source, data, control, FileVersion::V2).await
}

async fn send_file_version<F, W, R>(
    source: &mut F,
    mut data: EncryptedPipeWriter<W>,
    mut control: EncryptedPipeReader<R>,
    version: FileVersion,
) -> Result<FileSummary, FileTransferError>
where
    F: AsyncRead + AsyncSeek + Unpin,
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    verify_session(data.context(), control.context())?;
    let length = source.seek(io::SeekFrom::End(0)).await?;
    source.rewind().await?;

    let mut header = [0; FILE_V1.len() + size_of::<u64>()];
    let (magic, size) = header.split_at_mut(FILE_V1.len());
    magic.copy_from_slice(version.magic());
    size.copy_from_slice(&length.to_be_bytes());
    data.write_record(&header).await?;

    let mut hasher = Sha256Hasher::new();
    let mut buffer = vec![0; version.window_length(length)];
    let mut offset = 0;
    while offset < length {
        let window = &mut buffer[..version.window_length(length - offset)];
        source.read_exact(window).await?;
        send_window(&mut data, &mut control, window, offset, version).await?;
        hasher.update(window);
        offset += window.len() as u64;
    }

    let sha256 = hasher.finalize();
    data.write_record(&sha256).await?;
    data.finish().await?;

    if read_required(&mut control, FILE_VERIFIED.len()).await? != FILE_VERIFIED {
        return Err(FileTransferError::InvalidProtocol(
            "missing file verification",
        ));
    }
    require_final(&mut control).await?;
    Ok(FileSummary { length, sha256 })
}

/// Verify and patch an exclusively owned, readable and writable staging file using v1 or v2.
///
/// Open without append or truncation to reuse bytes from a prior transfer.
/// The sender chooses neither the destination path nor the caller's size limit.
/// Publish the staging file only after this function succeeds. An incomplete
/// file can be reused with a new authenticated session after an error.
pub async fn receive_file<R, W>(
    staging: &mut File,
    limit: u64,
    mut data: EncryptedPipeReader<R>,
    mut control: EncryptedPipeWriter<W>,
) -> Result<FileSummary, FileTransferError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    verify_session(data.context(), control.context())?;
    let (version, length) = receive_header(&mut data).await?;
    if length > limit {
        return Err(FileTransferError::FileTooLarge { length, limit });
    }

    let mut hasher = Sha256Hasher::new();
    let mut buffer = vec![0; version.window_length(length)];
    let mut offset = 0;
    while offset < length {
        let window = &mut buffer[..version.window_length(length - offset)];
        receive_window(staging, &mut data, &mut control, window, offset, version).await?;
        hasher.update(window);
        offset += window.len() as u64;
    }

    let sha256 = hasher.finalize();
    if read_hash(&mut data).await? != sha256 {
        return Err(FileTransferError::FileHashMismatch);
    }
    require_final(&mut data).await?;
    staging.set_len(length).await?;
    staging.sync_all().await?;
    control.write_record(FILE_VERIFIED).await?;
    control.finish().await?;
    Ok(FileSummary { length, sha256 })
}

fn verify_session(
    data: &PipeProtectionContext,
    control: &PipeProtectionContext,
) -> Result<(), FileTransferError> {
    if data.session_id() != control.session_id()
        || data.purpose() != FILE_PIPE_PURPOSE
        || control.purpose() != FILE_PIPE_PURPOSE
        || data.direction() != FILE_DATA_DIRECTION
        || control.direction() != FILE_CONTROL_DIRECTION
    {
        return Err(FileTransferError::SessionMismatch);
    }
    Ok(())
}

async fn receive_header<R: AsyncRead + Unpin>(
    reader: &mut EncryptedPipeReader<R>,
) -> Result<(FileVersion, u64), FileTransferError> {
    let header = read_required(reader, FILE_V1.len() + size_of::<u64>()).await?;
    let Some((magic, size)) = header.split_at_checked(FILE_V1.len()) else {
        return Err(FileTransferError::InvalidProtocol("invalid file header"));
    };
    let version = match magic {
        magic if magic == FILE_V1 => FileVersion::V1,
        magic if magic == FILE_V2 => FileVersion::V2,
        _ => return Err(FileTransferError::InvalidProtocol("invalid file header")),
    };
    let size = size
        .try_into()
        .map_err(|_| FileTransferError::InvalidProtocol("invalid file header"))?;
    Ok((version, u64::from_be_bytes(size)))
}

async fn read_hash<R: AsyncRead + Unpin>(
    reader: &mut EncryptedPipeReader<R>,
) -> Result<[u8; HASH_SIZE], FileTransferError> {
    read_required(reader, HASH_SIZE)
        .await?
        .try_into()
        .map_err(|_| FileTransferError::InvalidProtocol("invalid SHA-256 digest"))
}

async fn read_required<R: AsyncRead + Unpin>(
    reader: &mut EncryptedPipeReader<R>,
    limit: usize,
) -> Result<Vec<u8>, FileTransferError> {
    reader
        .read_record_with_limit(limit)
        .await?
        .ok_or(FileTransferError::InvalidProtocol("missing file record"))
}

async fn require_final<R: AsyncRead + Unpin>(
    reader: &mut EncryptedPipeReader<R>,
) -> Result<(), FileTransferError> {
    if reader.read_record_with_limit(0).await?.is_some() {
        return Err(FileTransferError::InvalidProtocol("unexpected file record"));
    }
    Ok(())
}

async fn send_window<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    data: &mut EncryptedPipeWriter<W>,
    control: &mut EncryptedPipeReader<R>,
    window: &[u8],
    offset: u64,
    version: FileVersion,
) -> Result<(), FileTransferError> {
    let count = window.len().div_ceil(SEGMENT_SIZE);
    let mut manifest = [0; HASH_SIZE * PIPELINE_SEGMENTS];
    let manifest = &mut manifest[..count * HASH_SIZE];
    for (segment, digest) in window
        .chunks(SEGMENT_SIZE)
        .zip(manifest.chunks_mut(HASH_SIZE))
    {
        digest.copy_from_slice(&sha256(segment));
    }
    data.write_record(manifest).await?;

    let mut previous = u8::MAX >> (PIPELINE_SEGMENTS - count);
    let mut attempts = 0;
    loop {
        let reply = read_required(control, 1).await?;
        let &[requested] = reply.as_slice() else {
            return Err(FileTransferError::InvalidProtocol("invalid segment reply"));
        };
        if version == FileVersion::V1 && requested == V1_REJECT_SEGMENT {
            return Err(FileTransferError::SegmentRepairLimit { offset });
        }
        if requested == 0 {
            return Ok(());
        }
        if requested & !previous != 0 {
            return Err(FileTransferError::InvalidProtocol("invalid segment reply"));
        }
        if attempts == MAX_SEGMENT_REQUESTS {
            return Err(repair_limit(offset, requested));
        }

        for (index, segment) in window.chunks(SEGMENT_SIZE).enumerate() {
            if requested & (1 << index) != 0 {
                data.write_record(segment).await?;
            }
        }
        previous = requested;
        attempts += 1;
    }
}

fn repair_limit(offset: u64, missing: u8) -> FileTransferError {
    FileTransferError::SegmentRepairLimit {
        offset: offset + u64::from(missing.trailing_zeros()) * SEGMENT_SIZE as u64,
    }
}

async fn read_matching_segment(
    staging: &mut File,
    segment: &mut [u8],
    offset: u64,
    digest: &[u8; HASH_SIZE],
) -> Result<bool, FileTransferError> {
    staging.seek(io::SeekFrom::Start(offset)).await?;
    match staging.read_exact(segment).await {
        Ok(_) => Ok(sha256(segment) == *digest),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error.into()),
    }
}

async fn receive_window<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    staging: &mut File,
    data: &mut EncryptedPipeReader<R>,
    control: &mut EncryptedPipeWriter<W>,
    window: &mut [u8],
    offset: u64,
    version: FileVersion,
) -> Result<(), FileTransferError> {
    let count = window.len().div_ceil(SEGMENT_SIZE);
    let manifest = read_required(data, count * HASH_SIZE).await?;
    if manifest.len() != count * HASH_SIZE {
        return Err(FileTransferError::InvalidProtocol("invalid SHA-256 digest"));
    }
    let (digests, _) = manifest.as_chunks::<HASH_SIZE>();

    let mut missing = 0;
    for (index, (segment, digest)) in window.chunks_mut(SEGMENT_SIZE).zip(digests).enumerate() {
        let segment_offset = offset + (index * SEGMENT_SIZE) as u64;
        if !read_matching_segment(staging, segment, segment_offset, digest).await? {
            missing |= 1 << index;
        }
    }

    for _ in 0..MAX_SEGMENT_REQUESTS {
        if missing == 0 {
            break;
        }
        control.write_record(&[missing]).await?;
        for (index, (segment, digest)) in window.chunks_mut(SEGMENT_SIZE).zip(digests).enumerate() {
            let bit = 1 << index;
            if missing & bit == 0 {
                continue;
            }
            let segment_offset = offset + (index * SEGMENT_SIZE) as u64;
            if receive_replacement(staging, data, segment, segment_offset, digest).await? {
                missing &= !bit;
            }
        }
    }

    if missing != 0 {
        let rejection = match version {
            FileVersion::V1 => V1_REJECT_SEGMENT,
            FileVersion::V2 => missing,
        };
        control.write_record(&[rejection]).await?;
        return Err(repair_limit(offset, missing));
    }
    control.write_record(&[0]).await?;
    Ok(())
}

async fn receive_replacement<R: AsyncRead + Unpin>(
    staging: &mut File,
    data: &mut EncryptedPipeReader<R>,
    segment: &mut [u8],
    offset: u64,
    digest: &[u8; HASH_SIZE],
) -> Result<bool, FileTransferError> {
    let replacement = read_required(data, segment.len()).await?;
    if replacement.len() != segment.len() || sha256(&replacement) != *digest {
        return Ok(false);
    }

    staging.seek(io::SeekFrom::Start(offset)).await?;
    staging.write_all(&replacement).await?;
    staging.flush().await?;
    read_matching_segment(staging, segment, offset, digest).await
}
