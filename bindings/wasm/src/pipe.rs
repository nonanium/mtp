use crate::error::{from_communication_error, js_error};
use crate::transport::{ConnectionRecvStream, ConnectionSendStream};
use mtp_pipes::PipeCancellation;
use tokio::sync::Mutex;
use wasm_bindgen::prelude::*;

pub(crate) struct PipeIo<T> {
    inner: Mutex<Option<T>>,
    cancellation: PipeCancellation,
    stop: fn(T) -> Result<(), JsValue>,
}

impl<T> PipeIo<T> {
    pub(crate) fn new(inner: T, stop: fn(T) -> Result<(), JsValue>) -> Self {
        Self {
            inner: Mutex::new(Some(inner)),
            cancellation: PipeCancellation::default(),
            stop,
        }
    }

    pub(crate) fn cancel(&self) -> Result<(), JsValue> {
        self.cancellation.cancel();
        if let Ok(mut inner) = self.inner.try_lock()
            && let Some(stream) = inner.take()
        {
            (self.stop)(stream)?;
        }
        Ok(())
    }

    pub(crate) async fn run<U>(
        &self,
        operation: impl AsyncFnOnce(&mut Option<T>) -> Result<U, JsValue>,
    ) -> Result<U, JsValue> {
        let mut inner = self.inner.lock().await;
        match self.cancellation.run(operation(&mut inner)).await {
            Some(result) => result,
            None => {
                if let Some(stream) = inner.take()
                    && (self.stop)(stream).is_err()
                {
                    tracing::debug!("could not stop cancelled pipe stream");
                }
                Err(js_error("pipe was cancelled"))
            }
        }
    }
}

/// Report a peer stop as `peer-closed` with its `stopCode`; other failures leave delivery unknown.
fn write_error(error: &std::io::Error, phase: mtp_common::TransportPhase) -> JsValue {
    let Some(code) = mtp_common::stream_stop_code(error) else {
        return from_communication_error(mtp_common::CommunicationError::DeliveryUnknownAt {
            phase,
        });
    };
    let error = from_communication_error(mtp_common::CommunicationError::ClosedByPeer);
    let _ = js_sys::Reflect::set(&error, &"stopCode".into(), &JsValue::from_f64(code as f64));
    error
}

#[wasm_bindgen]
pub struct PipeWriter {
    inner: PipeIo<mtp_core::PipeWriter<ConnectionSendStream>>,
    id: mtp_common::PipeId,
}
impl PipeWriter {
    pub(crate) fn new(
        inner: mtp_core::PipeWriter<ConnectionSendStream>,
        id: mtp_common::PipeId,
    ) -> Self {
        Self {
            inner: PipeIo::new(inner, |mut writer| {
                writer.abort().map_err(from_communication_error)
            }),
            id,
        }
    }
}
#[wasm_bindgen]
impl PipeWriter {
    pub async fn write(&self, data: &[u8]) -> Result<(), JsValue> {
        self.inner
            .run(async |inner| {
                let writer = inner
                    .as_mut()
                    .ok_or_else(|| js_error("pipe writer is closed"))?;
                tokio::io::AsyncWriteExt::write_all(writer, data)
                    .await
                    .map_err(|error| write_error(&error, mtp_common::TransportPhase::WriteFrame))
            })
            .await
    }
    pub async fn close(&self) -> Result<(), JsValue> {
        self.inner
            .run(async |inner| {
                let writer = inner
                    .as_mut()
                    .ok_or_else(|| js_error("pipe writer is closed"))?;
                let result = tokio::io::AsyncWriteExt::shutdown(writer)
                    .await
                    .map_err(|error| write_error(&error, mtp_common::TransportPhase::FinishStream));
                inner.take();
                result
            })
            .await
    }
    pub fn abort(&self) -> Result<(), JsValue> {
        self.inner.cancel()
    }
    pub fn pipe_id(&self) -> u32 {
        self.id.get()
    }
}

#[wasm_bindgen]
pub struct PipeReader {
    inner: PipeIo<mtp_core::PipeReader<ConnectionRecvStream>>,
    id: mtp_common::PipeId,
    description: String,
}
impl PipeReader {
    pub(crate) fn new(inner: mtp_core::PipeReader<ConnectionRecvStream>) -> Self {
        Self {
            id: inner.pipe_id_value(),
            description: inner.description().to_owned(),
            inner: PipeIo::new(inner, |reader| {
                reader.stop(0).map_err(from_communication_error)
            }),
        }
    }
}
#[wasm_bindgen]
impl PipeReader {
    pub async fn read(&self) -> Result<JsValue, JsValue> {
        self.inner
            .run(async |inner| {
                let reader = inner
                    .as_mut()
                    .ok_or_else(|| js_error("pipe reader is closed"))?;
                let mut data = vec![0; 16 * 1024];
                let size = tokio::io::AsyncReadExt::read(reader, &mut data)
                    .await
                    .map_err(|e| {
                        from_communication_error(mtp_common::CommunicationError::transport(
                            mtp_common::TransportPhase::ReadFrame,
                            e.to_string(),
                        ))
                    })?;
                if size == 0 {
                    Ok(JsValue::NULL)
                } else {
                    Ok(js_sys::Uint8Array::from(&data[..size]).into())
                }
            })
            .await
    }
    pub fn stop(self, code: u32) -> Result<(), JsValue> {
        match self.inner.inner.into_inner() {
            Some(reader) => reader.stop(code).map_err(from_communication_error),
            None => Ok(()),
        }
    }
    pub fn cancel(&self) -> Result<(), JsValue> {
        self.inner.cancel()
    }
    pub fn pipe_id(&self) -> u32 {
        self.id.get()
    }
    pub fn description(&self) -> String {
        self.description.clone()
    }
}
