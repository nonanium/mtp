//! JS byte-stream adaptation for the shared encrypted pipe protocol.
use crate::encrypted_pipe_duplex::Duplex;
use crate::{error::js_error, pipe::PipeIo, transport::BrowserRecvStream};
use mtp_crypto::Keyring;
use mtp_pipes::*;
use std::cell::{Cell, RefCell};
use wasm_bindgen::prelude::*;

fn context(
    session: &[u8],
    purpose: u8,
    direction: u8,
    transcript: Option<Vec<u8>>,
) -> Result<PipeProtectionContext, JsValue> {
    let context = PipeProtectionContext::new(session, purpose, direction)
        .map_err(|e| js_error(e.to_string()))?;
    match transcript {
        Some(bytes) => Ok(context.with_transcript_hash(
            bytes
                .try_into()
                .map_err(|_| js_error("transcript hash must be 32 bytes"))?,
        )),
        None => Ok(context),
    }
}
fn parameters(value: &JsValue) -> Result<PipeSessionParameters, JsValue> {
    let property = |name: &str| js_sys::Reflect::get(value, &name.into());
    let number = |name: &str| -> Result<u64, JsValue> {
        let value = property(name)?;
        if let Some(number) = value.as_f64()
            && number.is_finite()
            && number.fract() == 0.0
            && (0.0..=9_007_199_254_740_991.0).contains(&number)
        {
            return Ok(number as u64);
        }
        if value.js_typeof().as_string().as_deref() == Some("bigint") {
            return value
                .unchecked_into::<js_sys::BigInt>()
                .to_string(10)?
                .as_string()
                .unwrap_or_default()
                .parse()
                .map_err(|_| js_error("invalid integer"));
        }
        Err(js_error(format!("invalid {name}")))
    };
    let id = u32::try_from(number("pipeId")?)
        .ok()
        .and_then(mtp_common::PipeId::new)
        .ok_or_else(|| js_error("invalid pipe ID"))?;
    PipeSessionParameters::new_id(
        js_sys::Uint8Array::new(&property("sessionId")?).to_vec(),
        id,
        number("senderId")?,
        number("recipientId")?,
        u8::try_from(number("purpose")?).map_err(|_| js_error("invalid purpose"))?,
        u8::try_from(number("direction")?).map_err(|_| js_error("invalid direction"))?,
    )
    .map_err(|e| js_error(e.to_string()))
}

#[wasm_bindgen]
pub fn mtp_relay_pipe_parameters(
    session: &[u8],
    initiator_id: u64,
    responder_id: u64,
    purpose: u8,
    reverse: bool,
) -> Result<JsValue, JsValue> {
    let session = session
        .try_into()
        .map_err(|_| js_error("relay pipe session ID must be 32 bytes"))?;
    let pipe = relay::RelayPipeSession::new(session, initiator_id, responder_id, purpose)
        .map_err(error)?;
    let params = if reverse {
        pipe.reverse()
    } else {
        pipe.forward()
    };
    let output = js_sys::Object::new();
    for (key, value) in [
        (
            "sessionId",
            js_sys::Uint8Array::from(params.session_id()).into(),
        ),
        ("pipeId", params.pipe_id_value().get().into()),
        ("senderId", js_sys::BigInt::from(params.sender_id()).into()),
        (
            "recipientId",
            js_sys::BigInt::from(params.recipient_id()).into(),
        ),
        ("purpose", params.purpose().into()),
        ("direction", params.direction().into()),
    ] {
        js_sys::Reflect::set(&output, &key.into(), &value)?;
    }
    Ok(output.into())
}

fn error(error: impl std::fmt::Display) -> JsValue {
    js_error(error.to_string())
}

#[wasm_bindgen]
pub struct WasmEncryptedPipeWriter {
    inner: PipeIo<EncryptedPipeWriter<Duplex>>,
    sequence: Cell<u64>,
    purpose: Cell<Option<u8>>,
}
impl WasmEncryptedPipeWriter {
    fn from_stream(inner: EncryptedPipeWriter<Duplex>) -> Self {
        Self {
            sequence: Cell::new(inner.sequence()),
            purpose: Cell::new(Some(inner.context().purpose())),
            inner: PipeIo::new(inner, |writer| {
                let mut stream = writer.abort();
                mtp_core::TransportSendStream::reset(&mut stream.write, 0).map_err(error)
            }),
        }
    }
}
#[wasm_bindgen]
impl WasmEncryptedPipeWriter {
    #[wasm_bindgen(constructor)]
    pub fn new(
        writer: JsValue,
        key: &[u8],
        session: &[u8],
        purpose: u8,
        direction: u8,
        transcript: Option<Vec<u8>>,
    ) -> Result<Self, JsValue> {
        Ok(Self::from_stream(EncryptedPipeWriter::new(
            Duplex::new(writer),
            key.try_into()
                .map_err(|_| js_error("key must be 32 bytes"))?,
            context(session, purpose, direction, transcript)?,
        )))
    }
    pub fn sequence(&self) -> u64 {
        self.sequence.get()
    }
    pub fn purpose(&self) -> Option<u8> {
        self.purpose.get()
    }
    pub async fn write_record(&self, data: &[u8]) -> Result<(), JsValue> {
        self.inner
            .run(async |inner| {
                let writer = inner
                    .as_mut()
                    .ok_or_else(|| js_error("encrypted pipe is no longer usable"))?;
                writer.write_record(data).await.map_err(error)?;
                self.sequence.set(writer.sequence());
                Ok(())
            })
            .await
    }
    pub async fn close(&self) -> Result<(), JsValue> {
        self.inner
            .run(async |inner| {
                let writer = inner
                    .as_mut()
                    .ok_or_else(|| js_error("encrypted pipe is no longer usable"))?;
                self.purpose.set(None);
                let result = writer.finish_in_place().await.map_err(error);
                inner.take();
                result
            })
            .await
    }
    pub fn abort(&self) -> Result<(), JsValue> {
        self.purpose.set(None);
        self.inner.cancel()
    }
}
#[wasm_bindgen]
pub struct WasmEncryptedPipeReader {
    inner: PipeIo<EncryptedPipeReader<Duplex>>,
    source: RefCell<Option<JsValue>>,
    sequence: Cell<u64>,
    purpose: u8,
}
impl WasmEncryptedPipeReader {
    fn from_stream(inner: EncryptedPipeReader<Duplex>, source: JsValue) -> Self {
        Self {
            sequence: Cell::new(inner.sequence()),
            purpose: inner.context().purpose(),
            inner: PipeIo::new(inner, |_| Ok(())),
            source: RefCell::new(Some(source)),
        }
    }
}
#[wasm_bindgen]
impl WasmEncryptedPipeReader {
    #[wasm_bindgen(constructor)]
    pub fn new(
        reader: JsValue,
        key: &[u8],
        session: &[u8],
        purpose: u8,
        direction: u8,
        transcript: Option<Vec<u8>>,
        pending: &[u8],
    ) -> Result<Self, JsValue> {
        let mut stream = Duplex::new(reader.clone());
        stream.read = BrowserRecvStream::from_pipe(reader.clone(), pending.to_vec());
        Ok(Self::from_stream(
            EncryptedPipeReader::new(
                stream,
                key.try_into()
                    .map_err(|_| js_error("key must be 32 bytes"))?,
                context(session, purpose, direction, transcript)?,
            ),
            reader,
        ))
    }
    pub fn sequence(&self) -> u64 {
        self.sequence.get()
    }
    pub fn purpose(&self) -> u8 {
        self.purpose
    }
    pub fn cancel(&self) -> Result<(), JsValue> {
        self.inner.cancel()?;
        let source = self.source.borrow_mut().take();
        if let Some(source) = source
            && let Some(cancel) =
                js_sys::Reflect::get(&source, &"cancel".into())?.dyn_ref::<js_sys::Function>()
        {
            let result = cancel.call0(&source)?;
            let completion = js_sys::Promise::resolve(&result);
            wasm_bindgen_futures::spawn_local(async move {
                let _ = wasm_bindgen_futures::JsFuture::from(completion).await;
            });
        }
        Ok(())
    }
    pub async fn read_record(&self, max_plaintext_len: Option<usize>) -> Result<JsValue, JsValue> {
        self.inner
            .run(async |inner| {
                let reader = inner
                    .as_mut()
                    .ok_or_else(|| js_error("encrypted pipe is no longer usable"))?;
                let record = match max_plaintext_len {
                    Some(limit) => reader.read_record_with_limit(limit).await,
                    None => reader.read_record().await,
                }
                .map_err(error)?;
                self.sequence.set(reader.sequence());
                Ok(match record {
                    Some(data) => js_sys::Uint8Array::from(data.as_slice()).into(),
                    None => JsValue::NULL,
                })
            })
            .await
    }
}
#[wasm_bindgen]
pub async fn mtp_initiate_pipe_session(
    writer: JsValue,
    params: JsValue,
    keys: &[u8],
    recipients: JsValue,
    dual: bool,
) -> Result<WasmEncryptedPipeWriter, JsValue> {
    let params = parameters(&params)?;
    let keys = Keyring::from_bytes(keys).map_err(error)?;
    let recipients = crate::crypto::public_key_bundles_from_js(&recipients)?;
    let inner = initiate_group_pipe_session_with_suite(
        Duplex::new(writer),
        params,
        &keys,
        &recipients,
        dual,
    )
    .await
    .map_err(error)?;
    Ok(WasmEncryptedPipeWriter::from_stream(inner))
}
#[wasm_bindgen]
pub async fn mtp_accept_pipe_session(
    reader: JsValue,
    params: JsValue,
    keys: &[u8],
    senders: JsValue,
    suite: u8,
    auto: bool,
) -> Result<WasmEncryptedPipeReader, JsValue> {
    let keys = Keyring::from_bytes(keys).map_err(error)?;
    let senders = crate::crypto::public_key_bundles_from_js(&senders)?;
    let policy = crate::crypto::protection_policy_from_suite(suite)?;
    let params = parameters(&params)?;
    let stream = Duplex::new(reader.clone());
    let inner = if auto {
        accept_pipe_session_auto(
            stream,
            params.pipe_id_value(),
            params.sender_id(),
            params.recipient_id(),
            params.purpose(),
            params.direction(),
            &keys,
            &senders,
            policy,
        )
        .await
    } else {
        accept_pipe_session_with_key_history(stream, &params, &keys, &senders, policy).await
    }
    .map_err(error)?;
    Ok(WasmEncryptedPipeReader::from_stream(inner, reader))
}

#[wasm_bindgen]
pub async fn mtp_initiate_forward_secure_pipe_session(
    stream: JsValue,
    params: JsValue,
    keys: &[u8],
    recipient: &[u8],
    suite: u8,
    dual: bool,
) -> Result<WasmEncryptedPipeWriter, JsValue> {
    let params = parameters(&params)?;
    let keys = pipe_session_signing_keys(Keyring::from_bytes(keys).map_err(error)?, dual)
        .map_err(error)?;
    let recipient = mtp_crypto::PublicKeyBundle::from_bytes(recipient).map_err(error)?;
    let policy = crate::crypto::protection_policy_from_suite(suite)?;
    let inner = initiate_forward_secure_pipe_session(
        Duplex::new(stream),
        params,
        &keys,
        &recipient,
        policy,
    )
    .await
    .map_err(error)?;
    Ok(WasmEncryptedPipeWriter::from_stream(inner))
}
#[wasm_bindgen]
pub async fn mtp_accept_forward_secure_pipe_session(
    stream: JsValue,
    params: JsValue,
    keys: &[u8],
    senders: JsValue,
    suite: u8,
    dual: bool,
) -> Result<WasmEncryptedPipeReader, JsValue> {
    let params = parameters(&params)?;
    let keys = pipe_session_signing_keys(Keyring::from_bytes(keys).map_err(error)?, dual)
        .map_err(error)?;
    let senders = crate::crypto::public_key_bundles_from_js(&senders)?;
    let policy = crate::crypto::protection_policy_from_suite(suite)?;
    let inner = accept_forward_secure_pipe_session_auto(
        Duplex::new(stream.clone()),
        params.pipe_id_value(),
        params.sender_id(),
        params.recipient_id(),
        params.purpose(),
        params.direction(),
        &keys,
        &senders,
        policy,
    )
    .await
    .map_err(error)?;
    Ok(WasmEncryptedPipeReader::from_stream(inner, stream))
}

#[wasm_bindgen]
pub fn mtp_pipe_context_hash(
    session: &[u8],
    purpose: u8,
    direction: u8,
) -> Result<Vec<u8>, JsValue> {
    Ok(PipeProtectionContext::new(session, purpose, direction)
        .map_err(error)?
        .transcript_hash()
        .to_vec())
}
