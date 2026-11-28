use js_sys::{Error, Object, Reflect, Uint8Array};
use mtp_pipes::media::{
    MAX_MEDIA_TRACK_RECORD, MEDIA_PIPE_PURPOSE, MediaError, MediaEvent, MediaFrame, MediaKind,
    MediaTrack,
};
use wasm_bindgen::{JsCast, prelude::*};

#[wasm_bindgen(typescript_custom_section)]
const MEDIA_TYPES: &str = r#"
export interface MTPMediaTrack {
    readonly kind: "audio" | "video";
    readonly codec: string;
    readonly decoderConfig?: Uint8Array;
}

export interface MTPMediaFrame {
    readonly timestampUs: bigint;
    readonly keyframe: boolean;
    readonly data: Uint8Array;
}

export type MTPMediaEvent =
    | { readonly type: "frame"; readonly frame: MTPMediaFrame }
    | { readonly type: "muted"; readonly muted: boolean };
"#;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "MTPMediaTrack")]
    pub type JsMediaTrack;

    #[wasm_bindgen(typescript_type = "MTPMediaEvent")]
    pub type JsMediaEvent;
}

fn media_kind(video: bool) -> MediaKind {
    if video {
        MediaKind::Video
    } else {
        MediaKind::Audio
    }
}

fn media_error(error: MediaError) -> JsValue {
    Error::new(&error.to_string()).into()
}

fn object<const N: usize>(fields: [(&str, JsValue); N]) -> Result<Object, JsValue> {
    let output = Object::new();
    for (key, value) in fields {
        Reflect::set(&output, &JsValue::from_str(key), &value)?;
    }
    Ok(output)
}

#[wasm_bindgen]
pub fn mtp_media_pipe_purpose() -> u8 {
    MEDIA_PIPE_PURPOSE
}

#[wasm_bindgen]
pub fn mtp_media_record_limit(video: Option<bool>) -> usize {
    video.map_or(MAX_MEDIA_TRACK_RECORD, |video| {
        media_kind(video).max_record_size()
    })
}

#[wasm_bindgen]
pub fn mtp_encode_media_track(
    video: bool,
    codec: String,
    decoder_config: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    MediaTrack {
        kind: media_kind(video),
        codec,
        decoder_config,
    }
    .encode()
    .map_err(media_error)
}

#[wasm_bindgen]
pub fn mtp_decode_media_track(record: &[u8]) -> Result<JsMediaTrack, JsValue> {
    let track = MediaTrack::decode(record).map_err(media_error)?;
    let kind = match track.kind {
        MediaKind::Audio => "audio",
        MediaKind::Video => "video",
    };
    let descriptor = object([("kind", kind.into()), ("codec", track.codec.into())])?;
    if !track.decoder_config.is_empty() {
        Reflect::set(
            &descriptor,
            &"decoderConfig".into(),
            &Uint8Array::from(track.decoder_config.as_slice()),
        )?;
    }
    Ok(descriptor.unchecked_into())
}

#[wasm_bindgen]
pub fn mtp_encode_media_frame(
    video: bool,
    timestamp_us: u64,
    keyframe: bool,
    data: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    MediaFrame {
        timestamp_us,
        keyframe,
        data,
    }
    .encode(media_kind(video))
    .map_err(media_error)
}

#[wasm_bindgen]
pub fn mtp_encode_media_mute(muted: bool) -> Vec<u8> {
    MediaEvent::encode_mute(muted).to_vec()
}

#[wasm_bindgen]
pub fn mtp_decode_media_event(video: bool, record: Vec<u8>) -> Result<JsMediaEvent, JsValue> {
    let event = MediaEvent::decode(media_kind(video), record).map_err(media_error)?;
    let value = match event {
        MediaEvent::Frame(frame) => object([
            ("type", "frame".into()),
            (
                "frame",
                object([
                    (
                        "timestampUs",
                        js_sys::BigInt::from(frame.timestamp_us).into(),
                    ),
                    ("keyframe", frame.keyframe.into()),
                    ("data", Uint8Array::from(frame.data.as_slice()).into()),
                ])?
                .into(),
            ),
        ])?,
        MediaEvent::Muted(muted) => object([("type", "muted".into()), ("muted", muted.into())])?,
    };
    Ok(value.unchecked_into())
}
