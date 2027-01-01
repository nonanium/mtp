//! Positional arrays carried in the `Content` field of `StorageSync` frames.
//!
//! Receivers ignore trailing elements, so later revisions can append fields.
use crate::hooks::{LoggedState, Revision, WriteOutcome};
use mtp_codec::{
    CodecError, CommunicationType, CommunicationValue, DataType, DataValue, EncodeLimits, TypeMap,
};

pub(crate) const MAX_REVISION: Revision = (1 << 53) - 1;
const MAX_TYPES: usize = 256;
const MAX_REASON: usize = 1024;

pub(crate) fn valid_key(key: &str) -> bool {
    key.len() <= 1024 && !key.contains('\0')
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Code {
    Unauthorized,
    IdentityChanged,
    SnapshotRequired,
    InvalidRequest,
    UnknownSubscription,
    Retryable,
    Capacity,
}

impl Code {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::IdentityChanged => "identity_changed",
            Self::SnapshotRequired => "snapshot_required",
            Self::InvalidRequest => "invalid_request",
            Self::UnknownSubscription => "unknown_subscription",
            Self::Retryable => "retryable",
            Self::Capacity => "capacity",
        }
    }
}

pub(crate) struct Subscribe {
    pub scope: String,
    pub replica: String,
    pub types: Vec<String>,
    pub revision: Option<Revision>,
    pub generation: Option<String>,
    pub max_bytes: usize,
    /// The types among them to load newest first, page by page.
    pub windowed: Vec<String>,
}

pub(crate) enum Operation {
    Subscribe(Subscribe),
    Snapshot {
        base: Option<Revision>,
        after: Option<(String, String)>,
    },
    Older {
        data_type: String,
        before: Option<String>,
        limit: usize,
    },
    Changes {
        after: Revision,
    },
    Acknowledge {
        revision: Revision,
    },
    Write(Write),
    Unsubscribe,
}

pub(crate) struct Write {
    pub mutation: String,
    pub data_type: String,
    pub key: String,
    /// The serialized value, or nothing to delete the record.
    pub value: Option<Vec<u8>>,
    pub base: Option<Revision>,
}

pub(crate) fn number(value: &DataValue) -> Option<u64> {
    let number = match value {
        DataValue::UnsignedNumber(number) => u64::try_from(*number).ok()?,
        DataValue::SignedNumber(number) => u64::try_from(*number).ok()?,
        _ => return None,
    };
    (number <= MAX_REVISION).then_some(number)
}

fn text(value: &DataValue, max: usize) -> Option<String> {
    value
        .as_str()
        .filter(|text| !text.is_empty() && text.len() <= max && !text.contains('\0'))
        .map(str::to_owned)
}

fn key(value: &DataValue) -> Option<String> {
    value
        .as_str()
        .filter(|key| valid_key(key))
        .map(str::to_owned)
}

fn types(value: &DataValue) -> Option<Vec<String>> {
    let types = value.as_array_slice()?;
    if types.len() > MAX_TYPES {
        return None;
    }
    types.iter().map(|value| text(value, 256)).collect()
}

fn optional<T>(value: &DataValue, read: impl FnOnce(&DataValue) -> Option<T>) -> Option<Option<T>> {
    match value {
        DataValue::Null => Some(None),
        value => read(value).map(Some),
    }
}

/// Split a request into its subscription and operation. A readable
/// subscription with an unreadable operation yields `(id, None)`.
pub(crate) fn parse(frame: &CommunicationValue) -> Option<(u64, Option<Operation>)> {
    let content = frame.get_array(DataType::Content)?;
    let (name, rest) = content.split_first()?;
    let (subscription, fields) = rest.split_first()?;
    let subscription = number(subscription)?;

    Some((subscription, operation(name.as_str()?, fields)))
}

fn operation(name: &str, fields: &[DataValue]) -> Option<Operation> {
    match (name, fields) {
        (
            "subscribe",
            [
                scope,
                replica,
                names,
                generation,
                revision,
                max_bytes,
                rest @ ..,
            ],
        ) => {
            let generation = optional(generation, |value| text(value, 256))?;
            let revision = optional(revision, number)?;
            if revision.is_some() && generation.is_none() {
                return None;
            }
            let types = types(names).filter(|types| !types.is_empty())?;
            // Clients without `sync-window/1` leave this field out.
            let windowed = match rest.first() {
                Some(windowed) => self::types(windowed)?,
                None => Vec::new(),
            };

            Some(Operation::Subscribe(Subscribe {
                scope: text(scope, 256)?,
                replica: text(replica, 64)?,
                types,
                revision,
                generation,
                max_bytes: usize::try_from(number(max_bytes)?).ok()?,
                windowed,
            }))
        }
        ("snapshot", [base, data_type, last, ..]) => Some(Operation::Snapshot {
            base: optional(base, number)?,
            after: match optional(data_type, |value| text(value, 256))? {
                Some(data_type) => Some((data_type, key(last)?)),
                None if matches!(last, DataValue::Null) => None,
                None => return None,
            },
        }),
        ("older", [data_type, before, limit, ..]) => Some(Operation::Older {
            data_type: text(data_type, 256)?,
            before: optional(before, key)?,
            limit: usize::try_from(number(limit)?).ok()?,
        }),
        ("changes", [after, ..]) => Some(Operation::Changes {
            after: number(after)?,
        }),
        ("acknowledge", [revision, ..]) => Some(Operation::Acknowledge {
            revision: number(revision)?,
        }),
        ("write", [mutation, data_type, address, value, base, ..]) => {
            Some(Operation::Write(Write {
                mutation: text(mutation, 64)?,
                data_type: text(data_type, 256)?,
                key: key(address)?,
                value: optional(value, |value| match value {
                    DataValue::Bytes(bytes) => Some(bytes.clone()),
                    _ => None,
                })?,
                base: optional(base, number)?,
            }))
        }
        ("unsubscribe", _) => Some(Operation::Unsubscribe),
        _ => None,
    }
}

fn frame(type_map: &TypeMap, request: Option<u32>, content: Vec<DataValue>) -> CommunicationValue {
    let frame = CommunicationValue::new_with_type_map(CommunicationType::StorageSync, type_map)
        .add_typed_default(DataType::Content, DataValue::Array(content));
    match request {
        Some(id) => frame.with_id(id),
        None => frame.without_id(),
    }
}

pub(crate) struct Reply<'a> {
    pub type_map: &'a TypeMap,
    pub request: Option<u32>,
    pub subscription: u64,
}

impl Reply<'_> {
    fn build(self, name: &str, fields: impl IntoIterator<Item = DataValue>) -> CommunicationValue {
        let mut content = vec![
            DataValue::Str(name.into()),
            DataValue::UnsignedNumber(self.subscription.into()),
        ];
        content.extend(fields);
        frame(self.type_map, self.request, content)
    }

    pub(crate) fn subscribed(self, generation: &str, head: Revision) -> CommunicationValue {
        self.build(
            "subscribed",
            [
                DataValue::Str(generation.into()),
                DataValue::UnsignedNumber(head.into()),
            ],
        )
    }

    pub(crate) fn snapshot(
        self,
        base: Revision,
        complete: bool,
        records: Vec<DataValue>,
    ) -> CommunicationValue {
        self.page("snapshot", base, complete, records)
    }

    pub(crate) fn older(
        self,
        head: Revision,
        complete: bool,
        records: Vec<DataValue>,
    ) -> CommunicationValue {
        self.page("older", head, complete, records)
    }

    fn page(
        self,
        name: &str,
        revision: Revision,
        complete: bool,
        records: Vec<DataValue>,
    ) -> CommunicationValue {
        self.build(
            name,
            [
                DataValue::UnsignedNumber(revision.into()),
                if complete {
                    DataValue::BoolTrue
                } else {
                    DataValue::BoolFalse
                },
                DataValue::Array(records),
            ],
        )
    }

    pub(crate) fn changes(
        self,
        after: Revision,
        through: Revision,
        head: Revision,
        records: Vec<DataValue>,
    ) -> CommunicationValue {
        self.build(
            "changes",
            [
                DataValue::UnsignedNumber(after.into()),
                DataValue::UnsignedNumber(through.into()),
                DataValue::UnsignedNumber(head.into()),
                DataValue::Array(records),
            ],
        )
    }

    pub(crate) fn acknowledged(self, revision: Revision) -> CommunicationValue {
        self.build("acknowledged", [DataValue::UnsignedNumber(revision.into())])
    }

    pub(crate) fn written(self, mutation: String, outcome: WriteOutcome) -> CommunicationValue {
        let result = match outcome {
            WriteOutcome::Applied(revision) => DataValue::UnsignedNumber(revision.into()),
            WriteOutcome::Conflict => DataValue::Str("conflict".into()),
            WriteOutcome::Rejected(mut reason) => {
                reason.truncate(reason.floor_char_boundary(MAX_REASON));
                DataValue::Str(reason)
            }
        };
        self.build("written", [DataValue::Str(mutation), result])
    }

    pub(crate) fn unsubscribed(self) -> CommunicationValue {
        self.build("unsubscribed", [])
    }

    pub(crate) fn unavailable(self, code: Code) -> CommunicationValue {
        self.build("unavailable", [DataValue::Str(code.as_str().into())])
    }

    pub(crate) fn changed(self, head: Revision) -> CommunicationValue {
        self.build("changed", [DataValue::UnsignedNumber(head.into())])
    }

    pub(crate) fn ended(self, code: Code) -> CommunicationValue {
        self.build("ended", [DataValue::Str(code.as_str().into())])
    }
}

/// Encode a record as `[type, key, bytes | null | "pruned", revision]` with its size.
///
/// The revision belongs to the value, so a pruned record carries an earlier one.
pub(crate) fn record(
    data_type: String,
    key: String,
    state: LoggedState,
    max_value_bytes: usize,
) -> Result<(DataValue, usize), CodecError> {
    let names = data_type.len() + key.len();
    let (state, revision, size) = match state {
        LoggedState::Upsert(value, revision) => {
            let bytes = value.to_bytes_with_limits(EncodeLimits {
                max_output_size: max_value_bytes,
                ..EncodeLimits::default()
            })?;
            let size = bytes.len();
            (DataValue::Bytes(bytes), revision, size)
        }
        LoggedState::Deleted(revision) => (DataValue::Null, revision, 0),
        LoggedState::Pruned(revision) => (DataValue::Str("pruned".into()), revision, 6),
    };
    Ok((
        DataValue::Array(vec![
            DataValue::Str(data_type),
            DataValue::Str(key),
            state,
            DataValue::UnsignedNumber(revision.into()),
        ]),
        names + size + 48,
    ))
}
