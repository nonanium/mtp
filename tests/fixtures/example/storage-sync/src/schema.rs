//! What this application accepts as values, whoever writes them.
//!
//! `storage-app/src/schema.ts` declares the same shapes. Both sides run the
//! cases in `storage-app/schema-cases.json`, so a difference fails a test.

use mtp::codec::DataValue;
use mtp::type_map::{DataType, TypeMap};

const MAX_NOTE_LENGTH: usize = 280;
const MAX_SAFE_INTEGER: u128 = (1 << 53) - 1;

fn text(value: &DataValue, max: usize) -> bool {
    // Zod counts code points. String.length in JavaScript counts UTF-16 code units.
    value
        .as_str()
        .is_some_and(|text| (1..=max).contains(&text.chars().count()))
}

fn note(key: &str, value: &DataValue, type_map: &TypeMap) -> Result<(), &'static str> {
    let DataValue::Container(fields) = value else {
        return Err("a note must be a container");
    };
    let field = |name: DataType| {
        let id = name.try_to_id(type_map)?;
        fields
            .iter()
            .find(|(field, _)| *field == id)
            .map(|(_, value)| value)
    };
    let (Some(id), Some(content), Some(created), 3) = (
        field(DataType::Id),
        field(DataType::Content),
        field(DataType::CreatedAt),
        fields.len(),
    ) else {
        return Err("a note has exactly Id, Content and CreatedAt");
    };

    if id.as_str() != Some(key) || key.is_empty() {
        return Err("Id must be the record key");
    }
    if !text(content, MAX_NOTE_LENGTH) {
        return Err("Content must have 1 to 280 characters");
    }
    if !matches!(created, DataValue::UnsignedNumber(at) if *at <= MAX_SAFE_INTEGER) {
        return Err("CreatedAt must be a time in milliseconds");
    }
    Ok(())
}

/// Check a value before it is stored.
pub(crate) fn validate(
    data_type: &str,
    key: &str,
    value: &DataValue,
    type_map: &TypeMap,
) -> Result<(), &'static str> {
    match data_type {
        "Note" => note(key, value, type_map),
        _ if text(value, usize::MAX) => Ok(()),
        _ => Err("text must not be empty"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        r#type: String,
        key: String,
        /// The value as the TypeScript SDK encodes it.
        bytes: String,
        valid: bool,
    }

    #[test]
    fn accepts_the_same_values_as_the_typescript_schema() {
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../../storage-app/schema-cases.json")).unwrap();
        assert!(!cases.is_empty());

        for case in cases {
            let bytes = (0..case.bytes.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&case.bytes[at..at + 2], 16).unwrap())
                .collect::<Vec<_>>();
            let value = DataValue::try_from_bytes(&bytes).unwrap();
            let result = validate(&case.r#type, &case.key, &value, &TypeMap::v3_0());
            assert_eq!(result.is_ok(), case.valid, "{}: {result:?}", case.name);
        }
    }
}
