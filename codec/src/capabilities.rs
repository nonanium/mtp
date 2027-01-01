//! Optional peer features, negotiated in the opening exchange.
//!
//! The client offers names in its opening frame and the host answers with the
//! subset it also supports. Peers that predate a feature never see its frames.
use crate::{CommunicationValue, DataType, DataValue};

/// Storage sync over the reserved `StorageSync` communication type.
pub const SYNC: &str = "sync/1";

/// Client writes within a storage sync subscription.
pub const SYNC_WRITE: &str = "sync-write/1";

/// Loading recent records first within a storage sync subscription.
pub const SYNC_WINDOW: &str = "sync-window/1";

const MAX_CAPABILITIES: usize = 32;
const MAX_CAPABILITY_LENGTH: usize = 64;

/// Encode capability names, or nothing when there are none to announce.
pub fn encode(names: &[String]) -> Option<DataValue> {
    (!names.is_empty())
        .then(|| DataValue::Array(names.iter().cloned().map(DataValue::Str).collect()))
}

/// Return the announced names that also occur in `supported`.
///
/// A missing or malformed field counts as an empty announcement.
pub fn negotiate(frame: &CommunicationValue, supported: &[String]) -> Vec<String> {
    let announced = frame
        .get_array(DataType::PeerCapabilities)
        .unwrap_or_default();
    if announced.len() > MAX_CAPABILITIES {
        return Vec::new();
    }
    supported
        .iter()
        .filter(|name| {
            name.len() <= MAX_CAPABILITY_LENGTH
                && announced
                    .iter()
                    .any(|value| value.as_str() == Some(name.as_str()))
        })
        .cloned()
        .collect()
}
