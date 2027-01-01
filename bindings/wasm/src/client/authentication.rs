use wasm_bindgen::prelude::*;

use mtp_codec::{
    CommunicationType, CommunicationValue, DataType, DataValue, TypeMap, Version,
    registry::{Registry, VersionedCodec, bootstrap_type_map},
};

use crate::auth;
use crate::client::{ConnectionState, WasmClient};
use crate::config::ConnectionConfig;
use crate::error::js_error;
use crate::transport::{BootstrapError, WasmTransport};

fn server_rejection_message(outcome: &CommunicationValue) -> Option<&str> {
    (outcome.get_data(DataType::Connected) == Some(&DataValue::BoolFalse)).then(|| {
        outcome
            .get_str(DataType::ErrorMessage)
            .unwrap_or("host rejected the connection")
    })
}

fn supported_versions() -> Vec<Version> {
    let mut versions: Vec<_> = Registry::builtin().versions().cloned().collect();
    versions.sort_by(|left, right| right.cmp(left));
    versions
}

fn version_offer(versions: &[Version]) -> DataValue {
    DataValue::Array(
        versions
            .iter()
            .map(|version| DataValue::Str(version.to_string()))
            .collect(),
    )
}

fn capabilities() -> Vec<String> {
    vec![
        mtp_codec::capabilities::SYNC.into(),
        mtp_codec::capabilities::SYNC_WRITE.into(),
        mtp_codec::capabilities::SYNC_WINDOW.into(),
    ]
}

fn select_codec(
    selection: CommunicationValue,
    bootstrap: &TypeMap,
    offered: &[Version],
) -> Result<(Version, VersionedCodec), JsValue> {
    if Some(selection.get_type()) == CommunicationType::ErrorBadVersion.try_to_id(bootstrap) {
        if selection.get_data(DataType::Error)
            == Some(&DataValue::Str("dictionary_mismatch".into()))
        {
            return Err(js_error("incompatible type-map dictionary"));
        }
        return Err(js_error(
            "host does not support an offered protocol version",
        ));
    }
    if let Some(message) = server_rejection_message(&selection) {
        return Err(js_error(message));
    }
    let expected = CommunicationType::IdentificationResponse
        .try_to_id(bootstrap)
        .ok_or_else(|| js_error("bootstrap response is unavailable"))?;
    if selection.get_type() != expected
        || selection.get_data(DataType::Connected) != Some(&DataValue::BoolTrue)
    {
        return Err(js_error("host did not return a version selection"));
    }
    let version = match selection.get_data(DataType::Version) {
        Some(DataValue::Str(version)) => Version::parse(version),
        _ => None,
    }
    .ok_or_else(|| js_error("host returned an invalid negotiated protocol version"))?;
    if !offered.contains(&version) {
        return Err(js_error(
            "host selected a protocol version the client did not offer",
        ));
    }
    let codec = VersionedCodec::for_version(Registry::builtin(), version.clone())
        .ok_or_else(|| js_error("host returned an unsupported negotiated protocol version"))?
        .with_capabilities(mtp_codec::capabilities::negotiate(
            &selection,
            &capabilities(),
        ));
    mtp_codec::dictionary::verify_selection(&selection, codec.type_map())
        .map_err(|error| js_error(error.to_string()))?;
    Ok((version, codec))
}

async fn send_opening(
    transport: &WasmTransport,
    opening: &CommunicationValue,
    bootstrap: &TypeMap,
    offered: &[Version],
) -> Result<(Version, VersionedCodec), BootstrapError> {
    transport.set_type_map(bootstrap);
    transport.sender.send(opening).await?;
    let selection = transport.receiver.receive().await?;
    let (version, codec) = select_codec(selection, bootstrap, offered)?;
    transport.set_type_map(codec.type_map());
    transport.set_capabilities(codec.capabilities());
    Ok((version, codec))
}

fn read_guest_acceptance(
    outcome: CommunicationValue,
    negotiated_version: &Version,
    codec: &VersionedCodec,
) -> Result<u64, JsValue> {
    let tm = codec.type_map();
    if Some(outcome.get_type()) == CommunicationType::ErrorBadVersion.try_to_id(tm) {
        return Err(js_error(
            outcome
                .get_str(DataType::ErrorMessage)
                .unwrap_or("host does not support this protocol version"),
        ));
    }
    if let Some(message) = server_rejection_message(&outcome) {
        return Err(js_error(message));
    }
    mtp_codec::dictionary::verify_selection(&outcome, tm)
        .map_err(|error| js_error(error.to_string()))?;
    let version = outcome
        .get_str(DataType::Version)
        .and_then(Version::parse)
        .ok_or_else(|| js_error("host omitted a valid negotiated protocol version"))?;
    if &version != negotiated_version {
        return Err(js_error("host changed the negotiated protocol version"));
    }
    let expected = CommunicationType::IdentificationResponse
        .try_to_id(tm)
        .ok_or_else(|| js_error("IdentificationResponse is absent from the type map"))?;
    if outcome.get_type() != expected
        || outcome.get_data(DataType::Connected) != Some(&DataValue::BoolTrue)
    {
        return Err(js_error(
            outcome
                .get_str(DataType::ErrorMessage)
                .unwrap_or("host rejected the connection"),
        ));
    }
    match outcome.get_data(DataType::Id) {
        Some(DataValue::UnsignedNumber(id)) => {
            u64::try_from(*id).map_err(|_| js_error("assigned ID is out of range"))
        }
        _ => Err(js_error("host omitted the assigned client ID")),
    }
}

impl WasmClient {
    async fn discover_opening<T>(
        &self,
        config: &ConnectionConfig,
        generation: u32,
        mut bootstrap: impl AsyncFnMut(&WasmTransport) -> Result<T, BootstrapError>,
    ) -> Result<(WasmTransport, T), JsValue> {
        let current = || self.connection_generation.get() == generation;
        let result = WasmTransport::connect_with_bootstrap(
            config,
            self.receive_decode_limits(),
            current,
            async |transport| {
                if !self.install_attempt_transport(transport, generation) {
                    return Err(js_error("connection attempt superseded").into());
                }
                bootstrap(transport).await
            },
        )
        .await;
        if result.is_err() && current() {
            self.attempt_transport.borrow_mut().take();
            self.set_state(ConnectionState::Disconnected);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_authenticated(
        &self,
        config: &ConnectionConfig,
        generation: u32,
        host_pk: &mtp_crypto::PublicKeyBundle,
        client_id: Option<u64>,
        public_key_bytes: Vec<u8>,
        client_has_pq_key: bool,
    ) -> Result<(WasmTransport, (Version, VersionedCodec, u128)), JsValue> {
        let bootstrap = bootstrap_type_map();
        let offered = supported_versions();
        let (kind, context) = if client_id.is_some() {
            (CommunicationType::Identification, "auth_connect challenge")
        } else {
            (CommunicationType::Register, "auth_register challenge")
        };
        let dictionary = mtp_codec::dictionary::offer(&offered)
            .map_err(|error| js_error(error.to_string()))
            .inspect_err(|_| {
                self.set_state_if_current(generation, ConnectionState::Disconnected)
            })?;
        let mut hello = CommunicationValue::new_with_type_map(kind, &bootstrap)
            .add_typed_default(DataType::Version, version_offer(&offered))
            .add_typed_default(DataType::DictionaryFingerprint, dictionary)
            .add_typed_default(DataType::PublicKeys, DataValue::Bytes(public_key_bytes));
        if let Some(id) = client_id {
            hello = hello.add_typed_default(DataType::Id, DataValue::UnsignedNumber(id.into()));
        }
        if let Some(description) = &config.description {
            hello =
                hello.add_typed_default(DataType::Description, DataValue::Str(description.clone()));
        }
        if let Some(capabilities) = mtp_codec::capabilities::encode(&capabilities()) {
            hello = hello.add_typed_default(DataType::PeerCapabilities, capabilities);
        }

        self.discover_opening(config, generation, async |transport| {
            let (version, codec) = send_opening(transport, &hello, &bootstrap, &offered).await?;
            let challenge = transport.receiver.receive().await?;
            let server_challenge = verify_challenge(
                &challenge,
                codec.type_map(),
                host_pk,
                client_id.unwrap_or(0),
                context,
                config.require_pq,
                client_has_pq_key,
            )?;
            Ok((version, codec, server_challenge))
        })
        .await
    }
}

#[wasm_bindgen]
#[allow(deprecated)]
impl WasmClient {
    pub async fn connect(&self, config: &ConnectionConfig) -> Result<(), JsValue> {
        self.connect_owned(config.clone()).await
    }

    #[wasm_bindgen(js_name = connectOwned)]
    pub async fn connect_owned(&self, config: ConnectionConfig) -> Result<(), JsValue> {
        let generation = self.begin_connection();
        let bootstrap = bootstrap_type_map();
        let offered = supported_versions();
        let dictionary = mtp_codec::dictionary::offer(&offered)
            .map_err(|error| js_error(error.to_string()))
            .inspect_err(|_| {
                self.set_state_if_current(generation, ConnectionState::Disconnected)
            })?;
        let mut ident =
            CommunicationValue::new_with_type_map(CommunicationType::Identification, &bootstrap)
                .add_typed_default(DataType::Version, version_offer(&offered))
                .add_typed_default(DataType::DictionaryFingerprint, dictionary)
                .add_typed_default(
                    DataType::Id,
                    DataValue::UnsignedNumber(config.client_id.into()),
                );
        if let Some(description) = &config.description {
            ident =
                ident.add_typed_default(DataType::Description, DataValue::Str(description.clone()));
        }
        if let Some(capabilities) = mtp_codec::capabilities::encode(&capabilities()) {
            ident = ident.add_typed_default(DataType::PeerCapabilities, capabilities);
        }
        let (transport, assigned_id) = self
            .discover_opening(&config, generation, async |transport| {
                let (version, codec) =
                    send_opening(transport, &ident, &bootstrap, &offered).await?;
                let outcome = transport.receiver.receive().await?;
                Ok(read_guest_acceptance(outcome, &version, &codec)?)
            })
            .await?;
        if !self.start_receive_loop(transport, generation, assigned_id) {
            return Err(js_error("connection attempt superseded"));
        }
        Ok(())
    }

    #[wasm_bindgen]
    #[deprecated(
        note = "use the SDK authentication methods; this raw method remains for compatibility"
    )]
    pub async fn auth_connect(
        &self,
        config: &ConnectionConfig,
        host_public_key_bytes: &[u8],
        keyring_bytes: &[u8],
        client_id: u64,
    ) -> Result<u64, JsValue> {
        self.auth_connect_owned(
            config.clone(),
            host_public_key_bytes.to_vec(),
            keyring_bytes.to_vec(),
            client_id,
        )
        .await
    }

    #[wasm_bindgen(js_name = authConnectOwned)]
    pub async fn auth_connect_owned(
        &self,
        config: ConnectionConfig,
        host_public_key_bytes: Vec<u8>,
        keyring_bytes: Vec<u8>,
        client_id: u64,
    ) -> Result<u64, JsValue> {
        let generation = self.begin_connection();

        let host_pk = match mtp_crypto::PublicKeyBundle::from_bytes(&host_public_key_bytes) {
            Ok(value) => value,
            Err(error) => {
                let error = js_error(format!("invalid host public key: {}", error));
                self.set_state_if_current(generation, ConnectionState::Disconnected);
                return Err(error);
            }
        };
        let keyring = match mtp_crypto::Keyring::from_bytes(&keyring_bytes) {
            Ok(value) => value,
            Err(error) => {
                let error = js_error(format!("invalid keyring: {}", error));
                self.set_state_if_current(generation, ConnectionState::Disconnected);
                return Err(error);
            }
        };

        let public_key_bytes = keyring
            .public_key_bundle()
            .try_as_bytes()
            .map_err(|error| js_error(format!("public key serialization failed: {error}")))
            .inspect_err(|_| {
                self.set_state_if_current(generation, ConnectionState::Disconnected)
            })?;

        let (transport, (negotiated_version, handshake_codec, server_challenge)) = self
            .open_authenticated(
                &config,
                generation,
                &host_pk,
                Some(client_id),
                public_key_bytes,
                !keyring.sig_pq_secret_key.as_bytes().is_empty(),
            )
            .await?;
        let tm = handshake_codec.type_map().clone();
        let version_str = negotiated_version.to_string();

        let result = async {
            let client_nonce = auth::random_nonce()?;

            let proof_payload = mtp_crypto::auth::login_proof_payload(
                &version_str,
                config.description.as_deref(),
                client_id,
                server_challenge,
                client_nonce,
            );
            let proof =
                auth::signed_challenge_response_bytes(&keyring, &proof_payload, client_nonce, &tm)?;
            transport.send_frame(&proof).await?;

            let response = transport.read_one_frame().await?;
            let resp_comm = CommunicationValue::try_from_bytes_with_type_map_and_limits(
                &response,
                &tm,
                transport.decode_limits(),
            )
            .map_err(|e| js_error(format!("parse response: {}", e)))?;
            if let Some(message) = server_rejection_message(&resp_comm) {
                return Err(js_error(message));
            }
            let returned_version = match resp_comm.get_data(DataType::Version) {
                Some(DataValue::Str(version)) => mtp_codec::Version::parse(version)
                    .ok_or_else(|| js_error("host returned an invalid negotiated version"))?,
                _ => return Err(js_error("host omitted the negotiated version")),
            };
            if returned_version != negotiated_version {
                return Err(js_error("host changed the negotiated protocol version"));
            }
            let tm = handshake_codec.type_map();
            let resp_type = resp_comm.get_type();
            let expected_type = CommunicationType::IdentificationResponse
                .try_to_id(tm)
                .ok_or_else(|| js_error("IdentificationResponse is absent from the type map"))?;
            if resp_type != expected_type {
                self.set_state_if_current(generation, ConnectionState::Disconnected);
                return Err(auth::unexpected_response_type_error(
                    "auth_connect",
                    expected_type,
                    resp_type,
                    &response,
                    &resp_comm,
                ));
            }

            if resp_comm.get_data(DataType::Connected) != Some(&DataValue::BoolTrue) {
                self.set_state_if_current(generation, ConnectionState::Disconnected);
                return Err(js_error(
                    resp_comm
                        .get_str(DataType::ErrorMessage)
                        .unwrap_or("host rejected authentication"),
                ));
            }

            if let Err(e) = auth::verify_host_final(
                &resp_comm,
                &host_pk,
                config.description.as_deref(),
                client_id,
                client_nonce,
                server_challenge,
                config.require_pq,
            ) {
                self.set_state_if_current(generation, ConnectionState::Disconnected);
                return Err(e);
            }

            let assigned_id = match resp_comm.get_data(DataType::Id) {
                Some(DataValue::UnsignedNumber(n)) => match u64::try_from(*n) {
                    Ok(id) => id,
                    Err(_) => {
                        self.set_state_if_current(generation, ConnectionState::Disconnected);
                        return Err(js_error("assigned ID is out of range"));
                    }
                },
                _ => {
                    self.set_state_if_current(generation, ConnectionState::Disconnected);
                    return Err(js_error("missing assigned ID"));
                }
            };

            if !self.start_receive_loop(transport.clone(), generation, assigned_id) {
                return Err(js_error("connection attempt superseded"));
            }

            Ok(assigned_id)
        }
        .await;
        if let Err(error) = &result {
            self.abort_attempt(&transport, generation);
            let _ = error;
        }
        result
    }

    #[wasm_bindgen]
    #[deprecated(
        note = "use the SDK registration methods; this raw method remains for compatibility"
    )]
    pub async fn auth_register(
        &self,
        config: &ConnectionConfig,
        host_public_key_bytes: &[u8],
        keyring_bytes: &[u8],
    ) -> Result<u64, JsValue> {
        self.auth_register_owned(
            config.clone(),
            host_public_key_bytes.to_vec(),
            keyring_bytes.to_vec(),
        )
        .await
    }

    #[wasm_bindgen(js_name = authRegisterOwned)]
    pub async fn auth_register_owned(
        &self,
        config: ConnectionConfig,
        host_public_key_bytes: Vec<u8>,
        keyring_bytes: Vec<u8>,
    ) -> Result<u64, JsValue> {
        let generation = self.begin_connection();

        let host_pk = match mtp_crypto::PublicKeyBundle::from_bytes(&host_public_key_bytes) {
            Ok(value) => value,
            Err(error) => {
                let error = js_error(format!("invalid host public key: {}", error));
                self.set_state_if_current(generation, ConnectionState::Disconnected);
                return Err(error);
            }
        };
        let keyring = match mtp_crypto::Keyring::from_bytes(&keyring_bytes) {
            Ok(value) => value,
            Err(error) => {
                let error = js_error(format!("invalid keyring: {}", error));
                self.set_state_if_current(generation, ConnectionState::Disconnected);
                return Err(error);
            }
        };

        let pk_bytes = keyring
            .public_key_bundle()
            .try_as_bytes()
            .map_err(|error| js_error(format!("public key serialization failed: {error}")))
            .inspect_err(|_| {
                self.set_state_if_current(generation, ConnectionState::Disconnected)
            })?;

        let (transport, (negotiated_version, handshake_codec, server_challenge)) = self
            .open_authenticated(
                &config,
                generation,
                &host_pk,
                None,
                pk_bytes.clone(),
                !keyring.sig_pq_secret_key.as_bytes().is_empty(),
            )
            .await?;
        let tm = handshake_codec.type_map().clone();
        let version_str = negotiated_version.to_string();

        let result = async {
            let client_nonce = auth::random_nonce()?;

            let proof_payload = mtp_crypto::auth::register_proof_payload(
                &version_str,
                config.description.as_deref(),
                &pk_bytes,
                server_challenge,
                client_nonce,
            );
            let proof =
                auth::signed_challenge_response_bytes(&keyring, &proof_payload, client_nonce, &tm)?;
            transport.send_frame(&proof).await?;

            let response = transport.read_one_frame().await?;
            let resp_comm = CommunicationValue::try_from_bytes_with_type_map_and_limits(
                &response,
                &tm,
                transport.decode_limits(),
            )
            .map_err(|e| js_error(format!("parse response: {}", e)))?;
            if let Some(message) = server_rejection_message(&resp_comm) {
                return Err(js_error(message));
            }
            let returned_version = match resp_comm.get_data(DataType::Version) {
                Some(DataValue::Str(version)) => mtp_codec::Version::parse(version)
                    .ok_or_else(|| js_error("host returned an invalid negotiated version"))?,
                _ => return Err(js_error("host omitted the negotiated version")),
            };
            if returned_version != negotiated_version {
                return Err(js_error("host changed the negotiated protocol version"));
            }
            let tm = handshake_codec.type_map();
            let resp_type = resp_comm.get_type();
            let expected_type = CommunicationType::RegisterResponse
                .try_to_id(tm)
                .ok_or_else(|| js_error("RegisterResponse is absent from the type map"))?;
            if resp_type != expected_type {
                self.set_state_if_current(generation, ConnectionState::Disconnected);
                return Err(auth::unexpected_response_type_error(
                    "auth_register",
                    expected_type,
                    resp_type,
                    &response,
                    &resp_comm,
                ));
            }

            if resp_comm.get_data(DataType::Connected) != Some(&DataValue::BoolTrue) {
                self.set_state_if_current(generation, ConnectionState::Disconnected);
                return Err(js_error(
                    resp_comm
                        .get_str(DataType::ErrorMessage)
                        .unwrap_or("host rejected registration"),
                ));
            }

            let assigned_id = match resp_comm.get_data(DataType::Id) {
                Some(DataValue::UnsignedNumber(n)) => match u64::try_from(*n) {
                    Ok(id) => id,
                    Err(_) => {
                        self.set_state_if_current(generation, ConnectionState::Disconnected);
                        return Err(js_error("assigned ID is out of range"));
                    }
                },
                _ => {
                    self.set_state_if_current(generation, ConnectionState::Disconnected);
                    return Err(js_error("missing assigned ID"));
                }
            };

            if let Err(e) = auth::verify_host_final(
                &resp_comm,
                &host_pk,
                config.description.as_deref(),
                assigned_id,
                client_nonce,
                server_challenge,
                config.require_pq,
            ) {
                self.set_state_if_current(generation, ConnectionState::Disconnected);
                return Err(e);
            }

            if !self.start_receive_loop(transport.clone(), generation, assigned_id) {
                return Err(js_error("connection attempt superseded"));
            }

            Ok(assigned_id)
        }
        .await;
        if let Err(error) = &result {
            self.abort_attempt(&transport, generation);
            let _ = error;
        }
        result
    }
}

fn verify_challenge(
    challenge: &CommunicationValue,
    tm: &TypeMap,
    host_pk: &mtp_crypto::PublicKeyBundle,
    bound_id: u64,
    context: &str,
    require_pq: bool,
    client_has_pq_key: bool,
) -> Result<u128, JsValue> {
    if let Some(message) = server_rejection_message(challenge) {
        return Err(js_error(message));
    }
    let expected = CommunicationType::Challenge
        .try_to_id(tm)
        .ok_or_else(|| js_error("Challenge is absent from the type map"))?;
    if challenge.get_type() != expected {
        let bytes = challenge
            .to_bytes()
            .map_err(|error| js_error(error.to_string()))?;
        return Err(auth::unexpected_response_type_error(
            context,
            expected,
            challenge.get_type(),
            &bytes,
            challenge,
        ));
    }
    let server_challenge = match challenge.get_data(DataType::ServerNonce) {
        Some(DataValue::UnsignedNumber(n)) => *n,
        _ => return Err(js_error("missing server challenge")),
    };
    if challenge.get_data(DataType::RequirePq) == Some(&DataValue::BoolTrue) && !client_has_pq_key {
        return Err(js_error(
            "host requires post-quantum authentication but the client PQ key is absent",
        ));
    }
    auth::verify_host_challenge(
        challenge,
        tm,
        host_pk,
        bound_id,
        server_challenge,
        require_pq,
    )?;
    Ok(server_challenge)
}

#[cfg(test)]
mod tests {
    use super::{server_rejection_message, supported_versions, version_offer};
    use mtp_codec::{
        CommunicationType, CommunicationValue, DataType, DataValue,
        registry::{Registry, VersionedCodec},
    };

    #[test]
    fn reports_rejection_reason_without_a_negotiated_version() {
        let response = CommunicationValue::new(CommunicationType::IdentificationResponse)
            .add_typed_default(DataType::Connected, DataValue::BoolFalse)
            .add_typed_default(
                DataType::ErrorMessage,
                DataValue::Str("authentication handshake timed out".into()),
            );

        assert_eq!(
            server_rejection_message(&response),
            Some("authentication handshake timed out")
        );
    }

    #[test]
    fn opening_version_is_a_non_empty_offer() {
        let versions = supported_versions();
        let codec = VersionedCodec::for_version(
            Registry::builtin(),
            versions.first().cloned().expect("version must exist"),
        )
        .expect("protocol version must be registered");
        let bytes = CommunicationValue::new_with_type_map(
            CommunicationType::Identification,
            codec.type_map(),
        )
        .add_typed_default(DataType::Version, version_offer(&versions))
        .to_bytes()
        .expect("opening frame must encode");
        let decoded = CommunicationValue::try_from_bytes_with(&bytes, codec.type_map())
            .expect("opening frame must decode");

        let Some(DataValue::Array(versions)) = decoded.get_data(DataType::Version) else {
            panic!("opening version must be an array");
        };
        assert!(matches!(
            versions.as_slice(),
            [DataValue::Str(version), ..] if !version.is_empty()
        ));
    }
}
