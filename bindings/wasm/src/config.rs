use wasm_bindgen::prelude::*;

#[derive(Clone)]
#[wasm_bindgen]
pub struct ConnectionConfig {
    pub(crate) url: String,
    pub(crate) server_certificate_hashes: Option<Vec<String>>,
    pub(crate) allow_web_transport: bool,
    pub(crate) allow_web_socket: bool,
    pub(crate) client_id: u64,
    pub(crate) max_message_size: u32,
    pub(crate) require_pq: bool,
    pub(crate) description: Option<String>,
    pub(crate) accept_eager_pipes: bool,
}

/// Newer API name for the browser connection configuration.
///
/// `ConnectionConfig` remains the concrete wasm-bindgen class for backwards
/// compatibility with the existing raw JavaScript bindings. The alias keeps
/// Rust consumers aligned with the native/WASM naming used by the public API.
pub type WasmClientConfig = ConnectionConfig;

#[wasm_bindgen]
impl ConnectionConfig {
    #[wasm_bindgen(constructor)]
    pub fn new(url: String) -> Self {
        Self {
            url,
            server_certificate_hashes: None,
            allow_web_transport: true,
            allow_web_socket: true,
            client_id: 0,
            max_message_size: 16 * 1024 * 1024,
            require_pq: true,
            description: None,
            accept_eager_pipes: false,
        }
    }

    #[wasm_bindgen(getter)]
    pub fn url(&self) -> String {
        self.url.clone()
    }

    #[wasm_bindgen(setter)]
    pub fn set_client_id(&mut self, id: u64) {
        self.client_id = id;
    }

    #[wasm_bindgen(getter)]
    pub fn client_id(&self) -> u64 {
        self.client_id
    }

    #[wasm_bindgen(setter)]
    pub fn set_server_certificate_hashes(&mut self, hashes: Vec<String>) {
        self.server_certificate_hashes = Some(hashes);
    }

    #[wasm_bindgen(setter)]
    pub fn set_allowed_transports(&mut self, allowed: Vec<String>) -> Result<(), JsValue> {
        if allowed.is_empty()
            || allowed
                .iter()
                .any(|name| !matches!(name.as_str(), "webtransport" | "websocket" | "tls-tcp"))
        {
            return Err(crate::error::js_error(
                "expected webtransport, websocket, or tls-tcp in allowed transports",
            ));
        }
        self.allow_web_transport = allowed.iter().any(|name| name == "webtransport");
        self.allow_web_socket = allowed.iter().any(|name| name == "websocket");
        Ok(())
    }

    #[wasm_bindgen(setter)]
    pub fn set_max_message_size(&mut self, max_message_size: u32) {
        self.max_message_size = max_message_size;
    }

    #[wasm_bindgen(getter)]
    pub fn max_message_size(&self) -> u32 {
        self.max_message_size
    }

    #[wasm_bindgen(setter)]
    pub fn set_require_pq(&mut self, require_pq: bool) {
        self.require_pq = require_pq;
    }

    #[wasm_bindgen(getter)]
    pub fn require_pq(&self) -> bool {
        self.require_pq
    }

    #[wasm_bindgen(setter)]
    pub fn set_description(&mut self, description: String) {
        self.description = Some(description);
    }

    #[wasm_bindgen(getter)]
    pub fn description(&self) -> Option<String> {
        self.description.clone()
    }

    /// Accept peer pipes opened without the request/response handshake.
    #[wasm_bindgen(setter)]
    pub fn set_accept_eager_pipes(&mut self, accept: bool) {
        self.accept_eager_pipes = accept;
    }

    #[wasm_bindgen(getter)]
    pub fn accept_eager_pipes(&self) -> bool {
        self.accept_eager_pipes
    }
}
