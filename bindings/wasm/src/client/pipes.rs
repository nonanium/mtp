use wasm_bindgen::prelude::*;

use crate::client::{ConnectionState, WasmClient};
use crate::client_pipe;
use crate::error::js_error;
use crate::pipe::{PipeReader, PipeWriter};

#[wasm_bindgen]
impl WasmClient {
    pub fn set_on_pipe_request(&self, callback: Option<js_sys::Function>) {
        *self.on_pipe_request.borrow_mut() = callback;
    }

    #[wasm_bindgen]
    pub async fn create_pipe(
        &self,
        description: &str,
    ) -> Result<client_pipe::WasmPipeHandle, JsValue> {
        if self.state.get() != ConnectionState::Connected {
            return Err(js_error("not connected"));
        }
        let transport = self
            .transport
            .borrow()
            .clone()
            .ok_or_else(|| js_error("not connected"))?;

        client_pipe::wasm_create_pipe(&transport, description, &self.pending_pipe_creations).await
    }

    /// Open a writer at once; the peer must accept eager pipes.
    #[wasm_bindgen]
    pub async fn open_eager_pipe(&self, description: &str) -> Result<PipeWriter, JsValue> {
        if self.state.get() != ConnectionState::Connected {
            return Err(js_error("not connected"));
        }
        let transport = self
            .transport
            .borrow()
            .clone()
            .ok_or_else(|| js_error("not connected"))?;

        client_pipe::wasm_open_eager_pipe(&transport, description, &self.pending_pipe_creations)
            .await
    }

    #[wasm_bindgen]
    pub async fn accept_pipe(&self, pipe_id: u32) -> Result<PipeReader, JsValue> {
        if self.state.get() != ConnectionState::Connected {
            return Err(js_error("not connected"));
        }
        client_pipe::wasm_accept_pipe(pipe_id, &self.pending_pipes).await
    }

    #[wasm_bindgen]
    pub async fn deny_pipe(&self, pipe_id: u32) -> Result<(), JsValue> {
        if self.state.get() != ConnectionState::Connected {
            return Err(js_error("not connected"));
        }
        client_pipe::wasm_deny_pipe(pipe_id, &self.pending_pipes).await
    }
}
