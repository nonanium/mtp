/// Transports supported by the native client and standalone host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProtocol {
    WebTransport,
    WebSocket,
    TlsTcp,
}

/// Protocols a client can try or a host can accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportSet(u8);

impl TransportSet {
    pub const WEB_TRANSPORT: Self = Self(1);
    pub const WEB_SOCKET: Self = Self(2);
    pub const TLS_TCP: Self = Self(4);
    pub const ALL: Self = Self(Self::WEB_TRANSPORT.0 | Self::WEB_SOCKET.0 | Self::TLS_TCP.0);

    pub const fn contains(self, protocol: TransportProtocol) -> bool {
        self.0 & Self::of(protocol).0 != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    const fn of(protocol: TransportProtocol) -> Self {
        match protocol {
            TransportProtocol::WebTransport => Self::WEB_TRANSPORT,
            TransportProtocol::WebSocket => Self::WEB_SOCKET,
            TransportProtocol::TlsTcp => Self::TLS_TCP,
        }
    }
}

impl Default for TransportSet {
    fn default() -> Self {
        Self::ALL
    }
}

impl FromIterator<TransportProtocol> for TransportSet {
    fn from_iter<I: IntoIterator<Item = TransportProtocol>>(protocols: I) -> Self {
        protocols
            .into_iter()
            .fold(Self(0), |set, protocol| Self(set.0 | Self::of(protocol).0))
    }
}
