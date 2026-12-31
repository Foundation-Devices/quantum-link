use std::{fmt, io};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Codec(ql_codec::Error),
    InvalidFrame,
    FrameTooLarge,
    AuthenticationFailed,
    ExpiredCookie,
    WrongConnection,
    InvalidHandshake,
    NonceExhausted,
    UnexpectedRecord,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => error.fmt(f),
            Self::InvalidFrame => f.write_str("invalid frame"),
            Self::FrameTooLarge => f.write_str("frame exceeds transport limit"),
            Self::AuthenticationFailed => f.write_str("authentication failed"),
            Self::ExpiredCookie => f.write_str("expired attachment cookie"),
            Self::WrongConnection => f.write_str("attachment cookie belongs to another connection"),
            Self::InvalidHandshake => f.write_str("invalid handshake"),
            Self::NonceExhausted => f.write_str("nonce counter exhausted"),
            Self::UnexpectedRecord => f.write_str("unexpected router record"),
        }
    }
}

impl std::error::Error for Error {}

impl From<ql_codec::Error> for Error {
    fn from(error: ql_codec::Error) -> Self {
        Self::Codec(error)
    }
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        let kind = match error {
            Error::FrameTooLarge => io::ErrorKind::InvalidInput,
            Error::AuthenticationFailed | Error::ExpiredCookie | Error::WrongConnection => {
                io::ErrorKind::PermissionDenied
            }
            Error::NonceExhausted => io::ErrorKind::Other,
            Error::Codec(_)
            | Error::InvalidFrame
            | Error::InvalidHandshake
            | Error::UnexpectedRecord => io::ErrorKind::InvalidData,
        };
        Self::new(kind, error)
    }
}
