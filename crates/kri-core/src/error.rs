//! The CRI error vocabulary.
//!
//! The CRI contract names failure classes, not transports: the kubelet
//! branches on a NotFound versus an Internal error, and every runtime
//! maps those classes onto gRPC codes. The state machine reports the
//! class here so the gRPC adapter is a one-line lookup table and an
//! in-process host matches the enum directly.

use std::fmt;

/// The class of a failed CRI call. Names follow the gRPC codes the
/// standalone server reports, because that is the vocabulary the
/// kubelet's CRI client is written against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    InvalidArgument,
    NotFound,
    AlreadyExists,
    FailedPrecondition,
    Aborted,
    ResourceExhausted,
    Unimplemented,
    Internal,
    Unavailable,
    DeadlineExceeded,
    Unknown,
}

/// A failed CRI call: its class and a human-readable reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriError {
    pub code: Code,
    pub message: String,
}

impl CriError {
    /// Build an error of `code` from anything printable.
    #[must_use]
    pub fn new(code: Code, message: impl fmt::Display) -> Self {
        Self {
            code,
            message: message.to_string(),
        }
    }

    #[must_use]
    pub fn invalid_argument(message: impl fmt::Display) -> Self {
        Self::new(Code::InvalidArgument, message)
    }

    #[must_use]
    pub fn not_found(message: impl fmt::Display) -> Self {
        Self::new(Code::NotFound, message)
    }

    #[must_use]
    pub fn failed_precondition(message: impl fmt::Display) -> Self {
        Self::new(Code::FailedPrecondition, message)
    }

    #[must_use]
    pub fn unimplemented(message: impl fmt::Display) -> Self {
        Self::new(Code::Unimplemented, message)
    }

    #[must_use]
    pub fn internal(message: impl fmt::Display) -> Self {
        Self::new(Code::Internal, message)
    }

    #[must_use]
    pub fn resource_exhausted(message: impl fmt::Display) -> Self {
        Self::new(Code::ResourceExhausted, message)
    }

    #[must_use]
    pub fn deadline_exceeded(message: impl fmt::Display) -> Self {
        Self::new(Code::DeadlineExceeded, message)
    }
}

impl fmt::Display for CriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for CriError {}
