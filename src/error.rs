use std::io;
#[derive(Debug)]
pub enum Error {
    Invalid,
    Unauthorized,
    Stale,
    Busy,
    Replay,
    Conflict,
    Missing,
    Limit,
    Poisoned,
    Corrupt,
    TransportUnknown,
    TimeEvidenceRequired,
    TimeEvidenceInvalid,
    Core(loxi_core::Error),
    Io(io::Error),
}
impl From<loxi_core::Error> for Error {
    fn from(v: loxi_core::Error) -> Self {
        Self::Core(v)
    }
}
impl From<io::Error> for Error {
    fn from(v: io::Error) -> Self {
        Self::Io(v)
    }
}
pub type Result<T> = std::result::Result<T, Error>;
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never echo untrusted payloads or credential data.
        write!(
            f,
            "{}",
            match self {
                Self::Invalid => "invalid",
                Self::Unauthorized => "unauthorized",
                Self::Stale => "stale",
                Self::Busy => "busy",
                Self::Replay => "replay",
                Self::Conflict => "conflict",
                Self::Missing => "missing",
                Self::Limit => "limit",
                Self::Poisoned => "poisoned",
                Self::Corrupt => "corrupt",
                Self::TransportUnknown => "transport_unknown",
                Self::TimeEvidenceRequired => "time_evidence_required",
                Self::TimeEvidenceInvalid => "time_evidence_invalid",
                Self::Core(_) => "core_invalid",
                Self::Io(_) => "io",
            }
        )
    }
}
impl std::error::Error for Error {}
