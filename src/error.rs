use std::{error, fmt, io};

/// Why opening or reading an MDict file failed.
#[derive(Debug)]
pub enum Error {
    /// The file or one of its blocks could not be read.
    Io(io::Error),
    /// The file is not a valid MDict file.
    Format(String),
    /// The file uses a feature this crate does not support.
    Unsupported(String),
    /// A required header field is missing.
    MissingField(&'static str),
}

impl Error {
    pub(crate) fn format(message: impl Into<String>) -> Self {
        Self::Format(message.into())
    }

    pub(crate) fn unsupported(message: impl Into<String>) -> Self {
        Self::Unsupported(message.into())
    }

    pub(crate) fn missing(field: &'static str) -> Self {
        Self::MissingField(field)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Format(message) => write!(f, "invalid MDict file: {message}"),
            Self::Unsupported(message) => write!(f, "unsupported MDict feature: {message}"),
            Self::MissingField(field) => {
                write!(f, "invalid MDict file: missing header field {field}")
            }
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// The result type of this crate.
pub type Result<T> = std::result::Result<T, Error>;
