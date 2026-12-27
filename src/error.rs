use std::fmt;

#[derive(Debug)]
pub(crate) enum Error {
    Usage(String),
    Runtime(String),
    TempFail(String),
}

impl Error {
    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }

    pub(crate) fn runtime(message: impl Into<String>) -> Self {
        Self::Runtime(message.into())
    }

    pub(crate) fn tempfail(message: impl Into<String>) -> Self {
        Self::TempFail(message.into())
    }

    pub(crate) const fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::Runtime(_) => 1,
            Self::TempFail(_) => 75,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) | Self::Runtime(message) | Self::TempFail(message) => {
                formatter.write_str(message)
            }
        }
    }
}
