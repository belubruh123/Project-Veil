#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Msg(String),
    #[error("timed out: {0}")]
    Timeout(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// `map_err(ctx("what"))`: wrap any displayable error with context.
pub fn ctx<E: std::fmt::Display>(what: &'static str) -> impl FnOnce(E) -> Error {
    move |e| Error::Msg(format!("{what}: {e}"))
}

pub fn msg(s: impl Into<String>) -> Error {
    Error::Msg(s.into())
}
