use thiserror::Error;

/// Errors that can occur while parsing a DMARC aggregate report.
#[derive(Debug, Error)]
pub enum Error {
    /// The XML is malformed or does not conform to the DMARC report schema.
    #[error("failed to parse DMARC report XML: {0}")]
    Parse(#[source] ParseError),

    /// The input bytes are not valid UTF-8.
    #[error("input is not valid UTF-8: {0}")]
    Utf8(#[from] std::str::Utf8Error),
}

/// The reason that the XML of a report is not correct.
///
/// To read the reason, use the [`Display`](std::fmt::Display) output.
// Do not add `#[from]` or a public field here. Each one makes a type of
// quick-xml part of the public API, and then each breaking release of
// quick-xml is also a breaking release of this crate.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct ParseError(pub(crate) quick_xml::DeError);
