//! Small metadata replies only. A 2xx status or a valid prefix is not enough:
//! the entire response must fit, including decoded/chunked bodies, and end cleanly.

/// Address and small IP metadata responses.
pub const ECHO_LIMIT: usize = 4096;
/// Country and ASN metadata responses.
pub const GEO_LIMIT: usize = 64 * 1024;

/// Reject oversized and incomplete replies separately from malformed data.
#[derive(Debug)]
pub enum ReadError {
    /// The advertised or received length exceeds the caller's limit.
    TooLarge,
    /// The body stream failed before a clean end.
    Transport(reqwest::Error),
}

/// Read no more than `limit` bytes and require the complete body.
pub async fn read(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, ReadError> {
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(ReadError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(ReadError::Transport)? {
        if chunk.len() > limit - body.len() {
            return Err(ReadError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// As [`read`], decoding UTF-8 with replacement for malformed characters.
pub async fn text(response: reqwest::Response, limit: usize) -> Result<String, ReadError> {
    let bytes = read(response, limit).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
