//! Small metadata replies only. A 2xx status or a valid prefix is not enough:
//! the entire response must fit, including decoded/chunked bodies, and end cleanly.
pub(crate) const ECHO_LIMIT: usize = 4096;
pub(crate) const GEO_LIMIT: usize = 64 * 1024;

#[derive(Debug)]
pub(crate) enum ReadError {
    TooLarge,
    Transport(reqwest::Error),
}

pub(crate) async fn read(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, ReadError> {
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

pub(crate) async fn text(response: reqwest::Response, limit: usize) -> Result<String, ReadError> {
    let bytes = read(response, limit).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
