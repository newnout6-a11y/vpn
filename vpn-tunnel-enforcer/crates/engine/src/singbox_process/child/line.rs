//! Framing the stdout and stderr streams. A ring cap alone does not bound read_until:
//! the child can write a long line, or never terminate it at all.
use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

pub(super) const MAX_LINE_BYTES: usize = 8 * 1024;
pub(super) const OMITTED: &str = "[oversized engine output line omitted]";

/// Read one whole record, retaining at most 8 KiB plus a possible CR from CRLF.
/// Drain overlong records through the next LF: emitting a prefix could leave a partial
/// credential that no longer matches the scrubber, or spuriously mark the engine ready.
pub(super) async fn next<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    bytes: &mut Vec<u8>,
) -> io::Result<Option<String>> {
    bytes.clear();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if bytes.is_empty() && !oversized {
                return Ok(None);
            }
            break;
        }
        let end = available.iter().position(|b| *b == b'\n');
        let n = end.unwrap_or(available.len());
        if !oversized {
            if n > MAX_LINE_BYTES + 1 - bytes.len() {
                oversized = true;
                bytes.clear();
            } else {
                bytes.extend_from_slice(&available[..n]);
            }
        }
        reader.consume(n + usize::from(end.is_some()));
        if end.is_some() {
            break;
        }
    }
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    if oversized || bytes.len() > MAX_LINE_BYTES {
        return Ok(Some(OMITTED.into()));
    }
    let text = String::from_utf8_lossy(bytes);
    // Lossy conversion may expand invalid input beyond the original byte count.
    Ok(Some(if text.len() > MAX_LINE_BYTES {
        OMITTED.into()
    } else {
        text.into_owned()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn crlf_boundary_utf8_and_unterminated_final_line() {
        let exact = "я".repeat(MAX_LINE_BYTES / 2);
        let input = format!("{exact}\r\n\n{exact}x\nlast");
        let mut reader = BufReader::with_capacity(3, input.as_bytes());
        let mut buf = Vec::new();
        for wanted in [&*exact, "", OMITTED, "last"] {
            assert_eq!(
                next(&mut reader, &mut buf).await.unwrap().as_deref(),
                Some(wanted)
            );
        }
        assert_eq!(next(&mut reader, &mut buf).await.unwrap(), None);
    }

    #[tokio::test]
    async fn long_pipe_record_drains_then_recovers_without_growing() {
        let (source, mut sink) = tokio::io::duplex(511);
        let writer = tokio::spawn(async move {
            sink.write_all(b"sing-box started (not a complete record) secret")
                .await
                .unwrap();
            for _ in 0..256 {
                sink.write_all(&[b'x'; MAX_LINE_BYTES]).await.unwrap();
            }
            sink.write_all(b"tail\ncomplete\r\n").await.unwrap();
        });
        let mut reader = BufReader::new(source);
        let mut buf = Vec::with_capacity(MAX_LINE_BYTES + 1);
        let original = buf.capacity();
        assert_eq!(
            next(&mut reader, &mut buf).await.unwrap().as_deref(),
            Some(OMITTED)
        );
        assert_eq!(buf.capacity(), original);
        assert!(buf.is_empty());
        assert_eq!(
            next(&mut reader, &mut buf).await.unwrap().as_deref(),
            Some("complete")
        );
        assert_eq!(next(&mut reader, &mut buf).await.unwrap(), None);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn invalid_utf8_and_oversized_eof_do_not_produce_fragments() {
        for data in [vec![b'a'; MAX_LINE_BYTES + 2], vec![0xff; MAX_LINE_BYTES]] {
            let mut reader = data.as_slice();
            let mut buf = Vec::new();
            assert_eq!(
                next(&mut reader, &mut buf).await.unwrap().as_deref(),
                Some(OMITTED)
            );
            assert_eq!(next(&mut reader, &mut buf).await.unwrap(), None);
        }
        let mut short = &b"x\xffy\n"[..];
        assert_eq!(
            next(&mut short, &mut Vec::new()).await.unwrap().as_deref(),
            Some("x�y")
        );
    }
}
