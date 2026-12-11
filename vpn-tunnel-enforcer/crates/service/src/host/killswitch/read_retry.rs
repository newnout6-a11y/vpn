//! A short, bounded retry before a transient Windows file-sharing error is treated as
//! unreadable machine policy. This function never reads WFP or changes any rule.
use std::io;
use std::time::Duration;

// Windows error numbers, not io::ErrorKind::PermissionDenied: a failed ACL check is final.
const ERROR_SHARING_VIOLATION: i32 = 32;
const ERROR_LOCK_VIOLATION: i32 = 33;
const RETRY_DELAYS: [Duration; 2] = [Duration::from_millis(20), Duration::from_millis(40)];

fn temporary(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Interrupted
        || matches!(
            err.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        )
}

/// The flag is true only after recovery from a transient read failure.
pub(super) fn read<T>(
    mut attempt: impl FnMut() -> io::Result<T>,
    mut wait: impl FnMut(Duration),
) -> io::Result<(T, bool)> {
    let mut previous = None;
    let mut delays = RETRY_DELAYS.into_iter();
    loop {
        match attempt() {
            Ok(value) => return Ok((value, previous.is_some())),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Do not reinterpret a previously locked policy as a confirmed first install.
                return Err(previous.unwrap_or(err));
            }
            Err(err) if temporary(&err) => {
                let Some(delay) = delays.next() else {
                    return Err(err);
                };
                previous = Some(err);
                wait(delay);
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transient_lock_retries_and_returns_the_actual_bytes() {
        for code in [ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION] {
            let bytes = br#"{"level":"off"}"#;
            let mut attempts = [Err(io::Error::from_raw_os_error(code)), Ok(bytes)].into_iter();
            let mut waits = Vec::new();
            let r = read(|| attempts.next().unwrap(), |d| waits.push(d)).unwrap();
            assert_eq!(r, (bytes, true));
            assert_eq!(waits, &RETRY_DELAYS[..1]);
        }
    }

    #[test]
    fn an_ordinary_success_or_absent_policy_never_waits() {
        assert_eq!(read(|| Ok(7), |_| panic!("waited")).unwrap(), (7, false));
        for kind in [io::ErrorKind::NotFound, io::ErrorKind::PermissionDenied] {
            let result = read(|| Err::<(), _>(io::Error::from(kind)), |_| panic!("waited"));
            assert_eq!(result.unwrap_err().kind(), kind);
        }
    }

    #[test]
    fn interrupted_reads_stop_after_the_bounded_budget() {
        let mut waits = Vec::new();
        let mut count = 0;
        let result = read(
            || {
                count += 1;
                Err::<(), _>(io::Error::from(io::ErrorKind::Interrupted))
            },
            |d| waits.push(d),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(count, 3);
        assert_eq!(waits, RETRY_DELAYS);
    }

    #[test]
    fn disappearance_after_a_lock_is_not_an_initial_not_found() {
        let mut attempts = [
            Err::<(), _>(io::Error::from_raw_os_error(ERROR_SHARING_VIOLATION)),
            Err(io::Error::from(io::ErrorKind::NotFound)),
        ]
        .into_iter();
        let result = read(|| attempts.next().unwrap(), |_| ());
        assert_eq!(
            result.unwrap_err().raw_os_error(),
            Some(ERROR_SHARING_VIOLATION)
        );
    }
}
