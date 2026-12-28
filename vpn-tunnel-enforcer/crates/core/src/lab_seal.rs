//! Test-only, non-Windows stand-in for the OS wrapping primitive. This tests the real
//! document, migration and IPC call sites with synthetic values. It cannot open DPAPI
//! blobs and is deliberately unable to read its own output after this process exits.
//! It is not a storage backend, nor evidence of Windows DPAPI behavior.
use std::sync::OnceLock;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("portable test envelope unavailable")]
pub struct Error;

fn cipher() -> Result<&'static Aes256Gcm, Error> {
    static KEY: OnceLock<Result<Aes256Gcm, Error>> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut key[..]).map_err(|_| Error)?;
        Aes256Gcm::new_from_slice(&key[..]).map_err(|_| Error)
    })
    .as_ref()
    .map_err(|_| Error)
}

pub(crate) fn protect(plain: &[u8], entropy: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    let mut nonce = Nonce::<Aes256Gcm>::default();
    getrandom::fill(&mut nonce[..]).map_err(|_| Error)?;
    let data = Payload {
        msg: plain,
        aad: entropy.unwrap_or_default(),
    };
    let mut sealed = nonce.to_vec();
    sealed.extend(cipher()?.encrypt(&nonce, data).map_err(|_| Error)?);
    Ok(sealed)
}

pub(crate) fn unprotect(
    sealed: &[u8],
    entropy: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (nonce, msg) = sealed.split_at_checked(12).ok_or(Error)?;
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce).map_err(|_| Error)?;
    let data = Payload {
        msg,
        aad: entropy.unwrap_or_default(),
    };
    cipher()?
        .decrypt(&nonce, data)
        .map(Zeroizing::new)
        .map_err(|_| Error)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn temporary_lab_envelope_requires_the_correct_context() {
        let msg = b"synthetic fixture";
        let a = protect(msg, Some(b"fixture")).unwrap();
        assert_ne!(a, protect(msg, Some(b"fixture")).unwrap());
        assert_eq!(&**unprotect(&a, Some(b"fixture")).unwrap(), msg);
        assert!(unprotect(&a, None).is_err());
        assert!(unprotect(b"partial", None).is_err());
        let sealed = crate::secret::Secret::new("temporary");
        assert!(sealed.sealed().unwrap().starts_with("lab-dpapi:v1:"));
        assert!(crate::secret::Secret::from_stored("dpapi:v1:AAAA".into()).is_locked());
    }
}
