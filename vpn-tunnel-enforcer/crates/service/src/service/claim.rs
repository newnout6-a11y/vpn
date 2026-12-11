//! Claim the machine-wide service endpoint before constructing its filter owner.
//! A second service process may read its installation, but must not adopt or tear down
//! filters of a process whose endpoint is already in use.
pub(super) fn before_protection<L, P, E>(
    claim: impl FnOnce() -> Result<L, E>,
    prepare: impl FnOnce() -> P,
) -> Result<(L, P), E> {
    let listener = claim()?;
    let protection = prepare();
    Ok((listener, protection))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, rc::Rc};
    #[test]
    fn an_occupied_endpoint_creates_no_protection_owner() {
        let calls = Cell::new(0);
        let result: Result<((), ()), &str> =
            before_protection(|| Err("occupied"), || calls.set(calls.get() + 1));
        assert_eq!(result, Err("occupied"));
        assert_eq!(calls.get(), 0);
    }
    #[test]
    fn exclusive_claim_is_still_held_while_preparing_the_owner() {
        struct Lease(Rc<Cell<bool>>);
        impl Drop for Lease {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let held = Rc::new(Cell::new(false));
        let (lease, ()) = before_protection(
            || {
                held.set(true);
                Ok::<_, ()>(Lease(Rc::clone(&held)))
            },
            || assert!(held.get()),
        )
        .unwrap();
        assert!(held.get());
        drop(lease);
        assert!(!held.get());
    }
}
