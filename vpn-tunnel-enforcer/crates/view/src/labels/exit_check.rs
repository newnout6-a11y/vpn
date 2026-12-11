//! What the session's exit reads say under the exit address (p-fix-connectlive, the owner's
//! VERIFY report of 15.11): which reader answered and how fast, when the exit was last checked
//! while a read gets no answer, and how long the reads have failed once that outlasts the
//! app's grace. Ages are read at `now`, so the line counts on between reads.
use vpnte_base::Msg;
use vpnte_base::types::UnixMs;

use crate::fmt::{elapsed_ms, rounded_units};

/// The exit monitor's reads behind the exit line; the app fills it for a running session.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExitCheck {
    /// The latest read answered: who (a short name, «ipify») and how fast.
    pub answered: Option<(String, u64)>,
    /// When the last read that showed the session's exit ended (wall clock).
    pub passed_at: Option<UnixMs>,
    /// The latest read got no answer.
    pub failed: bool,
}

impl ExitCheck {
    /// «ответ ipify за 420 мс» after a read that answered.
    pub fn answer(&self) -> Option<Msg> {
        let (reader, ms) = self.answered.as_ref()?;
        let msg = if *ms < 1_000 {
            Msg::new("view.exit.answer.ms").arg("ms", ms)
        } else {
            let tenths = rounded_units(*ms, 100);
            Msg::new("view.exit.answer.seconds")
                .arg("whole", tenths / 10)
                .arg("tenth", tenths % 10)
        };
        Some(msg.arg("reader", reader))
    }

    /// «проверено 40 с назад»: a read failed, the last one that passed is recent (held).
    pub fn checked_ago(&self, now: UnixMs) -> Option<Msg> {
        self.passed_at.map(|at| aged("view.exit.checked", at, now))
    }

    /// «нет ответа 3 мин»: the reads have failed since the last one that passed.
    pub fn no_answer(&self, now: UnixMs) -> Option<Msg> {
        self.passed_at.map(|at| aged("view.exit.noAnswer", at, now))
    }
}

/// `{base}.s|m|h` with `n`: seconds under a minute, minutes under an hour, then hours.
fn aged(base: &str, at: UnixMs, now: UnixMs) -> Msg {
    let s = elapsed_ms(at, now) / 1_000;
    let (unit, n) = match s {
        0..60 => ("s", s),
        60..3_600 => ("m", s / 60),
        _ => ("h", s / 3_600),
    };
    Msg::new(format!("{base}.{unit}")).arg("n", n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_locales::{assert_resolves, catalogs};

    const T: UnixMs = 1_700_000_000_000;

    /// `msg` in ru and en, placeholders filled from its arguments.
    fn render(msg: &Msg) -> [String; 2] {
        catalogs().map(|cat| {
            let mut text = cat[msg.key.as_ref()].clone();
            for (name, value) in &msg.args {
                text = text.replace(&format!("{{{{{name}}}}}"), value);
            }
            text
        })
    }

    /// The reader and its answer time, the age of the last pass, the age of the failing reads:
    /// every key resolves in both languages, the numbers read as the page writes them.
    #[test]
    fn the_numbers_read_as_the_page_writes_them() {
        let check = ExitCheck {
            answered: Some(("ipify".into(), 420)),
            passed_at: Some(T),
            failed: false,
        };
        let answer = check.answer().expect("answered");
        assert_eq!(render(&answer)[0], "ответ ipify за 420 мс");
        let slow = ExitCheck {
            answered: Some(("1.1.1.1".into(), 1_240)),
            ..check.clone()
        };
        assert_eq!(
            render(&slow.answer().expect("answered"))[1],
            "1.1.1.1 answered in 1.2 s"
        );
        let held = check.checked_ago(T + 40_000).expect("held");
        assert_eq!(render(&held), ["проверено 40 с назад", "checked 40 s ago"]);
        let cats = catalogs();
        for now in [T + 5_000, T + 185_000, T + 7_300_000] {
            assert_resolves(&check.checked_ago(now).expect("held"), &cats);
            assert_resolves(&check.no_answer(now).expect("failing"), &cats);
        }
        assert_eq!(
            render(&check.no_answer(T + 185_000).expect("failing"))[0],
            "нет ответа 3 мин"
        );
        assert_eq!(ExitCheck::default().checked_ago(T), None);
        assert_eq!(ExitCheck::default().answer(), None);
    }

    #[test]
    fn extreme_clock_exit_age_and_answer_do_not_wrap() {
        let check = ExitCheck {
            passed_at: Some(i64::MIN),
            answered: Some(("test".into(), u64::MAX)),
            failed: false,
        };
        let hours = check.checked_ago(i64::MAX).expect("held");
        assert_eq!(hours.key, "view.exit.checked.h");
        assert_eq!(hours.args[0].1, (u64::MAX / 3_600_000).to_string());
        assert_eq!(
            check.answer().expect("answer").args[0].1,
            (u64::MAX / 1_000).to_string()
        );
    }
}
