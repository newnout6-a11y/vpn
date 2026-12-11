//! AT-09-011: the keys the package returns are the probes' (present in ru and en); it has no
//! fragment of its own.
use std::collections::BTreeMap;

fn flat(prefix: &str, v: &serde_json::Value, out: &mut BTreeMap<String, String>) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                flat(&format!("{prefix}{k}."), v, out);
            }
        }
        other => {
            let text = other.as_str().unwrap_or_default().to_owned();
            out.insert(prefix.trim_end_matches('.').to_owned(), text);
        }
    }
}

fn keys(text: &str) -> BTreeMap<String, String> {
    let value: serde_json::Value = serde_json::from_str(text).expect("valid JSON");
    let mut out = BTreeMap::new();
    flat("", &value, &mut out);
    out
}

const SOURCES: [&str; 5] = [
    include_str!("../mod.rs"),
    include_str!("../project.rs"),
    include_str!("../availability.rs"),
    include_str!("../routing.rs"),
    include_str!("../speed.rs"),
];

/// Every quoted key with `prefix` in the package's sources.
fn named(prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    for source in SOURCES {
        for (i, _) in source.match_indices(&format!("\"{prefix}")) {
            out.push(source[i + 1..].chars().take_while(|c| *c != '"').collect());
        }
    }
    out
}

/// p-fix-speedlive a8: the package's last text of its own (the speed test's refusal) went with
/// p-speed-live, and its empty fragment is no locale layer any more: every sentence it returns
/// is the probes' (checked below), none is `app.tools.*`.
#[test]
fn the_package_has_no_texts_of_its_own() {
    assert_eq!(named("app.tools."), Vec::<String>::new());
}

/// The probes' keys this package returns itself exist in their fragments (ru and en).
#[test]
fn borrowed_keys_exist() {
    let layers = [
        (
            include_str!("../../../../probes/locales/probes-web.ru.json"),
            include_str!("../../../../probes/locales/probes-web.en.json"),
        ),
        (
            include_str!("../../../../probes/locales/probes-diag.ru.json"),
            include_str!("../../../../probes/locales/probes-diag.en.json"),
        ),
    ];
    let catalogs: Vec<_> = layers.iter().map(|(ru, en)| (keys(ru), keys(en))).collect();
    let used = named("probes.");
    for key in used {
        assert!(
            catalogs
                .iter()
                .any(|(ru, en)| ru.contains_key(&key) && en.contains_key(&key)),
            "{key}"
        );
    }
}
