//! Guard the exact edits we can undo; never write a duplicate or claim that a
//! change inside a comment configured a running IDE.
use super::*;
use crate::test_support::TempDir;

#[test]
fn uncertain_xml_is_preserved_instead_of_duplicating_a_managed_option() {
    for component in [
        r#"<component name='HttpConfigurable'/>"#,
        r#"<component version="1" name = "HttpConfigurable"/>"#,
        r#"<!-- <component name="HttpConfigurable"/> -->"#,
        r#"<component name="HttpConfigurable"><option name='PROXY_HOST' value='corp'/></component>"#,
        r#"<component name="HttpConfigurable"><option name = "PROXY_HOST" value="corp"/></component>"#,
        r#"<component name="HttpConfigurable"><!-- <option name="PROXY_HOST" value="corp" /> --></component>"#,
        r#"<component name="HttpConfigurable"><![CDATA[<option name="PROXY_HOST" value="corp" />]]></component>"#,
        r#"<component name="HttpConfigurable"><option name="PROXY_HOST" value="corp&#x2e;example" /></component>"#,
    ] {
        let dir = TempDir::new("tweaks");
        let file = dir.path().join("proxy.settings.xml");
        let xml = format!("<application>{component}</application>");
        std::fs::write(&file, &xml).unwrap();
        let host = StudioOption::ProxyHost;
        assert!(read_option(&file, host).is_err(), "{component}");
        assert!(write_option(&file, host, &Val::Text("127.0.0.1".into())).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), xml);
    }
}

#[test]
fn pruning_keeps_any_user_text_inside_the_component() {
    let dir = TempDir::new("tweaks");
    let file = dir.path().join("proxy.settings.xml");
    let xml =
        r#"<application><component name="HttpConfigurable">user note</component></application>"#;
    std::fs::write(&file, xml).unwrap();
    prune(&file).unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), xml);
}

#[test]
fn studio_baselines_must_fit_the_read_back_journal() {
    let dir = TempDir::new("tweaks");
    let file = dir.path().join("proxy.settings.xml");
    let long = "x".repeat(256);
    let xml = format!(
        r#"<application><component name="HttpConfigurable"><option name="PROXY_HOST" value="{long}" /></component></application>"#
    );
    std::fs::write(&file, &xml).unwrap();
    let host = StudioOption::ProxyHost;
    assert!(read_option(&file, host).is_err());
    assert!(write_option(&file, host, &Val::Text("127.0.0.1".into())).is_err());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), xml);
}

#[test]
fn ordinary_xml_and_escaped_values_remain_editable() {
    let dir = TempDir::new("tweaks");
    let file = dir.path().join("proxy.settings.xml");
    let xml = r#"<application><!-- note --><component name="Other" /><component name="HttpConfigurable"><option name="PROXY_EXCEPTIONS" value="*.corp" /></component></application>"#;
    std::fs::write(&file, xml).unwrap();
    let host = StudioOption::ProxyHost;
    let value = Val::Text("a&b<c>\"'".into());
    write_option(&file, host, &value).unwrap();
    assert_eq!(read_option(&file, host).unwrap(), value);
    write_option(&file, host, &Val::Absent).unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), xml);
}
