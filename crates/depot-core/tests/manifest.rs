use depot_core::Manifest;

#[test]
fn parses_minimal_manifest() {
    let m = Manifest::parse(
        r#"
schema = 1
[package]
id = "org.example.app"
name = "Example"
version = "1.0.0"
description = "d"
"#,
    )
    .unwrap();
    assert_eq!(m.package.id, "org.example.app");
}

#[test]
fn rejects_bad_id() {
    let err = Manifest::parse(
        r#"
schema = 1
[package]
id = "BAD ID"
name = "x"
version = "1.0.0"
description = "d"
"#,
    )
    .unwrap_err();
    assert!(format!("{err}").contains("invalid package id"));
}

#[test]
fn rejects_wrong_schema() {
    assert!(Manifest::parse(
        "schema = 2\n[package]\nid=\"a.b\"\nname=\"n\"\nversion=\"1\"\ndescription=\"d\"\n"
    )
    .is_err());
}
