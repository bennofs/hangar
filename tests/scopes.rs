use anyhow::Result;
use pasiv::catalog::*;

#[test]
fn team_keys_and_private_defaults() -> Result<()> {
    let mut db = Catalog::default();
    let alice = Access::personal("alice");
    let bob = Access::personal("bob");
    db.publish(&alice, "private", "sha256:hidden".into(), false)?;
    db.publish(&alice, "default", "sha256:one".into(), true)?;
    db.defaults
        .insert(alice.scope.clone(), "sha256:hidden".into());
    db.create(&alice, "red")?;
    db.create(&bob, "blue")?;
    assert!(db.issue(&bob, Some("red")).is_err());
    let key = db.issue(&alice, Some("red"))?;
    assert!(!serde_json::to_string(&db)?.contains(&key));
    assert!(db.join(Some("bob"), "invalid").is_err());
    assert!(db.auth(Some("bob"), None, Some("red")).is_err());
    assert_eq!(db.join(Some("bob"), &key)?, "red");
    let member = db.auth(Some("bob"), None, Some("red"))?;
    let next = db.issue(&member, None)?;
    let bot = db.auth(None, Some(&next), None)?;
    assert!(db.issue(&bot, None).is_err());
    assert!(db.auth(None, Some(&next), Some("blue")).is_err());
    assert!(db.resolve(&bot, Some("sha256:hidden")).is_err());
    assert!(db.resolve(&bot, Some("private")).is_err());
    db.publish(&bob, "default", "sha256:two".into(), true)?;
    assert_eq!(db.resolve(&member, None)?, "sha256:one");
    assert_eq!(db.resolve(&bot, None)?, "sha256:one");
    assert_eq!(db.resolve(&alice, None)?, "sha256:hidden");
    assert_eq!(db.resolve(&bob, None)?, "sha256:two");
    db.publish(&member, "team", "sha256:team".into(), false)?;
    assert_eq!(db.resolve(&bot, Some("team"))?, "sha256:team");
    assert!(db.resolve(&bob, Some("team")).is_err());
    assert!(db.resolve(&bob, Some("red/team")).is_err());
    Ok(())
}

#[test]
fn names_and_frames_are_bounded() {
    for n in ["", "../a", "a/b", "..", "a b", "a\n"] {
        assert!(valid(n).is_err());
    }
    assert!(pasiv::receive::<bool>(&mut &u32::MAX.to_be_bytes()[..]).is_err());
}
