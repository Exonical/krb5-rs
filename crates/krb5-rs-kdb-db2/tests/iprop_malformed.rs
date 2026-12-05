//! A record the update log rejects is not written to the database.

use krb5_rs::kdc::kdb::master_key_from_password;
use krb5_rs::kdc::kdb::mit::{MitEntry, TlData, LAST_PWD_CHANGE};
use krb5_rs::kdc::store::AdminStore;
use krb5_rs::kdc::{random_keys, PrincipalAttributes, PrincipalEntry, RealmConfig};
use krb5_rs::profile::Profile;
use krb5_rs::types::PrincipalName;
use krb5_rs_kdb_db2::Db2Store;

const REALM: &str = "IPROP.TEST";

fn realm_config(dir: &std::path::Path) -> RealmConfig {
    realm_config_with(dir, true)
}

fn realm_config_with(dir: &std::path::Path, iprop: bool) -> RealmConfig {
    let profile = Profile::parse(&format!(
        "[realms]\n {REALM} = {{\n  database_name = {d}/principal\n  iprop_enable = {iprop}\n }}\n\
         [dbmodules]\n {REALM} = {{\n  db_library = db2\n }}\n",
        d = dir.display()
    ))
    .expect("profile");
    RealmConfig::from_profiles(&profile, None, REALM).expect("config")
}

fn entry(name: &str) -> PrincipalEntry {
    let mut keys = random_keys(1, &[18]).expect("keys");
    keys[0].salt = None;
    PrincipalEntry {
        name: PrincipalName::new_principal(name),
        realm: REALM.into(),
        attributes: PrincipalAttributes::REQUIRES_PRE_AUTH,
        max_life: None,
        max_renewable_life: None,
        expiration: None,
        pw_expiration: None,
        keys,
        allowed_to_delegate_to: vec![],
        allowed_to_delegate_from: vec![],
        require_auth: None,
        otp: None,
        pkinit_cert_match: None,
        session_enctypes: None,
        policy: None,
        security_epoch: 0,
        last_admin_unlock: None,
    }
}

fn break_pw_change(entry: &mut MitEntry) {
    entry.tl_data.retain(|t| t.kind != LAST_PWD_CHANGE);
    entry.tl_data.push(TlData {
        kind: LAST_PWD_CHANGE,
        data: vec![1, 2, 3],
    });
}

#[tokio::test]
async fn malformed_tl_data_is_rejected_before_it_is_stored() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = realm_config(dir.path());
    let master = master_key_from_password(REALM, "masterpw", 18).expect("master");
    let store = Db2Store::create(&config, &master).expect("create");
    for name in ["alice", "bob"] {
        store
            .create_principal(entry(name), None)
            .await
            .expect("create principal");
    }
    let alice = PrincipalName::new_principal("alice");
    let bob = PrincipalName::new_principal("bob");
    let before_alice = store.raw_entry(&alice, REALM).unwrap().unwrap();
    let before_bob = store.raw_entry(&bob, REALM).unwrap().unwrap();

    assert!(store
        .update_raw(&alice, REALM, |e, _| {
            e.max_life = 1234;
            break_pw_change(e);
            Ok(true)
        })
        .is_err());
    assert_eq!(
        store.raw_entry(&alice, REALM).unwrap().unwrap(),
        before_alice
    );

    let mut good = before_alice.clone();
    good.max_life = 4321;
    let mut bad = before_bob.clone();
    bad.max_life = 4321;
    break_pw_change(&mut bad);
    drop(store);
    assert!(Db2Store::load_dump(&config, &[good, bad], &[], true, false, 0).is_err());

    let store = Db2Store::open(&config, &master).expect("reopen");
    assert_eq!(
        store.raw_entry(&alice, REALM).unwrap().unwrap(),
        before_alice
    );
    assert_eq!(store.raw_entry(&bob, REALM).unwrap().unwrap(), before_bob);
}

/// Every write path builds the update the same way: rejected with a ulog
/// before anything is stored, and not built at all without one.
#[tokio::test]
async fn create_rename_and_update_share_the_ulog_rule() {
    for iprop in [true, false] {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = realm_config_with(dir.path(), iprop);
        let master = master_key_from_password(REALM, "masterpw", 18).expect("master");
        let store = Db2Store::create(&config, &master).expect("create");
        assert_eq!(store.ulog().is_some(), iprop);
        store
            .create_principal(entry("alice"), None)
            .await
            .expect("create principal");
        let alice = PrincipalName::new_principal("alice");
        let carol = PrincipalName::new_principal("carol");
        let dave = PrincipalName::new_principal("dave");
        let before_alice = store
            .raw_entry(&alice, REALM)
            .expect("read alice")
            .expect("alice stored");

        let mut bad = before_alice.clone();
        bad.principal = carol.clone();
        break_pw_change(&mut bad);
        assert_eq!(store.create_raw(&bad).is_ok(), !iprop, "create_raw");
        assert_eq!(
            store
                .raw_entry(&carol, REALM)
                .expect("read carol")
                .is_some(),
            !iprop
        );

        let renamed = store.rename_raw(&alice, REALM, |mut e, _| {
            e.principal = dave.clone();
            break_pw_change(&mut e);
            Ok(e)
        });
        assert_eq!(renamed.is_ok(), !iprop, "rename_raw");
        assert_eq!(
            store.raw_entry(&dave, REALM).expect("read dave").is_some(),
            !iprop
        );

        let target = if iprop { &alice } else { &dave };
        let updated = store.update_raw(target, REALM, |e, _| {
            e.max_life = 1234;
            break_pw_change(e);
            Ok(true)
        });
        assert_eq!(updated.is_ok(), !iprop, "update_raw");
        if iprop {
            assert_eq!(
                store
                    .raw_entry(&alice, REALM)
                    .expect("read alice")
                    .expect("alice stored"),
                before_alice
            );
        }
    }
}
