//! `kdb5_ldap_util` for `db_library = kldap`: realm, ticket policy and
//! service password commands. See `kdb/ldap_util.rs`.

#[expect(dead_code, reason = "only ldap_util::main is used")]
#[path = "krb5-rs-kdb.rs"]
mod kdb;

fn main() {
    kdb::ldap_util::main();
}
