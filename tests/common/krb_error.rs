//! Shared KRB-ERROR builders and client-side KDC error accessors.

use krb5_rs::types::{KerberosTime, KrbErrorMsg, PrincipalName};
use krb5_rs::Krb5Error;
use rasn::types::{GeneralString, OctetString};

/// Build a KRB-ERROR message. `stime` defaults to the unix epoch when `None`
/// (deterministic — use `Some(now())` where a live timestamp is wanted).
pub fn krb_error_msg(
    code: i32,
    realm: &str,
    stime: Option<KerberosTime>,
    e_data: Option<Vec<u8>>,
) -> KrbErrorMsg {
    KrbErrorMsg {
        pvno: 5,
        msg_type: 30,
        ctime: None,
        cusec: None,
        stime: stime.unwrap_or_else(|| {
            chrono::DateTime::from_timestamp(0, 0)
                .expect("epoch")
                .fixed_offset()
        }),
        susec: 0,
        error_code: code,
        crealm: None,
        cname: None,
        realm: GeneralString::from_bytes(realm.as_bytes()).expect("realm"),
        sname: PrincipalName::new_srv_inst("krbtgt", realm),
        e_text: None,
        e_data: e_data.map(OctetString::from),
    }
}

/// DER-encode a KRB-ERROR built by [`krb_error_msg`].
pub fn krb_error_der(
    code: i32,
    realm: &str,
    stime: Option<KerberosTime>,
    e_data: Option<Vec<u8>>,
) -> Vec<u8> {
    rasn::der::encode(&krb_error_msg(code, realm, stime, e_data)).expect("encode KRB-ERROR")
}

/// KDC error code carried by `e`, or `None` when it is not a KRB-ERROR.
pub fn try_kdc_code(e: &Krb5Error) -> Option<i32> {
    match e {
        Krb5Error::KdcError(m) => Some(m.error_code),
        _ => None,
    }
}

/// KDC error code carried by `e`; panics when it is not a KRB-ERROR.
pub fn kdc_code(e: &Krb5Error) -> i32 {
    try_kdc_code(e).unwrap_or_else(|| panic!("expected KDC error, got {e:?}"))
}

/// KDC error code of a failed exchange; panics on success or a non-KDC error.
pub fn kdc_code_of<T: std::fmt::Debug>(r: &Result<T, Krb5Error>) -> i32 {
    match r {
        Err(Krb5Error::KdcError(m)) => m.error_code,
        other => panic!("expected KDC error, got {other:?}"),
    }
}

/// KDC error code and e-text of a failed exchange; panics on success or a
/// non-KDC error.
pub fn kdc_err<T: std::fmt::Debug>(r: Result<T, Krb5Error>) -> (i32, String) {
    match r {
        Err(Krb5Error::KdcError(m)) => (
            m.error_code,
            m.e_text
                .map(|t| String::from_utf8_lossy(t.as_bytes()).to_string())
                .unwrap_or_default(),
        ),
        other => panic!("expected a KDC error, got {other:?}"),
    }
}
