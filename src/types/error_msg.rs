//! KRB-ERROR message type (RFC 4120 §5.9.1).

use chrono::{DateTime, Timelike, Utc};
use rasn::prelude::*;

use super::basic::PrincipalName;
use super::enums::{MessageType, PVNO};
use super::primitives::*;

/// KRB-ERROR (APPLICATION 30) — RFC 4120 §5.9.1.
#[derive(AsnType, Encode, Decode, Debug, Clone)]
#[rasn(tag(explicit(application, 30)))]
pub struct KrbErrorMsg {
    #[rasn(tag(explicit(context, 0)))]
    pub pvno: i32,
    #[rasn(tag(explicit(context, 1)))]
    pub msg_type: i32,
    #[rasn(tag(explicit(context, 2)))]
    pub ctime: Option<KerberosTime>,
    #[rasn(tag(explicit(context, 3)))]
    pub cusec: Option<i32>,
    #[rasn(tag(explicit(context, 4)))]
    pub stime: KerberosTime,
    #[rasn(tag(explicit(context, 5)))]
    pub susec: i32,
    #[rasn(tag(explicit(context, 6)))]
    pub error_code: i32,
    #[rasn(tag(explicit(context, 7)))]
    pub crealm: Option<Realm>,
    #[rasn(tag(explicit(context, 8)))]
    pub cname: Option<PrincipalName>,
    #[rasn(tag(explicit(context, 9)))]
    pub realm: Realm,
    #[rasn(tag(explicit(context, 10)))]
    pub sname: PrincipalName,
    #[rasn(tag(explicit(context, 11)))]
    pub e_text: Option<GeneralString>,
    #[rasn(tag(explicit(context, 12)))]
    pub e_data: Option<OctetString>,
}

impl KrbErrorMsg {
    /// A KRB-ERROR with the mandatory fields set and every optional one
    /// (ctime, cusec, crealm, cname, e-text, e-data) absent; fill those in
    /// with struct-update syntax.
    pub fn new(
        error_code: i32,
        realm: Realm,
        sname: PrincipalName,
        stime: KerberosTime,
        susec: i32,
    ) -> Self {
        Self {
            pvno: PVNO,
            msg_type: MessageType::KrbError as i32,
            ctime: None,
            cusec: None,
            stime,
            susec,
            error_code,
            crealm: None,
            cname: None,
            realm,
            sname,
            e_text: None,
            e_data: None,
        }
    }

    /// `stime`/`susec` for an error sent at `now`: whole seconds (RFC 4120
    /// §5.2.3 forbids fractions, MIT rejects them) and the microseconds.
    pub fn server_time(now: DateTime<Utc>) -> (KerberosTime, i32) {
        let stime = now.with_nanosecond(0).unwrap_or(now).fixed_offset();
        let susec = i32::try_from(now.timestamp_subsec_micros()).unwrap_or(0);
        (stime, susec)
    }
}

/// The error code of `reply` when it is a DER-encoded KRB-ERROR whose
/// `msg-type` is [`MessageType::KrbError`]; `None` for any other message.
pub fn krb_error_code(reply: &[u8]) -> Option<i32> {
    let err = rasn::der::decode::<KrbErrorMsg>(reply).ok()?;
    (err.msg_type == MessageType::KrbError as i32).then_some(err.error_code)
}

/// Standard KDC error codes (RFC 4120 §7.5.9).
pub mod error_codes {
    pub const KDC_ERR_NONE: i32 = 0;
    pub const KDC_ERR_NAME_EXP: i32 = 1;
    pub const KDC_ERR_SERVICE_EXP: i32 = 2;
    pub const KDC_ERR_BAD_PVNO: i32 = 3;
    pub const KDC_ERR_C_OLD_MAST_KVNO: i32 = 4;
    pub const KDC_ERR_S_OLD_MAST_KVNO: i32 = 5;
    pub const KDC_ERR_C_PRINCIPAL_UNKNOWN: i32 = 6;
    pub const KDC_ERR_S_PRINCIPAL_UNKNOWN: i32 = 7;
    pub const KDC_ERR_PRINCIPAL_NOT_UNIQUE: i32 = 8;
    pub const KDC_ERR_NULL_KEY: i32 = 9;
    pub const KDC_ERR_CANNOT_POSTDATE: i32 = 10;
    pub const KDC_ERR_NEVER_VALID: i32 = 11;
    pub const KDC_ERR_POLICY: i32 = 12;
    pub const KDC_ERR_BADOPTION: i32 = 13;
    pub const KDC_ERR_ETYPE_NOSUPP: i32 = 14;
    pub const KDC_ERR_SUMTYPE_NOSUPP: i32 = 15;
    pub const KDC_ERR_PADATA_TYPE_NOSUPP: i32 = 16;
    pub const KDC_ERR_TRTYPE_NOSUPP: i32 = 17;
    pub const KDC_ERR_CLIENT_REVOKED: i32 = 18;
    pub const KDC_ERR_SERVICE_REVOKED: i32 = 19;
    pub const KDC_ERR_TGT_REVOKED: i32 = 20;
    pub const KDC_ERR_CLIENT_NOTYET: i32 = 21;
    pub const KDC_ERR_SERVICE_NOTYET: i32 = 22;
    pub const KDC_ERR_KEY_EXPIRED: i32 = 23;
    pub const KDC_ERR_PREAUTH_FAILED: i32 = 24;
    pub const KDC_ERR_PREAUTH_REQUIRED: i32 = 25;
    pub const KDC_ERR_SERVER_NOMATCH: i32 = 26;
    pub const KDC_ERR_MUST_USE_USER2USER: i32 = 27;
    pub const KDC_ERR_PATH_NOT_ACCEPTED: i32 = 28;
    pub const KDC_ERR_SVC_UNAVAILABLE: i32 = 29;
    pub const KRB_AP_ERR_BAD_INTEGRITY: i32 = 31;
    pub const KRB_AP_ERR_TKT_EXPIRED: i32 = 32;
    pub const KRB_AP_ERR_TKT_NYV: i32 = 33;
    pub const KRB_AP_ERR_REPEAT: i32 = 34;
    pub const KRB_AP_ERR_NOT_US: i32 = 35;
    pub const KRB_AP_ERR_BADMATCH: i32 = 36;
    pub const KRB_AP_ERR_SKEW: i32 = 37;
    pub const KRB_AP_ERR_BADADDR: i32 = 38;
    pub const KRB_AP_ERR_BADVERSION: i32 = 39;
    pub const KRB_AP_ERR_MSG_TYPE: i32 = 40;
    pub const KRB_AP_ERR_MODIFIED: i32 = 41;
    pub const KRB_AP_ERR_BADORDER: i32 = 42;
    pub const KRB_AP_ERR_BADKEYVER: i32 = 44;
    pub const KRB_AP_ERR_NOKEY: i32 = 45;
    pub const KRB_AP_ERR_MUT_FAIL: i32 = 46;
    pub const KRB_AP_ERR_BADDIRECTION: i32 = 47;
    pub const KRB_AP_ERR_METHOD: i32 = 48;
    pub const KRB_AP_ERR_BADSEQ: i32 = 49;
    pub const KRB_AP_ERR_INAPP_CKSUM: i32 = 50;
    pub const KRB_ERR_RESPONSE_TOO_BIG: i32 = 52;
    pub const KRB_ERR_GENERIC: i32 = 60;
    pub const KRB_ERR_FIELD_TOOLONG: i32 = 61;
    pub const KDC_ERR_CLIENT_NOT_TRUSTED: i32 = 62;
    pub const KDC_ERR_KDC_NOT_TRUSTED: i32 = 63;
    pub const KDC_ERR_INVALID_SIG: i32 = 64;
    pub const KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED: i32 = 65;
    pub const KDC_ERR_CERTIFICATE_MISMATCH: i32 = 66;
    pub const KDC_ERR_CANT_VERIFY_CERTIFICATE: i32 = 70;
    pub const KDC_ERR_INVALID_CERTIFICATE: i32 = 71;
    pub const KDC_ERR_REVOKED_CERTIFICATE: i32 = 72;
    pub const KDC_ERR_REVOCATION_STATUS_UNKNOWN: i32 = 73;
    pub const KDC_ERR_REVOCATION_STATUS_UNAVAILABLE: i32 = 74;
    pub const KDC_ERR_CLIENT_NAME_MISMATCH: i32 = 75;
    pub const KDC_ERR_KDC_NAME_MISMATCH: i32 = 76;
    pub const KDC_ERR_INCONSISTENT_KEY_PURPOSE: i32 = 77;
    pub const KDC_ERR_DIGEST_IN_CERT_NOT_ACCEPTED: i32 = 78;
    pub const KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED: i32 = 79;
    pub const KDC_ERR_DIGEST_IN_SIGNED_DATA_NOT_ACCEPTED: i32 = 80;
    pub const KDC_ERR_PUBLIC_KEY_ENCRYPTION_NOT_SUPPORTED: i32 = 81;
    pub const KDC_ERR_WRONG_REALM: i32 = 68;
    pub const KRB_AP_ERR_USER_TO_USER_REQUIRED: i32 = 69;
    pub const KDC_ERR_PREAUTH_EXPIRED: i32 = 90;
    pub const KDC_ERR_MORE_PREAUTH_DATA_REQUIRED: i32 = 91;
    pub const KDC_ERR_UNKNOWN_CRITICAL_FAST_OPTION: i32 = 93;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_sets_envelope_and_leaves_optionals_absent() {
        let stime = DateTime::from_timestamp(1_700_000_000, 0)
            .expect("time")
            .fixed_offset();
        let realm = GeneralString::from_bytes(b"EXAMPLE.COM").expect("realm");
        let sname = PrincipalName::new_srv_inst("krbtgt", "EXAMPLE.COM");
        let msg = KrbErrorMsg::new(
            error_codes::KDC_ERR_PREAUTH_FAILED,
            realm,
            sname.clone(),
            stime,
            7,
        );
        assert_eq!(msg.pvno, 5);
        assert_eq!(msg.msg_type, 30);
        assert_eq!(msg.stime, stime);
        assert_eq!(msg.susec, 7);
        assert_eq!(msg.error_code, 24);
        assert_eq!(msg.sname, sname);
        assert!(msg.ctime.is_none() && msg.cusec.is_none());
        assert!(msg.crealm.is_none() && msg.cname.is_none());
        assert!(msg.e_text.is_none() && msg.e_data.is_none());

        let der = rasn::der::encode(&msg).expect("encode");
        let back: KrbErrorMsg = rasn::der::decode(&der).expect("decode");
        assert_eq!(back.pvno, 5);
        assert_eq!(back.msg_type, 30);
    }

    #[test]
    fn server_time_truncates_to_seconds_and_returns_micros() {
        let now = DateTime::from_timestamp(1_700_000_000, 123_456_789).expect("time");
        let (stime, susec) = KrbErrorMsg::server_time(now);
        assert_eq!(stime.timestamp(), 1_700_000_000);
        assert_eq!(stime.timestamp_subsec_nanos(), 0);
        assert_eq!(susec, 123_456);
    }

    fn encode_error(msg_type: i32, error_code: i32) -> Vec<u8> {
        let (stime, susec) = KrbErrorMsg::server_time(Utc::now());
        let err = KrbErrorMsg {
            msg_type,
            ..KrbErrorMsg::new(
                error_code,
                GeneralString::from_bytes(b"TEST.REALM").expect("realm"),
                PrincipalName::new_srv_inst("krbtgt", "TEST.REALM"),
                stime,
                susec,
            )
        };
        rasn::der::encode(&err).expect("encode KRB-ERROR")
    }

    #[test]
    fn krb_error_code_returns_code_of_krb_error() {
        let reply = encode_error(30, error_codes::KRB_ERR_RESPONSE_TOO_BIG);
        assert_eq!(
            krb_error_code(&reply),
            Some(error_codes::KRB_ERR_RESPONSE_TOO_BIG)
        );
    }

    #[test]
    fn krb_error_code_rejects_wrong_msg_type() {
        assert_eq!(krb_error_code(&encode_error(11, 52)), None);
    }

    #[test]
    fn krb_error_code_rejects_non_error_bytes() {
        assert_eq!(krb_error_code(&[]), None);
        assert_eq!(krb_error_code(&[0x6b, 0x00]), None);
    }
}
