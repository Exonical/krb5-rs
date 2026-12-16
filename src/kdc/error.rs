//! Internal KDC error type and KRB-ERROR construction (MIT do_as_req.c
//! `prepare_error_as`, do_tgs_req.c `prepare_error_tgs`, kdc_util.c
//! `errcode_to_protocol`).

use chrono::{DateTime, Utc};
use rasn::types::{GeneralString, OctetString};
use rasn::{AsnType, Decode, Decoder, Encode, Encoder};

use crate::types::error_codes::*;
use crate::types::{KrbErrorMsg, PaData, PaDataType, PrincipalName};
use crate::Krb5Error;

/// KRB_AP_ERR_ILL_CR_TKT (not in [`crate::types::error_codes`]).
pub(crate) const KRB_AP_ERR_ILL_CR_TKT: i32 = 43;

/// A KDC processing failure: protocol error code plus optional text/e-data.
#[derive(Debug, Clone)]
pub(crate) struct KdcError {
    /// KRB-ERROR error-code.
    pub code: i32,
    /// KRB-ERROR e-text (MIT status string).
    pub e_text: Option<String>,
    /// KRB-ERROR e-data.
    pub e_data: Option<Vec<u8>>,
    /// `e_data` is a METHOD-DATA list that goes on the wire as TYPED-DATA
    /// unless the error is armored (MIT `typed_e_data`, do_as_req.c:811-816).
    pub typed_e_data: bool,
    /// The underlying cause, for logs and request summaries only; never
    /// encoded in the KRB-ERROR.
    pub detail: Option<String>,
}

impl KdcError {
    /// An error with a short status string.
    pub(crate) fn new(code: i32, text: &str) -> Self {
        Self {
            code,
            e_text: Some(text.to_string()),
            e_data: None,
            typed_e_data: false,
            detail: None,
        }
    }

    /// `KRB_ERR_GENERIC` with a status string.
    pub(crate) fn generic(text: &str) -> Self {
        Self::new(KRB_ERR_GENERIC, text)
    }

    /// [`KdcError::generic`] keeping `cause` as the [`KdcError::detail`].
    pub(crate) fn generic_from(text: &str, cause: impl std::fmt::Display) -> Self {
        Self::generic(text).with_detail(cause)
    }

    /// Record `cause` as the [`KdcError::detail`], with control characters
    /// escaped: causes can carry admin- or client-supplied text (e.g. an
    /// `otp` token type name) that must not break or forge log lines.
    pub(crate) fn with_detail(mut self, cause: impl std::fmt::Display) -> Self {
        let mut detail = String::new();
        for c in cause.to_string().chars() {
            if c.is_control() {
                detail.extend(c.escape_default());
            } else {
                detail.push(c);
            }
        }
        self.detail = Some(detail);
        self
    }

    /// Attach e-data.
    pub(crate) fn with_e_data(mut self, e_data: Vec<u8>) -> Self {
        self.e_data = Some(e_data);
        self
    }

    #[cfg(feature = "pkinit")]
    /// Attach a typed e-data list (the elements plus the trailing
    /// PA-FX-COOKIE `prepare_error_as` appends, do_as_req.c:783-797).
    pub(crate) fn with_typed_e_data(mut self, items: Vec<PaData>) -> Result<Self, KdcError> {
        let mut list = items;
        list.push(PaData {
            padata_type: PaDataType::FxCookie as i32,
            padata_value: OctetString::from(b"MIT".to_vec()),
        });
        self.e_data = Some(rasn::der::encode(&list)?);
        self.typed_e_data = true;
        Ok(self)
    }
}

impl From<rasn::error::EncodeError> for KdcError {
    fn from(e: rasn::error::EncodeError) -> Self {
        Self::generic_from("ENCODE_FAILURE", e)
    }
}

impl From<Krb5Error> for KdcError {
    fn from(e: Krb5Error) -> Self {
        let detail = e.to_string();
        match e {
            Krb5Error::Ap(a) => Self::new(ap_error_code(a), "AP_ERROR"),
            _ => Self::generic("INTERNAL_ERROR"),
        }
        .with_detail(detail)
    }
}

/// Protocol code for an AP-layer error (`errcode_to_protocol`, kdc_util.c:
/// 692-698; codes outside the protocol range become `KRB_ERR_GENERIC`).
pub(crate) use crate::protocol::ap::ap_error_code;

/// Request-derived fields echoed in a KRB-ERROR.
#[derive(Debug, Clone)]
pub(crate) struct ErrorContext {
    /// Server realm (KRB-ERROR `realm`).
    pub realm: String,
    /// Server name (KRB-ERROR `sname`).
    pub sname: PrincipalName,
    /// Client realm, if known.
    pub crealm: Option<String>,
    /// Client name, if known.
    pub cname: Option<PrincipalName>,
    /// FAST state once an armor key exists (errors are then armored).
    pub fast: Option<super::fast::KdcFastState>,
    /// The FAST inner request, which audit modules describe.
    pub audit_req: Option<Box<crate::types::KdcReq>>,
    /// The S4U2Self user, for `krb5_audit_state.s4u2self_user`.
    pub s4u2self_user: Option<String>,
    /// The issued ticket's `enc_part2`, for audit modules.
    pub audit_tkt: Option<crate::types::EncTicketPart>,
    /// The decrypted second ticket's client, client realm and session
    /// enctype, for audit modules.
    pub audit_second: Option<(PrincipalName, String, i32)>,
    /// The S4U2Self user and realm, for audit modules.
    pub audit_s4u_user: Option<(PrincipalName, String)>,
    /// The stage `kdc_audit.c` reports a failure at.
    pub audit_stage: crate::kdc::plugins::AuditStage,
    /// The request log's fields of the encoded AS-REP or TGS-REP.
    pub issued_reply: Option<super::summary::ReplyFields>,
}

/// A failure bundled with the context for its KRB-ERROR.
#[derive(Debug, Clone)]
pub(crate) struct Failure {
    /// The error.
    pub err: KdcError,
    /// KRB-ERROR echo fields.
    pub ctx: ErrorContext,
}

/// Convert text to a GeneralString.
pub(crate) fn general_string(s: &str) -> Result<GeneralString, KdcError> {
    GeneralString::from_bytes(s.as_bytes()).map_err(|e| KdcError::generic_from("INVALID_STRING", e))
}

/// `krbtgt/REALM` (name type NT-SRV-INST).
pub(crate) fn krbtgt_name(realm: &str) -> Result<PrincipalName, KdcError> {
    Ok(PrincipalName {
        name_type: 2,
        name_string: vec![general_string("krbtgt")?, general_string(realm)?],
    })
}

/// Build a DER KRB-ERROR (MIT krb5_mk_error as used by prepare_error_as /
/// prepare_error_tgs: ctime/cusec unset, stime/susec = KDC time). With an
/// armor key the error is wrapped per `kdc_fast_handle_error`
/// (fast_util.c:364-424) and, if requested, the client is hidden
/// (do_as_req.c:831-832, do_tgs_req.c:235-236).
pub(crate) fn build_krb_error(err: &KdcError, ctx: &ErrorContext, now: DateTime<Utc>) -> Vec<u8> {
    build_krb_error_logged(err, ctx, now).0
}

/// [`build_krb_error`], plus the request log's fields of the KRB-ERROR
/// (`None` when it can't be encoded and no reply is sent).
pub(crate) fn build_krb_error_logged(
    err: &KdcError,
    ctx: &ErrorContext,
    now: DateTime<Utc>,
) -> (Vec<u8>, Option<super::summary::ReplyFields>) {
    let fallback = |s: &str| GeneralString::from_bytes(s.as_bytes()).unwrap_or_default();
    let make = |crealm: Option<&str>, cname: Option<&PrincipalName>, e_data: Option<Vec<u8>>| {
        let (stime, susec) = KrbErrorMsg::server_time(now);
        KrbErrorMsg {
            crealm: crealm.map(fallback),
            cname: cname.cloned(),
            e_text: err.e_text.as_deref().map(fallback),
            e_data: e_data.map(OctetString::from),
            ..KrbErrorMsg::new(
                err.code,
                fallback(&ctx.realm),
                ctx.sname.clone(),
                stime,
                susec,
            )
        }
    };

    let mut crealm = ctx.crealm.clone();
    let mut cname = ctx.cname.clone();
    let mut e_data = err.e_data.clone();
    if let Some(state) = ctx.fast.as_ref().filter(|s| s.armor_key.is_some()) {
        let in_padata: Vec<PaData> = err
            .e_data
            .as_deref()
            .and_then(|d| rasn::der::decode(d).ok())
            .unwrap_or_default();
        let inner = make(ctx.crealm.as_deref(), ctx.cname.as_ref(), None);
        match super::fast::wrap_error(state, &inner, in_padata) {
            Ok(outer) => {
                e_data = Some(outer);
                if state.hide_client() && cname.is_some() {
                    if let Ok((realm, name)) = super::fast::anonymous_client() {
                        crealm = Some(realm);
                        cname = Some(name);
                    }
                }
            }
            Err(e) => tracing::warn!(
                code = err.code,
                detail = e.detail.as_deref().or(e.e_text.as_deref()),
                "FAST: cannot armor KRB-ERROR, sending it unarmored"
            ),
        }
    }
    if err.typed_e_data && ctx.fast.as_ref().is_none_or(|s| s.armor_key.is_none()) {
        e_data = err.e_data.as_deref().and_then(typed_data_from_method_data);
    }
    let msg = make(crealm.as_deref(), cname.as_ref(), e_data);
    match rasn::der::encode(&msg) {
        Ok(der) => (der, Some(super::summary::ReplyFields::error(&msg))),
        Err(e) => {
            tracing::warn!(code = err.code, detail = %e, "cannot encode KRB-ERROR, sending no reply");
            (Vec::new(), None)
        }
    }
}

/// TYPED-DATA element: `{ data-type [0], data-value [1] }`.
#[derive(AsnType, Encode, Decode)]
struct TypedDataElement {
    #[rasn(tag(explicit(context, 0)))]
    data_type: i32,
    #[rasn(tag(explicit(context, 1)))]
    data_value: Option<OctetString>,
}

/// Re-encode METHOD-DATA as TYPED-DATA (`encode_krb5_typed_data`).
fn typed_data_from_method_data(method_data: &[u8]) -> Option<Vec<u8>> {
    let list: Vec<PaData> = rasn::der::decode(method_data).ok()?;
    let typed: Vec<TypedDataElement> = list
        .into_iter()
        .map(|p| TypedDataElement {
            data_type: p.padata_type,
            data_value: Some(p.padata_value),
        })
        .collect();
    rasn::der::encode(&typed).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ap::ApError;

    #[test]
    fn with_detail_escapes_control_characters() {
        let err = KdcError::generic("S").with_detail("unknown token type 'a\nForged: line\r\t'");
        assert_eq!(
            err.detail.as_deref(),
            Some("unknown token type 'a\\nForged: line\\r\\t'")
        );
    }

    #[test]
    fn ap_error_code_maps_protocol_codes() {
        assert_eq!(ap_error_code(ApError::TktExpired), 32);
        assert_eq!(ap_error_code(ApError::BadIntegrity), 31);
        assert_eq!(ap_error_code(ApError::Skew), 37);
        assert_eq!(ap_error_code(ApError::BadKeyver), 44);
        assert_eq!(ap_error_code(ApError::NoKey), 45);
        assert_eq!(ap_error_code(ApError::NoPermEtype), 60);
    }

    #[test]
    fn build_krb_error_stime_has_no_fractional_seconds() {
        let ctx = ErrorContext {
            realm: "R".into(),
            sname: krbtgt_name("R").expect("name"),
            crealm: None,
            cname: None,
            fast: None,
            audit_req: None,
            s4u2self_user: None,
            audit_tkt: None,
            audit_second: None,
            audit_s4u_user: None,
            audit_stage: crate::kdc::plugins::AuditStage::AuthnReqCl,
            issued_reply: None,
        };
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 731_854_900).expect("time");
        let der = build_krb_error(&KdcError::new(6, "X"), &ctx, now);
        assert!(
            !der.contains(&b'.'),
            "GeneralizedTime must not carry a fraction"
        );
        let got: KrbErrorMsg = rasn::der::decode(&der).expect("decode");
        assert_eq!(got.stime.timestamp_subsec_nanos(), 0);
        assert_eq!(got.susec, 731_854);
    }

    #[test]
    fn from_krb5_error_keeps_the_cause_as_detail() {
        let e = KdcError::from(Krb5Error::Crypto("bad padding".into()));
        assert_eq!(
            (e.code, e.e_text.as_deref()),
            (KRB_ERR_GENERIC, Some("INTERNAL_ERROR"))
        );
        assert!(e
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("bad padding")));
        let e = KdcError::from(Krb5Error::Ap(ApError::Skew));
        assert_eq!((e.code, e.e_text.as_deref()), (37, Some("AP_ERROR")));
        assert!(e.detail.is_some());
    }

    #[test]
    fn detail_is_not_encoded() {
        let ctx = ErrorContext {
            realm: "R".into(),
            sname: krbtgt_name("R").expect("name"),
            crealm: None,
            cname: None,
            fast: None,
            audit_req: None,
            s4u2self_user: None,
            audit_tkt: None,
            audit_second: None,
            audit_s4u_user: None,
            audit_stage: crate::kdc::plugins::AuditStage::AuthnReqCl,
            issued_reply: None,
        };
        let now = Utc::now();
        let plain = KdcError::generic("HANDLE_AUTHDATA");
        let detailed = KdcError::generic_from("HANDLE_AUTHDATA", "Io: backend down");
        assert_eq!(detailed.detail.as_deref(), Some("Io: backend down"));
        assert_eq!(
            build_krb_error(&detailed, &ctx, now),
            build_krb_error(&plain, &ctx, now)
        );
    }

    #[test]
    fn build_krb_error_roundtrips_fields() {
        let ctx = ErrorContext {
            realm: "R".into(),
            sname: krbtgt_name("R").expect("name"),
            crealm: None,
            cname: None,
            fast: None,
            audit_req: None,
            s4u2self_user: None,
            audit_tkt: None,
            audit_second: None,
            audit_s4u_user: None,
            audit_stage: crate::kdc::plugins::AuditStage::AuthnReqCl,
            issued_reply: None,
        };
        let der = build_krb_error(&KdcError::new(6, "CLIENT_NOT_FOUND"), &ctx, Utc::now());
        let got: KrbErrorMsg = rasn::der::decode(&der).expect("decode");
        assert_eq!(got.error_code, 6);
        assert_eq!(got.msg_type, 30);
        assert!(got.ctime.is_none() && got.cusec.is_none());
        assert_eq!(
            got.e_text.as_ref().map(|t| t.as_bytes().to_vec()),
            Some(b"CLIENT_NOT_FOUND".to_vec())
        );
    }
}
