//! Error types for krb5-rs.

use std::time::Duration;

use crate::types::KrbErrorMsg;

/// Errors that can occur during Kerberos operations.
#[derive(Debug, thiserror::Error)]
pub enum Krb5Error {
    /// KDC returned a protocol error (KRB-ERROR message).
    ///
    /// Use `.error_code()` and `.e_text()` for quick access,
    /// or match the inner `KrbErrorMsg` for full details.
    #[error("KDC error {}: {}", .0.error_code, .0.e_text.as_ref().map_or("(no message)", |s| core::str::from_utf8(s.as_ref()).unwrap_or("(invalid utf8)")))]
    KdcError(Box<KrbErrorMsg>),

    /// AS-REP/TGS-REP validation failed.
    #[error("reply validation failed: {0}")]
    ReplyValidation(&'static str),

    /// AS-REQ/TGS-REQ/AP-REQ could not be built from the local configuration.
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),

    /// Decryption failed (wrong password or key).
    #[error("decryption failed")]
    DecryptionFailed,

    /// Clock skew between client and KDC exceeds tolerance.
    #[error("clock skew exceeds {max_skew:?}")]
    ClockSkew {
        /// Maximum allowed skew.
        max_skew: Duration,
    },

    /// Referral loop detected during TGS exchange.
    #[error("referral loop detected: visited {realm} twice")]
    ReferralLoop {
        /// Realm that was visited twice.
        realm: String,
    },

    /// Too many referral hops.
    #[error("exceeded maximum referral hops ({0})")]
    ReferralLimitExceeded(u32),

    /// Exceeded maximum pre-authentication retry count.
    #[error("exceeded maximum preauth retries ({0})")]
    PreauthLoopExceeded(u32),

    /// The KDC did not include a FAST armored reply although the request
    /// was FAST-armored (MIT `KRB5_ERR_FAST_REQUIRED`).
    #[error("KDC reply is not FAST-armored")]
    FastRequired,

    /// Pre-authentication was required but no offered mechanism succeeded
    /// (MIT `KRB5_PREAUTH_FAILED`, preauth2.c:715-724).
    #[error("pre-authentication failed")]
    PreauthFailed,

    /// No mutually supported encryption type.
    #[error("no common encryption type with KDC")]
    NoCommonEtype,

    /// Unsupported encryption type encountered.
    #[error("unsupported etype {0}")]
    UnsupportedEtype(i32),

    /// ASN.1 encoding/decoding failure.
    #[error("ASN.1 decode error: {0}")]
    Asn1Decode(#[from] rasn::error::DecodeError),

    /// ASN.1 encoding failure.
    #[error("ASN.1 encode error: {0}")]
    Asn1Encode(#[from] rasn::error::EncodeError),

    /// AP exchange error (MIT KRB5KRB_AP_ERR_* / KRB5_* codes).
    #[error("AP error: {0}")]
    Ap(#[from] crate::protocol::ap::ApError),

    /// Replay cache error (MIT KRB5_RC_* codes).
    #[error("replay cache error: {0}")]
    Rcache(#[from] crate::protocol::ap::RcacheError),

    /// GSS-API error (GSS_S_* major status).
    #[error("GSS error: {0}")]
    Gss(#[from] crate::gssapi::GssError),

    /// NegoEx failure (MIT's `ERR_NEGOEX_*` minor codes).
    #[error("{0}")]
    Negoex(#[from] crate::gssapi::negoex::NegoexError),

    /// Cryptographic operation failed.
    #[error("crypto error: {0}")]
    Crypto(String),

    /// Credential cache error (MIT KRB5_CC_*).
    #[error("ccache error: {0}")]
    Ccache(#[from] crate::ccache::CcError),

    /// Keytab error (MIT KRB5_KT_*).
    #[error("keytab error: {0}")]
    Keytab(#[from] crate::keytab::KtError),

    /// Network/transport error.
    #[error("transport error: {0}")]
    Transport(#[from] std::io::Error),

    /// KDC/service location error (MIT KRB5_REALM_*/KRB5_ERR_NO_SERVICE).
    #[error("locate error: {0}")]
    Locate(#[from] crate::locate::LocateError),

    /// k5_sendto send/receive error (MIT KRB5_KDC_UNREACH /
    /// KRB5_KDCSVC_UNAVAILABLE).
    #[cfg(feature = "tokio")]
    #[error("sendto error: {0}")]
    Sendto(#[from] crate::transport::sendto::SendtoError),

    /// Miscellaneous protocol failure.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// A failure MIT reports with this error-table code and message.
    #[error("{1}")]
    Mit(i32, &'static str),
}

impl Krb5Error {
    /// Create a KDC error from a KRB-ERROR message.
    pub fn from_error_msg(msg: KrbErrorMsg) -> Self {
        Self::KdcError(Box::new(msg))
    }
}

impl From<crate::crypto::CryptoError> for Krb5Error {
    fn from(e: crate::crypto::CryptoError) -> Self {
        match e {
            crate::crypto::CryptoError::UnsupportedEtype(etype) => Self::UnsupportedEtype(etype),
            e => Self::Crypto(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CryptoError;

    #[test]
    fn crypto_error_conversion() {
        assert!(matches!(
            Krb5Error::from(CryptoError::UnsupportedEtype(23)),
            Krb5Error::UnsupportedEtype(23)
        ));
        assert!(matches!(
            Krb5Error::from(CryptoError::IntegrityFailure),
            Krb5Error::Crypto(m) if m == "integrity check failed"
        ));
    }
}
