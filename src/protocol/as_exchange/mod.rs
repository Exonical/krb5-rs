//! AS exchange state machine.
//!
//! Implements the step-based pattern from MIT krb5's `krb5_init_creds_step()`.
//! The caller drives the loop and controls transport — this module only
//! produces outbound messages and consumes inbound responses.

use std::sync::Arc;
use std::time::Duration;

use chrono::{Timelike, Utc};
use rasn::types::GeneralString;
use zeroize::Zeroizing;

use crate::crypto::{find_etype, key_usage};
use crate::types::{
    AsRep, Checksum, EncryptionKey, KdcOptions, KdcRep, KdcReq, KdcReqBody, KerberosFlags,
    KerberosTime, NameType, PaData, PaDataType, PrincipalName, TicketFlags,
};
use crate::Krb5Error;

use super::credential::Credential;
use super::fast::{
    build_pa_encrypted_challenge, verify_kdc_challenge, FastMode, FastMsgType, FastState,
};
use super::preauth::{
    build_empty_padata, build_pa_enc_timestamp, build_pa_enc_timestamp_with_key,
    build_pa_pac_request, default_salt, extract_preauth_hint_padata, PreauthHint,
};
use super::validate::{validate_as_reply, DEFAULT_MAX_CLOCK_SKEW, UTC_OFFSET};

use super::error_codes::ErrorCode;

/// KDC error codes used in match patterns (derived from ErrorCode enum).
const KDC_ERR_PREAUTH_REQUIRED: i32 = ErrorCode::PreauthRequired as i32;
const KDC_ERR_C_PRINCIPAL_UNKNOWN: i32 = ErrorCode::CPrincipalUnknown as i32;
const KDC_ERR_KEY_EXP: i32 = ErrorCode::KeyExpired as i32;
const KRB_ERR_RESPONSE_TOO_BIG: i32 = ErrorCode::ResponseTooBig as i32;
const KDC_ERR_WRONG_REALM: i32 = ErrorCode::WrongRealm as i32;
const KDC_ERR_PREAUTH_FAILED: i32 = ErrorCode::PreauthFailed as i32;
#[cfg(feature = "pkinit")]
const KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED: i32 = 65;
/// RFC 6113 codes not represented in `ErrorCode`.
const KDC_ERR_PREAUTH_EXPIRED: i32 = 90;
const KDC_ERR_MORE_PREAUTH_DATA_REQUIRED: i32 = 91;

/// Maximum pre-authentication loop iterations (matches MIT krb5).
const MAX_PREAUTH_LOOPS: u32 = 16;

/// Configuration for an AS exchange.
#[derive(Debug, Clone)]
pub struct AsExchangeConfig {
    /// Client principal name.
    pub client: PrincipalName,
    /// Kerberos realm.
    pub realm: String,
    /// Preferred encryption types (in order). Default:
    /// [AES-256-SHA1, AES-128-SHA1, AES-256-SHA2, AES-128-SHA2]
    /// (MIT init_ctx.c:59-66, minus des3/rc4/camellia).
    pub etypes: Vec<i32>,
    /// KDC options flags.
    pub kdc_options: KerberosFlags<KdcOptions>,
    /// Requested ticket lifetime. Default: 10 hours.
    pub tkt_lifetime: Duration,
    /// Requested renewable lifetime. Default: 7 days.
    ///
    /// Renewability is controlled by the `KdcOptions::RENEWABLE` flag in
    /// `kdc_options`. To request a non-renewable ticket, clear that flag.
    pub renew_lifetime: Duration,
    /// Whether to request PAC inclusion (for AD environments). Default: true.
    pub request_pac: bool,
    /// Maximum allowed clock skew. Default: 5 minutes.
    pub max_clock_skew: Duration,
    /// FAST mode (RFC 6113). Default: disabled.
    pub fast: FastMode,
    /// Service to request instead of `krbtgt/REALM` (MIT
    /// `krb5_get_init_creds_*` `in_tkt_service`).
    pub server: Option<PrincipalName>,
    /// PKINIT settings (RFC 4556). When set, PA-PK-AS-REQ is used if the KDC
    /// offers it; the password may then be empty. Default: none.
    #[cfg(feature = "pkinit")]
    pub pkinit: Option<std::sync::Arc<crate::pkinit::client::ClientConfig>>,
    /// Only find the client's realm (MIT `ctx->identify_realm`,
    /// `k5_identify_realm`): stop at PREAUTH_REQUIRED, KEY_EXP or any AS-REP.
    /// The realm is then [`AsExchange::client_realm`]. Default: false.
    pub identify_realm: bool,
    /// Certificate sent as PA-S4U-X509-USER (MIT `ctx->subject_cert`,
    /// get_in_tkt.c:1376-1384), to find the realm of the client it
    /// identifies. Default: none.
    pub subject_cert: Option<Vec<u8>>,
    /// SPAKE groups the client permits, most preferred first
    /// (`[libdefaults] spake_preauth_groups`; MIT default `edwards25519`).
    /// Empty disables SPAKE.
    pub spake_groups: Vec<crate::spake::Group>,
    /// Answer to a KDC's PA-OTP-CHALLENGE (MIT responder question
    /// `otp`); `None` skips OTP. Requires FAST armor.
    pub otp: Option<crate::otp::OtpAnswer>,
    /// Answers a KDC's PA-SAM-CHALLENGE-2 (MIT's prompter for the `sam2`
    /// module); `None` skips SAM-2.
    pub sam2: Option<crate::sam2::Sam2Responder>,
    /// Seconds from now until the ticket becomes valid (MIT `start_time`);
    /// non-zero requests a postdated ticket (get_in_tkt.c:928-929).
    /// Default: 0.
    pub start_time: u32,
    /// Addresses for the request body (`krb5_get_init_creds_opt_set_address_list`).
    /// Default: none.
    pub addresses: Option<Vec<crate::types::HostAddress>>,
    /// The input ccache (`krb5_get_init_creds_opt_set_in_ccache`), read for
    /// its config entries. Default: none.
    pub in_ccache: Option<InCcache>,
}

/// MIT's JSON strings are byte strings (`k5_json`, json.c:819-830 reads
/// `\u00XX` as a byte and passes other bytes through): carry each byte as
/// U+0000..U+00FF so binary values such as an OTP `tokenID` round-trip.
fn latin1_string(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

/// The inverse of [`latin1_string`]; `None` for a code point above U+00FF.
fn latin1_bytes(s: &str) -> Option<Vec<u8>> {
    s.chars().map(|c| u8::try_from(u32::from(c)).ok()).collect()
}

/// Config-entry lookup on an input ccache: `(server, server realm, key)`
/// to the entry's data, as `krb5_cc_get_config`.
#[derive(Clone)]
pub struct InCcache(pub Arc<CcConfigLookup>);

/// The lookup behind [`InCcache`].
pub type CcConfigLookup = dyn Fn(&PrincipalName, &str, &str) -> Option<Vec<u8>> + Send + Sync;

impl std::fmt::Debug for InCcache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InCcache(..)")
    }
}

/// Default provides sensible options (etypes, flags, lifetimes) but leaves
/// `client` and `realm` empty. Use `AsExchangeConfig::new()` instead of
/// `Default::default()` directly — the empty client/realm will cause the
/// exchange to fail at the KDC.
impl Default for AsExchangeConfig {
    fn default() -> Self {
        Self {
            client: PrincipalName::new_principal(""),
            realm: String::new(),
            etypes: vec![18, 17, 20, 19], // AES-256-SHA1, AES-128-SHA1, AES-256-SHA2, AES-128-SHA2
            kdc_options: KerberosFlags::new(
                KdcOptions::FORWARDABLE | KdcOptions::RENEWABLE | KdcOptions::CANONICALIZE,
            ),
            tkt_lifetime: Duration::from_secs(10 * 3600), // 10 hours
            renew_lifetime: Duration::from_secs(7 * 24 * 3600), // 7 days
            request_pac: true,
            max_clock_skew: DEFAULT_MAX_CLOCK_SKEW,
            fast: FastMode::Disabled,
            server: None,
            #[cfg(feature = "pkinit")]
            pkinit: None,
            identify_realm: false,
            subject_cert: None,
            spake_groups: vec![crate::spake::Group::Edwards25519],
            otp: None,
            sam2: None,
            start_time: 0,
            addresses: None,
            in_ccache: None,
        }
    }
}

impl AsExchangeConfig {
    /// Create a config for the given principal and realm with defaults.
    pub fn new(client: PrincipalName, realm: impl Into<String>) -> Self {
        Self {
            client,
            realm: realm.into(),
            ..Default::default()
        }
    }

    /// Create a config that sends `PA-PAC-REQUEST { include-pac: false }`.
    ///
    /// Use this for non-AD environments where PAC is not needed.
    pub fn new_no_pac(client: PrincipalName, realm: impl Into<String>) -> Self {
        Self {
            client,
            realm: realm.into(),
            request_pac: false,
            ..Default::default()
        }
    }
}

/// Result of a single `step()` call.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
// Large variants are acceptable: returned by value at step boundaries,
// not stored in collections. The Vec<u8>+String shape is inherent to the API.
pub enum StepResult {
    /// Send this DER-encoded message to the KDC for the given realm.
    SendToKdc {
        /// DER-encoded AS-REQ.
        data: Vec<u8>,
        /// Realm to send to (for KDC discovery).
        realm: String,
    },
    /// KDC responded with `KRB_ERR_RESPONSE_TOO_BIG` — resend the same
    /// request over TCP.  The `data` field contains the exact AS-REQ bytes
    /// that were last sent (no state change, exchange is still alive).
    RetryTcp {
        /// DER-encoded AS-REQ (same bytes as the previous `SendToKdc`).
        data: Vec<u8>,
        /// Realm.
        realm: String,
    },
    /// Exchange finished successfully. Call `credential()` to extract result.
    Complete,
}

/// Internal state of the AS exchange.
enum AsState {
    /// Build and send the initial AS-REQ (possibly without preauth).
    Initial,
    /// Waiting for KDC response (may transition to Preauth or Complete).
    AwaitReply,
    /// Exchange complete.
    Complete,
}

/// Step-based AS exchange state machine: feed each KDC reply to `step`
/// until it returns `StepResult::Complete`.
///
/// # Usage
///
/// ```no_run
/// use krb5_rs::protocol::{AsExchange, AsExchangeConfig, StepResult};
/// use krb5_rs::types::PrincipalName;
/// use krb5_rs::Krb5Error;
///
/// # struct Transport;
/// # impl Transport {
/// #     async fn send(&self, _realm: &str, _data: &[u8]) -> Result<Vec<u8>, Krb5Error> {
/// #         Ok(Vec::new())
/// #     }
/// # }
/// # async fn run(transport: &Transport) -> Result<(), Krb5Error> {
/// let principal = PrincipalName::new_principal("user");
/// let config = AsExchangeConfig::new(principal, "EXAMPLE.COM");
/// let mut exchange = AsExchange::new(config, "password");
/// let mut kdc_reply = Vec::new();
///
/// loop {
///     match exchange.step(&kdc_reply)? {
///         StepResult::SendToKdc { data, realm }
///         | StepResult::RetryTcp { data, realm } => {
///             kdc_reply = transport.send(&realm, &data).await?;
///         }
///         StepResult::Complete => break,
///     }
/// }
///
/// let cred = exchange.credential()?;
/// # Ok(())
/// # }
/// ```
pub struct AsExchange {
    state: AsState,
    config: AsExchangeConfig,
    password: Zeroizing<String>,
    /// A long-term key used instead of the password ([`AsExchange::with_key`]).
    long_term_keys: Option<Vec<EncryptionKey>>,
    nonce: u32,
    /// The most recent AS-REQ body (for validation on reply).
    last_req_body: Option<KdcReqBody>,
    /// The most recent DER-encoded AS-REQ (for RetryTcp re-emit).
    last_req_bytes: Vec<u8>,
    /// Persisted salt from preauth hint (for AS-REP decryption).
    last_preauth_salt: Option<Vec<u8>>,
    /// Persisted s2kparams from preauth hint (for AS-REP decryption).
    last_s2kparams: Option<Vec<u8>>,
    /// Persisted etype from preauth hint (for hint-less MORE_PREAUTH_DATA).
    last_preauth_etype: Option<i32>,
    /// `krb5_get_etype_info`: stop at the first PREAUTH_REQUIRED or AS-REP
    /// and record its etype-info.
    pub(crate) etype_probe: bool,
    /// PA-FX-COOKIE from the most recent KDC error, echoed verbatim in the
    /// next AS-REQ (MIT preauth2.c:856-884 `copy_cookie`). Not cached:
    /// an error without a cookie clears it.
    cookie: Option<Vec<u8>>,
    /// Whether informational padata (PA-AS-FRESHNESS, PA-REQ-ENC-PA-REP)
    /// may be sent (MIT get_in_tkt.c:873 `info_pa_permitted`).
    info_pa_permitted: bool,
    /// Whether the exchange has already restarted once
    /// (MIT `ctx->restarted` — only one PREAUTH_FAILED restart allowed).
    restarted: bool,
    /// Whether we have sent preauth (PA-ENC-TIMESTAMP) in a request
    /// (MIT `ctx->selected_preauth_type != KRB5_PADATA_NONE`).
    preauth_sent: bool,
    /// The padata type of the last preauth mechanism we answered with
    /// (MIT `ctx->selected_preauth_type`).
    selected_preauth_type: Option<i32>,

    /// The only real preauth mechanism to use, from the input cache's
    /// `pa_type` entry (MIT `ctx->allowed_preauth_type`).
    allowed_preauth_type: Option<i32>,

    /// String members of the input cache's `pa_config_data` JSON object
    /// (MIT `ctx->cc_config_in`, read before each request).
    cc_config_in: std::collections::BTreeMap<String, Vec<u8>>,

    /// Module settings to save as `pa_config_data` (MIT
    /// `ctx->cc_config_out`, cleared before each request).
    cc_config_out: std::collections::BTreeMap<String, Vec<u8>>,
    /// FAST armor key set as the AS key by OTP (preauth_otp.c:1118-1120).
    otp_key: Option<EncryptionKey>,
    /// The SAD-derived AS key (preauth_sam2.c, `KRB5_SAM_USE_SAD_AS_KEY`).
    sam_key: Option<EncryptionKey>,
    /// Real preauth types that already failed this exchange
    /// (MIT `k5_preauth_note_failed`).
    preauth_failed: Vec<i32>,
    /// METHOD-DATA accepted from the most recent preauth error
    /// (MIT `ctx->method_padata`).
    method_padata: Option<Vec<PaData>>,
    /// Time offset learned from a KDC error's stime
    /// (MIT `ctx->pa_offset`/`pa_offset_state`).
    pa_offset: Option<PaOffset>,
    /// FAST per-request state (MIT `ctx->fast_state`; rebuilt per restart).
    fast_state: FastState,
    /// RFC 6113 §5.4.4 negotiation result: ENC_PA_REP + FAST in enc_padata.
    fast_avail: bool,
    /// A KDC encrypted challenge in the reply verified against the
    /// KDC-direction challenge key.
    kdc_verified: bool,
    /// Loop counter to prevent infinite preauth loops.
    loop_count: u32,
    /// Output credential.
    credential: Option<Credential>,
    /// Key exchange group offered in the next PA-PK-AS-REQ.
    #[cfg(feature = "pkinit")]
    pkinit_group: crate::pkinit::Group,
    /// Key pair of the outstanding PA-PK-AS-REQ.
    #[cfg(feature = "pkinit")]
    pkinit_keypair: Option<crate::pkinit::kex::KeyPair>,
    /// `config.pkinit` as given, before an input cache's
    /// `X509_user_identity` replaced its identity.
    #[cfg(feature = "pkinit")]
    configured_pkinit: Option<Option<Arc<crate::pkinit::client::ClientConfig>>>,
    /// Freshness token from the KDC (RFC 8070).
    #[cfg(feature = "pkinit")]
    freshness_token: Option<Vec<u8>>,
    /// SPAKE client state for this request (MIT `spake_client.c` reqstate).
    spake: spake::SpakeClientState,
}

/// KDC time offset learned from a preauth error (MIT `pa_offset_state`).
#[derive(Debug, Clone, Copy)]
struct PaOffset {
    /// Whole-second delta (KDC stime − local now at receipt).
    secs: chrono::TimeDelta,
    /// Microsecond delta (KDC susec − local usec at receipt).
    usec: i64,
    /// True when learned while armored (MIT `AUTH_OFFSET`).
    auth: bool,
}

impl AsExchange {
    /// Create a new AS exchange.
    pub fn new(config: AsExchangeConfig, password: impl Into<String>) -> Self {
        #[cfg(feature = "pkinit")]
        let pkinit_group = Self::initial_pkinit_group(&config);
        Self {
            state: AsState::Initial,
            config,
            password: Zeroizing::new(password.into()),
            long_term_keys: None,
            nonce: 0,
            last_req_body: None,
            last_req_bytes: Vec::new(),
            last_preauth_salt: None,
            last_s2kparams: None,
            last_preauth_etype: None,
            etype_probe: false,
            cookie: None,
            info_pa_permitted: true,
            restarted: false,
            preauth_sent: false,
            selected_preauth_type: None,
            allowed_preauth_type: None,
            cc_config_in: Default::default(),
            cc_config_out: Default::default(),
            otp_key: None,
            sam_key: None,
            preauth_failed: Vec::new(),
            method_padata: None,
            pa_offset: None,
            fast_state: FastState::new(),
            fast_avail: false,
            kdc_verified: false,
            loop_count: 0,
            credential: None,
            #[cfg(feature = "pkinit")]
            pkinit_group,
            #[cfg(feature = "pkinit")]
            pkinit_keypair: None,
            #[cfg(feature = "pkinit")]
            configured_pkinit: None,
            #[cfg(feature = "pkinit")]
            freshness_token: None,
            spake: spake::SpakeClientState::default(),
        }
    }

    /// Create an AS exchange that authenticates with one long-term key
    /// instead of a password: the key's enctype is the only one requested.
    pub fn with_key(mut config: AsExchangeConfig, key: EncryptionKey) -> Self {
        config.etypes = vec![key.keytype];
        Self::with_keys(config, vec![key])
    }

    /// Create an AS exchange that authenticates with keytab keys instead
    /// of a password (MIT `krb5_get_init_creds_keytab`): the keys' enctypes
    /// move to the front of the request list (sort_enctypes,
    /// gic_keytab.c:149-174), and the reply is decrypted with the key of
    /// the enctype the KDC chose.
    pub fn with_keys(mut config: AsExchangeConfig, keys: Vec<EncryptionKey>) -> Self {
        let (mut etypes, rest): (Vec<i32>, Vec<i32>) = config
            .etypes
            .iter()
            .copied()
            .partition(|e| keys.iter().any(|k| k.keytype == *e));
        etypes.extend(rest);
        config.etypes = etypes;
        let mut exchange = Self::new(config, String::new());
        exchange.long_term_keys = Some(keys);
        exchange
    }

    /// Advance the state machine.
    ///
    /// On the first call, pass an empty slice. On subsequent calls, pass
    /// the KDC's response bytes.
    pub fn step(&mut self, kdc_reply: &[u8]) -> Result<StepResult, Krb5Error> {
        match self.state {
            AsState::Initial => {
                // First call — build initial AS-REQ (no preauth). Armor it
                // when FAST is required (MIT KRB5_FAST_REQUIRED).
                let required = self.config.fast.required();
                self.read_allowed_preauth_type();
                self.reset_fast_state(required)?;
                let (as_req_der, req_body) = self.build_as_req(None)?;
                self.last_req_body = Some(req_body);
                self.last_req_bytes = as_req_der.clone();
                self.state = AsState::AwaitReply;
                Ok(StepResult::SendToKdc {
                    data: as_req_der,
                    realm: self.config.realm.clone(),
                })
            }
            AsState::AwaitReply => {
                // Process KDC response
                self.process_kdc_reply(kdc_reply)
            }
            AsState::Complete => Ok(StepResult::Complete),
        }
    }

    /// The client realm, after any client referrals (the identified realm
    /// with [`AsExchangeConfig::identify_realm`]).
    pub fn client_realm(&self) -> &str {
        &self.config.realm
    }

    /// Extract the credential after successful completion.
    pub fn credential(&self) -> Result<&Credential, Krb5Error> {
        self.credential
            .as_ref()
            .ok_or(Krb5Error::ReplyValidation("exchange not complete"))
    }

    /// The real preauth mechanism that produced the reply, if any (MIT
    /// `ctx->selected_preauth_type`, saved as the `pa_type` cache config
    /// entry, get_in_tkt.c:1149-1166).
    pub fn selected_preauth_type(&self) -> Option<i32> {
        self.selected_preauth_type
    }

    /// Whether the reply negotiated FAST availability (RFC 6806 §11:
    /// ENC_PA_REP flag set and PA-FX-FAST in the encrypted padata;
    /// MIT `krb5int_fast_verify_nego`).
    pub fn fast_avail(&self) -> bool {
        self.fast_avail
    }

    /// Whether a KDC encrypted challenge in the reply verified, proving
    /// the KDC holds the client's long-term key (MIT `ec_process` verify
    /// path; failure there is non-fatal, so this is a flag not an error).
    pub fn kdc_verified(&self) -> bool {
        self.kdc_verified
    }

    /// `read_allowed_preauth_type` (get_in_tkt.c:731-753), run on each
    /// (re)start so a client referral reads the new realm's entry.
    fn read_allowed_preauth_type(&mut self) {
        self.allowed_preauth_type = self
            .in_cc_config("pa_type")
            .and_then(|v| String::from_utf8(v).ok()?.trim().parse().ok());
    }

    /// `krb5_cc_get_config` on the input cache for the request's server
    /// (`ctx->request->server`).
    fn in_cc_config(&self, key: &str) -> Option<Vec<u8>> {
        let cc = self.config.in_ccache.as_ref()?;
        let server = self
            .config
            .server
            .clone()
            .unwrap_or_else(|| PrincipalName::new_srv_inst("krbtgt", &self.config.realm));
        (cc.0)(&server, &self.config.realm, key)
    }

    /// `read_cc_config_in_data` and `clear_cc_config_out_data`
    /// (get_in_tkt.c:1168-1211, run before each request's preauth).
    pub(super) fn reset_cc_config(&mut self) {
        self.cc_config_out.clear();
        self.cc_config_in = self
            .in_cc_config("pa_config_data")
            .and_then(|v| match serde_json::from_str(&latin1_string(&v)).ok()? {
                serde_json::Value::Object(o) => Some(o),
                _ => None,
            })
            .map(|o| {
                o.into_iter()
                    .filter_map(|(k, v)| Some((k, latin1_bytes(v.as_str()?)?)))
                    .collect()
            })
            .unwrap_or_default();
        #[cfg(feature = "pkinit")]
        self.apply_configured_identity();
    }

    /// The `pa_config_data` entry to store with the new credential: the
    /// JSON object preauth modules set, or `None` when empty
    /// (`save_cc_config_out_data`, get_in_tkt.c:1213-1232).
    pub fn cc_config_out_data(&self) -> Option<Vec<u8>> {
        if self.cc_config_out.is_empty() {
            return None;
        }
        let map: serde_json::Map<String, serde_json::Value> = self
            .cc_config_out
            .iter()
            .map(|(k, v)| (k.clone(), latin1_string(v).into()))
            .collect();
        latin1_bytes(&serde_json::to_string(&map).ok()?)
    }

    /// Rebuild the FAST request state for a (re)start
    /// (MIT restart_init_creds_loop: fresh fast_state; arms when DO_FAST).
    fn reset_fast_state(&mut self, do_fast: bool) -> Result<(), Krb5Error> {
        self.fast_state = FastState::new();
        let cred = self.config.fast.armor_credential().cloned();
        if let Some(cred) = cred {
            self.fast_state.set_armor_available(true);
            if do_fast {
                self.fast_state.armor_ap_request(&cred)?;
            }
        }
        Ok(())
    }

    /// `k5_get_etype_info`: the preferred etype-info entry, if any.
    fn note_etype_info(&mut self, padata: &[PaData]) {
        if let Ok(hint) = extract_preauth_hint_padata(padata, &self.config.etypes) {
            self.last_preauth_etype = Some(hint.etype);
            self.last_preauth_salt = hint.salt;
            self.last_s2kparams = hint.s2kparams;
        }
    }

    /// The etype, salt and s2kparams recorded by an etype-info probe
    /// (`krb5_get_etype_info`); the salt defaults to the principal's.
    pub(crate) fn etype_info(&self) -> Option<(i32, Vec<u8>, Option<Vec<u8>>)> {
        let etype = self.last_preauth_etype?;
        let salt = self
            .last_preauth_salt
            .clone()
            .unwrap_or_else(|| self.default_salt());
        Some((etype, salt, self.last_s2kparams.clone()))
    }

    /// Process a KDC response.
    fn process_kdc_reply(&mut self, kdc_reply: &[u8]) -> Result<StepResult, Krb5Error> {
        if kdc_reply.is_empty() {
            return Err(Krb5Error::ReplyValidation("empty KDC reply"));
        }

        // Try to decode as AS-REP first
        if let Ok(as_rep) = rasn::der::decode::<AsRep>(kdc_reply) {
            if as_rep.0.pvno != 5 || as_rep.0.msg_type != 11 {
                return Err(Krb5Error::ReplyValidation("invalid AS-REP pvno/msg_type"));
            }
            // get_in_tkt.c:1786-1789: any reply means the client exists here.
            if self.config.identify_realm {
                self.state = AsState::Complete;
                return Ok(StepResult::Complete);
            }
            if self.etype_probe {
                self.note_etype_info(as_rep.0.padata.as_deref().unwrap_or(&[]));
                self.state = AsState::Complete;
                return Ok(StepResult::Complete);
            }
            return self.process_as_rep(as_rep);
        }

        // Try to decode as KRB-ERROR
        let krb_error = crate::protocol::kdc_rep::decode_krb_error(kdc_reply)?;

        // MIT get_in_tkt.c:1694 — unwrap FAST errors first. On success `fe`
        // carries the inner KRB-ERROR and the FAST response padata (or the
        // decoded e-data unarmored); on failure of the FAST decode chain the
        // outer error is returned unchanged with retry = false.
        let fe = self.fast_state.process_error(krb_error)?;
        let krb_error = fe.err;
        let retry = fe.retry;
        let err_padata = fe.padata;

        // get_in_tkt.c:1700-1707 — KDC advertised FAST and we have armor:
        // restart once, armored, with a fresh first request.
        if !self.restarted
            && self
                .fast_state
                .upgrade_to_fast_p(err_padata.as_deref().unwrap_or(&[]))
        {
            self.restarted = true;
            return self.restart(true);
        }

        #[cfg(feature = "pkinit")]
        if let Some(result) = self.pkinit_error(&krb_error, err_padata.as_deref()) {
            return result;
        }

        // get_etype_info.c get_from_error: only PREAUTH_REQUIRED carries it.
        if self.etype_probe && krb_error.error_code == KDC_ERR_PREAUTH_REQUIRED {
            self.note_etype_info(err_padata.as_deref().unwrap_or(&[]));
            self.state = AsState::Complete;
            return Ok(StepResult::Complete);
        }

        match krb_error.error_code {
            // get_in_tkt.c:1721-1726: the client exists in this realm.
            KDC_ERR_PREAUTH_REQUIRED | KDC_ERR_KEY_EXP if self.config.identify_realm => {
                self.state = AsState::Complete;
                Ok(StepResult::Complete)
            }
            // MORE_PREAUTH_DATA_REQUIRED (91) is handled like PREAUTH_REQUIRED
            // (MIT get_in_tkt.c:1742): its e-data may lack ETYPE-INFO2, in
            // which case the previously saved etype/salt/s2kparams hint is
            // reused.
            KDC_ERR_PREAUTH_REQUIRED | KDC_ERR_MORE_PREAUTH_DATA_REQUIRED if retry => {
                self.loop_count += 1;
                if self.loop_count > MAX_PREAUTH_LOOPS {
                    return Err(Krb5Error::PreauthLoopExceeded(MAX_PREAUTH_LOOPS));
                }
                // get_in_tkt.c:1727 — record the KDC time offset.
                self.note_req_timestamp(krb_error.stime, krb_error.susec);
                if let Some(pd) = err_padata {
                    self.method_padata = Some(pd);
                }
                self.send_preauth_request()
            }
            KRB_ERR_RESPONSE_TOO_BIG => {
                // Re-emit the same request for the caller to resend over TCP.
                // State machine stays in AwaitReply — caller feeds TCP response
                // back into step().
                Ok(StepResult::RetryTcp {
                    data: self.last_req_bytes.clone(),
                    realm: self.config.realm.clone(),
                })
            }
            KDC_ERR_PREAUTH_FAILED if !self.preauth_sent && !self.restarted => {
                // MIT get_in_tkt.c:1709-1715 — if no preauth was sent yet and
                // we haven't restarted, the KDC probably disliked the
                // informational padata; retry once without it.
                self.info_pa_permitted = false;
                self.restarted = true;
                self.restart(false)
            }
            KDC_ERR_PREAUTH_FAILED if retry => {
                // get_in_tkt.c:1731-1741 — note the failed mechanism and
                // accept or update method data, then try the next one.
                self.note_req_timestamp(krb_error.stime, krb_error.susec);
                if let Some(t) = self.selected_preauth_type.take() {
                    self.preauth_failed.push(t);
                }
                self.preauth_sent = false;
                if let Some(pd) = err_padata {
                    self.method_padata = Some(pd);
                }
                // get_in_tkt.c:1337-1352 — the KDC error code is saved in
                // `save` and restored if no remaining real preauth mechanism
                // can run (k5_preauth's KRB5_PREAUTH_FAILED is superseded by
                // the KDC-side code, which is what kinit reports).
                match self.send_preauth_request() {
                    Err(Krb5Error::PreauthFailed) => Err(Krb5Error::from_error_msg(krb_error)),
                    other => other,
                }
            }
            KDC_ERR_PREAUTH_EXPIRED => {
                // MIT get_in_tkt.c:1716-1720 — we sent an expired KDC cookie;
                // start over, allowing another restart on PREAUTH_FAILED.
                self.restarted = false;
                self.restart(false)
            }
            // get_in_tkt.c:1745-1758 with is_referral (:1445-1458): follow a
            // client referral to the realm of the error's client.
            KDC_ERR_WRONG_REALM | KDC_ERR_C_PRINCIPAL_UNKNOWN
                if (self.config.kdc_options.contains(KdcOptions::CANONICALIZE)
                    || self.config.client.name_type == NameType::Enterprise as i32)
                    && krb_error.cname.is_some()
                    && krb_error
                        .crealm
                        .as_ref()
                        .is_some_and(|r| r.as_bytes() != self.config.realm.as_bytes()) =>
            {
                let realm = krb_error
                    .crealm
                    .as_ref()
                    .map(|r| r.as_bytes())
                    .unwrap_or_default();
                self.config.realm = String::from_utf8_lossy(realm).to_string();
                self.restarted = false;
                self.restart(false)
            }
            _ => {
                if retry && self.selected_preauth_type.is_some() {
                    // get_in_tkt.c:1760-1764 — error + a preauth mechanism
                    // in flight: retry the loop with stored method data.
                    self.send_preauth_request()
                } else {
                    // error + no hints (or no preauth mech) = give up
                    Err(Krb5Error::from_error_msg(krb_error))
                }
            }
        }
    }

    /// Build the next AS-REQ carrying preauth answered from
    /// `self.method_padata` (MIT's k5_preauth over method_padata at
    /// get_in_tkt.c:1343-1355).
    fn send_preauth_request(&mut self) -> Result<StepResult, Krb5Error> {
        let method = self
            .method_padata
            .clone()
            .ok_or(Krb5Error::ReplyValidation(
                "PREAUTH_REQUIRED without e-data",
            ))?;

        // MIT preauth2.c:856-884 `copy_cookie` — copy the PA-FX-COOKIE
        // from the error's METHOD-DATA verbatim into the next AS-REQ.
        self.cookie = method
            .iter()
            .find(|pa| pa.padata_type == PaDataType::FxCookie as i32)
            .map(|pa| pa.padata_value.as_ref().to_vec());

        #[cfg(feature = "pkinit")]
        self.note_freshness(&method);
        #[cfg(feature = "pkinit")]
        let pkinit_offered = self.pkinit_offered(&method);
        #[cfg(not(feature = "pkinit"))]
        let pkinit_offered = false;

        // Persist salt and s2kparams for AS-REP decryption later.
        match extract_preauth_hint_padata(&method, &self.config.etypes) {
            Ok(hint) => {
                self.last_preauth_salt = hint.salt.clone();
                self.last_s2kparams = hint.s2kparams.clone();
                self.last_preauth_etype = Some(hint.etype);
            }
            Err(e) => {
                // OTP's reply key is the armor key, so it needs no hint.
                let otp_offered = self.config.otp.is_some()
                    && !self.preauth_failed.contains(&crate::otp::PA_OTP_CHALLENGE)
                    && method
                        .iter()
                        .any(|p| p.padata_type == crate::otp::PA_OTP_CHALLENGE);
                if self.last_preauth_etype.is_none() && !pkinit_offered && !otp_offered {
                    return Err(e);
                }
            }
        }

        let req_body = self.new_req_body()?;
        let body_der = rasn::der::encode(&req_body)?;
        let pa = self.select_preauth(&method, &body_der)?;
        self.preauth_sent = true;
        let (as_req_der, req_body) = self.build_as_req_from(req_body, Some(vec![pa]))?;
        self.last_req_body = Some(req_body);
        self.last_req_bytes = as_req_der.clone();
        Ok(StepResult::SendToKdc {
            data: as_req_der,
            realm: self.config.realm.clone(),
        })
    }

    /// Pick the first real preauth mechanism the method data offers that we
    /// can answer (MIT `process_pa_data` walks the KDC list in order and
    /// stops at the first real mechanism that succeeds, preauth2.c:650-735).
    fn select_preauth(&mut self, method: &[PaData], body_der: &[u8]) -> Result<PaData, Krb5Error> {
        let hint = PreauthHint {
            etype: self.last_preauth_etype.unwrap_or(18),
            salt: self.last_preauth_salt.clone(),
            s2kparams: self.last_s2kparams.clone(),
        };
        let hint = || hint.clone();
        // pa_type_allowed (preauth2.c:625-631, :667).
        let only = self.allowed_preauth_type;
        let allowed = move |t: i32| only.is_none_or(|a| a == t);
        // preauth2.c:704-724: a failed real mechanism's error is returned if
        // nothing else succeeds.
        let mut saved: Option<Krb5Error> = None;
        #[cfg(feature = "pkinit")]
        if allowed(crate::pkinit::server::PA_PK_AS_REQ) && self.pkinit_offered(method) {
            self.selected_preauth_type = Some(crate::pkinit::server::PA_PK_AS_REQ);
            return Ok(PaData {
                padata_type: crate::pkinit::server::PA_PK_AS_REQ,
                padata_value: Vec::new().into(),
            });
        }
        for pa in method {
            if !allowed(pa.padata_type) {
                continue;
            }
            match pa.padata_type {
                t if t == PaDataType::EncryptedChallenge as i32 => {
                    // ec_process:26-33 — no armor key means we cannot
                    // answer an encrypted challenge (ENOENT).
                    let Some(armor_key) = self.fast_state.armor_key().cloned() else {
                        continue;
                    };
                    if self.preauth_failed.contains(&t) {
                        continue;
                    }
                    let hint = hint();
                    let salt = hint.salt.clone().unwrap_or_else(|| self.default_salt());
                    let as_key =
                        self.long_term_key(hint.etype, &salt, hint.s2kparams.as_deref())?;
                    // Encrypted challenge requires the authenticated offset
                    // (get_preauth_time allow_unauth=FALSE).
                    let (ts, usec) = self.preauth_time(false);
                    let out = build_pa_encrypted_challenge(&armor_key, &as_key, ts, Some(usec))?;
                    self.selected_preauth_type = Some(t);
                    return Ok(out);
                }
                t if t == crate::otp::PA_OTP_CHALLENGE => {
                    if self.preauth_failed.contains(&t) {
                        continue;
                    }
                    match self.otp_process(pa.padata_value.as_ref())? {
                        Some(out) => {
                            self.selected_preauth_type = Some(t);
                            return Ok(out);
                        }
                        None => self.preauth_failed.push(t),
                    }
                }
                t if t == crate::sam2::PA_SAM_CHALLENGE_2 => {
                    if self.preauth_failed.contains(&t) {
                        continue;
                    }
                    match self.sam2_process(pa.padata_value.as_ref()) {
                        Ok(out) => {
                            self.selected_preauth_type = Some(t);
                            return Ok(out);
                        }
                        Err(e) => {
                            self.preauth_failed.push(t);
                            saved.get_or_insert(e);
                        }
                    }
                }
                t if t == PaDataType::Spake as i32 => {
                    if self.preauth_failed.contains(&t) {
                        continue;
                    }
                    if self.config.spake_groups.is_empty() {
                        continue;
                    }
                    match self.spake_process(pa.padata_value.as_ref(), body_der, &hint())? {
                        Some(out) => {
                            self.selected_preauth_type = Some(t);
                            return Ok(out);
                        }
                        // preauth2.c:704-709 — a real mechanism that fails
                        // is not tried again.
                        None => self.preauth_failed.push(t),
                    }
                }
                t if t == PaDataType::EncTimestamp as i32 => {
                    if self.preauth_failed.contains(&t) {
                        continue;
                    }
                    let pa = self.build_pa_enc_timestamp(&hint())?;
                    self.selected_preauth_type = Some(t);
                    return Ok(pa);
                }
                _ => continue,
            }
        }
        // MIT preauth2.c:715-724 — must_preauth and no real mechanism
        // succeeded → KRB5_PREAUTH_FAILED.
        Err(saved.unwrap_or(Krb5Error::PreauthFailed))
    }
}

/// Convert a `Duration` to `i64` seconds, clamping at `i64::MAX` to avoid overflow.
fn duration_secs_i64(dur: Duration) -> i64 {
    let secs = dur.as_secs();
    if secs > i64::MAX as u64 {
        i64::MAX
    } else {
        secs as i64
    }
}

pub(crate) use crate::protocol::validate::now_kerberos;

mod otp;
#[cfg(feature = "pkinit")]
mod pkinit;
mod reply;
mod request;
mod sam2;
mod spake;

#[cfg(test)]
mod tests;
