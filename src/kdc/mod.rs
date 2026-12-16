//! Kerberos KDC (server side): AS and TGS request processing.
//!
//! Pure request-bytes → reply-bytes logic modelled on MIT krb5 1.22.2
//! `src/kdc` (dispatch.c, do_as_req.c, do_tgs_req.c, kdc_util.c,
//! tgs_policy.c, kdc_preauth.c, kdc_preauth_encts.c). No networking: feed a
//! DER request to [`Kdc::handle`] and send the returned DER reply.
//!
//! One KDC serves one realm. Cross-realm trust (incoming and outgoing
//! `krbtgt/` keys), host-based referrals, alternate cross-realm TGTs and
//! transited-path policy follow MIT (see [`KdcConfig::realm_profile`]). Tickets
//! carry an MS-PAC with client info and signatures, issued, verified and
//! re-signed as MIT's `handle_pac` does (see [`crate::pac`]); there is no
//! logon-information source. No user-to-user, postdating, validation, proxy
//! tickets. Repeated request packets are answered from MIT's lookaside cache
//! (see [`LookasideHit`]). Principal lockout follows MIT's db2 module
//! (see [`lockout`]).
//! FAST (RFC 6113) armor, encrypted challenge and armored replies/errors are
//! handled in the `fast` module.

mod as_req;
mod authdata;
mod cammac;
mod config;
pub use config::{default_kdc_profile, KDC_DIR};
mod cookie;
mod db;
mod error;
mod fast;
mod lookaside;
pub use lookaside::LookasideHit;
pub mod kdb;
pub mod lockout;
mod otp;
mod pkinit;
pub mod plugins;
mod policy;
mod preauth;
pub mod replication;
mod reqbody;
mod s4u;
pub mod securid_sam2;
#[cfg(feature = "tokio")]
mod server;
mod spake;
pub mod store;
mod summary;
mod tgs_req;

use std::future::Future;
#[cfg(feature = "tokio")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
#[cfg(feature = "tokio")]
use std::time::Instant;

use crate::profile::Profile;

use chrono::{DateTime, Utc};

#[cfg(feature = "tokio")]
pub use otp::{OtpVerifier, TokenType as OtpTokenType};
#[cfg(unix)]
pub use server::{remove_stale_socket, serve_unix_with};
pub use server::{
    serve_tcp, serve_tcp_with, serve_udp, serve_udp_with, KdcRealms, KdcService, Peer,
    RequestLogger, ServeOptions,
};

pub use summary::{Outcome, RequestKind, RequestSummary, Transport};

pub use config::{
    default_realm, otp_config_error, parse_listen_addresses, parse_listen_paths, ConfigError,
    DbModuleConfig, IpropConfig, RealmConfig,
};
pub use db::{
    keys_from_password, random_keys, salt_bytes, KeyEntry, MemoryStore, PrincipalAttributes,
    PrincipalEntry,
};
pub use policy::kerberos_time;
pub use store::{
    AdminStore, AlwaysAllow, AuthState, AuthStateStore, AuthStateUpdate, AuthoritativeDenial,
    AuthoritativeState, ConsistencyGate, GateDecision, GateSubject, HealthCheck, IssuePac,
    LockoutReport, LockoutReporter, MemoryAuthState, NoPolicies, NoopLockoutReporter, Policy,
    PolicyStore, PolicyTlData, PrincipalRecord, PrincipalRole, PrincipalStore, SecurityState,
    SharedAuthState, StoreError, StoreErrorKind,
};

use std::sync::Arc;

use store::{DynAuthState, DynGate, DynPolicies};

use db::KvnoSel;
use error::{
    build_krb_error, build_krb_error_logged, krbtgt_name, ErrorContext, Failure, KdcError,
};
use policy::{secs, RealmLimits};

use crate::crypto::find_etype;
use crate::crypto::util::generate_random;
use crate::types::error_codes::*;
use crate::types::{
    ApReq, AsRep, AsReq, EncryptionKey, KdcOptions, KdcReq, PaDataType, PrincipalName, TgsRep,
    TgsReq, Ticket,
};

#[cfg(feature = "tokio")]
tokio::task_local! {
    static STORE_TIME_NANOS: std::sync::Arc<AtomicU64>;
}

const TAG_AS_REQ: u8 = 0x6A;
const TAG_TGS_REQ: u8 = 0x6C;

/// KDC configuration (MIT kdc.conf `[realms]` subset).
#[derive(Debug, Clone)]
pub struct KdcConfig {
    /// The realm served.
    pub realm: String,
    /// Maximum ticket lifetime (MIT `max_life`, default 24h); zero is
    /// unlimited.
    pub max_life: Duration,
    /// Maximum renewable lifetime (MIT `max_renewable_life`); zero issues no
    /// renewable tickets.
    pub max_renewable_life: Duration,
    /// Permitted enctypes for keys and session keys.
    pub supported_enctypes: Vec<i32>,
    /// Allowed clock skew for authenticators and timestamps.
    pub clockskew: Duration,
    /// Largest reply sent over UDP; larger replies are replaced by
    /// `KRB_ERR_RESPONSE_TOO_BIG` (MIT `kdc_max_dgram_reply_size`).
    pub max_dgram_reply_size: usize,
    /// Added to the system clock (MIT `krb5kdc -T`, `krb5_set_time_offsets`,
    /// kdc/main.c:243-244); for testing only.
    pub time_offset: chrono::Duration,
    /// The KDC's krb5.conf, for `[domain_realm]` (referrals) and `[capaths]`
    /// (transit checking and alternate TGTs). Without it only hierarchical
    /// realm relationships are known and no host-to-realm mapping exists.
    pub realm_profile: Option<Profile>,
    /// MIT `host_based_services`: service names for which NT-UNKNOWN
    /// principals may be referred (`*` for all).
    pub host_based_services: Vec<String>,
    /// MIT `no_host_referral`: service names that never get referrals
    /// (`*` for all).
    pub no_host_referral: Vec<String>,
    /// MIT `reject_bad_transit` (default true): refuse tickets whose
    /// transited path was not checked successfully.
    pub reject_bad_transit: bool,
    /// MIT `disable_pac` (kdc.conf realm relation, kdc/main.c:338): never
    /// issue a PAC.
    pub disable_pac: bool,
    /// MIT db2 `disable_lockout` (`[dbmodules]`, kdb_db2.c:273-277): never
    /// check or count failed authentications.
    pub disable_lockout: bool,
    /// MIT db2 `disable_last_success` (kdb_db2.c:267-271): do not record the
    /// time of the last successful authentication.
    pub disable_last_success: bool,
    /// krb5-rs extension (not in MIT, whose TGS path never re-reads the header
    /// ticket's client): re-check a local client at TGS time and refuse it
    /// when it is now disabled, expired or locked out. Default true.
    pub tgs_recheck_client: bool,
    /// MIT `restrict_anonymous_to_tgt` (kdc.conf realm relation,
    /// kdc_util.c:701-712): anonymous clients may only get local TGTs.
    pub restrict_anonymous_to_tgt: bool,
    /// SPAKE groups the KDC permits (`[libdefaults] spake_preauth_groups`);
    /// empty, the MIT KDC default, disables SPAKE.
    pub spake_groups: Vec<crate::spake::Group>,
    /// krb5-rs extension: refuse an AS-REQ for a local alias of the client
    /// unless the client asked for canonicalization (or sent an enterprise
    /// name). MIT issues the ticket to the alias instead. Default false.
    pub alias_requires_canonicalize: bool,
    /// Optimistic challenge group (`[kdcdefaults] spake_preauth_kdc_challenge`).
    pub spake_challenge: Option<crate::spake::Group>,
    /// Auth indicators for SPAKE (`[realms] spake_preauth_indicator`).
    pub spake_indicators: Vec<String>,
    /// `[realms] encrypted_challenge_indicator`: asserted on a successful
    /// encrypted challenge (kdc_preauth_ec.c:91-141).
    pub encrypted_challenge_indicator: Option<String>,
    /// OTP token types (`[otp]`, MIT otp_state.c `token_types_decode`);
    /// `None` when they fail to load, which disables OTP as a failed
    /// `otp_init` does.
    pub otp_token_types: Option<Vec<otp::TokenType>>,
    /// PKINIT settings; `None` leaves PKINIT off (MIT: no `pkinit_identity`).
    #[cfg(feature = "pkinit")]
    pub pkinit: Option<std::sync::Arc<crate::pkinit::server::ServerConfig>>,
}

impl KdcConfig {
    /// Defaults for `realm`: 24h tickets, no renewable tickets,
    /// AES (18, 17, 20, 19), 300s clock skew, 65536-byte UDP replies
    /// (MIT falls back to `MAX_DGRAM_SIZE` when `kdc_max_dgram_reply_size`
    /// is unset, main.c:636-638; its docs say 4096).
    pub fn new(realm: impl Into<String>) -> Self {
        Self {
            realm: realm.into(),
            max_life: Duration::from_secs(24 * 3600),
            max_renewable_life: Duration::ZERO,
            supported_enctypes: vec![18, 17, 20, 19],
            clockskew: Duration::from_secs(300),
            max_dgram_reply_size: 65536,
            time_offset: chrono::Duration::zero(),
            realm_profile: None,
            host_based_services: Vec::new(),
            no_host_referral: Vec::new(),
            reject_bad_transit: true,
            disable_pac: false,
            disable_lockout: false,
            disable_last_success: false,
            tgs_recheck_client: true,
            restrict_anonymous_to_tgt: false,
            spake_groups: Vec::new(),
            alias_requires_canonicalize: false,
            spake_challenge: None,
            spake_indicators: Vec::new(),
            encrypted_challenge_indicator: None,
            otp_token_types: Some(vec![otp::default_type()]),
            #[cfg(feature = "pkinit")]
            pkinit: None,
        }
    }
}

/// A KDC serving one realm from a [`PrincipalStore`].
pub struct Kdc<S: PrincipalStore> {
    config: KdcConfig,
    store: S,
    policies: Arc<dyn DynPolicies>,
    auth_state: Arc<dyn DynAuthState>,
    gate: Arc<dyn DynGate>,
    reporter: Arc<dyn LockoutReporter>,
    kdcpolicy: Vec<Arc<dyn plugins::KdcPolicy>>,
    audit: Vec<Arc<dyn plugins::Audit>>,
    kdcauthdata: Vec<Arc<dyn plugins::KdcAuthdata>>,
    securid_sam2: Option<securid_sam2::SecuridSam2>,
    otp_verifier: Option<Arc<dyn otp::OtpVerifier>>,
    lookaside: lookaside::Lookaside,
}

/// Builds a [`Kdc`] with injected services (docs/architecture/kdb.md §3).
///
/// The principal store is a generic parameter of [`Kdc`] (the hot path stays
/// statically dispatched); the other services are type-erased through private
/// object-safe adapters, so the public API is one family of native async
/// traits. Every service defaults to the behaviour `Kdc::new` always had:
/// no policies (lockout inert), in-memory authentication state, an
/// always-allow consistency gate and a no-op lockout reporter.
pub struct KdcBuilder<S: PrincipalStore> {
    config: KdcConfig,
    store: S,
    policies: Arc<dyn DynPolicies>,
    auth_state: Arc<dyn DynAuthState>,
    gate: Arc<dyn DynGate>,
    reporter: Arc<dyn LockoutReporter>,
    kdcpolicy: Vec<Arc<dyn plugins::KdcPolicy>>,
    audit: Vec<Arc<dyn plugins::Audit>>,
    kdcauthdata: Vec<Arc<dyn plugins::KdcAuthdata>>,
    securid_sam2: Option<securid_sam2::SecuridSam2>,
    otp_verifier: Option<Arc<dyn otp::OtpVerifier>>,
}

impl<S: PrincipalStore> KdcBuilder<S> {
    /// Use `policies` to resolve a principal's policy name (lockout
    /// parameters).
    pub fn policies(mut self, policies: impl PolicyStore + 'static) -> Self {
        self.policies = Arc::new(policies);
        self
    }

    /// Keep failure counters and last-success times in `state`.
    pub fn auth_state(mut self, state: impl AuthStateStore + 'static) -> Self {
        self.auth_state = Arc::new(state);
        self
    }

    /// Consult `gate` before issuing tickets (replica freshness, strict
    /// authoritative checks).
    pub fn consistency(mut self, gate: impl ConsistencyGate + 'static) -> Self {
        self.gate = Arc::new(gate);
        self
    }

    /// Report tripped lockouts to `reporter`.
    pub fn lockout_reporter(mut self, reporter: impl LockoutReporter + 'static) -> Self {
        self.reporter = Arc::new(reporter);
        self
    }

    /// Run `modules` (in order) as MIT's kdcpolicy modules.
    pub fn kdcpolicy(mut self, modules: Vec<Arc<dyn plugins::KdcPolicy>>) -> Self {
        self.kdcpolicy = modules;
        self
    }

    /// Report requests to `modules` as MIT's audit modules.
    pub fn audit(mut self, modules: Vec<Arc<dyn plugins::Audit>>) -> Self {
        self.audit = modules;
        self
    }

    /// Run `modules` (in order) as MIT's KDC authdata modules.
    pub fn kdcauthdata(mut self, modules: Vec<Arc<dyn plugins::KdcAuthdata>>) -> Self {
        self.kdcauthdata = modules;
        self
    }

    /// Enable MIT's `securid_sam2` pre-authentication module.
    pub fn securid_sam2(mut self, module: securid_sam2::SecuridSam2) -> Self {
        self.securid_sam2 = Some(module);
        self
    }

    /// Validate `PA-OTP-REQUEST` values with `verifier` instead of RADIUS.
    /// OTP still requires `otp_token_types`; their indicators are not used.
    pub fn otp_verifier(mut self, verifier: Arc<dyn otp::OtpVerifier>) -> Self {
        self.otp_verifier = Some(verifier);
        self
    }

    /// Finish.
    pub fn build(self) -> Kdc<S> {
        Kdc {
            config: self.config,
            store: self.store,
            policies: self.policies,
            auth_state: self.auth_state,
            gate: self.gate,
            reporter: self.reporter,
            kdcpolicy: self.kdcpolicy,
            audit: self.audit,
            kdcauthdata: self.kdcauthdata,
            securid_sam2: self.securid_sam2,
            otp_verifier: self.otp_verifier,
            lookaside: lookaside::Lookaside::default(),
        }
    }
}

/// What a processed request leaves for the request log besides its reply.
struct Logged {
    /// The decoded AS-REQ or TGS-REQ.
    request: Option<(RequestKind, KdcReq)>,
    /// The reply's log fields, captured while building it.
    reply: Option<summary::ReplyFields>,
    /// The issued ticket's authtime and session enctype.
    issued: Option<(i64, i32)>,
    /// The failure's [`KdcError::detail`].
    detail: Option<String>,
}

/// A request [`Kdc::dispatch`] answered with a ticket.
struct Dispatched {
    reply: Vec<u8>,
    /// The reply's log fields, when captured.
    fields: Option<summary::ReplyFields>,
    /// The issued ticket's authtime and session enctype.
    issued: Option<(i64, i32)>,
}

/// Decode an AS-REQ or TGS-REQ (`true` for an AS-REQ).
fn decode_kdc_req(request: &[u8]) -> Result<(KdcReq, bool), KdcError> {
    match request.first() {
        Some(&TAG_TGS_REQ) => rasn::der::decode::<TgsReq>(request)
            .map(|r| (r.0, false))
            .map_err(|e| KdcError::generic_from("ASN1_DECODE", e)),
        Some(&TAG_AS_REQ) => rasn::der::decode::<AsReq>(request)
            .map(|r| (r.0, true))
            .map_err(|e| KdcError::generic_from("ASN1_DECODE", e)),
        _ => Err(KdcError::new(KRB_AP_ERR_MSG_TYPE, "BAD_MESSAGE_TYPE")),
    }
}

impl<S: PrincipalStore> Kdc<S> {
    /// Create a KDC. The store must hold `krbtgt/REALM@REALM`. Equivalent to
    /// `Kdc::builder(config, store).build()`.
    pub fn new(config: KdcConfig, store: S) -> Self {
        Self::builder(config, store).build()
    }

    /// Replace the kdcpolicy and audit modules (see [`KdcBuilder::kdcpolicy`]
    /// and [`KdcBuilder::audit`]).
    #[must_use]
    pub fn with_plugins(
        mut self,
        kdcpolicy: Vec<Arc<dyn plugins::KdcPolicy>>,
        audit: Vec<Arc<dyn plugins::Audit>>,
    ) -> Self {
        self.kdcpolicy = kdcpolicy;
        self.audit = audit;
        self
    }

    /// Replace the KDC authdata modules (see [`KdcBuilder::kdcauthdata`]).
    #[must_use]
    pub fn with_kdcauthdata(mut self, modules: Vec<Arc<dyn plugins::KdcAuthdata>>) -> Self {
        self.kdcauthdata = modules;
        self
    }

    /// Replace the `securid_sam2` module (see [`KdcBuilder::securid_sam2`]).
    #[must_use]
    pub fn with_securid_sam2(mut self, module: Option<securid_sam2::SecuridSam2>) -> Self {
        self.securid_sam2 = module;
        self
    }

    /// Start a [`KdcBuilder`].
    pub fn builder(config: KdcConfig, store: S) -> KdcBuilder<S> {
        KdcBuilder {
            config,
            store,
            policies: Arc::new(NoPolicies),
            auth_state: Arc::new(MemoryAuthState::new()),
            gate: Arc::new(AlwaysAllow),
            reporter: Arc::new(NoopLockoutReporter),
            kdcpolicy: Vec::new(),
            audit: Vec::new(),
            kdcauthdata: Vec::new(),
            securid_sam2: None,
            otp_verifier: None,
        }
    }

    /// The KDC's clock: the system time plus [`KdcConfig::time_offset`].
    pub fn now(&self) -> DateTime<Utc> {
        Utc::now() + self.config.time_offset
    }

    /// Process one DER request at the current time; always returns DER
    /// (AS-REP, TGS-REP or KRB-ERROR).
    pub async fn handle(&self, request: &[u8]) -> Vec<u8> {
        self.handle_at(request, self.now()).await
    }

    /// [`Kdc::handle`] with an injectable clock.
    pub async fn handle_at(&self, request: &[u8], now: DateTime<Utc>) -> Vec<u8> {
        self.handle_from_at(request, now, None).await
    }

    /// [`Kdc::handle_at`] for a request from `peer` (the audit modules'
    /// client address).
    pub async fn handle_from_at(
        &self,
        request: &[u8],
        now: DateTime<Utc>,
        peer: Option<std::net::SocketAddr>,
    ) -> Vec<u8> {
        self.handle_logged(request, now, peer).await.0
    }

    /// [`Kdc::handle_from_at`], plus what the request log needs beyond the
    /// reply.
    async fn handle_logged(
        &self,
        request: &[u8],
        now: DateTime<Utc>,
        peer: Option<std::net::SocketAddr>,
    ) -> (Vec<u8>, Logged) {
        let (decoded, result) = match decode_kdc_req(request) {
            Ok((req, is_as)) => {
                let result = self.dispatch(&req, is_as, request, now, peer).await;
                let kind = if is_as {
                    RequestKind::As
                } else {
                    RequestKind::Tgs
                };
                (Some((kind, req)), result)
            }
            Err(err) => (
                None,
                Err(Box::new(Failure {
                    err,
                    ctx: self.local_context(),
                })),
            ),
        };
        match result {
            Ok(done) => (
                done.reply,
                Logged {
                    request: decoded,
                    reply: done.fields,
                    issued: done.issued,
                    detail: None,
                },
            ),
            // A discarded request gets no reply (do_as_req.c:372).
            Err(f) => {
                let (reply, fields) = if f.err.code == securid_sam2::KDC_ERR_DISCARD {
                    (Vec::new(), None)
                } else {
                    build_krb_error_logged(&f.err, &f.ctx, now)
                };
                let detail = f.err.detail;
                (
                    reply,
                    Logged {
                        request: decoded,
                        reply: fields,
                        issued: None,
                        detail,
                    },
                )
            }
        }
    }

    /// Process one request like [`Kdc::handle`] and summarise it for
    /// logging. For [`Transport::Udp`], a reply longer than
    /// `max_dgram_reply_size` is replaced by `KRB_ERR_RESPONSE_TOO_BIG`
    /// (MIT `finish_dispatch`, dispatch.c:54-63). A packet repeating
    /// one seen in the last two minutes gets the same reply without being
    /// processed again, or no reply (an empty one) while the first copy is
    /// still being processed (MIT `dispatch`, dispatch.c:113-141); see
    /// [`RequestSummary::lookaside`].
    pub async fn handle_summarized(
        &self,
        request: &[u8],
        transport: Transport,
    ) -> (Vec<u8>, RequestSummary) {
        self.handle_summarized_from(request, transport, None).await
    }

    /// [`Kdc::handle_summarized`] for a request from `peer`.
    pub async fn handle_summarized_from(
        &self,
        request: &[u8],
        transport: Transport,
        peer: Option<std::net::SocketAddr>,
    ) -> (Vec<u8>, RequestSummary) {
        let now = self.now();
        // finish_dispatch (dispatch.c:54-63) applies to cached replies too.
        let too_big = |reply: &[u8]| {
            transport == Transport::Udp && reply.len() > self.config.max_dgram_reply_size
        };
        let datagram = |reply: Vec<u8>| {
            if too_big(&reply) {
                self.bare_error(KRB_ERR_RESPONSE_TOO_BIG, self.now())
            } else {
                reply
            }
        };
        let pending = match lookaside::InProgress::start(&self.lookaside, request, now.timestamp())
        {
            Ok(pending) => pending,
            Err(hit) => {
                let (reply, hit) = match hit {
                    Some(reply) => (datagram(reply), LookasideHit::Resent),
                    None => (Vec::new(), LookasideHit::Dropped),
                };
                let mut summary = RequestSummary::new(request, &reply, transport);
                summary.lookaside = Some(hit);
                return (reply, summary);
            }
        };
        #[cfg(feature = "tokio")]
        let timer = std::sync::Arc::new(AtomicU64::new(0));
        #[cfg(feature = "tokio")]
        let (reply, logged) = STORE_TIME_NANOS
            .scope(
                std::sync::Arc::clone(&timer),
                self.handle_logged(request, now, peer),
            )
            .await;
        #[cfg(not(feature = "tokio"))]
        let (reply, logged) = self.handle_logged(request, now, peer).await;
        if reply.is_empty() {
            // finish_dispatch_cache (dispatch.c:76-79) keeps the null entry
            // of a discarded request, so its retransmits are dropped too.
            pending.discard(self.now().timestamp());
        } else {
            pending.finish(&reply, self.now().timestamp());
        }
        // The captured reply fields describe the reply unless it was replaced.
        let reply_fields = logged.reply.filter(|_| !too_big(&reply));
        let reply = datagram(reply);
        let request_fields = logged
            .request
            .as_ref()
            .map_or_else(summary::RequestFields::unknown, |(kind, req)| {
                summary::RequestFields::new(*kind, req)
            });
        let mut summary =
            RequestSummary::from_parts(request_fields, reply_fields, &reply, transport);
        match (&summary.outcome, logged.issued) {
            (Outcome::Issued, Some((authtime, ses))) => {
                summary.authtime = Some(authtime);
                summary.session_etype = Some(ses);
            }
            (Outcome::Error { .. }, _) => summary.error_detail = logged.detail,
            _ => {}
        }
        #[cfg(feature = "tokio")]
        let summary = {
            let mut summary = summary;
            summary.store_time = Duration::from_nanos(timer.load(Ordering::Relaxed));
            summary
        };
        (reply, summary)
    }

    /// A KRB-ERROR with no client, text or e-data and the local TGS as
    /// server (MIT `make_too_big_error`, dispatch.c:178-209, and
    /// `make_toolong_error`, kdc_util.c:1882-1912).
    pub(crate) fn bare_error(&self, code: i32, now: DateTime<Utc>) -> Vec<u8> {
        let err = KdcError {
            code,
            e_text: None,
            e_data: None,
            typed_e_data: false,
            detail: None,
        };
        build_krb_error(&err, &self.local_context(), now)
    }

    /// MIT `dispatch` (dispatch.c:89-175) for a decoded request.
    async fn dispatch(
        &self,
        decoded: &KdcReq,
        is_as: bool,
        request: &[u8],
        now: DateTime<Utc>,
        peer: Option<std::net::SocketAddr>,
    ) -> Result<Dispatched, Box<Failure>> {
        let fail = |err: KdcError, ctx: &ErrorContext| {
            Box::new(Failure {
                err,
                ctx: ctx.clone(),
            })
        };

        let mut ctx = self.request_context(decoded, is_as);
        if decoded.pvno != 5 {
            return Err(fail(KdcError::new(KDC_ERR_BAD_PVNO, "BAD_PVNO"), &ctx));
        }
        if decoded.req_body.realm.as_bytes() != self.config.realm.as_bytes() {
            return Err(fail(
                KdcError::new(KDC_ERR_WRONG_REALM, "WRONG_REALM"),
                &ctx,
            ));
        }

        let audit_seed = (!self.audit.is_empty()).then(|| self.kau_seed(is_as, decoded, peer));
        let result = if is_as {
            self.process_as_req(decoded, request, now, &mut ctx).await
        } else {
            self.process_tgs_req(decoded, request, now, &mut ctx).await
        };
        if let Some(st) = audit_seed {
            self.kau_request(is_as, decoded, &ctx, st, &result);
        }
        let issued = ctx
            .audit_tkt
            .as_ref()
            .map(|t| (t.authtime.timestamp(), t.key.keytype));
        match result {
            Ok(reply) => Ok(Dispatched {
                reply,
                fields: ctx.issued_reply.take(),
                issued,
            }),
            Err(err) => Err(Box::new(Failure { err, ctx })),
        }
    }

    /// `kau_as_req`, `kau_tgs_req`, `kau_s4u2self`, `kau_s4u2proxy` and
    /// `kau_u2u` for a processed request.
    fn kau_request(
        &self,
        is_as: bool,
        outer: &KdcReq,
        ctx: &ErrorContext,
        mut st: plugins::AuditState,
        result: &Result<Vec<u8>, KdcError>,
    ) {
        // After FAST, the inner request is the one processed (kdc_find_fast).
        let req = ctx.audit_req.as_deref().unwrap_or(outer);
        let realm = &self.config.realm;
        let unparse = |p: &PrincipalName| {
            String::from_utf8_lossy(&kdb::mit::unparse_name(p, realm)).into_owned()
        };
        let tkt_id = |t: &Ticket| plugins::ticket_id(t.enc_part.cipher.as_ref());
        st.client = req.req_body.cname.as_ref().map(unparse);
        st.server = req.req_body.sname.as_ref().map(unparse);
        let mut areq = audit_request(req);
        areq.second_ticket = ctx
            .audit_second
            .as_ref()
            .map(|(n, r, e)| (audit_principal(n, r.as_bytes()), *e));
        st.request = Some(areq);
        st.s4u2self_principal = ctx
            .audit_s4u_user
            .as_ref()
            .map(|(n, r)| audit_principal(n, r.as_bytes()));
        let success = result.is_ok();
        match result {
            Ok(reply) => {
                st.stage = plugins::AuditStage::EncrRep;
                // do_as_req.c leaves the status unset on success.
                if !is_as {
                    st.status = Some("ISSUE".into());
                }
                let rep = if is_as {
                    rasn::der::decode::<AsRep>(reply).ok().map(|r| r.0)
                } else {
                    rasn::der::decode::<TgsRep>(reply).ok().map(|r| r.0)
                };
                st.tkt_out_id = rep.as_ref().map(|r| tkt_id(&r.ticket));
                st.reply = rep.map(|r| audit_reply(&r, ctx.audit_tkt.as_ref()));
            }
            Err(e) => {
                // do_as_req.c always passes its (empty) reply; TGS passes none.
                if is_as {
                    st.reply = Some(plugins::AuditReply::default());
                }
                if e.e_text.as_deref() == Some("REFERRAL") {
                    st.cl_realm = ctx.crealm.clone();
                }
                st.stage = ctx.audit_stage;
                st.error_code = e.code;
                st.status = e.e_text.clone();
                if e.code == plugins::KDC_ERR_POLICY {
                    st.violation = plugins::LOCAL_POLICY;
                }
            }
        }
        let padata = req.padata.as_deref().unwrap_or_default();
        if is_as {
            for m in &self.audit {
                m.as_req(success, &st);
            }
            return;
        }
        st.s4u2self_user = ctx.s4u2self_user.clone();
        st.tkt_in_id = outer
            .padata
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|p| p.padata_type == PaDataType::TgsReq as i32)
            .and_then(|p| rasn::der::decode::<ApReq>(p.padata_value.as_ref()).ok())
            .map(|ap| tkt_id(&ap.ticket));
        let opts = req.req_body.kdc_options;
        st.evid_tkt_id = req
            .req_body
            .additional_tickets
            .as_ref()
            .and_then(|t| t.first())
            .map(tkt_id);
        if padata.iter().any(|p| {
            p.padata_type == PaDataType::ForUser as i32
                || p.padata_type == PaDataType::S4uX509User as i32
        }) {
            for m in &self.audit {
                m.s4u2self(success, &st);
            }
        }
        if opts.contains(KdcOptions::CNAME_IN_ADDL_TKT) {
            for m in &self.audit {
                m.s4u2proxy(success, &st);
            }
        }
        if opts.contains(KdcOptions::ENC_TKT_IN_SKEY) {
            for m in &self.audit {
                m.u2u(success, &st);
            }
        }
        for m in &self.audit {
            m.tgs_req(success, &st);
        }
    }

    /// `kau_init_kdc_req` and the first `kau_as_req` / `kau_tgs_req`
    /// (do_as_req.c:520, do_tgs_req.c:1184), before the request is
    /// processed.
    fn kau_seed(
        &self,
        is_as: bool,
        outer: &KdcReq,
        peer: Option<std::net::SocketAddr>,
    ) -> plugins::AuditState {
        let mut st = plugins::AuditState::new(peer);
        st.request = Some(audit_request(outer));
        for m in &self.audit {
            if is_as {
                m.as_req(true, &st);
            } else {
                m.tgs_req(true, &st);
            }
        }
        st.request = None;
        st
    }

    /// `check_kdcpolicy_as` / `check_kdcpolicy_tgs` (`kdc/policy.c`).
    #[allow(clippy::too_many_arguments)]
    fn check_kdcpolicy(
        &self,
        auth_indicators: &[String],
        tgs: bool,
        client: Option<&PrincipalName>,
        ticket_client: Option<(&PrincipalName, &str)>,
        server: &PrincipalName,
        now: i64,
        times: &mut policy::Times,
    ) -> Result<(), KdcError> {
        if self.kdcpolicy.is_empty() {
            return Ok(());
        }
        let realm = &self.config.realm;
        let req = plugins::PolicyRequest {
            client: client
                .map(|c| String::from_utf8_lossy(&kdb::mit::unparse_name(c, realm)).into_owned()),
            server: String::from_utf8_lossy(&kdb::mit::unparse_name(server, realm)).into_owned(),
            ticket_client: ticket_client
                .map(|(c, r)| String::from_utf8_lossy(&kdb::mit::unparse_name(c, r)).into_owned()),
            auth_indicators: auth_indicators.to_vec(),
        };
        plugins::check_policy(
            &self.kdcpolicy,
            tgs,
            &req,
            now,
            &mut times.endtime,
            &mut times.renew_till,
        )
        .map_err(|r| KdcError::new(r.code, &r.status))
    }

    fn local_context(&self) -> ErrorContext {
        ErrorContext {
            realm: self.config.realm.clone(),
            sname: krbtgt_name(&self.config.realm).unwrap_or(PrincipalName {
                name_type: 2,
                name_string: Vec::new(),
            }),
            crealm: None,
            cname: None,
            fast: None,
            audit_req: None,
            s4u2self_user: None,
            audit_tkt: None,
            audit_second: None,
            audit_s4u_user: None,
            audit_stage: plugins::AuditStage::AuthnReqCl,
            issued_reply: None,
        }
    }

    /// KRB-ERROR echo fields from the request (prepare_error_as /
    /// prepare_error_tgs: server from the request, client from the AS
    /// request; TGS clients are learned from the header ticket).
    fn request_context(&self, req: &KdcReq, is_as: bool) -> ErrorContext {
        let realm = String::from_utf8_lossy(req.req_body.realm.as_bytes()).to_string();
        let sname = req
            .req_body
            .sname
            .clone()
            .or_else(|| krbtgt_name(&realm).ok())
            .unwrap_or_else(|| self.local_context().sname);
        ErrorContext {
            crealm: is_as.then(|| realm.clone()),
            cname: if is_as {
                req.req_body.cname.clone()
            } else {
                None
            },
            realm,
            sname,
            fast: None,
            audit_req: None,
            s4u2self_user: None,
            audit_tkt: None,
            audit_second: None,
            audit_s4u_user: None,
            audit_stage: plugins::AuditStage::AuthnReqCl,
            issued_reply: None,
        }
    }

    /// Permitted enctype predicate (MIT `krb5_is_permitted_enctype`).
    fn permitted(&self) -> impl Fn(i32) -> bool + '_ {
        move |etype| find_etype(etype).is_ok() && self.config.supported_enctypes.contains(&etype)
    }

    fn limits(&self) -> RealmLimits {
        RealmLimits {
            max_life: secs(self.config.max_life),
            max_renewable_life: secs(self.config.max_renewable_life),
        }
    }

    async fn lookup(
        &self,
        name: &PrincipalName,
        realm: &str,
        status: &str,
    ) -> Result<Option<PrincipalEntry>, KdcError> {
        self.measure_store(self.store.lookup(name, realm))
            .await
            .map_err(|e| store_lookup_error(e, status))
    }

    /// `krb5_db_get_s4u_x509_principal` with the error mapping of
    /// [`Kdc::lookup`]; a name mismatch is KDC_ERR_CLIENT_NAME_MISMATCH.
    async fn lookup_s4u_x509(
        &self,
        cert: &[u8],
        name: &PrincipalName,
        realm: &str,
        referral_ok: bool,
        status: &str,
    ) -> Result<Option<PrincipalEntry>, KdcError> {
        self.measure_store(self.store.lookup_s4u_x509(cert, name, realm, referral_ok))
            .await
            .map_err(|e| match e.kind() {
                StoreErrorKind::NameMismatch => {
                    KdcError::new(KDC_ERR_CLIENT_NAME_MISMATCH, status).with_detail(e)
                }
                _ => store_lookup_error(e, status),
            })
    }

    /// Measure one store await in the current summarized request.
    pub(crate) async fn measure_store<F: Future>(&self, future: F) -> F::Output {
        #[cfg(feature = "tokio")]
        let start = Instant::now();
        let result = future.await;
        #[cfg(feature = "tokio")]
        {
            let nanos = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
            let _ = STORE_TIME_NANOS.try_with(|timer| {
                timer.fetch_add(nanos, Ordering::Relaxed);
            });
        }
        result
    }

    /// Ask the consistency gate whether tickets involving `subjects` may be
    /// issued (docs/architecture/kdb.md §7).
    async fn consistency_gate(&self, subjects: &[GateSubject<'_>]) -> Result<(), KdcError> {
        match self.gate.check(subjects).await {
            GateDecision::Allow => Ok(()),
            GateDecision::Reject { reason } => Err(KdcError::new(KDC_ERR_SVC_UNAVAILABLE, &reason)),
            GateDecision::Deny { index, denial } => {
                let Some(subject) = subjects.get(index) else {
                    return Err(KdcError::new(
                        KDC_ERR_SVC_UNAVAILABLE,
                        "AUTHORITATIVE_MISMATCH",
                    ));
                };
                // MIT kdc_util.c:777-787 maps a locked client to
                // KDC_ERR_CLIENT_REVOKED and a locked service to
                // KDC_ERR_S_PRINCIPAL_UNKNOWN; check_lockout uses the same
                // client code (lockout.rs:131; MIT kdc_db2.c:1546-1549).
                let (code, status) = match (subject.role, denial) {
                    (PrincipalRole::Client, AuthoritativeDenial::Disabled) => {
                        (KDC_ERR_CLIENT_REVOKED, "AUTHORITATIVE_CLIENT_DISABLED")
                    }
                    (PrincipalRole::Client, AuthoritativeDenial::LockedOut) => {
                        (KDC_ERR_CLIENT_REVOKED, "AUTHORITATIVE_CLIENT_LOCKED_OUT")
                    }
                    (PrincipalRole::Client, AuthoritativeDenial::Deleted) => {
                        (KDC_ERR_C_PRINCIPAL_UNKNOWN, "AUTHORITATIVE_CLIENT_DELETED")
                    }
                    (PrincipalRole::Server, AuthoritativeDenial::Disabled) => {
                        (KDC_ERR_S_PRINCIPAL_UNKNOWN, "AUTHORITATIVE_SERVER_DISABLED")
                    }
                    (PrincipalRole::Server, AuthoritativeDenial::Deleted) => {
                        (KDC_ERR_S_PRINCIPAL_UNKNOWN, "AUTHORITATIVE_SERVER_DELETED")
                    }
                    (PrincipalRole::Server, AuthoritativeDenial::LockedOut) => {
                        (KDC_ERR_SVC_UNAVAILABLE, "AUTHORITATIVE_MISMATCH")
                    }
                };
                Err(KdcError::new(code, status))
            }
        }
    }

    /// `get_local_tgt` (MIT kdc_util.c:485-525): the local krbtgt must exist
    /// and have a usable current key.
    async fn require_local_tgt(&self) -> Result<PrincipalEntry, KdcError> {
        const STATUS: &str = "GET_LOCAL_TGT";
        let name = krbtgt_name(&self.config.realm)?;
        let tgt = self
            .lookup(&name, &self.config.realm, STATUS)
            .await?
            .ok_or_else(|| KdcError::generic_from(STATUS, "local TGS principal not found"))?;
        tgt.find_key(None, KvnoSel::Highest, &self.permitted())
            .ok_or_else(|| KdcError::generic_from(STATUS, "no permitted local TGS key"))?;
        Ok(tgt)
    }
}

/// The [`KdcError`] for a failed principal lookup, keeping the store error as
/// its detail. A store that cannot be reached (or is too stale) is an
/// unavailable service, so clients move on to another KDC: MIT maps
/// KRB5_KDB_CANTLOCK_DB the same way (do_as_req.c:578-579, 597-598).
fn store_lookup_error(e: StoreError, status: &str) -> KdcError {
    let err = match e.kind() {
        StoreErrorKind::Unavailable | StoreErrorKind::Stale => {
            KdcError::new(KDC_ERR_SVC_UNAVAILABLE, status)
        }
        _ => KdcError::generic(status),
    };
    err.with_detail(e)
}

/// Random session key of `etype` (MIT `krb5_c_make_random_key`).
fn random_key(etype: i32) -> Result<EncryptionKey, KdcError> {
    let profile =
        find_etype(etype).map_err(|_| KdcError::new(KDC_ERR_ETYPE_NOSUPP, "BAD_ETYPE"))?;
    let key = profile
        .random_to_key(&generate_random(profile.key_bytes()))
        .map_err(|e| KdcError::generic_from("RANDOM_KEY", e))?;
    Ok(EncryptionKey::new(etype, key.to_vec()))
}

/// `krb5_is_tgs_principal`.
fn is_tgs_principal(name: &PrincipalName) -> bool {
    name.name_string.len() == 2 && name.name_string[0].as_bytes() == b"krbtgt"
}

/// Name comparison ignoring the name type (MIT princ_comp.c).
fn names_equal(a: &PrincipalName, b: &PrincipalName) -> bool {
    a.name_string == b.name_string
}

/// A principal as `kdc_j_encode.c` records it.
fn audit_principal(p: &PrincipalName, realm: &[u8]) -> plugins::AuditPrincipal {
    plugins::AuditPrincipal {
        name_type: p.name_type,
        components: p
            .name_string
            .iter()
            .map(|c| c.as_bytes().to_vec())
            .collect(),
        realm: realm.to_vec(),
    }
}

/// `krb5_flags` from a KerberosFlags BIT STRING (bit 0 is the high bit).
fn audit_flags(bytes: &[u8]) -> i32 {
    let mut b = [0u8; 4];
    for (d, s) in b.iter_mut().zip(bytes) {
        *d = *s;
    }
    i32::from_be_bytes(b)
}

fn audit_time(t: Option<&crate::types::KerberosTime>) -> i32 {
    t.map_or(0, |t| policy::ts(t) as i32)
}

/// The parts of a request `kdc_j_encode.c` records.
fn audit_request(req: &KdcReq) -> plugins::AuditRequest {
    let b = &req.req_body;
    let realm = b.realm.as_bytes();
    plugins::AuditRequest {
        client: b.cname.as_ref().map(|p| audit_principal(p, realm)),
        server: b.sname.as_ref().map(|p| audit_principal(p, realm)),
        kdc_options: audit_flags(&crate::types::Flags::to_bytes(&*b.kdc_options)),
        from: audit_time(b.from.as_ref()),
        till: audit_time(Some(&b.till)),
        rtime: audit_time(b.rtime.as_ref()),
        etypes: b.etype.clone(),
        pa_types: req
            .padata
            .as_ref()
            .map(|p| p.iter().map(|p| p.padata_type).collect()),
        addresses: b.addresses.as_ref().map(|a| {
            a.iter()
                .map(|a| (a.addr_type, a.address.to_vec()))
                .collect()
        }),
        second_ticket: None,
    }
}

/// The parts of a reply `kdc_j_encode.c` records.
fn audit_reply(
    rep: &crate::types::KdcRep,
    part: Option<&crate::types::EncTicketPart>,
) -> plugins::AuditReply {
    let t = &rep.ticket;
    plugins::AuditReply {
        ticket_server: Some(audit_principal(&t.sname, t.realm.as_bytes())),
        ticket_etype: t.enc_part.etype,
        ticket_part: part.map(|p| plugins::AuditTicketPart {
            client: audit_principal(&p.cname, p.crealm.as_bytes()),
            flags: audit_flags(&crate::types::Flags::to_bytes(&*p.flags)),
            session_etype: p.key.keytype,
            start: audit_time(p.starttime.as_ref()),
            end: audit_time(Some(&p.endtime)),
            renew_till: audit_time(p.renew_till.as_ref()),
            authtime: audit_time(Some(&p.authtime)),
            tr_contents: p.transited.contents.to_vec(),
        }),
        etype: rep.enc_part.etype,
        pa_types: rep
            .padata
            .as_ref()
            .map(|p| p.iter().map(|p| p.padata_type).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::KrbErrorMsg;

    fn kdc(max_dgram: usize) -> Kdc<MemoryStore> {
        let mut config = KdcConfig::new("R");
        config.max_dgram_reply_size = max_dgram;
        Kdc::new(config, MemoryStore::new())
    }

    fn decode(der: &[u8]) -> KrbErrorMsg {
        rasn::der::decode(der).expect("KRB-ERROR")
    }

    #[tokio::test]
    async fn udp_reply_within_limit_is_unchanged() {
        let (reply, _) = kdc(4096)
            .handle_summarized(&[1, 2, 3], Transport::Udp)
            .await;
        assert_eq!(decode(&reply).error_code, KRB_AP_ERR_MSG_TYPE);
    }

    #[test]
    fn store_lookup_error_keeps_cause() {
        for (kind, code) in [
            (StoreErrorKind::Unavailable, KDC_ERR_SVC_UNAVAILABLE),
            (StoreErrorKind::Stale, KDC_ERR_SVC_UNAVAILABLE),
            (StoreErrorKind::Corrupt, KRB_ERR_GENERIC),
        ] {
            let err = store_lookup_error(StoreError::new(kind, "boom"), "LOOKING_UP_SERVER");
            assert_eq!(err.code, code);
            assert_eq!(err.e_text.as_deref(), Some("LOOKING_UP_SERVER"));
            assert_eq!(err.detail.as_deref(), Some("principal store error: boom"));
        }
    }

    #[tokio::test]
    async fn udp_oversize_reply_becomes_response_too_big() {
        let k = kdc(10);
        let full = k.handle(&[1, 2, 3]).await;
        assert!(full.len() > 10);
        let (reply, _) = k.handle_summarized(&[1, 2, 3], Transport::Udp).await;
        let err = decode(&reply);
        assert_eq!(err.error_code, KRB_ERR_RESPONSE_TOO_BIG);
        assert!(err.cname.is_none() && err.crealm.is_none());
        assert!(err.e_text.is_none() && err.e_data.is_none());
        assert_eq!(err.realm.as_bytes(), b"R");
        assert_eq!(err.sname.to_string(), "krbtgt/R");
    }

    #[tokio::test]
    async fn udp_reply_exactly_at_limit_is_not_replaced() {
        let probe = kdc(4096).handle(&[1, 2, 3]).await;
        let (reply, _) = kdc(probe.len())
            .handle_summarized(&[1, 2, 3], Transport::Udp)
            .await;
        assert_eq!(decode(&reply).error_code, KRB_AP_ERR_MSG_TYPE);
    }
}
