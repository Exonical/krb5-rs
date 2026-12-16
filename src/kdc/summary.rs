//! One-line request summaries in the style of MIT `log_as_req` /
//! `log_tgs_req` (kdc/kdc_log.c): request type, enctypes, peer, outcome,
//! client and server.

use std::fmt;
use std::time::Duration;

use crate::types::{AsRep, AsReq, KdcRep, KdcReq, KrbErrorMsg, TgsRep, TgsReq};

const TAG_AS_REQ: u8 = 0x6A;
const TAG_TGS_REQ: u8 = 0x6C;
const TAG_AS_REP: u8 = 0x6B;
const TAG_TGS_REP: u8 = 0x6D;
const TAG_KRB_ERROR: u8 = 0x7E;

/// How a request reached the KDC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// A UDP datagram (replies above `max_dgram_reply_size` are replaced).
    Udp,
    /// A TCP connection.
    Tcp,
}

/// The kind of request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// AS-REQ.
    As,
    /// TGS-REQ.
    Tgs,
    /// Not a decodable AS-REQ or TGS-REQ.
    Unknown,
}

/// What the KDC answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A ticket was issued.
    Issued,
    /// A KRB-ERROR was returned.
    Error {
        /// The KRB-ERROR error-code.
        code: i32,
        /// The e-text (MIT's status string), when present.
        status: Option<String>,
    },
}

/// A summary of one request and its reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestSummary {
    /// AS-REQ or TGS-REQ.
    pub kind: RequestKind,
    /// How it arrived.
    pub transport: Transport,
    /// The client as `name@REALM`: from the AS-REQ, or from the reply
    /// (TGS-REQs carry the client only inside the ticket).
    pub client: Option<String>,
    /// The requested server as `name@REALM`.
    pub server: Option<String>,
    /// Enctypes the request listed, in order.
    pub etypes: Vec<i32>,
    /// ISSUE or the error.
    pub outcome: Outcome,
    /// Enctype of the reply's encrypted part (`rep=` in MIT's log).
    pub reply_etype: Option<i32>,
    /// Enctype of the issued ticket (`tkt=`).
    pub ticket_etype: Option<i32>,
    /// The issued ticket's authtime (`authtime` in MIT's log).
    pub authtime: Option<i64>,
    /// The issued ticket's session key enctype (`ses=`).
    pub session_etype: Option<i32>,
    /// The consistency gate refused the request (`KDC_ERR_SVC_UNAVAILABLE` or
    /// an `AUTHORITATIVE_` denial status): the hook for gate-rejection metrics.
    pub gate_rejected: bool,
    /// Time spent awaiting KDC stores during request processing.
    pub store_time: Duration,
    /// The request repeated a recent packet and was answered from the
    /// lookaside cache instead of being processed.
    pub lookaside: Option<super::LookasideHit>,
    /// For an error reply, the internal cause behind its status (e.g. the
    /// store or crypto error), which the KRB-ERROR doesn't carry.
    pub error_detail: Option<String>,
}

/// The logged fields of a request: its kind, client, server and enctypes.
pub(crate) struct RequestFields {
    kind: RequestKind,
    client: Option<String>,
    server: Option<String>,
    etypes: Vec<i32>,
}

impl RequestFields {
    /// Decode the fields from a DER request.
    fn decode(request: &[u8]) -> Self {
        let decoded = match request.first() {
            Some(&TAG_AS_REQ) => rasn::der::decode::<AsReq>(request)
                .ok()
                .map(|r| (RequestKind::As, r.0)),
            Some(&TAG_TGS_REQ) => rasn::der::decode::<TgsReq>(request)
                .ok()
                .map(|r| (RequestKind::Tgs, r.0)),
            _ => None,
        };
        match decoded {
            Some((kind, req)) => Self::new(kind, &req),
            None => Self::unknown(),
        }
    }

    /// The fields of an already-decoded request.
    pub(crate) fn new(kind: RequestKind, req: &KdcReq) -> Self {
        let realm = String::from_utf8_lossy(req.req_body.realm.as_bytes()).to_string();
        Self {
            kind,
            client: req.req_body.cname.as_ref().map(|c| format!("{c}@{realm}")),
            server: req.req_body.sname.as_ref().map(|s| format!("{s}@{realm}")),
            etypes: req.req_body.etype.clone(),
        }
    }

    /// A request that isn't a decodable AS-REQ or TGS-REQ.
    pub(crate) fn unknown() -> Self {
        Self {
            kind: RequestKind::Unknown,
            client: None,
            server: None,
            etypes: Vec::new(),
        }
    }
}

/// The logged fields of a reply: the outcome, the client it names and,
/// for an issued ticket, the reply and ticket enctypes.
#[derive(Debug, Clone)]
pub(crate) struct ReplyFields {
    outcome: Outcome,
    client: Option<String>,
    etypes: Option<(i32, i32)>,
}

impl ReplyFields {
    /// Decode the fields from a DER reply.
    fn decode(reply: &[u8]) -> Self {
        let unknown = Self {
            outcome: Outcome::Error {
                code: -1,
                status: None,
            },
            client: None,
            etypes: None,
        };
        match reply.first() {
            Some(&TAG_AS_REP) | Some(&TAG_TGS_REP) => {
                let rep = if reply[0] == TAG_AS_REP {
                    rasn::der::decode::<AsRep>(reply).ok().map(|r| r.0)
                } else {
                    rasn::der::decode::<TgsRep>(reply).ok().map(|r| r.0)
                };
                rep.map_or(
                    Self {
                        outcome: Outcome::Issued,
                        client: None,
                        etypes: None,
                    },
                    |rep| Self::issued(&rep),
                )
            }
            Some(&TAG_KRB_ERROR) => {
                rasn::der::decode::<KrbErrorMsg>(reply).map_or(unknown, |e| Self::error(&e))
            }
            _ => unknown,
        }
    }

    /// The fields of an AS-REP or TGS-REP.
    pub(crate) fn issued(rep: &KdcRep) -> Self {
        Self {
            outcome: Outcome::Issued,
            client: Some(format!(
                "{}@{}",
                rep.cname,
                String::from_utf8_lossy(rep.crealm.as_bytes())
            )),
            etypes: Some((rep.enc_part.etype, rep.ticket.enc_part.etype)),
        }
    }

    /// The fields of a KRB-ERROR.
    pub(crate) fn error(e: &KrbErrorMsg) -> Self {
        let client = match (&e.cname, &e.crealm) {
            (Some(n), Some(r)) => Some(format!("{n}@{}", String::from_utf8_lossy(r.as_bytes()))),
            _ => None,
        };
        Self {
            outcome: Outcome::Error {
                code: e.error_code,
                status: e
                    .e_text
                    .as_ref()
                    .map(|t| String::from_utf8_lossy(t.as_bytes()).to_string()),
            },
            client,
            etypes: None,
        }
    }
}

impl RequestSummary {
    pub(crate) fn new(request: &[u8], reply: &[u8], transport: Transport) -> Self {
        Self::from_fields(
            RequestFields::decode(request),
            ReplyFields::decode(reply),
            transport,
        )
    }

    /// A summary from fields captured while the request was processed;
    /// `reply` is decoded from `reply_der` when not captured.
    pub(crate) fn from_parts(
        request: RequestFields,
        reply: Option<ReplyFields>,
        reply_der: &[u8],
        transport: Transport,
    ) -> Self {
        let reply = reply.unwrap_or_else(|| ReplyFields::decode(reply_der));
        Self::from_fields(request, reply, transport)
    }

    fn from_fields(request: RequestFields, reply: ReplyFields, transport: Transport) -> Self {
        let RequestFields {
            kind,
            client,
            server,
            etypes,
        } = request;
        let ReplyFields {
            outcome,
            client: reply_client,
            etypes: reply_etypes,
        } = reply;
        // An issued reply names the client (TGS-REQs carry it only inside
        // the ticket); an error's client only fills in a missing one.
        let client = match outcome {
            Outcome::Issued => reply_client.or(client),
            Outcome::Error { .. } => client.or(reply_client),
        };
        let (reply_etype, ticket_etype) = reply_etypes.unzip();

        let gate_rejected = match &outcome {
            Outcome::Error { code, status } => {
                *code == crate::types::error_codes::KDC_ERR_SVC_UNAVAILABLE
                    || status
                        .as_deref()
                        .is_some_and(|status| status.starts_with("AUTHORITATIVE_"))
            }
            Outcome::Issued => false,
        };
        Self {
            kind,
            transport,
            client,
            server,
            etypes,
            outcome,
            reply_etype,
            ticket_etype,
            authtime: None,
            session_etype: None,
            gate_rejected,
            store_time: Duration::ZERO,
            lookaside: None,
            error_detail: None,
        }
    }

    /// The MIT-style log line for a request from `peer`, e.g.
    /// `AS_REQ (2 etypes {aes256-cts-hmac-sha1-96(18), aes128-cts-hmac-sha1-96(17)}) 10.0.0.1: ISSUE: authtime 1700000000, etypes {rep=aes256-cts-hmac-sha1-96(18), tkt=aes256-cts-hmac-sha1-96(18), ses=aes256-cts-hmac-sha1-96(18)}, user@R for krbtgt/R@R`
    /// or `AS_REQ (1 etypes {aes256-cts-hmac-sha1-96(18)}) 10.0.0.1: NEEDED_PREAUTH: user@R for krbtgt/R@R, Additional pre-authentication required`.
    pub fn log_line(&self, peer: impl Into<super::server::Peer>) -> String {
        let peer = peer.into();
        // dispatch.c:117-133.
        match self.lookaside {
            Some(super::LookasideHit::Resent) => {
                return format!(
                    "DISPATCH: repeated (retransmitted?) request from {}, resending previous response",
                    peer
                )
            }
            Some(super::LookasideHit::Dropped) => {
                return format!(
                    "DISPATCH: repeated (retransmitted?) request from {} during request processing, dropping repeated request",
                    peer
                )
            }
            None => {}
        }
        let kind = match self.kind {
            RequestKind::As => "AS_REQ",
            RequestKind::Tgs => "TGS_REQ",
            RequestKind::Unknown => "UNKNOWN_REQ",
        };
        let etypes: Vec<String> = self.etypes.iter().map(|&e| mit_etype_label(e)).collect();
        let who = match (&self.client, &self.server) {
            (Some(c), Some(s)) => format!("{c} for {s}"),
            (Some(c), None) => c.clone(),
            (None, Some(s)) => format!("(unknown client) for {s}"),
            (None, None) => "(unparseable request)".to_string(),
        };
        let tail = match &self.outcome {
            // log_as_req / log_tgs_req ISSUE lines with rep_etypes2str.
            Outcome::Issued => {
                let mut etypes = String::new();
                if let Some(rep) = self.reply_etype {
                    etypes = format!("etypes {{rep={}", mit_etype_label(rep));
                    for (tag, e) in [("tkt", self.ticket_etype), ("ses", self.session_etype)] {
                        if let Some(e) = e {
                            etypes.push_str(&format!(", {tag}={}", mit_etype_label(e)));
                        }
                    }
                    etypes.push('}');
                }
                format!(
                    "ISSUE: authtime {}, {etypes}, {who}",
                    self.authtime.unwrap_or(0)
                )
            }
            // log_as_req / log_tgs_req failure lines (kdc_log.c).
            Outcome::Error { code, status } => {
                let c = self.client.as_deref().unwrap_or("<unknown client>");
                let s = self.server.as_deref().unwrap_or("<unknown server>");
                let emsg = crate::protocol::ErrorCode::from_i32(*code)
                    .map_or_else(|| format!("error {code}"), |e| e.description().to_string());
                let status = status.as_deref().unwrap_or("UNKNOWN_ERROR");
                match self.kind {
                    RequestKind::Tgs => format!("{status}: authtime 0,  {c} for {s}, {emsg}"),
                    RequestKind::As => format!("{status}: {c} for {s}, {emsg}"),
                    // MIT logs no line for a request it can't decode.
                    RequestKind::Unknown => format!("{status}: {who}, error {code}"),
                }
            }
        };
        format!(
            "{kind} ({} etypes {{{}}}) {}: {tail}",
            self.etypes.len(),
            etypes.join(", "),
            peer
        )
    }
}

/// MIT's KDC `enctype_name` (kdc_util.c:1140-1182) followed by `(n)`, as
/// `ktypes2str` and `rep_etypes2str` print each enctype.
fn mit_etype_label(e: i32) -> String {
    let (prefix, name) = match e {
        16 => ("DEPRECATED:", "des3-cbc-sha1"),
        23 => ("DEPRECATED:", "arcfour-hmac"),
        25 => ("", "camellia128-cts-cmac"),
        26 => ("", "camellia256-cts-cmac"),
        9 => ("UNSUPPORTED:", "id-dsa-with-sha1-CmsOID"),
        10 => ("UNSUPPORTED:", "md5WithRSAEncryption-CmsOID"),
        11 => ("UNSUPPORTED:", "sha-1WithRSAEncryption-CmsOID"),
        12 => ("UNSUPPORTED:", "rc2-cbc-EnvOID"),
        13 => ("UNSUPPORTED:", "rsaEncryption-EnvOID"),
        14 => ("UNSUPPORTED:", "id-RSAES-OAEP-EnvOID"),
        15 => ("UNSUPPORTED:", "des-ede3-cbc-EnvOID"),
        _ => match crate::crypto::enctype_name(e) {
            Some(n) if crate::crypto::find_etype(e).is_ok() => ("", n),
            Some(n) => ("UNSUPPORTED:", n),
            None => ("UNSUPPORTED:", ""),
        },
    };
    format!("{prefix}{name}({e})")
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdc::{
        AuthoritativeDenial, ConsistencyGate, GateDecision, GateSubject, Kdc, KdcConfig,
        MemoryStore, PrincipalAttributes,
    };
    use crate::protocol::{
        AsExchange, AsExchangeConfig, StepResult, TgsExchange, TgsOptions, TgsStepResult,
    };
    use crate::types::PrincipalName;
    use std::net::SocketAddr;

    const REALM: &str = "R";

    fn store() -> MemoryStore {
        let mut store = MemoryStore::new();
        store
            .add_random_key(
                PrincipalName::new_srv_inst("krbtgt", REALM),
                REALM,
                1,
                &[18],
                PrincipalAttributes::empty(),
            )
            .expect("krbtgt");
        store
            .add_with_password(
                PrincipalName::new_principal("alice"),
                REALM,
                "pw",
                1,
                &[18],
                PrincipalAttributes::REQUIRES_PRE_AUTH,
            )
            .expect("alice");
        store
            .add_random_key(
                PrincipalName::new_srv_hst("HTTP", "h.r"),
                REALM,
                1,
                &[18],
                PrincipalAttributes::empty(),
            )
            .expect("service");
        store
    }

    fn kdc() -> Kdc<MemoryStore> {
        Kdc::new(KdcConfig::new(REALM), store())
    }

    /// [`Kdc::handle_summarized`], checking the captured summary against
    /// one decoded from the request and reply.
    async fn summarize<S: crate::kdc::PrincipalStore>(
        kdc: &Kdc<S>,
        request: &[u8],
        transport: Transport,
    ) -> (Vec<u8>, RequestSummary) {
        let (reply, s) = kdc.handle_summarized(request, transport).await;
        let decoded = RequestSummary::new(request, &reply, transport);
        assert_eq!(
            (&s.kind, &s.client, &s.server, &s.etypes, &s.outcome),
            (
                &decoded.kind,
                &decoded.client,
                &decoded.server,
                &decoded.etypes,
                &decoded.outcome
            )
        );
        assert_eq!(
            (s.reply_etype, s.ticket_etype, s.gate_rejected),
            (
                decoded.reply_etype,
                decoded.ticket_etype,
                decoded.gate_rejected
            )
        );
        (reply, s)
    }

    struct DenyClient;

    impl ConsistencyGate for DenyClient {
        async fn check(&self, _subjects: &[GateSubject<'_>]) -> GateDecision {
            GateDecision::Deny {
                index: 0,
                denial: AuthoritativeDenial::Disabled,
            }
        }
    }

    fn peer() -> SocketAddr {
        "192.0.2.7:4000".parse().expect("addr")
    }

    #[tokio::test]
    async fn preauth_required_is_summarised_with_mits_status_and_code() {
        let kdc = kdc();
        let mut ex = AsExchange::new(
            AsExchangeConfig::new(PrincipalName::new_principal("alice"), REALM),
            "pw",
        );
        let StepResult::SendToKdc { data, .. } = ex.step(&[]).expect("step") else {
            panic!("expected a request");
        };
        let (_, s) = summarize(&kdc, &data, Transport::Udp).await;
        assert_eq!(s.kind, RequestKind::As);
        assert_eq!(s.client.as_deref(), Some("alice@R"));
        assert_eq!(s.server.as_deref(), Some("krbtgt/R@R"));
        assert_eq!(s.etypes, vec![18, 17, 20, 19]);
        assert_eq!(
            s.outcome,
            Outcome::Error {
                code: 25,
                status: Some("NEEDED_PREAUTH".into())
            }
        );
        assert_eq!(s.error_detail, None);
        assert_eq!(
            s.log_line(peer()),
            "AS_REQ (4 etypes {aes256-cts-hmac-sha1-96(18), aes128-cts-hmac-sha1-96(17), aes256-cts-hmac-sha384-192(20), aes128-cts-hmac-sha256-128(19)}) 192.0.2.7: NEEDED_PREAUTH: \
             alice@R for krbtgt/R@R, Additional pre-authentication required"
        );
    }

    #[tokio::test]
    async fn error_detail_records_the_cause_without_changing_the_reply() {
        let kdc = kdc();
        let data = [TAG_AS_REQ, 0x03, 0x30, 0x01, 0x00];
        let (reply, s) = summarize(&kdc, &data, Transport::Tcp).await;
        assert!(matches!(
            &s.outcome,
            Outcome::Error { status: Some(status), .. } if status == "ASN1_DECODE"
        ));
        assert!(s.error_detail.is_some_and(|d| !d.is_empty()));
        let plain: KrbErrorMsg = rasn::der::decode(&kdc.handle(&data).await).expect("KRB-ERROR");
        let summarized: KrbErrorMsg = rasn::der::decode(&reply).expect("KRB-ERROR");
        assert_eq!(summarized.e_text, plain.e_text);
        assert_eq!(summarized.e_data, plain.e_data);
    }

    #[tokio::test]
    async fn repeated_request_is_answered_from_the_lookaside_cache() {
        let kdc = kdc();
        let mut ex = AsExchange::new(
            AsExchangeConfig::new(PrincipalName::new_principal("alice"), REALM),
            "pw",
        );
        let StepResult::SendToKdc { data, .. } = ex.step(&[]).expect("step") else {
            panic!("expected a request");
        };
        let (first, s) = kdc.handle_summarized(&data, Transport::Tcp).await;
        assert_eq!(s.lookaside, None);
        let (again, s) = kdc.handle_summarized(&data, Transport::Udp).await;
        assert_eq!(again, first);
        assert_eq!(s.lookaside, Some(crate::kdc::LookasideHit::Resent));
        assert_eq!(
            s.log_line(peer()),
            "DISPATCH: repeated (retransmitted?) request from 192.0.2.7, \
             resending previous response"
        );
        // Library callers are not cached.
        assert_ne!(kdc.handle(&data).await, Vec::<u8>::new());
    }

    #[tokio::test]
    async fn authoritative_client_denial_is_summarized_as_a_gate_rejection() {
        let kdc = Kdc::builder(KdcConfig::new(REALM), store())
            .consistency(DenyClient)
            .build();
        let mut exchange = AsExchange::new(
            AsExchangeConfig::new(PrincipalName::new_principal("alice"), REALM),
            "pw",
        );
        let mut input = Vec::new();
        loop {
            match exchange.step(&input).expect("AS step") {
                StepResult::SendToKdc { data, .. } | StepResult::RetryTcp { data, .. } => {
                    let (reply, summary) = summarize(&kdc, &data, Transport::Tcp).await;
                    if let Outcome::Error {
                        code: crate::types::error_codes::KDC_ERR_CLIENT_REVOKED,
                        status: Some(status),
                    } = &summary.outcome
                    {
                        assert_eq!(status, "AUTHORITATIVE_CLIENT_DISABLED");
                        assert!(summary.gate_rejected);
                        return;
                    }
                    input = reply;
                }
                StepResult::Complete => panic!("authoritative denial issued a ticket"),
            }
        }
    }

    #[tokio::test]
    async fn issued_as_and_tgs_requests_report_the_client_and_enctypes() {
        let kdc = kdc();
        let mut ex = AsExchange::new(
            AsExchangeConfig::new(PrincipalName::new_principal("alice"), REALM),
            "pw",
        );
        let mut input = Vec::new();
        let mut last = None;
        while let StepResult::SendToKdc { data, .. } | StepResult::RetryTcp { data, .. } =
            ex.step(&input).expect("step")
        {
            let (reply, s) = summarize(&kdc, &data, Transport::Tcp).await;
            input = reply;
            last = Some(s);
        }
        let s = last.expect("a request");
        assert_eq!(s.outcome, Outcome::Issued);
        assert_eq!(s.client.as_deref(), Some("alice@R"));
        assert_eq!((s.reply_etype, s.ticket_etype), (Some(18), Some(18)));
        assert!(s
            .log_line(peer())
            .contains("etypes {rep=aes256-cts-hmac-sha1-96(18), tkt=aes256-cts-hmac-sha1-96(18), ses=aes256-cts-hmac-sha1-96(18)}, alice@R for krbtgt/R@R"));

        let tgt = ex.credential().expect("TGT").clone();
        let mut tgs = TgsExchange::new(
            tgt,
            PrincipalName::new_srv_hst("HTTP", "h.r"),
            TgsOptions::default(),
        );
        let mut input = Vec::new();
        let mut last = None;
        while let TgsStepResult::SendToKdc { data, .. } | TgsStepResult::RetryTcp { data, .. } =
            tgs.step(&input).expect("step")
        {
            let (reply, s) = summarize(&kdc, &data, Transport::Udp).await;
            input = reply;
            last = Some(s);
        }
        let s = last.expect("a request");
        assert_eq!(s.kind, RequestKind::Tgs);
        assert_eq!(s.outcome, Outcome::Issued);
        assert_eq!(s.client.as_deref(), Some("alice@R"));
        assert_eq!(s.server.as_deref(), Some("HTTP/h.r@R"));
    }

    #[tokio::test]
    async fn too_big_udp_reply_is_summarized_as_the_replacement_error() {
        let mut config = KdcConfig::new(REALM);
        config.max_dgram_reply_size = 16;
        let kdc = Kdc::new(config, store());
        let mut ex = AsExchange::new(
            AsExchangeConfig::new(PrincipalName::new_principal("alice"), REALM),
            "pw",
        );
        let StepResult::SendToKdc { data, .. } = ex.step(&[]).expect("step") else {
            panic!("expected a request");
        };
        let (_, s) = summarize(&kdc, &data, Transport::Udp).await;
        assert_eq!(
            s.outcome,
            Outcome::Error {
                code: crate::types::error_codes::KRB_ERR_RESPONSE_TOO_BIG,
                status: None
            }
        );
        assert_eq!(s.client.as_deref(), Some("alice@R"));
    }

    #[tokio::test]
    async fn garbage_is_an_unknown_request_error() {
        let (reply, s) = summarize(&kdc(), &[1, 2, 3], Transport::Udp).await;
        assert!(!reply.is_empty());
        assert_eq!(s.kind, RequestKind::Unknown);
        assert_eq!(
            s.outcome,
            Outcome::Error {
                code: 40,
                status: Some("BAD_MESSAGE_TYPE".into())
            }
        );
        assert_eq!(
            s.log_line(peer()),
            "UNKNOWN_REQ (0 etypes {}) 192.0.2.7: BAD_MESSAGE_TYPE: (unparseable request), error 40"
        );
    }
}
