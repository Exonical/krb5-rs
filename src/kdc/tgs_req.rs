//! TGS-REQ processing (MIT do_tgs_req.c `process_tgs_req`,
//! kdc_util.c `kdc_process_tgs_req` / `kdc_rd_ap_req`, tgs_policy.c).

use chrono::{DateTime, Utc};
use rasn::types::OctetString;

use super::authdata::S4uPac;
use super::db::KvnoSel;
use super::error::{
    ap_error_code, general_string, krbtgt_name, ErrorContext, KdcError, KRB_AP_ERR_ILL_CR_TKT,
};
use super::fast::{anonymous_client, FastInputs};
use super::policy::{
    check_tgs_opts, check_tgs_svc_policy, check_tgs_times, get_ticket_endtime, get_ticket_flags,
    get_ticket_renewtime, kerberos_time, select_session_keytype, ts, HeaderRenewal, Times,
};
use super::preauth::{enc_pa_rep_padata, find_padata};
use super::reqbody::raw_req_body;
use super::s4u::{impersonator_string, pac_options_reply, EvidenceTicket, S4u2Self};
use super::{
    is_tgs_principal, names_equal, random_key, GateSubject, Kdc, PrincipalEntry, PrincipalRole,
    PrincipalStore,
};
use crate::crypto::{find_cksumtype, find_etype, key_usage};
use crate::locate::host_realm;
use crate::pac::Pac;
use crate::protocol::ap::{encrypt_ticket_part, ApError, AuthContext, AuthContextFlags, KeySource};
use crate::protocol::transit::{
    add_to_transited, check_transited_list, walk_realm_tree, REALM_BRANCH_CHAR,
};
use crate::types::error_codes::*;
use crate::types::{
    ApOptions, ApReq, Authenticator, AuthorizationDataElement, Checksum, CksumType, EncKdcRepPart,
    EncTgsRepPart, EncTicketPart, EncryptedData, EncryptionKey, KdcOptions, KdcRep, KdcReq,
    KerberosFlags, KerberosTime, LastReqEntry, MessageType, PaDataType, PrincipalName, Realm,
    TgsRep, TicketFlags, TransitedEncoding, PVNO,
};
use crate::Krb5Error;

/// KRB5_AUTHDATA_FX_ARMOR.
const AUTHDATA_FX_ARMOR: i32 = 71;
/// KRB5_AUTHDATA_IF_RELEVANT.
const AUTHDATA_IF_RELEVANT: i32 = 1;

/// Options that make the header ticket's server the requested server
/// (MIT kdc_util.h `NON_TGT_OPTION`).
pub(super) const NON_TGT_OPTION: KdcOptions = KdcOptions::FORWARDED
    .union(KdcOptions::PROXY)
    .union(KdcOptions::RENEW)
    .union(KdcOptions::VALIDATE);

/// Key source holding the already-selected header-ticket server key
/// (`krb5_auth_con_setuseruserkey`, kdc_util.c:333).
struct FixedKey(EncryptionKey);

impl KeySource for FixedKey {
    fn get_key(
        &self,
        _server: &PrincipalName,
        _realm: &[u8],
        _kvno: Option<i32>,
        _etype: i32,
    ) -> Result<EncryptionKey, ApError> {
        Ok(self.0.clone())
    }
}

fn has_fast_armor(authdata: Option<&[AuthorizationDataElement]>) -> bool {
    authdata.is_some_and(|list| {
        list.iter().any(|el| match el.ad_type {
            AUTHDATA_FX_ARMOR => true,
            AUTHDATA_IF_RELEVANT => rasn::der::decode::<Vec<AuthorizationDataElement>>(&el.ad_data)
                .is_ok_and(|inner| has_fast_armor(Some(&inner))),
            _ => false,
        })
    })
}

/// `comp_cksum` (MIT kdc_util.c:116-140): the authenticator checksum over
/// the request body must be collision-proof (`krb5_c_is_coll_proof_cksum`).
/// That admits the keyed types, which must match the header session key, and
/// the unkeyed RSA-MD5 and SHA-1 hashes (`lib/crypto/krb/cksumtypes.c:31-53`),
/// verified by recomputing the hash; the authenticator carrying the checksum
/// is encrypted in the session key. Windows clients send RSA-MD5.
///
/// Deviation: RSA-MD4 (2), which MIT also verifies, and the keyed types this
/// crate does not implement are KDC_ERR_SUMTYPE_NOSUPP.
fn comp_cksum(session: &EncryptionKey, body: &[u8], cksum: &Checksum) -> Result<(), KdcError> {
    use md5::Digest as _;

    const STATUS: &str = "PROCESS_TGS";
    let unkeyed = match CksumType::try_from(cksum.cksumtype) {
        Ok(t) if t.is_keyed() => None,
        Ok(CksumType::RsaMd5) => Some(md5::Md5::digest(body).to_vec()),
        Ok(CksumType::NistSha | CksumType::Sha1) => Some(sha1::Sha1::digest(body).to_vec()),
        _ => return Err(KdcError::new(KDC_ERR_SUMTYPE_NOSUPP, STATUS)),
    };
    if let Some(digest) = unkeyed {
        return if digest == cksum.checksum.as_ref() {
            Ok(())
        } else {
            Err(KdcError::new(KRB_AP_ERR_BAD_INTEGRITY, STATUS))
        };
    }
    let profile = find_cksumtype(cksum.cksumtype)
        .map_err(|_| KdcError::new(KDC_ERR_SUMTYPE_NOSUPP, STATUS))?;
    if profile.etype() != session.keytype {
        return Err(KdcError::generic(STATUS));
    }
    profile
        .verify_checksum(
            session.key_bytes(),
            key_usage::TGS_REQ_AUTH_CKSUM,
            body,
            cksum.checksum.as_ref(),
        )
        .map_err(|_| KdcError::new(KRB_AP_ERR_BAD_INTEGRITY, STATUS))
}

fn optional_time(t: i64) -> Option<KerberosTime> {
    (t != 0).then(|| kerberos_time(t))
}

fn realm_string(g: &rasn::types::GeneralString) -> String {
    String::from_utf8_lossy(g.as_bytes()).to_string()
}

/// MIT `is_cross_tgs_principal` (kdc_util.c:98-103): a TGS principal whose
/// instance is not its own realm.
fn is_cross_tgs(name: &PrincipalName, realm: &str) -> bool {
    is_tgs_principal(name) && name.name_string[1].as_bytes() != realm.as_bytes()
}

/// Whether `list` names `item` or `*` (MIT `in_list`, do_tgs_req.c:420-435).
fn in_list(list: &[String], item: &str) -> bool {
    list.iter().any(|l| l == item || l == "*")
}

/// The PA-TGS-REQ header ticket and authenticator, verified.
struct VerifiedHeader<'r> {
    ap_bytes: &'r [u8],
    ap: ApReq,
    tkt_realm: String,
    header_server: PrincipalEntry,
    header_key: EncryptionKey,
    header: EncTicketPart,
    auth: Authenticator,
    /// The header ticket's flags.
    header_flags: TicketFlags,
    /// The header ticket's starttime, else its authtime.
    header_start: i64,
    /// The header ticket's renew-till, else 0.
    header_renew_till: i64,
}

/// Request state shared by the TGS stages after FAST and the server lookup.
struct TgsState<'a> {
    req: &'a KdcReq,
    raw: &'a [u8],
    now: DateTime<Utc>,
    kdc_time: i64,
    opts: KdcOptions,
    sname: &'a PrincipalName,
    local_tgt: PrincipalEntry,
    header_pac: Option<Pac>,
    server: PrincipalEntry,
    is_referral: bool,
    client_realm: String,
    is_crossrealm: bool,
}

/// The S4U2Self/S4U2Proxy and user-to-user outcome: the second tickets, the
/// issued ticket's client and the subject client.
struct S4uResolution {
    s4u2self: Option<S4u2Self>,
    proxy: bool,
    stkt: Option<EvidenceTicket>,
    u2u: bool,
    u2u_tkt: Option<EvidenceTicket>,
    tkt_cname: PrincipalName,
    tkt_crealm: Realm,
    tkt_realm_str: String,
    subject_realm: String,
    subject_client_name: PrincipalName,
    subject_client_realm: String,
    client: Option<PrincipalEntry>,
}

impl S4uResolution {
    /// The S4U2Proxy evidence ticket, else the header ticket.
    fn subject_tkt<'a>(&'a self, header: &'a EncTicketPart) -> &'a EncTicketPart {
        self.stkt.as_ref().map_or(header, |e| &e.part)
    }
}

/// The issued ticket's flags, times and auth indicators.
struct TgsTimes {
    flags: TicketFlags,
    times: Times,
    indicators: Vec<String>,
}
impl<S: PrincipalStore> Kdc<S> {
    /// `is_referral_req` (do_tgs_req.c:437-478).
    fn is_referral_req(&self, opts: KdcOptions, sname: &PrincipalName) -> bool {
        if !opts.contains(KdcOptions::CANONICALIZE)
            || opts.contains(KdcOptions::ENC_TKT_IN_SKEY)
            || sname.name_string.len() != 2
        {
            return false;
        }
        let stype = String::from_utf8_lossy(sname.name_string[0].as_bytes()).to_string();
        match sname.name_type {
            0 if !in_list(&self.config.host_based_services, &stype) => return false,
            0 | 2 | 3 => {}
            _ => return false,
        }
        !in_list(&self.config.no_host_referral, &stype)
    }

    /// `find_referral_tgs` (do_tgs_req.c:480-519): `krbtgt/<host realm>@realm`
    /// for an FQDN host in another realm; `[domain_realm]` comes from the
    /// KDC's krb5.conf.
    fn find_referral_tgs(
        &self,
        opts: KdcOptions,
        sname: &PrincipalName,
        realm: &str,
    ) -> Option<PrincipalName> {
        if !self.is_referral_req(opts, sname) {
            return None;
        }
        let hostname = String::from_utf8_lossy(sname.name_string[1].as_bytes()).to_string();
        if !hostname.contains('.') {
            return None;
        }
        let profile = self.config.realm_profile.as_ref()?;
        let host_realm = host_realm(profile, &hostname).into_iter().next()?;
        if host_realm.is_empty() || host_realm == realm {
            return None;
        }
        let name = PrincipalName {
            name_type: 2,
            name_string: vec![
                general_string("krbtgt").ok()?,
                general_string(&host_realm).ok()?,
            ],
        };
        Some(name)
    }

    /// `find_alternate_tgs` (do_tgs_req.c:371-418): the cross-realm TGT
    /// nearest the target on the realm path, trying the target first and
    /// skipping the local-realm entry.
    async fn find_alternate_tgs(
        &self,
        princ: &PrincipalName,
        realm: &str,
    ) -> Option<PrincipalEntry> {
        let target = princ.name_string[1].as_bytes();
        let hops = walk_realm_tree(
            realm.as_bytes(),
            target,
            self.config.realm_profile.as_ref(),
            REALM_BRANCH_CHAR,
        )
        .ok()?;
        for hop in hops.iter().skip(1).rev() {
            let Ok(name) = krbtgt_name(&String::from_utf8_lossy(&hop.instance)) else {
                continue;
            };
            if let Some(found) = self
                .lookup(&name, realm, "LOOKING_UP_SERVER")
                .await
                .ok()
                .flatten()
            {
                return Some(found);
            }
        }
        None
    }

    /// `search_sprinc` (do_tgs_req.c:541-581): the requested server, else a
    /// referral TGT, else an alternate cross-realm TGT. Returns whether a
    /// referral/alternate TGT is being issued (:674-677).
    async fn search_sprinc(
        &self,
        opts: KdcOptions,
        sname: &PrincipalName,
        realm: &str,
    ) -> Result<(PrincipalEntry, bool), KdcError> {
        let unknown = || KdcError::new(KDC_ERR_S_PRINCIPAL_UNKNOWN, "LOOKING_UP_SERVER");
        if let Some(found) = self
            .lookup(sname, realm, "LOOKING_UP_SERVER")
            .await
            .ok()
            .flatten()
        {
            // An alias to another realm: the TGT for that realm, which MIT's
            // modules look up under KRB5_KDB_FLAG_REFERRAL_OK (kdb_test.c).
            if found.realm != realm {
                let tgt = PrincipalName {
                    name_type: 2,
                    name_string: vec![
                        rasn::types::GeneralString::from_bytes(b"krbtgt").map_err(|_| unknown())?,
                        rasn::types::GeneralString::from_bytes(found.realm.as_bytes())
                            .map_err(|_| unknown())?,
                    ],
                };
                let found = self
                    .lookup(&tgt, realm, "LOOKING_UP_SERVER")
                    .await?
                    .filter(|e| e.realm == realm)
                    .ok_or_else(unknown)?;
                return Ok((found, true));
            }
            // A cross-realm TGT found for another name (a KDB alias) is a
            // referral too (do_tgs_req.c:674-677).
            let referral =
                is_cross_tgs(&found.name, realm) && found.name.name_string != sname.name_string;
            return Ok((found, referral));
        }
        if opts.intersects(NON_TGT_OPTION | KdcOptions::ENC_TKT_IN_SKEY) {
            return Err(unknown());
        }
        let mut princ = sname.clone();
        if !is_cross_tgs(sname, realm) {
            let reftgs = self
                .find_referral_tgs(opts, sname, realm)
                .ok_or_else(unknown)?;
            if let Some(found) = self
                .lookup(&reftgs, realm, "LOOKING_UP_SERVER")
                .await
                .ok()
                .flatten()
            {
                return Ok((found, true));
            }
            princ = reftgs;
        }
        let found = self
            .find_alternate_tgs(&princ, realm)
            .await
            .ok_or_else(unknown)?;
        Ok((found, true))
    }

    /// MIT `process_tgs_req` (do_tgs_req.c:1163-1229).
    pub(super) async fn process_tgs_req(
        &self,
        req: &KdcReq,
        raw: &[u8],
        now: DateTime<Utc>,
        ctx: &mut ErrorContext,
    ) -> Result<Vec<u8>, KdcError> {
        if req.msg_type != MessageType::TgsReq as i32 {
            return Err(KdcError::generic("VALIDATE_MESSAGE_TYPE"));
        }
        let hdr = self.verify_header(req, raw, now, ctx).await?;

        // kdc_find_fast (do_tgs_req.c:631-639): implicit or AP-REQ armor, the
        // inner request replaces the outer one.
        let inner = self
            .find_fast(
                req,
                FastInputs {
                    checksummed: hdr.ap_bytes,
                    tgs_subkey: hdr.auth.subkey.as_ref(),
                    tgs_session: Some(&hdr.header.key),
                },
                now,
                &mut ctx.fast,
            )
            .await
            .map_err(|e| KdcError {
                e_text: Some("FIND_FAST".into()),
                ..e
            })?;
        let req = inner.as_ref().unwrap_or(req);
        let body = &req.req_body;
        let fast_ctx = ctx.fast.take();
        let (crealm, cname) = (ctx.crealm.take(), ctx.cname.take());
        *ctx = self.request_context(req, false);
        ctx.crealm = crealm;
        ctx.cname = cname;
        ctx.fast = fast_ctx;
        if !self.audit.is_empty() {
            ctx.audit_req = inner.clone().map(Box::new);
        }
        let opts: KdcOptions = *body.kdc_options;
        let sname = body
            .sname
            .as_ref()
            .ok_or_else(|| KdcError::new(KDC_ERR_S_PRINCIPAL_UNKNOWN, "NULL_SERVER"))?;
        let realm = &self.config.realm;

        let local_tgt = self.require_local_tgt().await?;

        // get_verified_pac (do_tgs_req.c:636-644): HEADER_PAC.
        let header_pac = self.verify_header_pac(
            &hdr.header,
            &hdr.ap.ticket.sname,
            &hdr.header_key,
            &local_tgt,
        )?;

        ctx.audit_stage = crate::kdc::plugins::AuditStage::SrvcPrinc;
        let (server, is_referral) = self.search_sprinc(opts, sname, realm).await?;

        // The request is cross-realm if the header ticket server is not from
        // this realm (do_tgs_req.c:693-695).
        let mut st = TgsState {
            req,
            raw,
            now,
            kdc_time: now.timestamp(),
            opts,
            sname,
            local_tgt,
            header_pac,
            server,
            is_referral,
            client_realm: realm_string(&hdr.header.crealm),
            is_crossrealm: hdr.tkt_realm != *realm,
        };

        let s4u = self.resolve_s4u(&mut st, &hdr, ctx).await?;

        ctx.audit_stage = crate::kdc::plugins::AuditStage::ValidatePol;
        self.check_tgs_constraints(&st, &hdr, &s4u).await?;

        let mut times = self.compute_tgs_times(&st, &hdr, &s4u)?;
        let transited = self.tgs_transited(&st, &hdr, &s4u, &mut times.flags)?;

        self.build_tgs_reply(&st, &hdr, &s4u, times, transited, ctx)
    }

    /// `kdc_process_tgs_req` (kdc_util.c:143-280): decode and verify the
    /// PA-TGS-REQ AP-REQ and the request body checksum.
    async fn verify_header<'r>(
        &self,
        req: &'r KdcReq,
        raw: &[u8],
        now: DateTime<Utc>,
        ctx: &mut ErrorContext,
    ) -> Result<VerifiedHeader<'r>, KdcError> {
        const STATUS: &str = "PROCESS_TGS";
        let permitted = self.permitted();

        let pa_tgs = find_padata(req.padata.as_deref(), PaDataType::TgsReq)
            .ok_or_else(|| KdcError::new(KDC_ERR_PADATA_TYPE_NOSUPP, STATUS))?;
        let ap_bytes = pa_tgs.padata_value.as_ref();
        let ap: ApReq =
            rasn::der::decode(ap_bytes).map_err(|e| KdcError::generic_from(STATUS, e))?;
        if ap
            .ap_options
            .intersects(ApOptions::USE_SESSION_KEY | ApOptions::MUTUAL_REQUIRED)
        {
            return Err(KdcError::new(KDC_ERR_POLICY, "SESSION KEY or MUTUAL"));
        }

        // kdc_rd_ap_req / kdc_get_server_key / find_server_key
        // (kdc_util.c:293-457).
        let tkt_realm = realm_string(&ap.ticket.realm);
        let header_server = self
            .lookup(&ap.ticket.sname, &tkt_realm, STATUS)
            .await
            .ok()
            .flatten()
            .filter(|s| {
                !s.attributes.intersects(
                    super::PrincipalAttributes::DISALLOW_SVR
                        | super::PrincipalAttributes::DISALLOW_ALL_TIX,
                )
            })
            .ok_or_else(|| KdcError::new(KDC_ERR_S_PRINCIPAL_UNKNOWN, "UNKNOWN_SERVER"))?;
        let local_tgs = is_tgs_principal(&ap.ticket.sname)
            && ap.ticket.sname.name_string[1].as_bytes() == ap.ticket.realm.as_bytes();
        let etype = (!local_tgs).then_some(ap.ticket.enc_part.etype);
        let kvno = match ap.ticket.enc_part.kvno {
            Some(k) if k != 0 => {
                KvnoSel::Exact(u32::try_from(k).map_err(|e| KdcError::generic_from(STATUS, e))?)
            }
            _ => KvnoSel::Any,
        };
        let header_key = header_server
            .find_key(etype, kvno, &permitted)
            .ok_or_else(|| KdcError::generic(STATUS))?
            .key
            .clone();

        // Don't use a replay cache (kdc_util.c:190). rd_req reads the wall
        // clock; carry the injected clock as an offset.
        let mut auth_ctx = AuthContext::new();
        auth_ctx.set_flags(AuthContextFlags::empty());
        auth_ctx.set_tgs_req(true);
        auth_ctx.set_clockskew(self.config.clockskew);
        auth_ctx.set_time_offset(now - Utc::now());
        auth_ctx.set_permitted_etypes(Some(self.config.supported_enctypes.clone()));
        let rd = match auth_ctx.rd_req(
            ap_bytes,
            Some(&ap.ticket.sname),
            &FixedKey(header_key.clone()),
        ) {
            Ok(rd) => rd,
            Err(e) => {
                // krb5_rd_req_decoded leaves the decrypted header ticket in
                // place, so the error and the log name its client
                // (do_tgs_req.c:617-621, prepare_error_tgs).
                if let Ok(t) = crate::protocol::ap::decrypt_ticket(&header_key, &ap.ticket) {
                    ctx.crealm = Some(realm_string(&t.crealm));
                    ctx.cname = Some(t.cname);
                }
                return Err(match e {
                    Krb5Error::Ap(a) => KdcError::new(ap_error_code(a), STATUS),
                    _ => KdcError::generic(STATUS),
                });
            }
        };
        let header = rd.ticket;
        let auth = rd.authenticator;
        ctx.crealm = Some(realm_string(&header.crealm));
        ctx.cname = Some(header.cname.clone());

        if has_fast_armor(header.authorization_data.as_deref())
            || has_fast_armor(auth.authorization_data.as_deref())
        {
            return Err(KdcError::new(
                KDC_ERR_POLICY,
                "ticket valid only as FAST armor",
            ));
        }

        let cksum = auth
            .cksum
            .as_ref()
            .ok_or_else(|| KdcError::new(KRB_AP_ERR_INAPP_CKSUM, STATUS))?;
        let raw_body = raw_req_body(raw).map_err(|e| KdcError::generic_from(STATUS, e))?;
        comp_cksum(&header.key, raw_body, cksum)?;

        let header_flags: TicketFlags = *header.flags;
        let header_start = header
            .starttime
            .as_ref()
            .map(ts)
            .unwrap_or(ts(&header.authtime));
        let header_renew_till = header.renew_till.as_ref().map(ts).unwrap_or(0);
        Ok(VerifiedHeader {
            ap_bytes,
            ap,
            tkt_realm,
            header_server,
            header_key,
            header,
            auth,
            header_flags,
            header_start,
            header_renew_till,
        })
    }

    /// S4U2Self padata names the requested client; S4U2Proxy takes the
    /// evidence ticket (do_tgs_req.c:692-779). Also decrypts the user-to-user
    /// second ticket and looks up the client.
    async fn resolve_s4u(
        &self,
        st: &mut TgsState<'_>,
        hdr: &VerifiedHeader<'_>,
        ctx: &mut ErrorContext,
    ) -> Result<S4uResolution, KdcError> {
        const STATUS: &str = "PROCESS_TGS";
        let VerifiedHeader {
            ref header,
            ref auth,
            ..
        } = *hdr;
        let (req, opts, is_referral, is_crossrealm) =
            (st.req, st.opts, st.is_referral, st.is_crossrealm);
        let body = &req.req_body;
        let realm = &self.config.realm;

        let s4u2self = self
            .process_s4u2self_req(
                req,
                &st.server,
                auth.subkey.as_ref(),
                &header.key,
                &mut ctx.s4u2self_user,
            )
            .await?;
        ctx.s4u2self_user = s4u2self.as_ref().map(|s| {
            String::from_utf8_lossy(&super::kdb::mit::unparse_name(&s.user, &s.user_realm))
                .into_owned()
        });
        ctx.audit_s4u_user = s4u2self
            .as_ref()
            .map(|s| (s.user.clone(), s.user_realm.to_string()));
        if s4u2self.is_some() {
            // Authorization data stays enabled for S4U2Self (:712-717).
            st.server
                .attributes
                .remove(super::PrincipalAttributes::NO_AUTH_DATA_REQUIRED);
        }
        let local_tgt = &st.local_tgt;
        let server = &st.server;
        let proxy = opts.contains(KdcOptions::CNAME_IN_ADDL_TKT);
        let stkt = if proxy {
            match body.additional_tickets.as_ref().and_then(|t| t.first()) {
                Some(t) => Some(self.decrypt_2ndtkt(t, local_tgt).await?),
                None => None,
            }
        } else {
            None
        };
        // The user-to-user second ticket (decrypt_2ndtkt, do_tgs_req.c:719-724).
        let u2u = opts.contains(KdcOptions::ENC_TKT_IN_SKEY);
        let u2u_tkt = match body.additional_tickets.as_ref().and_then(|t| t.first()) {
            Some(t) if u2u => Some(self.decrypt_2ndtkt(t, local_tgt).await?),
            _ => None,
        };
        ctx.audit_second = stkt.as_ref().or(u2u_tkt.as_ref()).map(|e| {
            (
                e.part.cname.clone(),
                realm_string(&e.part.crealm),
                e.part.key.keytype,
            )
        });
        // A cross-realm S4U2Proxy evidence ticket is a cross-realm TGT naming
        // the requested client in its PAC (do_tgs_req.c:734-746).
        let stkt_pac_client = match &stkt {
            Some(e) if is_crossrealm => {
                let (n, r, _) = e
                    .pac
                    .as_ref()
                    .and_then(super::s4u::pac_princ_with_realm)
                    .ok_or_else(|| KdcError::new(KDC_ERR_BADOPTION, "RBCD_PAC_PRINC"))?;
                Some((n, r))
            }
            _ => None,
        };
        let subject_tkt: &crate::types::EncTicketPart = stkt.as_ref().map_or(header, |e| &e.part);
        let (tkt_cname, tkt_crealm) = match (&s4u2self, &stkt, &stkt_pac_client) {
            (Some(s), _, _) if !is_referral => (s.user.clone(), general_string(&s.user_realm)?),
            (None, Some(_), Some((n, r))) if !is_referral => (n.clone(), general_string(r)?),
            (None, Some(e), None) if !is_referral => (e.part.cname.clone(), e.part.crealm.clone()),
            _ => (header.cname.clone(), header.crealm.clone()),
        };
        let tkt_realm_str = realm_string(&tkt_crealm);
        let subject_realm = realm_string(&subject_tkt.crealm);
        let (subject_client_name, subject_client_realm) = match (&s4u2self, &stkt_pac_client) {
            (Some(s), _) => (s.user.clone(), s.user_realm.clone()),
            (None, Some((n, r))) => (n.clone(), r.clone()),
            (None, None) => (subject_tkt.cname.clone(), subject_realm.clone()),
        };

        // The client is looked up only when it belongs to this realm, and
        // NO_AUTH_DATA_REQUIRED servers skip the lookup (do_tgs_req.c:757-779).
        let client = if let Some(s) = &s4u2self {
            s.client.clone()
        } else if server
            .attributes
            .contains(super::PrincipalAttributes::NO_AUTH_DATA_REQUIRED)
            || subject_realm != *realm
        {
            None
        } else {
            self.lookup(&subject_tkt.cname, &subject_realm, STATUS)
                .await
                .ok()
                .flatten()
        };

        Ok(S4uResolution {
            s4u2self,
            proxy,
            stkt,
            u2u,
            u2u_tkt,
            tkt_cname,
            tkt_crealm,
            tkt_realm_str,
            subject_realm,
            subject_client_name,
            subject_client_realm,
            client,
        })
    }

    /// check_tgs_constraints and check_tgs_policy (tgs_policy.c:668-771),
    /// then the client re-checks and the consistency gate.
    async fn check_tgs_constraints(
        &self,
        st: &TgsState<'_>,
        hdr: &VerifiedHeader<'_>,
        s4u: &S4uResolution,
    ) -> Result<(), KdcError> {
        let TgsState {
            req,
            kdc_time,
            opts,
            sname,
            ref header_pac,
            ref server,
            is_referral,
            ref client_realm,
            is_crossrealm,
            ..
        } = *st;
        let VerifiedHeader {
            ref ap,
            ref header,
            header_flags,
            header_start,
            header_renew_till,
            ..
        } = *hdr;
        let S4uResolution {
            ref s4u2self,
            proxy,
            ref stkt,
            u2u,
            ref u2u_tkt,
            ref subject_client_name,
            ref subject_client_realm,
            ref client,
            ..
        } = *s4u;
        let body = &req.req_body;
        let realm = &self.config.realm;

        // check_anon (tgs_policy.c:762-765).
        if self.config.restrict_anonymous_to_tgt
            && crate::types::is_anonymous_name(&header.cname)
            && !super::as_req::is_local_tgs(sname, realm)
        {
            return Err(KdcError::new(KDC_ERR_POLICY, "ANONYMOUS NOT ALLOWED"));
        }
        check_tgs_opts(opts, header_flags)?;
        check_tgs_times(opts, header_start, header_renew_till, kdc_time)?;
        if opts.intersects(NON_TGT_OPTION) {
            if !names_equal(&ap.ticket.sname, sname) || ap.ticket.realm != body.realm {
                return Err(KdcError::new(
                    KDC_ERR_SERVER_NOMATCH,
                    "SERVER DIDN'T MATCH TICKET FOR RENEW/FORWARD/ETC",
                ));
            }
            // check_tgs_nontgt (tgs_policy.c:639-644).
            if opts.contains(KdcOptions::PROXY) && is_tgs_principal(sname) {
                return Err(KdcError::new(KDC_ERR_BADOPTION, "CAN'T PROXY TGT"));
            }
        } else {
            if !is_tgs_principal(&ap.ticket.sname) {
                return Err(KdcError::new(KRB_AP_ERR_NOT_US, "BAD TGS SERVER NAME"));
            }
            if ap.ticket.sname.name_string[1].as_bytes() != body.realm.as_bytes() {
                return Err(KdcError::new(KRB_AP_ERR_NOT_US, "BAD TGS SERVER INSTANCE"));
            }
        }

        // check_tgs_s4u2self, or check_tgs_lineage (tgs_policy.c:248-258): no
        // local user tickets issued by a foreign realm.
        if let Some(s) = &s4u2self {
            self.check_tgs_s4u2self(
                s,
                opts,
                server,
                header,
                header_pac.as_ref(),
                is_crossrealm,
                is_referral,
                kdc_time,
            )?;
        } else if is_crossrealm && *client_realm == *realm {
            return Err(KdcError::new(KDC_ERR_POLICY, "INVALID LINEAGE"));
        }

        // check_tgs_u2u (tgs_policy.c:574-597).
        if u2u {
            let e = u2u_tkt
                .as_ref()
                .ok_or_else(|| KdcError::new(KDC_ERR_BADOPTION, "NO_2ND_TKT"))?;
            let local_tgs = is_tgs_principal(&e.sname)
                && e.sname.name_string[1].as_bytes() == e.realm.as_bytes()
                && e.realm == server.realm;
            if !local_tgs {
                return Err(KdcError::new(KDC_ERR_POLICY, "2ND_TKT_NOT_TGS"));
            }
            let crealm = realm_string(&e.part.crealm);
            if !super::s4u::is_client_db_alias(server, &e.part.cname, &crealm) {
                return Err(KdcError::new(KDC_ERR_SERVER_NOMATCH, "2ND_TKT_MISMATCH"));
            }
        }

        if proxy {
            self.check_tgs_s4u2proxy(
                opts,
                sname,
                header,
                header_pac.as_ref(),
                stkt.as_ref(),
                is_crossrealm,
                is_referral,
            )?;
        }

        // check_normal_tgs_pac (tgs_policy.c:600-625): the PAC client info
        // must match the header ticket's client (no realm).
        if let (Some(pac), false) = (&header_pac, proxy || s4u2self.is_some()) {
            let authtime = header.authtime.timestamp();
            if pac
                .verify(authtime, Some((&header.cname, client_realm)), None, None)
                .is_err()
            {
                return Err(KdcError::new(KDC_ERR_BADOPTION, "HEADER_PAC"));
            }
        }

        // check_tgs_policy (tgs_policy.c:732-771).
        check_tgs_svc_policy(
            opts,
            server,
            header_flags,
            is_tgs_principal(&ap.ticket.sname),
            kdc_time,
        )?;
        if let Some(e) = &stkt {
            self.check_s4u2proxy_policy(
                req,
                (&e.part.cname, &realm_string(&e.part.crealm)),
                (&header.cname, client_realm),
                &e.server,
                (sname, &realm_string(&body.realm)),
                server,
                is_crossrealm,
                is_referral,
            )?;
        }

        let s4u_subject_client = if (s4u2self.is_some() || proxy) && *subject_client_realm == *realm
        {
            match &client {
                Some(c) => Some(c.clone()),
                None => {
                    self.lookup(
                        subject_client_name,
                        subject_client_realm,
                        "LOOKING_UP_CLIENT",
                    )
                    .await?
                }
            }
        } else {
            None
        };

        // Not in MIT: re-check the header ticket's local client
        // (docs/architecture/kdb.md §7.4).
        let header_client = if *client_realm == *realm {
            match (&client, &s4u2self, proxy) {
                (Some(c), None, false) => Some(c.clone()),
                _ => {
                    self.lookup(&header.cname, client_realm, "LOOKING_UP_CLIENT")
                        .await?
                }
            }
        } else {
            None
        };
        // MIT ignores a missing result from this lookup (do_tgs_req.c:774-778); this
        // extension rejects a missing local client only when re-checking is on.
        if *client_realm == *realm && self.config.tgs_recheck_client && header_client.is_none() {
            return Err(KdcError::new(
                KDC_ERR_C_PRINCIPAL_UNKNOWN,
                "CLIENT_NOT_FOUND",
            ));
        }
        if let Some(c) = &header_client {
            if self.config.tgs_recheck_client {
                self.recheck_tgs_client(c, kdc_time).await?;
            }
        }
        if proxy {
            self.recheck_s4u2proxy_subject(
                s4u_subject_client.as_ref(),
                *subject_client_realm == *realm,
                kdc_time,
            )
            .await?;
        }
        self.gate_tgs_principals(header_client.as_ref(), s4u_subject_client.as_ref(), server)
            .await?;
        Ok(())
    }

    /// get_ticket_flags / compute_ticket_times, the auth indicators and
    /// check_kdcpolicy_tgs (do_tgs_req.c:809-925).
    fn compute_tgs_times(
        &self,
        st: &TgsState<'_>,
        hdr: &VerifiedHeader<'_>,
        s4u: &S4uResolution,
    ) -> Result<TgsTimes, KdcError> {
        let TgsState {
            req,
            kdc_time,
            opts,
            ref local_tgt,
            ref server,
            is_referral,
            ref client_realm,
            ..
        } = *st;
        let VerifiedHeader {
            ref header,
            header_flags,
            header_start,
            header_renew_till,
            ..
        } = *hdr;
        let S4uResolution {
            ref s4u2self,
            ref client,
            ..
        } = *s4u;
        let subject_tkt = s4u.subject_tkt(header);
        let body = &req.req_body;

        let mut flags = get_ticket_flags(opts, client.as_ref(), server, Some(header_flags));
        let limits = self.limits();
        let req_till = ts(&body.till);
        let req_rtime = body.rtime.as_ref().map(ts).unwrap_or(0);
        let header_end = ts(&header.endtime);
        let mut times = Times {
            authtime: ts(&subject_tkt.authtime),
            starttime: if opts.contains(KdcOptions::POSTDATED) {
                body.from.as_ref().map(ts).unwrap_or(0)
            } else {
                kdc_time
            },
            endtime: 0,
            renew_till: 0,
        };
        // Validation requests preserve the header ticket times
        // (do_tgs_req.c:820-824).
        if opts.contains(KdcOptions::VALIDATE) {
            times = Times {
                authtime: ts(&header.authtime),
                starttime: header.starttime.as_ref().map(ts).unwrap_or(0),
                endtime: header_end,
                renew_till: header_renew_till,
            };
        } else {
            times.endtime = if opts.contains(KdcOptions::RENEW) {
                header_renew_till.min(kdc_time + (header_end - header_start))
            } else {
                get_ticket_endtime(
                    &limits,
                    times.starttime,
                    header_end,
                    req_till,
                    client.as_ref(),
                    server,
                )
            };
            get_ticket_renewtime(
                &limits,
                opts,
                req_rtime,
                req_till,
                Some(HeaderRenewal {
                    flags: header_flags,
                    renew_till: header_renew_till,
                }),
                client.as_ref(),
                server,
                &mut flags,
                &mut times,
            );
            if times.starttime == times.authtime {
                times.starttime = 0;
            }
        }
        // Indicators from the subject ticket, not for S4U2Self, where the
        // client didn't authenticate (do_tgs_req.c:761-769, 894-902).
        let indicators = if s4u2self.is_none() {
            let inds = super::cammac::get_auth_indicators(subject_tkt, local_tgt);
            super::cammac::check_indicators(server.require_auth.as_deref(), &inds)?;
            inds
        } else {
            Vec::new()
        };
        // check_kdcpolicy_tgs (do_tgs_req.c:919-925).
        self.check_kdcpolicy(
            &indicators,
            true,
            None,
            Some((&header.cname, client_realm)),
            &server.name,
            kdc_time,
            &mut times,
        )?;
        if s4u2self.is_some() && !is_referral {
            Self::s4u2self_forwardable(server, &mut flags);
        }

        Ok(TgsTimes {
            flags,
            times,
            indicators,
        })
    }

    fn tgs_transited(
        &self,
        st: &TgsState<'_>,
        hdr: &VerifiedHeader<'_>,
        s4u: &S4uResolution,
        flags: &mut TicketFlags,
    ) -> Result<TransitedEncoding, KdcError> {
        let (opts, is_crossrealm) = (st.opts, st.is_crossrealm);
        let body = &st.req.req_body;
        let VerifiedHeader {
            ref header,
            ref tkt_realm,
            ..
        } = *hdr;
        let S4uResolution {
            ref tkt_realm_str,
            ref subject_realm,
            ..
        } = *s4u;

        // The transited list implied by the request (do_tgs_req.c:787-806):
        // unchanged unless this is a cross-realm request for a client of
        // another realm than the header ticket's issuer.
        let transited = if !is_crossrealm || tkt_realm == tkt_realm_str {
            header.transited.clone()
        } else {
            if header.transited.tr_type != 1 {
                return Err(KdcError::new(
                    KDC_ERR_TRTYPE_NOSUPP,
                    "VALIDATE_TRANSIT_TYPE",
                ));
            }
            let contents = add_to_transited(
                header.transited.contents.as_ref(),
                tkt_realm.as_bytes(),
                tkt_realm_str.as_bytes(),
                body.realm.as_bytes(),
            )
            .map_err(|_| KdcError::new(KRB_AP_ERR_ILL_CR_TKT, "ADD_TO_TRANSITED_LIST"))?;
            TransitedEncoding {
                tr_type: 1,
                contents: OctetString::from(contents),
            }
        };

        // Transited-path check (do_tgs_req.c:924-948): skipped when the
        // request disables it; otherwise a failure only withholds
        // TRANSITED_POLICY_CHECKED. reject_bad_transit then refuses an
        // unchecked path (:951-958, KRB5KDC_ERR_POLICY).
        if !opts.contains(KdcOptions::DISABLE_TRANSITED_CHECK)
            && check_transited_list(
                transited.contents.as_ref(),
                subject_realm.as_bytes(),
                body.realm.as_bytes(),
                self.config.realm_profile.as_ref(),
            )
            .is_ok()
        {
            *flags |= TicketFlags::TRANSITED_POLICY_CHECKED;
        }
        if self.config.reject_bad_transit && !flags.contains(TicketFlags::TRANSITED_POLICY_CHECKED)
        {
            return Err(KdcError::new(KDC_ERR_POLICY, "BAD_TRANSIT"));
        }
        Ok(transited)
    }

    /// tgs_issue_ticket (do_tgs_req.c:955-1139): the ticket, its authdata
    /// and the encrypted reply.
    fn build_tgs_reply(
        &self,
        st: &TgsState<'_>,
        hdr: &VerifiedHeader<'_>,
        s4u: &S4uResolution,
        times: TgsTimes,
        transited: TransitedEncoding,
        ctx: &mut ErrorContext,
    ) -> Result<Vec<u8>, KdcError> {
        let TgsState {
            req,
            raw,
            now,
            opts,
            sname,
            ref local_tgt,
            ref header_pac,
            ref server,
            is_referral,
            is_crossrealm,
            ..
        } = *st;
        let VerifiedHeader {
            ref ap,
            ref header_server,
            ref header_key,
            ref header,
            ref auth,
            ..
        } = *hdr;
        let S4uResolution {
            ref s4u2self,
            ref stkt,
            ref u2u_tkt,
            ref tkt_cname,
            ref tkt_crealm,
            ref tkt_realm_str,
            ref subject_realm,
            ref client,
            ..
        } = *s4u;
        let TgsTimes {
            flags,
            times,
            mut indicators,
        } = times;
        let subject_tkt = s4u.subject_tkt(header);
        let body = &req.req_body;
        let realm = &self.config.realm;
        let permitted = self.permitted();

        // gen_session_key (do_tgs_req.c:337-362): for user-to-user, the
        // second ticket's session key enctype if the client asked for it.
        let u2u_etype = u2u_tkt
            .as_ref()
            .map(|e| e.part.key.keytype)
            .filter(|e| body.etype.contains(e));
        ctx.audit_stage = crate::kdc::plugins::AuditStage::IssueTkt;
        let session_etype = u2u_etype
            .or_else(|| select_session_keytype(server, &body.etype, &permitted))
            .ok_or_else(|| KdcError::new(KDC_ERR_ETYPE_NOSUPP, "BAD_ENCRYPTION_TYPE"))?;
        let session_key = random_key(session_etype)?;
        let server_key = server
            .find_key(None, KvnoSel::Highest, &permitted)
            .ok_or_else(|| KdcError::generic("FINDING_SERVER_KEY"))?;

        let initial_reply_key = auth.subkey.clone().unwrap_or_else(|| header.key.clone());
        let reply_usage = if auth.subkey.is_some() {
            key_usage::TGS_REP_ENCPART_SUBKEY
        } else {
            key_usage::TGS_REP_ENCPART_SESSKEY
        };

        let want_enc_pa_rep = find_padata(req.padata.as_deref(), PaDataType::ReqEncPaRep).is_some();

        let (ticket_caddr, reply_caddr) = if !opts
            .intersects(KdcOptions::RENEW | KdcOptions::VALIDATE)
            && opts.intersects(KdcOptions::FORWARDED | KdcOptions::PROXY)
        {
            (body.addresses.clone(), body.addresses.clone())
        } else {
            (header.caddr.clone(), None)
        };

        let tkt_flags = KerberosFlags::new(flags);
        let mut part = crate::types::EncTicketPart {
            flags: tkt_flags,
            key: session_key.clone(),
            crealm: tkt_crealm.clone(),
            cname: tkt_cname.clone(),
            transited,
            authtime: kerberos_time(times.authtime),
            starttime: optional_time(times.starttime),
            endtime: kerberos_time(times.endtime),
            renew_till: optional_time(times.renew_till),
            caddr: ticket_caddr,
            authorization_data: None,
        };
        // handle_authdata gets the ticket-encrypting key: the second
        // ticket's session key for user-to-user (do_tgs_req.c:1038-1043).
        self.issue_tgs_authdata(
            &mut part,
            server,
            u2u_tkt.as_ref().map_or(&server_key.key, |e| &e.part.key),
            local_tgt,
            body.enc_authorization_data
                .as_ref()
                .map(|e| (e, &subject_tkt.key, auth.subkey.as_ref())),
            subject_tkt,
            stkt.as_ref()
                .map_or(header_pac.as_ref(), |e| e.pac.as_ref()),
            match (&s4u2self, &stkt) {
                (Some(s), _) => S4uPac::SelfReq {
                    referral_subject: is_referral.then_some((&s.user, s.user_realm.as_str())),
                },
                (None, Some(e)) => S4uPac::Proxy {
                    target: sname,
                    impersonator: impersonator_string(&e.sname, &e.realm),
                    crossrealm: is_crossrealm,
                    referral_subject: is_referral
                        .then_some((&e.part.cname, subject_realm.as_str())),
                },
                (None, None) => S4uPac::None,
            },
            &mut indicators,
            client.as_ref(),
            || {
                use super::plugins::{kdb_flags, AuthdataRequest, MSG_TGS_REQ};
                let flag = |on: bool, f: i32| if on { f } else { 0 };
                AuthdataRequest {
                    flags: flag(is_referral, kdb_flags::ISSUING_REFERRAL)
                        | flag(is_crossrealm, kdb_flags::CROSS_REALM)
                        | flag(s4u2self.is_some(), kdb_flags::PROTOCOL_TRANSITION)
                        | flag(stkt.is_some(), kdb_flags::CONSTRAINED_DELEGATION),
                    msg_type: MSG_TGS_REQ,
                    client: client.as_ref().map(|c| (c.name.clone(), c.realm.clone())),
                    server: Some((server.name.clone(), server.realm.clone())),
                    header_server: Some(stkt.as_ref().map_or_else(
                        || (header_server.name.clone(), header_server.realm.clone()),
                        |e| (e.server.name.clone(), e.server.realm.clone()),
                    )),
                    client_key: Some(initial_reply_key.clone()),
                    server_key: Some(
                        u2u_tkt
                            .as_ref()
                            .map_or(&server_key.key, |e| &e.part.key)
                            .clone(),
                    ),
                    header_key: Some(stkt.as_ref().map_or(header_key, |e| &e.key).clone()),
                    req_pkt: raw.to_vec(),
                    for_user: s4u2self
                        .as_ref()
                        .map(|s| (s.user.clone(), s.user_realm.clone())),
                    enc_tkt_req: Some(subject_tkt.clone()),
                    client_entry: client.clone(),
                    server_entry: Some(server.clone()),
                    header_server_entry: Some(
                        stkt.as_ref().map_or(header_server, |e| &e.server).clone(),
                    ),
                }
            },
        )?;
        let kvno = i32::try_from(server_key.kvno)
            .map_err(|e| KdcError::generic_from("FINDING_SERVER_KEY", e))?;
        let ticket_sname = if opts.intersects(KdcOptions::RENEW | KdcOptions::VALIDATE) {
            ap.ticket.sname.clone()
        } else if is_referral {
            server.name.clone()
        } else {
            sname.clone()
        };
        // User-to-user tickets are encrypted in the second ticket's session
        // key, with kvno 0 (do_tgs_req.c:997-1000, 1056-1058).
        let (ticket_key, ticket_kvno) = match &u2u_tkt {
            Some(e) => (&e.part.key, None),
            None => (&server_key.key, Some(kvno)),
        };
        ctx.audit_tkt = Some(part.clone());
        let ticket =
            encrypt_ticket_part(ticket_key, ticket_kvno, realm, ticket_sname.clone(), &part)?;
        ctx.audit_stage = crate::kdc::plugins::AuditStage::EncrRep;

        // kdc_fast_response_handle_padata / kdc_fast_handle_reply_key
        // (do_tgs_req.c:1090-1097).
        let mut outer_cname = tkt_cname.clone();
        let mut outer_crealm = tkt_crealm.clone();
        let s4u_rep: Vec<crate::types::PaData> = match &s4u2self {
            Some(s) if s.x509 => {
                vec![self.make_s4u2self_rep(s, auth.subkey.as_ref(), &header.key)?]
            }
            _ => Vec::new(),
        };
        let (outer_padata, reply_key) = match ctx.fast.as_mut().filter(|f| f.armor_key.is_some()) {
            Some(fast) => {
                let outer = fast.wrap_reply(
                    s4u_rep,
                    &ticket,
                    (tkt_realm_str, tkt_cname),
                    initial_reply_key.keytype,
                    now,
                )?;
                if fast.hide_client() {
                    let (r, n) = anonymous_client()?;
                    outer_crealm = general_string(&r)?;
                    outer_cname = n;
                }
                (Some(outer), fast.reply_key(&initial_reply_key)?)
            }
            None => ((!s4u_rep.is_empty()).then_some(s4u_rep), initial_reply_key),
        };
        let mut enc_padata = if want_enc_pa_rep {
            enc_pa_rep_padata(&reply_key, raw)?
        } else {
            Vec::new()
        };
        enc_padata.extend(pac_options_reply(req.padata.as_deref())?);

        let enc = EncTgsRepPart(EncKdcRepPart {
            key: session_key,
            last_req: vec![LastReqEntry {
                lr_type: 0,
                lr_value: kerberos_time(0),
            }],
            nonce: body.nonce,
            key_expiration: None,
            flags: tkt_flags,
            authtime: part.authtime,
            starttime: part.starttime,
            endtime: part.endtime,
            renew_till: part.renew_till,
            srealm: body.realm.clone(),
            sname: ticket_sname,
            caddr: reply_caddr,
            encrypted_pa_data: (!enc_padata.is_empty()).then_some(enc_padata),
        });
        let profile = find_etype(reply_key.keytype)
            .map_err(|_| KdcError::new(KDC_ERR_ETYPE_NOSUPP, "BAD_ETYPE"))?;
        let cipher = profile
            .encrypt(
                reply_key.key_bytes(),
                reply_usage,
                &rasn::der::encode(&enc)?,
            )
            .map_err(|e| KdcError::generic_from("ENCRYPT_REPLY", e))?;

        let rep = TgsRep(KdcRep {
            pvno: PVNO,
            msg_type: MessageType::TgsRep as i32,
            padata: outer_padata,
            crealm: outer_crealm,
            cname: outer_cname,
            ticket,
            enc_part: EncryptedData {
                etype: reply_key.keytype,
                kvno: None,
                cipher: OctetString::from(cipher),
            },
        });
        let der = rasn::der::encode(&rep)?;
        ctx.issued_reply = Some(super::summary::ReplyFields::issued(&rep.0));
        Ok(der)
    }
}

impl<S: PrincipalStore> Kdc<S> {
    async fn recheck_s4u2proxy_subject(
        &self,
        subject: Option<&PrincipalEntry>,
        is_local: bool,
        now: i64,
    ) -> Result<(), KdcError> {
        if !is_local || !self.config.tgs_recheck_client {
            return Ok(());
        }
        let subject = subject
            .ok_or_else(|| KdcError::new(KDC_ERR_C_PRINCIPAL_UNKNOWN, "CLIENT_NOT_FOUND"))?;
        self.recheck_tgs_client(subject, now).await
    }

    async fn gate_tgs_principals(
        &self,
        header_client: Option<&PrincipalEntry>,
        subject_client: Option<&PrincipalEntry>,
        server: &PrincipalEntry,
    ) -> Result<(), KdcError> {
        let mut subjects = Vec::new();
        subjects.extend(header_client.map(|entry| GateSubject {
            entry,
            role: PrincipalRole::Client,
        }));
        subjects.extend(subject_client.map(|entry| GateSubject {
            entry,
            role: PrincipalRole::Client,
        }));
        subjects.push(GateSubject {
            entry: server,
            role: PrincipalRole::Server,
        });
        self.consistency_gate(&subjects).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::kdc::{ConsistencyGate, GateDecision, KdcConfig, MemoryStore};

    #[test]
    fn comp_cksum_verifies_unkeyed_collision_proof_hashes() {
        use md5::Digest as _;

        let session = EncryptionKey::new(18, vec![7; 32]);
        let body = b"KDC-REQ-BODY bytes";
        let cksum = |cksumtype: i32, checksum: Vec<u8>| Checksum {
            cksumtype,
            checksum: OctetString::from(checksum),
        };
        let md5 = md5::Md5::digest(body).to_vec();
        let sha1 = sha1::Sha1::digest(body).to_vec();
        comp_cksum(&session, body, &cksum(7, md5.clone())).expect("RSA-MD5 (Windows)");
        comp_cksum(&session, body, &cksum(9, sha1.clone())).expect("NIST-SHA");
        comp_cksum(&session, body, &cksum(14, sha1)).expect("SHA-1");
        let code = |c: Checksum| {
            comp_cksum(&session, b"other body", &c)
                .expect_err("bad")
                .code
        };
        assert_eq!(code(cksum(7, md5)), KRB_AP_ERR_BAD_INTEGRITY);
        assert_eq!(code(cksum(1, vec![0; 4])), KDC_ERR_SUMTYPE_NOSUPP);
        assert_eq!(code(cksum(2, vec![0; 16])), KDC_ERR_SUMTYPE_NOSUPP);
    }

    struct RecordingGate(Arc<Mutex<Vec<PrincipalName>>>);

    impl ConsistencyGate for RecordingGate {
        async fn check(&self, subjects: &[GateSubject<'_>]) -> GateDecision {
            self.0
                .lock()
                .expect("gate record lock")
                .extend(subjects.iter().map(|subject| subject.entry.name.clone()));
            GateDecision::Allow
        }
    }

    fn principal(name: &str, attributes: super::super::PrincipalAttributes) -> PrincipalEntry {
        let mut store = MemoryStore::new();
        let name = PrincipalName::new_principal(name);
        store
            .add_random_key(name.clone(), "R", 1, &[18], attributes)
            .expect("principal");
        store.get(&name, "R").expect("entry")
    }

    #[tokio::test]
    async fn tgs_gate_receives_a_local_s4u_subject() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let kdc = Kdc::builder(KdcConfig::new("R"), MemoryStore::new())
            .consistency(RecordingGate(Arc::clone(&seen)))
            .build();
        let subject = principal("impersonated", super::super::PrincipalAttributes::empty());
        let server = principal("service", super::super::PrincipalAttributes::empty());

        kdc.gate_tgs_principals(None, Some(&subject), &server)
            .await
            .expect("gate");

        assert!(seen
            .lock()
            .expect("gate record lock")
            .contains(&subject.name));
    }

    #[tokio::test]
    async fn s4u2proxy_recheck_rejects_a_disabled_subject() {
        let subject = principal(
            "disabled",
            super::super::PrincipalAttributes::DISALLOW_ALL_TIX,
        );
        let kdc = Kdc::new(KdcConfig::new("R"), MemoryStore::new());
        let error = kdc
            .recheck_s4u2proxy_subject(Some(&subject), true, chrono::Utc::now().timestamp())
            .await
            .expect_err("disabled subject must be rejected");
        assert_eq!(error.code, KDC_ERR_CLIENT_REVOKED);
    }

    #[tokio::test]
    async fn s4u2proxy_recheck_rejects_a_missing_local_subject() {
        let kdc = Kdc::new(KdcConfig::new("R"), MemoryStore::new());
        let error = kdc
            .recheck_s4u2proxy_subject(None, true, chrono::Utc::now().timestamp())
            .await
            .expect_err("missing subject must be rejected");
        assert_eq!(error.code, KDC_ERR_C_PRINCIPAL_UNKNOWN);
    }
}
