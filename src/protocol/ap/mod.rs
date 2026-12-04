//! AP exchange and KRB-SAFE/PRIV/CRED — MIT krb5 semantics.
//!
//! Modelled on MIT krb5 1.22.2: mk_req_ext.c, rd_req_dec.c, mk_rep.c,
//! rd_rep.c, mk_safe.c, rd_safe.c, privsafe.c, mk_priv.c, rd_priv.c,
//! mk_cred.c, rd_cred.c, gen_seqnum.c, valid_times.c, os/timeofday.c,
//! addr_srch.c, os/mk_faddr.c, rcache/rc_base.c.

mod cred;
mod rcache;
pub use rcache::{Rcache, RcacheError};
mod req_rep;
mod safe_priv;
mod util;

use util::*;

use std::collections::HashSet;
use std::time::Duration;

use bitflags::bitflags;
use chrono::{Timelike, Utc};
use rasn::types::{GeneralString, OctetString};

use crate::crypto::util::generate_random;
use crate::crypto::{find_cksumtype, find_etype, key_usage, EtypeProfile};
use crate::error::Krb5Error;
use crate::types::*;

use super::credential::Credential;

bitflags! {
    /// Auth-context flags (MIT `KRB5_AUTH_CONTEXT_*`, include/krb5/krb5.hin).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AuthContextFlags: u32 {
        /// Use timestamps / detect replays.
        const DO_TIME = 0x01;
        /// Return timestamps to the caller.
        const RET_TIME = 0x02;
        /// Use sequence numbers.
        const DO_SEQUENCE = 0x04;
        /// Return sequence numbers to the caller.
        const RET_SEQUENCE = 0x08;
        /// Permit any enctype during RFC 4537 negotiation.
        const PERMIT_ALL = 0x10;
        /// Generate a subkey in AP-REP (server side).
        const USE_SUBKEY = 0x20;
    }
}

/// AP-layer errors; names mirror MIT `KRB5KRB_AP_ERR_*` / `KRB5_*` codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ApError {
    /// Ticket/authenticator decrypt or integrity failure.
    #[error("decrypt integrity check failed")]
    BadIntegrity,
    /// Ticket expired.
    #[error("ticket expired")]
    TktExpired,
    /// Ticket not yet valid.
    #[error("ticket not yet valid")]
    TktNyv,
    /// Request is a replay.
    #[error("request is a replay")]
    Repeat,
    /// Ticket isn't for us.
    #[error("ticket is not for us")]
    NotUs,
    /// Clock skew too great.
    #[error("clock skew too great")]
    Skew,
    /// Client/server address mismatch.
    #[error("incorrect net address")]
    BadAddr,
    /// Bad protocol version.
    #[error("bad protocol version")]
    BadVersion,
    /// Bad message type.
    #[error("bad message type")]
    MsgType,
    /// Message stream modified.
    #[error("message stream modified")]
    Modified,
    /// Message out of order.
    #[error("message out of order")]
    BadOrder,
    /// Incorrect key version.
    #[error("incorrect kvno")]
    BadKeyver,
    /// No key available.
    #[error("no key available")]
    NoKey,
    /// Mutual authentication failed.
    #[error("mutual authentication failed")]
    MutualFailed,
    /// Client name mismatch.
    #[error("bad client name")]
    BadMatch,
    /// Ticket is invalid.
    #[error("ticket is invalid")]
    TktInvalid,
    /// Inappropriate checksum type.
    #[error("inappropriate checksum type")]
    InappCksum,
    /// Checksum type not supported.
    #[error("checksum type not supported")]
    SumTypeNoSupp,
    /// Illegal cross-realm ticket.
    #[error("illegal cross-realm ticket")]
    IllCrTkt,
    /// Enctype not permitted.
    #[error("enctype not permitted")]
    NoPermEtype,
    /// Local address required but not set.
    #[error("local address required")]
    LocalAddrRequired,
    /// No ticket supplied to mk_req.
    #[error("no ticket supplied")]
    NoTktSupplied,
    /// The ticket names a different server than the one requested.
    #[error("Wrong principal in request")]
    WrongPrinc,
}

/// Replay/timing data returned by mk_safe/mk_priv/mk_cred-style calls
/// when RET_TIME/RET_SEQUENCE are set (MIT `krb5_replay_data`).
#[derive(Debug, Clone, Default)]
pub struct ReplayData {
    /// Timestamp included in the message.
    pub timestamp: Option<KerberosTime>,
    /// Microseconds included in the message.
    pub usec: Option<i32>,
    /// Sequence number included in the message.
    pub seq: Option<u32>,
}

/// Source of long-term service keys (keytab abstraction).
///
/// Mirrors rd_req_dec.c:207-275: implementations should return
/// [`ApError::NoKey`] (no entry), [`ApError::BadKeyver`] (kvno mismatch),
/// or [`ApError::NotUs`] (principal not ours).
pub trait KeySource {
    /// Fetch the key for `server` in `realm` matching `kvno`/`etype`.
    fn get_key(
        &self,
        server: &PrincipalName,
        realm: &[u8],
        kvno: Option<i32>,
        etype: i32,
    ) -> Result<EncryptionKey, ApError>;
}

/// AP-REQ options (MIT `AP_OPTS_*`).
#[derive(Debug, Clone, Default)]
pub struct ApReqOptions {
    /// Request mutual authentication (AP_OPTS_MUTUAL_REQUIRED).
    pub mutual_required: bool,
    /// Use the session key for the ticket encryption (user-to-user).
    pub use_session_key: bool,
    /// Generate and send a subkey in the authenticator.
    pub use_subkey: bool,
    /// Send an RFC 4537 enctype-negotiation list.
    pub etype_negotiation: bool,
    /// Channel-bindings awareness (KERB_AP_OPTIONS_CBT authdata).
    pub cbt: bool,
}

/// KRB_AP_ERR_ILL_CR_TKT (not in [`crate::types::error_codes`]).
const KRB_AP_ERR_ILL_CR_TKT: i32 = 43;

/// Protocol error code of an AP failure (`retval - ERROR_TABLE_BASE_krb5`,
/// or `KRB_ERR_GENERIC` for library-only codes).
pub fn ap_error_code(e: ApError) -> i32 {
    match e {
        ApError::BadIntegrity => crate::types::error_codes::KRB_AP_ERR_BAD_INTEGRITY,
        ApError::TktExpired => crate::types::error_codes::KRB_AP_ERR_TKT_EXPIRED,
        ApError::TktNyv | ApError::TktInvalid => crate::types::error_codes::KRB_AP_ERR_TKT_NYV,
        ApError::Repeat => crate::types::error_codes::KRB_AP_ERR_REPEAT,
        ApError::NotUs => crate::types::error_codes::KRB_AP_ERR_NOT_US,
        ApError::BadMatch => crate::types::error_codes::KRB_AP_ERR_BADMATCH,
        ApError::Skew => crate::types::error_codes::KRB_AP_ERR_SKEW,
        ApError::BadAddr => crate::types::error_codes::KRB_AP_ERR_BADADDR,
        ApError::BadVersion => crate::types::error_codes::KRB_AP_ERR_BADVERSION,
        ApError::MsgType => crate::types::error_codes::KRB_AP_ERR_MSG_TYPE,
        ApError::Modified => crate::types::error_codes::KRB_AP_ERR_MODIFIED,
        ApError::BadOrder => crate::types::error_codes::KRB_AP_ERR_BADORDER,
        ApError::BadKeyver => crate::types::error_codes::KRB_AP_ERR_BADKEYVER,
        ApError::NoKey => crate::types::error_codes::KRB_AP_ERR_NOKEY,
        ApError::MutualFailed => crate::types::error_codes::KRB_AP_ERR_MUT_FAIL,
        ApError::InappCksum => crate::types::error_codes::KRB_AP_ERR_INAPP_CKSUM,
        ApError::SumTypeNoSupp => crate::types::error_codes::KDC_ERR_SUMTYPE_NOSUPP,
        ApError::IllCrTkt => KRB_AP_ERR_ILL_CR_TKT,
        ApError::NoPermEtype
        | ApError::LocalAddrRequired
        | ApError::NoTktSupplied
        | ApError::WrongPrinc => crate::types::error_codes::KRB_ERR_GENERIC,
    }
}

/// Result of a successful rd_req (MIT `krb5_rd_req` outputs).
#[derive(Debug)]
pub struct RdReqResult {
    /// Decrypted ticket.
    pub ticket: EncTicketPart,
    /// AP options from the request (wire mask only).
    pub ap_options: KerberosFlags<ApOptions>,
    /// Decoded authenticator.
    pub authenticator: Authenticator,
}

/// ADDRTYPE_ADDRPORT — combined address+port (os/mk_faddr.c).
const ADDRTYPE_ADDRPORT: i32 = 0x0100;
/// ADDRTYPE_NETBIOS — a lone NetBIOS address list counts as empty
/// (addr_srch.c).
const ADDRTYPE_NETBIOS: i32 = 0x0014;

const AP_OPTS_WIRE: u32 = ApOptions::USE_SESSION_KEY.bits() | ApOptions::MUTUAL_REQUIRED.bits();

const DEFAULT_ETYPES: [i32; 4] = [18, 17, 20, 19];

/// Decrypt a ticket's enc-part with `key` (MIT `krb5_decrypt_tkt_part`,
/// key usage 2).
pub fn decrypt_ticket(key: &EncryptionKey, ticket: &Ticket) -> Result<EncTicketPart, Krb5Error> {
    let profile =
        find_etype(ticket.enc_part.etype).map_err(|_| Krb5Error::Ap(ApError::BadIntegrity))?;
    let plain = profile
        .decrypt(key.key_bytes(), key_usage::TICKET, &ticket.enc_part.cipher)
        .map_err(|_| Krb5Error::Ap(ApError::BadIntegrity))?;
    Ok(rasn::der::decode::<EncTicketPart>(&plain)?)
}

/// Build a Ticket from an EncTicketPart (test/keytab-side helper; the
/// mirror of [`decrypt_ticket`], key usage 2).
pub fn encrypt_ticket_part(
    key: &EncryptionKey,
    kvno: Option<i32>,
    realm: &str,
    sname: PrincipalName,
    part: &EncTicketPart,
) -> Result<Ticket, Krb5Error> {
    let plain = rasn::der::encode(part)?;
    let profile = find_etype(key.keytype).map_err(|e| Krb5Error::Crypto(e.to_string()))?;
    let cipher = profile
        .encrypt(key.key_bytes(), key_usage::TICKET, &plain)
        .map_err(|e| Krb5Error::Crypto(e.to_string()))?;
    Ok(Ticket {
        tkt_vno: 5,
        realm: GeneralString::from_bytes(realm.as_bytes())
            .map_err(|_| Krb5Error::ReplyValidation("invalid realm"))?,
        sname,
        enc_part: EncryptedData {
            etype: key.keytype,
            kvno,
            cipher: OctetString::from(cipher),
        },
    })
}

/// Authentication context — MIT `krb5_auth_context`.
#[derive(Clone)]
pub struct AuthContext {
    flags: AuthContextFlags,
    clockskew: Duration,
    time_offset: chrono::Duration,
    local_addr: Option<HostAddress>,
    remote_addr: Option<HostAddress>,
    local_port: Option<HostAddress>,
    remote_port: Option<HostAddress>,
    permitted_etypes: Option<Vec<i32>>,
    req_cksumtype: i32,
    key: Option<EncryptionKey>,
    /// User-to-user ticket-decryption key; consumed by one rd_req
    /// (rd_req_dec.c:494-504 frees it after use).
    tkt_key: Option<EncryptionKey>,
    send_subkey: Option<EncryptionKey>,
    recv_subkey: Option<EncryptionKey>,
    local_seq: u32,
    remote_seq: u32,
    negotiated_etype: i32,
    authentp: Option<Authenticator>,
    /// `memrcache` for KRB-SAFE/KRB-PRIV/KRB-CRED (privsafe.c:134-140).
    memrcache: HashSet<Vec<u8>>,
    /// The replay cache rd_req stores authenticators in.
    rcache: Option<Rcache>,
    conn_sane_seq: bool,
    conn_heimdal_seq: bool,
    /// KDC mode (MIT `krb5_rd_req_decoded_anyflag`): TGS authenticator key
    /// usage and no INVALID-flag check (rd_req_dec.c:521-529, 813-814).
    tgs_req: bool,
    /// KRB-PRIV cipher state (`krb5_auth_con_initivector`, auth_con.c:315).
    cstate: Option<[u8; 16]>,
}

impl Default for AuthContext {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthContext {
    /// MIT `krb5_auth_con_init`: flags = DO_TIME, clockskew 300s.
    pub fn new() -> Self {
        Self {
            flags: AuthContextFlags::DO_TIME,
            clockskew: Duration::from_secs(300),
            time_offset: chrono::Duration::zero(),
            local_addr: None,
            remote_addr: None,
            local_port: None,
            remote_port: None,
            permitted_etypes: None,
            req_cksumtype: 0,
            key: None,
            tkt_key: None,
            send_subkey: None,
            recv_subkey: None,
            local_seq: 0,
            remote_seq: 0,
            negotiated_etype: 0,
            authentp: None,
            memrcache: HashSet::new(),
            rcache: None,
            conn_sane_seq: false,
            conn_heimdal_seq: false,
            tgs_req: false,
            cstate: None,
        }
    }

    /// Select KDC rd_req semantics (key usage 7 authenticator, no INVALID
    /// check) for TGS-REQ header tickets.
    #[cfg(feature = "kdc")]
    pub(crate) fn set_tgs_req(&mut self, tgs_req: bool) {
        self.tgs_req = tgs_req;
    }

    /// `krb5_auth_con_setrcache`: the replay cache rd_req uses. Without
    /// one, rd_req with `DO_TIME` opens the default cache
    /// ([`Rcache::default`] with no profile; rd_req_dec.c:543-548).
    pub fn set_rcache(&mut self, rcache: Option<Rcache>) {
        self.rcache = rcache;
    }

    /// `krb5_auth_con_getrcache`.
    pub fn rcache(&self) -> Option<&Rcache> {
        self.rcache.as_ref()
    }

    /// Set the auth-context flags.
    pub fn set_flags(&mut self, f: AuthContextFlags) {
        self.flags = f;
    }

    /// Current auth-context flags.
    pub fn flags(&self) -> AuthContextFlags {
        self.flags
    }

    /// Set local/remote addresses used in SAFE/PRIV/CRED and rd_req checks.
    pub fn set_addrs(&mut self, local: Option<HostAddress>, remote: Option<HostAddress>) {
        self.local_addr = local;
        self.remote_addr = remote;
    }

    /// Set local/remote ports; when set, address comparisons and generated
    /// addresses use combined fulladdr form (privsafe.c:70-105).
    pub fn set_ports(&mut self, local: Option<HostAddress>, remote: Option<HostAddress>) {
        self.local_port = local;
        self.remote_port = remote;
    }

    /// Set the permitted enctypes for RFC 4537 negotiation; `None`
    /// restores the default list.
    pub fn set_permitted_etypes(&mut self, e: Option<Vec<i32>>) {
        self.permitted_etypes = e;
    }

    /// Set the accepted clock skew (default 300 s).
    pub fn set_clockskew(&mut self, d: Duration) {
        self.clockskew = d;
    }

    /// Set a time offset added to every clock read (MIT os_ctx time_offset).
    pub fn set_time_offset(&mut self, d: chrono::Duration) {
        self.time_offset = d;
    }

    /// Set the checksum type for authenticator checksums; `0x8003` stores
    /// the raw `in_data` bytes (GSS-API path, mk_req_ext.c:165-169);
    /// `0` uses the etype's mandatory checksum.
    pub fn set_req_cksumtype(&mut self, t: i32) {
        self.req_cksumtype = t;
    }

    /// Pre-set the context key (user-to-user rd_req path,
    /// rd_req_dec.c:494-505). The key also decrypts the ticket on the next
    /// rd_req; it is consumed by that call, mirroring MIT.
    pub fn set_session_key(&mut self, k: EncryptionKey) {
        self.tkt_key = Some(k.clone());
        self.key = Some(k);
    }

    /// Set the local (outgoing) sequence number.
    pub fn set_local_seq_number(&mut self, n: u32) {
        self.local_seq = n;
    }

    /// Set the remote (incoming) sequence number.
    pub fn set_remote_seq_number(&mut self, n: u32) {
        self.remote_seq = n;
    }

    /// The context protocol/session key.
    pub fn session_key(&self) -> Option<&EncryptionKey> {
        self.key.as_ref()
    }

    /// MIT `krb5_auth_con_setrecvsubkey_k`.
    pub fn set_recv_subkey(&mut self, k: Option<EncryptionKey>) {
        self.recv_subkey = k;
    }

    /// Subkey for outgoing messages.
    pub fn send_subkey(&self) -> Option<&EncryptionKey> {
        self.send_subkey.as_ref()
    }

    /// Subkey for incoming messages.
    pub fn recv_subkey(&self) -> Option<&EncryptionKey> {
        self.recv_subkey.as_ref()
    }

    /// Current local sequence number.
    pub fn local_seq_number(&self) -> u32 {
        self.local_seq
    }

    /// Current remote sequence number.
    pub fn remote_seq_number(&self) -> u32 {
        self.remote_seq
    }

    /// Enctype negotiated via RFC 4537 (0 = none).
    pub fn negotiated_etype(&self) -> i32 {
        self.negotiated_etype
    }

    /// The last stored authenticator.
    pub fn authenticator(&self) -> Option<&Authenticator> {
        self.authentp.as_ref()
    }

    fn now(&self) -> (KerberosTime, i32) {
        let t = Utc::now() + self.time_offset;
        let usec = t.timestamp_subsec_micros() as i32;
        let whole = t.with_nanosecond(0).unwrap_or(t);
        (whole.fixed_offset(), usec)
    }

    /// `krb5int_validate_times` (valid_times.c:36-57).
    fn validate_times(
        &self,
        authtime: KerberosTime,
        starttime: Option<KerberosTime>,
        endtime: KerberosTime,
    ) -> Result<(), ApError> {
        let skew = chrono::Duration::from_std(self.clockskew).map_err(|_| ApError::BadVersion)?;
        let now = Utc::now() + self.time_offset;
        let start = starttime.unwrap_or(authtime).with_timezone(&Utc);
        let end = endtime.with_timezone(&Utc);
        if start > now + skew {
            return Err(ApError::TktNyv);
        }
        if now > end + skew {
            return Err(ApError::TktExpired);
        }
        Ok(())
    }

    /// `krb5_check_clockskew` (os/timeofday.c:55-67).
    fn check_clockskew(&self, date: KerberosTime) -> Result<(), ApError> {
        let now = Utc::now() + self.time_offset;
        let skew = chrono::Duration::from_std(self.clockskew).map_err(|_| ApError::Skew)?;
        let d = date.with_timezone(&Utc);
        if d < now - skew || d > now + skew {
            return Err(ApError::Skew);
        }
        Ok(())
    }

    /// `krb5_generate_seq_number` (gen_seqnum.c): random, masked to
    /// 0x3fffffff, never 0.
    fn gen_seq_number(&mut self) {
        let mut n = u32::from_be_bytes(generate_random(4).try_into().expect("4 bytes"));
        n &= 0x3fffffff;
        if n == 0 {
            n = 1;
        }
        self.local_seq = n;
    }

    /// `k5_generate_and_save_subkey` (gen_save_subkey.c): random key of the
    /// given etype, stored as BOTH send and recv subkey.
    pub(crate) fn generate_and_save_subkey(&mut self, etype: i32) -> Result<(), Krb5Error> {
        let profile = find_etype(etype).map_err(|e| Krb5Error::Crypto(e.to_string()))?;
        let rnd = generate_random(profile.key_bytes());
        let kb = profile
            .random_to_key(&rnd)
            .map_err(|e| Krb5Error::Crypto(e.to_string()))?;
        let key = EncryptionKey::new(etype, kb.to_vec());
        self.send_subkey = Some(key.clone());
        self.recv_subkey = Some(key);
        Ok(())
    }

    /// Comparison addresses with ports folded in (privsafe.c:70-105
    /// `k5_privsafe_gen_addrs` / k5_privsafe_check_addrs).
    fn effective_local_addr(&self) -> Option<HostAddress> {
        match (&self.local_addr, &self.local_port) {
            (Some(a), Some(p)) => Some(make_fulladdr(a, p)),
            (a, _) => a.clone(),
        }
    }

    fn effective_remote_addr(&self) -> Option<HostAddress> {
        match (&self.remote_addr, &self.remote_port) {
            (Some(a), Some(p)) => Some(make_fulladdr(a, p)),
            (a, _) => a.clone(),
        }
    }

    /// `k5_privsafe_check_addrs` (privsafe.c:311-382).
    ///
    /// Deviation: when our local address is unset and the message carries a
    /// receiver address, MIT compares against the OS local address list;
    /// we cannot enumerate interfaces here, so we accept (documented).
    fn check_addrs(
        &self,
        msg_s_addr: Option<&HostAddress>,
        msg_r_addr: Option<&HostAddress>,
    ) -> Result<(), ApError> {
        if let Some(remote) = self.effective_remote_addr() {
            match msg_s_addr {
                Some(s) if address_compare(&remote, s) => {}
                _ => return Err(ApError::BadAddr),
            }
        }
        if let Some(r) = msg_r_addr {
            if let Some(local) = self.effective_local_addr() {
                if !address_compare(&local, r) {
                    return Err(ApError::BadAddr);
                }
            }
        }
        Ok(())
    }

    /// Replay-cache check (privsafe.c:107-141 `k5_privsafe_check_replay`
    /// plus the rd_req path rd_req_dec.c:620-625). Tag semantics follow
    /// rc_base.c:147-163 `k5_rc_tag_from_ciphertext` / the checksum tag.
    fn check_replay(
        &mut self,
        rdata_time: Option<KerberosTime>,
        tag: Vec<u8>,
    ) -> Result<(), ApError> {
        if !self.flags.contains(AuthContextFlags::DO_TIME) {
            return Ok(());
        }
        if let Some(t) = rdata_time {
            self.check_clockskew(t)?;
        }
        if !self.memrcache.insert(tag) {
            return Err(ApError::Repeat);
        }
        Ok(())
    }

    /// `k5_privsafe_check_seqnum` (privsafe.c:206-304), including the
    /// Heimdal-counter heuristics.
    fn check_seqnum(&mut self, in_seq: u32) -> bool {
        let exp_seq = self.remote_seq;
        if self.conn_sane_seq {
            return in_seq == exp_seq;
        }
        if (in_seq & 0xFF800000) == 0xFF800000 {
            if (exp_seq & 0xFF800000) == 0xFF800000 && in_seq == exp_seq {
                return true;
            }
            if !self.conn_heimdal_seq && in_seq == exp_seq {
                return true;
            }
            if chk_heimdal_seqnum(exp_seq, in_seq) {
                self.conn_heimdal_seq = true;
                return true;
            }
            return false;
        }
        if in_seq == exp_seq {
            if (exp_seq & 0xFFFFFF80) == 0x00000080
                || (exp_seq & 0xFFFF8000) == 0x00008000
                || (exp_seq & 0xFF800000) == 0x00800000
            {
                self.conn_sane_seq = true;
            }
            return true;
        }
        if exp_seq == 0 && !self.conn_heimdal_seq {
            match in_seq {
                0x100 | 0x10000 | 0x1000000 => {
                    self.conn_heimdal_seq = true;
                    self.remote_seq = in_seq;
                    return true;
                }
                _ => return false,
            }
        }
        false
    }

    /// Advance the local sequence number after sending a KRB-SAFE, KRB-PRIV
    /// or KRB-CRED message (mk_safe.c:163-164, mk_priv.c:139-140,
    /// mk_cred.c:201-202).
    fn bump_local_seq(&mut self) {
        if self
            .flags
            .intersects(AuthContextFlags::DO_SEQUENCE | AuthContextFlags::RET_SEQUENCE)
        {
            self.local_seq = self.local_seq.wrapping_add(1);
        }
    }

    /// privsafe.c:37-68 `k5_privsafe_gen_rdata`.
    fn gen_rdata(&self) -> (Option<KerberosTime>, Option<i32>, Option<u32>) {
        let f = self.flags;
        let (ts, usec) = if f.intersects(AuthContextFlags::DO_TIME | AuthContextFlags::RET_TIME) {
            let (t, u) = self.now();
            (Some(t), Some(u))
        } else {
            (None, None)
        };
        let seq = if f.intersects(AuthContextFlags::DO_SEQUENCE | AuthContextFlags::RET_SEQUENCE) {
            Some(self.local_seq)
        } else {
            None
        };
        (ts, usec, seq)
    }

    fn ret_rdata(
        &self,
        ts: Option<KerberosTime>,
        usec: Option<i32>,
        seq: Option<u32>,
    ) -> ReplayData {
        let f = self.flags;
        ReplayData {
            timestamp: if f.contains(AuthContextFlags::RET_TIME) {
                ts
            } else {
                None
            },
            usec: if f.contains(AuthContextFlags::RET_TIME) {
                usec
            } else {
                None
            },
            seq: if f.contains(AuthContextFlags::RET_SEQUENCE) {
                seq
            } else {
                None
            },
        }
    }
}

pub(crate) use crate::protocol::validate::now_kerberos;
