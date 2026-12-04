//! `krb5-rs-kadmind`: MIT `kadmind` serving the kpasswd service
//! (kadmin/server/schpw.c) and, with `iprop_enable`, the iprop RPC program
//! (ipropd_svc.c); `-proponly` serves only iprop (ovsec_kadmd.c). The
//! kadm5 admin RPC program is not served.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use krb5_rs::gssapi::krb5::Krb5Acceptor;
use krb5_rs::kdc::kdb::admin::{
    AdminModules, AdminOps, AttrChange, PolicyChange, PrincipalOptions,
};
use krb5_rs::kdc::kdb::kadm5::mask as kmask;
use krb5_rs::kdc::kdb::kadm5::{self, code, PrincipalEnt, ReadArgs, KADM_PROG, KADM_VERS};
use krb5_rs::kdc::kdb::kadm5_auth::{Kadm5AuthModules, Princ, Request};
use krb5_rs::kdc::kdb::kadm5_hook::Stage;
use krb5_rs::kdc::kdb::kpasswd::{process_request, Service, KPASSWD_PORT};
use krb5_rs::kdc::kdb::kprop::ReplayCache;
use krb5_rs::kdc::kdb::master::encrypt_key;
use krb5_rs::kdc::kdb::mit::mkey::entry_mkvno;
use krb5_rs::kdc::kdb::mit::ulog::{Last, Ulog, UpdateStatus, XdrReader, XdrWriter};
use krb5_rs::kdc::kdb::mit::{
    key_salt_from_data, parse_name_with_default, MitEntry, SALTTYPE_NOREALM, SALTTYPE_NORMAL,
    SALTTYPE_ONLYREALM, SALTTYPE_SPECIAL, TL_ALIAS_TARGET,
};
use krb5_rs::kdc::kdb::mit::{
    set_key_change, set_mod_princ, set_string_attr, KeyData as MitKeyData, TlData,
};
use krb5_rs::kdc::kdb::read_stash_named;
use krb5_rs::kdc::kdb::restrictions::AclRestrictions;
use krb5_rs::kdc::kdb::restrictions::RestrictedEntry;
use krb5_rs::kdc::kerberos_time;
use krb5_rs::kdc::store::{AdminStore, Policy, StoreError, StoreErrorKind};
use krb5_rs::kdc::{default_realm, salt_bytes, PrincipalAttributes, RealmConfig};
use krb5_rs::profile::Profile;
use krb5_rs::protocol::ap::{ApError, KeySource};
use krb5_rs::rpc::gss::{GssServer, ServerStep};
use krb5_rs::rpc::{read_record, write_record, AcceptStat, AuthStat, Call, CallError, Reply};
use krb5_rs::types::{EncryptionKey, PrincipalName};
use krb5_rs_kdb_lmdb::LmdbStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[path = "kadmind/auth.rs"]
mod auth;
#[path = "../daemonize.rs"]
mod daemonize;
#[path = "kadmind/db.rs"]
mod db;
#[path = "../klog.rs"]
mod klog;
#[path = "kadmind/modules.rs"]
mod modules;
use db::{CallerDb, Db};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use krb5_rs::kdc::KDC_DIR;
const IPROP_PROG: u32 = 100_423;
const IPROP_VERS: u32 = 1;
const IPROP_NULL: u32 = 0;
const IPROP_GET_UPDATES: u32 = 1;
const IPROP_FULL_RESYNC: u32 = 2;
const IPROP_FULL_RESYNC_EXT: u32 = 3;

fn die(msg: impl std::fmt::Display) -> ! {
    // fail_to_start (ovsec_kadmd.c): standard error and the log.
    eprintln!("krb5-rs-kadmind: {msg}");
    if klog::installed() {
        tracing::error!("{msg}");
    }
    std::process::exit(1);
}

fn usage() -> ! {
    eprintln!(
        "Usage: krb5-rs-kadmind [-proponly] [-r realm] [-nofork] [-port port-number] [-P pid_file] [-p path-to-kdb5_util] [-F dump-file] [-K path-to-kprop] [-k kprop-port] [-x db_args]*"
    );
    std::process::exit(1);
}

fn sibling(name: &str) -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(name)))
        .filter(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from(name))
}

#[derive(Default)]
struct Args {
    realm: Option<String>,
    proponly: bool,
    nofork: bool,
    pid_file: Option<PathBuf>,
    kdb_util: Option<PathBuf>,
    dump_file: Option<PathBuf>,
    kprop: Option<PathBuf>,
    kprop_port: Option<String>,
    port: Option<u16>,
    /// `-x`: database arguments (`kadm5_init` db_args).
    db_args: Vec<String>,
}

/// MIT's `DEFAULT_KADM5_PORT`.
const KADMIND_PORT: u16 = 749;

fn parse_args() -> Args {
    let mut a = Args {
        kprop_port: std::env::var("KPROP_PORT").ok(),
        ..Args::default()
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| usage());
        match arg.as_str() {
            "-r" => a.realm = Some(val()),
            "-proponly" => a.proponly = true,
            "-nofork" => a.nofork = true,
            "-W" => {}
            "-port" => a.port = Some(val().parse().unwrap_or_else(|_| usage())),
            "-P" => a.pid_file = Some(PathBuf::from(val())),
            "-p" => a.kdb_util = Some(PathBuf::from(val())),
            "-F" => a.dump_file = Some(PathBuf::from(val())),
            "-K" => a.kprop = Some(PathBuf::from(val())),
            "-k" => a.kprop_port = Some(val()),
            "-x" => a.db_args.push(val()),
            _ => usage(),
        }
    }
    a
}

const ACL_ADD: u32 = 1;
const ACL_DELETE: u32 = 2;
const ACL_MODIFY: u32 = 4;
const ACL_CHANGEPW: u32 = 8;
const ACL_INQUIRE: u32 = 32;
const ACL_EXTRACT: u32 = 64;
const ACL_LIST: u32 = 128;
const ACL_SETKEY: u32 = 256;
const ACL_IPROP: u32 = 512;
const ACL_ALL_MASK: u32 = ACL_ADD
    | ACL_DELETE
    | ACL_MODIFY
    | ACL_CHANGEPW
    | ACL_INQUIRE
    | ACL_LIST
    | ACL_IPROP
    | ACL_SETKEY;

/// `acl_op_table` (`auth_acl.c:71-84`).
const ACL_OPS: [(char, u32); 11] = [
    ('a', ACL_ADD),
    ('d', ACL_DELETE),
    ('m', ACL_MODIFY),
    ('c', ACL_CHANGEPW),
    ('i', ACL_INQUIRE),
    ('l', ACL_LIST),
    ('p', ACL_IPROP),
    ('s', ACL_SETKEY),
    ('x', ACL_ALL_MASK),
    ('*', ACL_ALL_MASK),
    ('e', ACL_EXTRACT),
];

/// One parsed ACL line (`auth_acl.c` `struct acl_entry`).
struct AclEntry {
    client: Option<(PrincipalName, String)>,
    ops: u32,
    target: Option<(PrincipalName, String)>,
    restrictions: Option<AclRestrictions>,
}

/// `get_line` (`auth_acl.c:103-151`): logical lines with `\` continuations,
/// skipping empty and `#` lines.
fn acl_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start = 1;
    let raw: Vec<&str> = text.split_inclusive('\n').collect();
    for (i, line) in raw.iter().enumerate() {
        if buf.is_empty() {
            start = i + 1;
        }
        let Some(body) = line.strip_suffix('\n') else {
            buf.push_str(line);
            break;
        };
        buf.push_str(body);
        if buf.ends_with('\\') {
            buf.pop();
        } else if buf.is_empty() || buf.starts_with('#') {
            buf.clear();
        } else {
            out.push((start, std::mem::take(&mut buf)));
        }
    }
    if !buf.is_empty() && !buf.starts_with('#') {
        out.push((start, buf));
    }
    out
}

/// `parse_line` and `parse_entry` (`auth_acl.c:261-372`): client,
/// operations, optional target, and the rest of the line as restrictions.
fn parse_acl_line(line: &str, realm: &str) -> Option<AclEntry> {
    let ws = |c: char| matches!(c, '\t' | '\n' | '\x0c' | '\x0b' | '\r' | ' ' | ',');
    let line = line.trim_end_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b');
    fn field(s: &str) -> (&str, &str) {
        let ws = |c: char| matches!(c, '\t' | '\n' | '\x0c' | '\x0b' | '\r' | ' ' | ',');
        let s = s.trim_start_matches(ws);
        let end = s.find(ws).unwrap_or(s.len());
        (&s[..end], &s[end..])
    }
    let (client, rest) = field(line);
    let (op_str, rest) = field(rest);
    let (target, rest) = field(rest);
    let rs = rest.trim_start_matches(ws);
    if client.is_empty() || op_str.is_empty() {
        return None;
    }
    let target = (!target.is_empty()).then_some(target);
    let mut ops = 0;
    for op in op_str.chars() {
        let lower = op.to_ascii_lowercase();
        let Some((_, mask)) = ACL_OPS.iter().find(|(c, _)| *c == lower) else {
            tracing::error!("Unrecognized ACL operation '{op}' in {line}");
            return None;
        };
        if lower == op {
            ops |= mask;
        } else {
            ops &= !mask;
        }
    }
    let parse = |name: &str, what: &str| match parse_name_with_default(name, realm) {
        Ok(p) => Some(p),
        Err(_) => {
            tracing::error!("Cannot parse {what} principal '{name}'");
            None
        }
    };
    let client = match client {
        "*" => None,
        c => Some(parse(c, "client")?),
    };
    let target = match target {
        None | Some("*") => None,
        Some(t) => Some(parse(t, "target")?),
    };
    let restrictions = match rs {
        "" => None,
        rs => Some(AclRestrictions::parse(rs).or_else(|| {
            tracing::error!("invalid restrictions: {rs}");
            None
        })?),
    };
    Some(AclEntry {
        client,
        ops,
        target,
        restrictions,
    })
}

fn load_acl(path: &Path, realm: &str) -> Result<Vec<AclEntry>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("{e} while opening ACL file {}", path.display()))?;
    acl_lines(&text)
        .into_iter()
        .map(|(n, line)| {
            parse_acl_line(&line, realm).ok_or_else(|| {
                let head: String = line.chars().take(10).collect();
                format!("{}: syntax error at line {n} <{head}...>", path.display())
            })
        })
        .collect()
}

/// `match_data` (`auth_acl.c:439-466`): a client `*` records a
/// back-reference; a target `*1`..`*9` must equal the recorded component.
fn match_data(pattern: &[u8], value: &[u8], target: bool, ws: Option<&mut Vec<Vec<u8>>>) -> bool {
    if pattern == b"*" {
        if let (Some(ws), false) = (ws, target) {
            if ws.len() < 9 {
                ws.push(value.to_vec());
            }
        }
        return true;
    }
    match (ws, pattern) {
        (Some(ws), [b'*', n @ b'1'..=b'9']) if target => {
            ws.get(usize::from(n - b'1')).is_some_and(|b| b == value)
        }
        _ => pattern == value,
    }
}

/// `match_princ` (`auth_acl.c:468-490`).
fn match_princ(
    pattern: &(PrincipalName, String),
    name: &PrincipalName,
    realm: &str,
    target: bool,
    ws: &mut Vec<Vec<u8>>,
) -> bool {
    pattern.0.name_string.len() == name.name_string.len()
        && match_data(pattern.1.as_bytes(), realm.as_bytes(), target, None)
        && pattern
            .0
            .name_string
            .iter()
            .zip(&name.name_string)
            .all(|(p, n)| match_data(p.as_ref(), n.as_ref(), target, Some(ws)))
}

/// `find_entry` and `acl_check` (`auth_acl.c:492-545`): the first entry
/// matching the client and target decides. `Some` grants `op`, with that
/// entry's restrictions.
fn acl_check<'a>(
    acl: &'a [AclEntry],
    op: u32,
    (client, crealm): (&PrincipalName, &str),
    target: Option<(&PrincipalName, &str)>,
) -> Option<Option<&'a AclRestrictions>> {
    acl.iter()
        .find(|e| {
            let mut ws = Vec::new();
            if let Some(p) = &e.client {
                if !match_princ(p, client, crealm, false, &mut ws) {
                    return false;
                }
            }
            match (&e.target, target) {
                (None, _) => true,
                (Some(_), None) => false,
                (Some(p), Some((t, trealm))) => match_princ(p, t, trealm, true, &mut ws),
            }
        })
        .filter(|e| e.ops & op != 0)
        .map(|e| e.restrictions.as_ref())
}

/// `acl_check(ACL_IPROP)` with no target.
fn acl_permits_iprop(acl: &[AclEntry], client: &PrincipalName, realm: &str) -> bool {
    acl_check(acl, ACL_IPROP, (client, realm), None).is_some()
}

/// Service keys read from the database (MIT's `KDB:` keytab).
struct DbKeys {
    store: Db,
    realm: String,
}

impl KeySource for DbKeys {
    fn get_key(
        &self,
        server: &PrincipalName,
        realm: &[u8],
        kvno: Option<i32>,
        etype: i32,
    ) -> Result<EncryptionKey, ApError> {
        if realm != self.realm.as_bytes() {
            return Err(ApError::NoKey);
        }
        let entry = self
            .store
            .principal_sync(server, &self.realm)
            .map_err(|_| ApError::NoKey)?
            .ok_or(ApError::NoKey)?;
        let kvno = match kvno {
            Some(k) => u32::try_from(k).map_err(|_| ApError::BadKeyver)?,
            None => entry
                .keys
                .iter()
                .map(|k| k.kvno)
                .max()
                .ok_or(ApError::NoKey)?,
        };
        entry
            .keys
            .iter()
            .find(|k| k.kvno == kvno && k.key.keytype == etype)
            .map(|k| k.key.clone())
            .ok_or(if entry.keys.is_empty() {
                ApError::NoKey
            } else {
                ApError::BadKeyver
            })
    }
}

struct State {
    realm: String,
    store: Db,
    ulog: Ulog,
    auth: Arc<Kadm5AuthModules>,
    kdb_util: PathBuf,
    kprop: PathBuf,
    kprop_port: Option<String>,
    dump_file: PathBuf,
}

fn unparse(name: &PrincipalName, realm: &str) -> String {
    String::from_utf8_lossy(&krb5_rs::kdc::kdb::mit::unparse_name(name, realm)).into_owned()
}

impl State {
    /// `iprop_get_updates_1_svc` (`ipropd_svc.c`).
    fn get_updates(&self, client: &PrincipalName, crealm: &str, last: &Last) -> Vec<u8> {
        let _serial = auth::serialize_request();
        let mut w = XdrWriter::default();
        if !self
            .auth
            .authorize(auth_princ(client, crealm), &Request::Iprop)
            .is_some()
        {
            tracing::info!(
                target: "notice",
                "Unauthorized request: iprop_get_updates_1, client={}",
                unparse(client, crealm)
            );
            w.last(Last::default());
            w.u32(0);
            w.u32(UpdateStatus::PermDenied as u32);
            return w.0;
        }
        let res = self
            .ulog
            .get_entries(last)
            .and_then(|(status, updates, end)| {
                let mut w = XdrWriter::default();
                w.last(end);
                w.u32(u32::try_from(updates.len()).unwrap_or(u32::MAX));
                for u in &updates {
                    w.update(u)?;
                }
                w.u32(status as u32);
                Ok(w.0)
            });
        res.unwrap_or_else(|e| {
            tracing::error!("iprop_get_updates_1: {e}");
            w.last(Last::default());
            w.u32(0);
            w.u32(UpdateStatus::Error as u32);
            w.0
        })
    }

    /// `ipropx_resync` (`ipropd_svc.c`): dump with `kdb5_util dump -i<vers>
    /// -c` and send it to the client's host with `kprop`, in the
    /// background.
    fn full_resync(&self, client: &PrincipalName, crealm: &str, vers: u32) -> Vec<u8> {
        let _serial = auth::serialize_request();
        let status = if !self
            .auth
            .authorize(auth_princ(client, crealm), &Request::Iprop)
            .is_some()
        {
            tracing::info!(
                target: "notice",
                "Unauthorized request: iprop_full_resync_1, client={}",
                unparse(client, crealm)
            );
            UpdateStatus::PermDenied
        } else if vers > 1 {
            UpdateStatus::Error
        } else if let [kiprop, host] = client.name_string.as_slice() {
            // Only kiprop/<host> clients may trigger a resync to <host>.
            if kiprop.as_slice() != b"kiprop" {
                return Self::resync_reply(UpdateStatus::PermDenied);
            }
            self.spawn_resync(String::from_utf8_lossy(host.as_ref()).into_owned(), vers);
            UpdateStatus::Ok
        } else {
            UpdateStatus::PermDenied
        };
        Self::resync_reply(status)
    }

    fn resync_reply(status: UpdateStatus) -> Vec<u8> {
        let mut w = XdrWriter::default();
        w.last(Last::default());
        w.u32(status as u32);
        w.0
    }

    fn spawn_resync(&self, host: String, vers: u32) {
        let realm = self.realm.clone();
        let kdb_util = self.kdb_util.clone();
        let kprop = self.kprop.clone();
        let port = self.kprop_port.clone();
        let dump = replica_dump_file(&self.dump_file, &host);
        tokio::task::spawn_blocking(move || {
            let flag = if vers == 0 { "-i" } else { "-i1" };
            let dumped = Command::new(&kdb_util)
                .args(["-r", &realm, "dump", flag, "-c"])
                .arg(&dump)
                .status();
            match dumped {
                Ok(s) if s.success() => {}
                Ok(s) => return tracing::error!("full resync dump failed: {s}"),
                Err(e) => return tracing::error!("{}: {e}", kdb_util.display()),
            }
            let mut cmd = Command::new(&kprop);
            cmd.args(["-r", &realm, "-f"]).arg(&dump);
            if let Some(port) = &port {
                cmd.args(["-P", port]);
            }
            match cmd.arg(&host).status() {
                Ok(s) if s.success() => tracing::info!("full resync sent to {host}"),
                Ok(s) => tracing::error!("kprop to {host} failed: {s}"),
                Err(e) => tracing::error!("{}: {e}", kprop.display()),
            }
        });
    }

    /// `krb5_iprop_prog_1` and `check_iprop_rpcsec_auth`.
    fn dispatch(
        &self,
        gss: &mut GssServer,
        call: &Call,
        proc_: u32,
        args: &[u8],
        seq: u32,
    ) -> Result<Vec<u8>, String> {
        let xid = call.header.xid;
        let err =
            |gss: &mut GssServer, stat| gss.reply_error(xid, seq, stat).map_err(|e| e.to_string());
        if call.header.prog != IPROP_PROG {
            return err(gss, AcceptStat::ProgUnavail);
        }
        if call.header.vers != IPROP_VERS {
            return err(gss, AcceptStat::ProgMismatch(IPROP_VERS, IPROP_VERS));
        }
        let Some(ctx) = gss.context() else {
            return Ok(Reply::AuthError(AuthStat::BadCred).encode(xid));
        };
        let service = ctx.acceptor();
        if !matches!(service.name_string.as_slice(), [s, _] if s.as_slice() == b"kiprop") {
            tracing::info!(
                target: "notice",
                "Unauthorized request: iprop, service={}",
                unparse(service, &self.realm)
            );
            return Ok(Reply::AuthError(AuthStat::TooWeak).encode(xid));
        }
        let client = ctx.initiator().clone();
        let crealm = ctx.initiator_realm().to_string();
        let results = match proc_ {
            IPROP_NULL => Vec::new(),
            IPROP_GET_UPDATES => {
                let mut r = XdrReader::new(args);
                match r.last() {
                    Ok(last) if r.remaining() == 0 => self.get_updates(&client, &crealm, &last),
                    _ => return err(gss, AcceptStat::GarbageArgs),
                }
            }
            IPROP_FULL_RESYNC if args.is_empty() => self.full_resync(&client, &crealm, 0),
            IPROP_FULL_RESYNC_EXT => {
                let mut r = XdrReader::new(args);
                match r.u32() {
                    Ok(vers) if r.remaining() == 0 => self.full_resync(&client, &crealm, vers),
                    _ => return err(gss, AcceptStat::GarbageArgs),
                }
            }
            IPROP_FULL_RESYNC => return err(gss, AcceptStat::GarbageArgs),
            _ => return err(gss, AcceptStat::ProcUnavail),
        };
        gss.reply(xid, seq, &results).map_err(|e| e.to_string())
    }
}

/// One RPC program served over RPCSEC_GSS on TCP.
trait Program: Send + Sync + 'static {
    fn keys(&self) -> (Db, String);
    fn dispatch(
        &self,
        gss: &mut GssServer,
        call: &Call,
        proc_: u32,
        args: &[u8],
        seq: u32,
        from: &SocketAddr,
    ) -> Result<Vec<u8>, String>;
}

impl Program for State {
    fn keys(&self) -> (Db, String) {
        (self.store.clone(), self.realm.clone())
    }

    fn dispatch(
        &self,
        gss: &mut GssServer,
        call: &Call,
        proc_: u32,
        args: &[u8],
        seq: u32,
        _from: &SocketAddr,
    ) -> Result<Vec<u8>, String> {
        State::dispatch(self, gss, call, proc_, args, seq)
    }
}

/// The kadm5 admin RPC program (`kadm_rpc_svc.c`, `server_stubs.c`).
struct Kadm5 {
    realm: String,
    store: Db,
    auth: Arc<Kadm5AuthModules>,
    /// Password quality and kadm5_hook modules.
    modules: AdminModules,
    keysalts: Vec<(i32, krb5_rs::crypto::SaltType)>,
    history_enctype: i32,
    /// Realm `max_life`, `max_renewable_life` and
    /// `default_principal_expiration`, used by create when the mask omits
    /// them (svr_principal.c:410-429).
    max_life: Duration,
    max_rlife: Duration,
    expiration: Option<krb5_rs::types::KerberosTime>,
    /// `default_principal_flags`.
    flags: u32,
    /// `kadmin.local`: the library without `server_stubs.c`, so no
    /// `lockdown_keys` protection.
    local: bool,
}

/// `stub_cleanup`'s `auth_end`, run when a kadm5 call returns.
struct AuthEnd<'a>(&'a Kadm5AuthModules);

impl Drop for AuthEnd<'_> {
    fn drop(&mut self) {
        self.0.end();
    }
}

fn auth_princ<'a>(name: &'a PrincipalName, realm: &'a str) -> Princ<'a> {
    Princ { name, realm }
}

/// The authenticated caller of one kadm5 call (`stub_setup`).
struct Caller<'a> {
    client: PrincipalName,
    crealm: String,
    client_name: String,
    service_name: String,
    changepw: bool,
    /// The service ticket was an initial ticket (`ticket_is_initial`).
    initial: bool,
    from: &'a SocketAddr,
}

impl Caller<'_> {
    fn log_unauth(&self, op: &str, target: &str) {
        tracing::info!(
            target: "notice",
            "Unauthorized request: {op}, {target}, client={}, service={}, addr={}",
            self.client_name,
            self.service_name,
            self.from.ip()
        );
    }

    fn log_done(&self, op: &str, target: &str, code: u32) {
        let msg = if code == code::OK {
            "success".to_string()
        } else {
            code::message(code)
        };
        tracing::info!(
            target: "notice",
            "Request: {op}, {target}, {msg}, client={}, service={}, addr={}",
            self.client_name,
            self.service_name,
            self.from.ip()
        );
    }

    fn is(&self, name: &PrincipalName, realm: &str) -> bool {
        self.client.name_string == name.name_string && self.crealm == realm
    }
}

/// `clamp_self_keepold` (`server_stubs.c:391-399`): changing one's own keys
/// keeps at most `MAX_SELF_KEEPOLD` key versions.
fn clamp_keepold(own: bool, keepold: bool) -> u32 {
    const MAX_SELF_KEEPOLD: u32 = 5;
    match (keepold, own) {
        (false, _) => 0,
        (true, true) => MAX_SELF_KEEPOLD,
        (true, false) => 1,
    }
}

impl Kadm5 {
    /// `auth` (`kadmin/server/auth.c`): ask the kadm5_auth modules.
    fn permits(&self, caller: &Caller<'_>, req: &Request<'_>) -> bool {
        self.permits_restr(caller, req).is_some()
    }

    /// `auth_restrict`: also the restrictions the modules impose.
    fn permits_restr(
        &self,
        caller: &Caller<'_>,
        req: &Request<'_>,
    ) -> Option<Vec<AclRestrictions>> {
        self.auth
            .authorize(auth_princ(&caller.client, &caller.crealm), req)
    }

    fn parse(&self, name: &str) -> Option<(PrincipalName, String)> {
        parse_name_with_default(name, &self.realm).ok()
    }

    /// `stub_setup` with a principal: the API version, then the entry
    /// (`KADM5_BAD_PRINCIPAL`, `KADM5_UNK_PRINC`).
    fn setup_princ(
        &self,
        api: u32,
        princ: Option<&str>,
    ) -> Result<(u32, PrincipalName, String, MitEntry), (u32, u32)> {
        let c = kadm5::check_api_version(api);
        if c != code::OK {
            return Err((0, c));
        }
        let (name, realm) = princ
            .and_then(|p| self.parse(p))
            .ok_or((api, code::BAD_PRINCIPAL))?;
        match self.store.resolved_entry(&name, &realm) {
            Ok(Some((name, realm, e))) => Ok((api, name, realm, e)),
            Ok(None) => Err((api, code::UNK_PRINC)),
            Err(e) => {
                tracing::error!("reading {}: {e}", unparse(&name, &realm));
                Err((api, code::FAILURE))
            }
        }
    }

    fn min_mkvno(&self) -> u16 {
        self.store
            .master_key_list()
            .ok()
            .and_then(|m| m.keys.iter().map(|k| k.0).min())
            .unwrap_or(1)
    }

    fn get_principal(
        &self,
        caller: &Caller<'_>,
        api: u32,
        princ: Option<&str>,
        mask: i32,
    ) -> Vec<u8> {
        let (api, name, realm, entry) = match self.setup_princ(api, princ) {
            Ok(v) => v,
            Err((api, c)) => return kadm5::gprinc_ret(api, c, None),
        };
        let target = unparse(&name, &realm);
        let op = "kadm5_get_principal";
        let own = caller.is(&name, &realm);
        if (caller.changepw && !own)
            || !self.permits(
                caller,
                &Request::GetPrinc {
                    target: auth_princ(&name, &realm),
                },
            )
        {
            caller.log_unauth(op, &target);
            return kadm5::gprinc_ret(api, code::AUTH_GET, None);
        }
        let ent = PrincipalEnt::from_entry(&entry, mask, self.min_mkvno());
        let c = if ent.is_ok() { code::OK } else { code::FAILURE };
        caller.log_done(op, &target, c);
        kadm5::gprinc_ret(api, c, ent.ok().as_ref())
    }

    fn get_strings(&self, caller: &Caller<'_>, api: u32, princ: Option<&str>) -> Vec<u8> {
        let (api, name, realm, entry) = match self.setup_princ(api, princ) {
            Ok(v) => v,
            Err((api, c)) => return kadm5::gstrings_ret(api, c, &[]),
        };
        let target = unparse(&name, &realm);
        let op = "kadm5_get_strings";
        if caller.changepw
            || !self.permits(
                caller,
                &Request::GetStrs {
                    target: auth_princ(&name, &realm),
                },
            )
        {
            caller.log_unauth(op, &target);
            return kadm5::gstrings_ret(api, code::AUTH_GET, &[]);
        }
        let (c, strings) = match krb5_rs::kdc::kdb::mit::string_attributes(&entry) {
            Ok(s) => (code::OK, s),
            Err(_) => (code::FAILURE, Vec::new()),
        };
        caller.log_done(op, &target, c);
        kadm5::gstrings_ret(api, c, &strings)
    }

    /// `get_princs_2_svc` / `get_pols_2_svc`.
    fn list(&self, caller: &Caller<'_>, api: u32, exp: Option<&str>, princs: bool) -> Vec<u8> {
        let c = kadm5::check_api_version(api);
        if c != code::OK {
            return kadm5::names_ret(0, c, &[]);
        }
        let op = if princs {
            "kadm5_get_principals"
        } else {
            "kadm5_get_policies"
        };
        let target = exp.unwrap_or("*");
        let req = if princs {
            Request::ListPrincs
        } else {
            Request::ListPols
        };
        if caller.changepw || !self.permits(caller, &req) {
            caller.log_unauth(op, target);
            return kadm5::names_ret(api, code::AUTH_LIST, &[]);
        }
        let names: Result<Vec<Vec<u8>>, String> = if princs {
            self.store
                .raw_entries()
                .map(|es| {
                    es.iter()
                        .map(|e| krb5_rs::kdc::kdb::mit::unparse_name(&e.principal, &e.realm))
                        .collect()
                })
                .map_err(|e| e.to_string())
        } else {
            self.store
                .policy_names_sync()
                .map(|ns| ns.into_iter().map(String::into_bytes).collect())
                .map_err(|e| e.to_string())
        };
        let (c, names) = match (kadm5::Glob::new(exp, princs), names) {
            (None, _) => (code::EINVAL, Vec::new()),
            (Some(_), Err(e)) => {
                tracing::error!("{op}: {e}");
                (code::FAILURE, Vec::new())
            }
            (Some(g), Ok(ns)) => (code::OK, ns.into_iter().filter(|n| g.matches(n)).collect()),
        };
        caller.log_done(op, target, c);
        kadm5::names_ret(api, c, &names)
    }

    fn get_policy(&self, caller: &Caller<'_>, api: u32, name: Option<&str>) -> Vec<u8> {
        let c = kadm5::check_api_version(api);
        if c != code::OK {
            return kadm5::gpol_ret(0, c, None);
        }
        let op = "kadm5_get_policy";
        let target = name.unwrap_or("(null)");
        // The caller's own policy, which kadmin/changepw may read.
        let cpolicy = self
            .store
            .raw_entry(&caller.client, &caller.crealm)
            .ok()
            .flatten()
            .and_then(|e| PrincipalEnt::from_entry(&e, kadm5::mask::PRINCIPAL_NORMAL_MASK, 1).ok())
            .and_then(|e| e.policy);
        let own = matches!((&cpolicy, name), (Some(c), Some(n)) if c.as_slice() == n.as_bytes());
        let cp = cpolicy.as_deref().map(String::from_utf8_lossy);
        let req = Request::GetPol {
            policy: name.unwrap_or(""),
            client_policy: cp.as_deref(),
        };
        if (caller.changepw && !own) || !self.permits(caller, &req) {
            caller.log_unauth(op, target);
            return kadm5::gpol_ret(api, code::AUTH_GET, None);
        }
        let (c, policy) = match name {
            None => (code::EINVAL, None),
            Some("") => (code::BAD_POLICY, None),
            Some(n) => match self.store.raw_policy(n) {
                Ok(Some(p)) => (code::OK, Some(p)),
                Ok(None) => (code::UNK_POLICY, None),
                Err(e) => {
                    tracing::error!("{op}: {e}");
                    (code::FAILURE, None)
                }
            },
        };
        caller.log_done(op, target, c);
        kadm5::gpol_ret(api, c, policy.as_ref())
    }
}

/// The `PrincipalOptions` for a kadm5 principal record and mask, after
/// `impose_restrictions`; also returns the restricted mask.
fn principal_options(
    rec: &kadm5::PrincipalEnt,
    mask: i32,
    restr: &[AclRestrictions],
) -> (PrincipalOptions, u32) {
    use kmask as m;
    let mut ent = RestrictedEntry {
        attributes: rec.attributes,
        policy: rec
            .policy
            .as_deref()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
        princ_expire_time: rec.princ_expire_time as i32,
        pw_expiration: rec.pw_expiration as i32,
        max_life: rec.max_life as i32,
        max_renewable_life: rec.max_renewable_life as i32,
    };
    let mut mask = mask as u32;
    for r in restr {
        r.impose(&mut ent, &mut mask, unix_now() as i32);
    }
    let on = |b: i32| mask & b as u32 != 0;
    let time = |t: i32| (t != 0).then(|| kerberos_time(i64::from(t as u32)));
    let life = |t: i32| (t != 0).then(|| Duration::from_secs(u64::from(t as u32)));
    let mut opts = PrincipalOptions::default();
    if on(m::ATTRIBUTES) {
        opts.attributes = AttrChange {
            set: ent.attributes,
            clear: !ent.attributes,
        };
    }
    if on(m::MAX_LIFE) {
        opts.max_life = Some(life(ent.max_life));
    }
    if on(m::MAX_RLIFE) {
        opts.max_renewable_life = Some(life(ent.max_renewable_life));
    }
    if on(m::PRINC_EXPIRE_TIME) {
        opts.expiration = Some(time(ent.princ_expire_time));
    }
    if on(m::PW_EXPIRATION) {
        opts.pw_expiration = Some(time(ent.pw_expiration));
    }
    if on(m::POLICY) {
        opts.policy = Some(ent.policy.clone());
    } else if on(m::POLICY_CLR) {
        opts.policy = Some(None);
    }
    if on(m::FAIL_AUTH_COUNT) {
        opts.unlock = true;
    }
    (opts, mask)
}

/// Normalize the three setkey argument forms to `kadm5_key_data`
/// (`setkey_principal{,3}` in `svr_principal.c` pass kvno 0 and the
/// default or tuple salt type).
fn setkey_data(keys: kadm5::SetKeys) -> Result<Vec<kadm5::KeyData>, u32> {
    let block = |key: kadm5::KeyBlock, salt_type: i16| kadm5::KeyData {
        kvno: 0,
        key,
        salt_type,
        salt: Vec::new(),
    };
    match keys {
        kadm5::SetKeys::V1(blocks) => Ok(blocks
            .into_iter()
            .map(|b| block(b, SALTTYPE_NORMAL))
            .collect()),
        kadm5::SetKeys::V3(ks, blocks) => {
            if ks.len() != blocks.len() || ks.iter().zip(&blocks).any(|(t, b)| t.0 != b.enctype) {
                return Err(code::SETKEY3_ETYPE_MISMATCH);
            }
            ks.iter()
                .zip(blocks)
                .map(|(t, b)| {
                    i16::try_from(t.1)
                        .map(|st| block(b, st))
                        .map_err(|_| code::BAD_KEYSALTS)
                })
                .collect()
        }
        kadm5::SetKeys::V4(data) => Ok(data),
    }
}

/// `KRB5_KDB_ALIAS_UNSUPPORTED` (`kdb5_err.et`), which MIT's kadmind returns
/// for renaming an alias (`krb5_db_rename_principal`, `kdb5.c:1077-1083`).
const KDB_ALIAS_UNSUPPORTED: u32 = 2_514_958_848 + 46;
const ALIAS_UNSUPPORTED: &str = "Operation unsupported on alias principal name";

fn tl_bytes(e: &MitEntry, kind: u16) -> Option<&[u8]> {
    e.tl_data
        .iter()
        .find(|t| t.kind == kind)
        .map(|t| t.data.as_slice())
}

/// `krb5_dbe_specialize_salt` (`lib/kdb/kdb5.c:2391-2421`): store every
/// salt explicitly so it survives the rename. A key-data without a salt
/// field has MIT's zeroed `key_data_type[1]`, the normal salt.
fn specialize_salt(e: &mut MitEntry) -> Result<(), StoreError> {
    use krb5_rs::crypto::SaltType;
    for k in &mut e.key_data {
        let salt = if k.fields.len() < 2 {
            None
        } else {
            key_salt_from_data(k, &e.principal, &e.realm)?
        };
        let salt = salt.unwrap_or_else(|| salt_bytes(&e.principal, &e.realm, SaltType::Normal));
        k.fields.truncate(1);
        k.fields.push((SALTTYPE_SPECIAL, salt));
        k.ver = 2;
    }
    Ok(())
}

/// `KRB5_KDB_LOCKDOWN_KEYS` (`kdb.h`).
const LOCKDOWN_KEYS: u32 = 0x0080_0000;

fn run<F: std::future::Future>(f: F) -> F::Output {
    // kadm5 calls run on the blocking pool (`serve`).
    tokio::runtime::Handle::current().block_on(f)
}

fn unix_now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX))
}

/// The kadm5 code for a store failure; `unknown` for a missing entry.
fn store_code(e: &StoreError, unknown: u32) -> u32 {
    let c = match e.kind() {
        _ if e.code().is_some() => e.code().unwrap_or(code::FAILURE),
        StoreErrorKind::NotFound => unknown,
        StoreErrorKind::Conflict => code::DUP,
        StoreErrorKind::Rejected if e.message().contains(ALIAS_UNSUPPORTED) => {
            KDB_ALIAS_UNSUPPORTED
        }
        StoreErrorKind::Rejected => {
            krb5_rs::kdc::kdb::admin::rejection_code(e).unwrap_or(code::FAILURE)
        }
        _ => code::FAILURE,
    };
    if c == code::FAILURE {
        tracing::error!("{e}");
    }
    c
}

fn policy_change(rec: &kadm5::PolicyEnt, mask: i32, api: u32) -> PolicyChange {
    let on = |m: i32| mask & m != 0;
    let u = |v: i32| v as u32;
    let v3 = api >= kadm5::API_VERSION_3;
    PolicyChange {
        pw_max_life: on(kmask::PW_MAX_LIFE).then(|| u(rec.pw_max_life)),
        pw_min_life: on(kmask::PW_MIN_LIFE).then(|| u(rec.pw_min_life)),
        pw_min_length: on(kmask::PW_MIN_LENGTH).then(|| u(rec.pw_min_length)),
        pw_min_classes: on(kmask::PW_MIN_CLASSES).then(|| u(rec.pw_min_classes)),
        pw_history_num: on(kmask::PW_HISTORY_NUM).then(|| u(rec.pw_history_num)),
        pw_max_fail: (v3 && on(kmask::PW_MAX_FAILURE)).then_some(rec.pw_max_fail),
        pw_failcnt_interval: (v3 && on(kmask::PW_FAILURE_COUNT_INTERVAL))
            .then(|| u(rec.pw_failcnt_interval)),
        pw_lockout_duration: (v3 && on(kmask::PW_LOCKOUT_DURATION))
            .then(|| u(rec.pw_lockout_duration)),
        allowed_keysalts: (api >= kadm5::API_VERSION_4 && on(kmask::POLICY_ALLOWED_KEYSALTS))
            .then(|| rec.allowed_keysalts.clone()),
    }
}

fn policy_tl(t: &TlData) -> krb5_rs::kdc::PolicyTlData {
    krb5_rs::kdc::PolicyTlData {
        kind: t.kind,
        data: t.data.clone(),
    }
}

/// The version 4 policy fields `PolicyChange` does not carry.
fn apply_policy_v4(p: &mut Policy, rec: &kadm5::PolicyEnt, mask: i32, api: u32) {
    if api < kadm5::API_VERSION_4 {
        return;
    }
    if mask & kmask::POLICY_ATTRIBUTES != 0 {
        p.attributes = rec.attributes;
    }
    if mask & kmask::POLICY_MAX_LIFE != 0 {
        p.max_life = rec.max_life as u32;
    }
    if mask & kmask::POLICY_MAX_RLIFE != 0 {
        p.max_renewable_life = rec.max_renewable_life as u32;
    }
}

/// The value checks of `kadm5_create_policy`/`kadm5_modify_policy`
/// (`svr_policy.c`), and `KADM5_BAD_TL_TYPE` for TL data below 256.
fn check_policy(rec: &kadm5::PolicyEnt, mask: i32, max_life: Option<i32>) -> Result<(), u32> {
    let on = |m: i32| mask & m != 0;
    if on(kmask::PW_MIN_LIFE) {
        if let Some(max) = max_life.filter(|&m| m != 0) {
            if rec.pw_min_life > max {
                return Err(code::BAD_MIN_PASS_LIFE);
            }
        }
    }
    if on(kmask::PW_MIN_LENGTH) && rec.pw_min_length < 1 {
        return Err(code::BAD_LENGTH);
    }
    if on(kmask::PW_MIN_CLASSES) && !(1..=5).contains(&rec.pw_min_classes) {
        return Err(code::BAD_CLASS);
    }
    if on(kmask::PW_HISTORY_NUM) && rec.pw_history_num < 1 {
        return Err(code::BAD_HISTORY);
    }
    if on(kmask::POLICY_TL_DATA) && rec.tl_data.iter().any(|t| t.kind < 256) {
        return Err(code::BAD_TL_TYPE);
    }
    Ok(())
}

/// MIT `krb5_int32` salt types (`kdb.h` `KRB5_KDB_SALTTYPE_*`) krb5-rs
/// generates keys for.
fn ks_salt(t: i32) -> Option<krb5_rs::crypto::SaltType> {
    use krb5_rs::crypto::SaltType as S;
    match i16::try_from(t).ok()? {
        SALTTYPE_NORMAL => Some(S::Normal),
        SALTTYPE_NOREALM => Some(S::NoRealm),
        SALTTYPE_ONLYREALM => Some(S::OnlyRealm),
        _ => None,
    }
}

impl Kadm5 {
    /// [`Self::admin`] generating the client's `ks_tuple` keys instead of
    /// the realm's `supported_enctypes` when it sent any.
    fn admin_ks(
        &self,
        caller: &Caller<'_>,
        ks: &[kadm5::KeySalt],
    ) -> Result<AdminOps<CallerDb>, u32> {
        self.admin_with(caller, ks, Vec::new())
    }

    /// [`Self::admin_ks`] that also stores the client's `KADM5_TL_DATA`
    /// in the same write, as `kadm5_create_principal_3` and
    /// `kadm5_modify_principal` do (`svr_principal.c:429-437`, `650-665`).
    fn admin_with(
        &self,
        caller: &Caller<'_>,
        ks: &[kadm5::KeySalt],
        tl: Vec<TlData>,
    ) -> Result<AdminOps<CallerDb>, u32> {
        let keysalts = if ks.is_empty() {
            self.keysalts.clone()
        } else {
            ks.iter()
                .map(|&(e, t)| ks_salt(t).map(|t| (e, t)))
                .collect::<Option<Vec<_>>>()
                .ok_or(code::BAD_KEYSALTS)?
        };
        Ok(AdminOps::new(
            self.store
                .as_caller(caller.client_name.clone().into_bytes())
                .with_tl_data(tl),
            keysalts,
        )
        .with_history_enctype(self.history_enctype)
        .with_modules(self.modules.clone())
        .with_requested_keysalts(ks.to_vec()))
    }

    /// Administration as `caller`, who is recorded as the modifier.
    fn admin(&self, caller: &Caller<'_>) -> AdminOps<CallerDb> {
        AdminOps::new(
            self.store
                .as_caller(caller.client_name.clone().into_bytes()),
            self.keysalts.clone(),
        )
        .with_history_enctype(self.history_enctype)
        .with_modules(self.modules.clone())
    }

    /// [`Self::name`], resolved through aliases to the canonical name, as
    /// `stub_setup` does with `rec_out` (server_stubs.c:296-300).
    fn canon(&self, princ: Option<&str>) -> Result<(PrincipalName, String, String), u32> {
        let (n, r, t) = self.name(princ)?;
        match self.store.resolved_entry(&n, &r) {
            Ok(Some((cn, cr, _))) => {
                let ct = unparse(&cn, &cr);
                Ok((cn, cr, ct))
            }
            Ok(None) => Ok((n, r, t)),
            Err(e) => Err(store_code(&e, code::UNK_PRINC)),
        }
    }

    fn name(&self, princ: Option<&str>) -> Result<(PrincipalName, String, String), u32> {
        let (n, r) = princ
            .and_then(|p| self.parse(p))
            .ok_or(code::BAD_PRINCIPAL)?;
        let t = unparse(&n, &r);
        Ok((n, r, t))
    }

    /// `check_lockdown_by_princ`: whether `name` has `lockdown_keys`.
    /// `stub_setup` with `rec_out`: `KADM5_UNK_PRINC` for a missing target.
    fn stub_rec(&self, princ: Option<&str>) -> u32 {
        match self.canon(princ) {
            Ok((name, realm, _)) => match self.lockdown(&name, &realm) {
                Ok(_) => code::OK,
                Err(c) => c,
            },
            Err(c) => c,
        }
    }

    fn lockdown(&self, name: &PrincipalName, realm: &str) -> Result<bool, u32> {
        match self.store.raw_entry(name, realm) {
            Ok(Some(e)) => Ok(!self.local && e.attributes & LOCKDOWN_KEYS != 0),
            Ok(None) => Err(code::UNK_PRINC),
            Err(e) => Err(store_code(&e, code::UNK_PRINC)),
        }
    }

    /// The calls that change the database (`server_stubs.c`).
    fn write(&self, caller: &Caller<'_>, args: kadm5::WriteArgs) -> Vec<u8> {
        use kadm5::WriteArgs as W;
        let api = args.api_version();
        let c = kadm5::check_api_version(api);
        if c != code::OK {
            return match args {
                W::ChrandPrincipal { .. } => kadm5::chrand_ret(0, c, &[]),
                W::ExtractKeys { .. } => kadm5::getpkeys_ret(0, c, &[]),
                _ => kadm5::generic_ret(0, c),
            };
        }
        // stub_setup fetches the target of these calls before any
        // authorization check (server_stubs.c:stub_setup `rec_out`).
        let target = match &args {
            W::ChrandPrincipal { princ, .. }
            | W::ExtractKeys { princ, .. }
            | W::ChpassPrincipal { princ, .. }
            | W::SetkeyPrincipal { princ, .. }
            | W::Purgekeys { princ, .. }
            | W::SetString { princ, .. } => Some(princ.clone()),
            W::ModifyPrincipal { rec, .. } => Some(
                rec.principal
                    .as_deref()
                    .map(|p| String::from_utf8_lossy(p).into_owned()),
            ),
            _ => None,
        };
        // kadmin.local calls the library directly, without server_stubs.c.
        if let Some(princ) = target.filter(|_| !self.local) {
            let c = self.stub_rec(princ.as_deref());
            if c != code::OK {
                return match args {
                    W::ChrandPrincipal { .. } => kadm5::chrand_ret(api, c, &[]),
                    W::ExtractKeys { .. } => kadm5::getpkeys_ret(api, c, &[]),
                    _ => kadm5::generic_ret(api, c),
                };
            }
        }
        let c = match args {
            W::ChrandPrincipal {
                princ,
                keepold,
                ks_tuple,
                ..
            } => {
                let (c, keys) = self.chrand(caller, princ.as_deref(), keepold, &ks_tuple);
                return kadm5::chrand_ret(api, c, &keys);
            }
            W::ExtractKeys { princ, kvno, .. } => {
                let (c, keys) = self.extract_keys(caller, princ.as_deref(), kvno);
                return kadm5::getpkeys_ret(api, c, &keys);
            }
            W::ChpassPrincipal {
                princ,
                keepold,
                pass,
                ks_tuple,
                ..
            } => self.chpass(
                caller,
                princ.as_deref(),
                keepold,
                pass.as_deref(),
                &ks_tuple,
            ),
            W::RenamePrincipal { src, dest, .. } => {
                self.rename_principal(caller, src.as_deref(), dest.as_deref())
            }
            W::CreateAlias { alias, target, .. } => {
                self.create_alias(caller, alias.as_deref(), target.as_deref())
            }
            W::CreatePrincipal {
                rec,
                mask,
                passwd,
                ks_tuple,
                ..
            } => self.create_principal(
                caller,
                &rec,
                mask,
                passwd.as_deref(),
                ks_tuple.as_deref().unwrap_or(&[]),
            ),
            W::ModifyPrincipal { rec, mask, .. } => self.modify_principal(caller, &rec, mask),
            W::SetkeyPrincipal {
                princ,
                keepold,
                keys,
                ..
            } => self.setkey(caller, princ.as_deref(), keepold, keys),
            W::Purgekeys {
                princ, keepkvno, ..
            } => self.purgekeys(caller, princ.as_deref(), keepkvno),
            W::DeletePrincipal { princ, .. } => self.delete_principal(caller, princ.as_deref()),
            W::SetString {
                princ, key, value, ..
            } => self.set_string(caller, princ.as_deref(), key.as_deref(), value.as_deref()),
            W::CreatePolicy { rec, mask, .. } => self.create_policy(caller, api, &rec, mask),
            W::ModifyPolicy { rec, mask, .. } => self.modify_policy(caller, api, &rec, mask),
            W::DeletePolicy { name, .. } => self.delete_policy(caller, name.as_deref()),
        };
        kadm5::generic_ret(api, c)
    }

    /// `check_self_keychange` (`server_stubs.c`): a self change needs an
    /// initial ticket and respects the policy's minimum password life.
    fn check_self_keychange(&self, caller: &Caller<'_>, name: &PrincipalName, realm: &str) -> u32 {
        // server_stubs.c only: kadmin.local has no self-change limits.
        if self.local || !caller.is(name, realm) {
            return code::OK;
        }
        if !caller.initial {
            return code::AUTH_INITIAL;
        }
        let admin = self.admin(caller);
        let rec = match run(admin.get_principal(name, realm)) {
            Ok(r) => r,
            Err(e) => return store_code(&e, code::UNK_PRINC),
        };
        let Some(policy) = rec.entry.policy.as_deref() else {
            return code::OK;
        };
        let policy = match run(admin.get_policy(policy)) {
            Ok(p) => p,
            Err(e) if e.kind() == StoreErrorKind::NotFound => return code::OK,
            Err(e) => return store_code(&e, code::UNK_POLICY),
        };
        let last = rec.last_pwd_change.map_or(0, |t| t.timestamp());
        let now = i64::from(unix_now());
        if now - last < i64::from(policy.pw_min_life)
            && !rec
                .entry
                .attributes
                .contains(PrincipalAttributes::REQUIRES_PWCHANGE)
        {
            return code::PASS_TOOSOON;
        }
        code::OK
    }

    /// The shared start of `chpass`/`chrand`: lookup, lockdown, then
    /// `changepw_not_self` and `OP_CPW` (self always allowed).
    fn keychange_auth(
        &self,
        caller: &Caller<'_>,
        op: &str,
        princ: Option<&str>,
    ) -> Result<(PrincipalName, String, String, bool), u32> {
        let (name, realm, target) = self.canon(princ)?;
        let locked = self.lockdown(&name, &realm)?;
        let own = caller.is(&name, &realm);
        let target_p = auth_princ(&name, &realm);
        let req = if op == "kadm5_randkey_principal" {
            Request::Chrand { target: target_p }
        } else {
            Request::Cpw { target: target_p }
        };
        if (caller.changepw && !own) || !self.permits(caller, &req) {
            caller.log_unauth(op, &target);
            return Err(code::AUTH_CHANGEPW);
        }
        Ok((name, realm, target, locked))
    }

    fn chpass(
        &self,
        caller: &Caller<'_>,
        princ: Option<&str>,
        keepold: bool,
        pass: Option<&str>,
        ks: &[kadm5::KeySalt],
    ) -> u32 {
        let op = "kadm5_chpass_principal";
        // svr_principal.c:1247: the library refuses kadmin/history before
        // looking it up; kadmin.local has no stub in front of it.
        if self.local {
            if let Ok((_, realm, target)) = self.name(princ) {
                if target == format!("kadmin/history@{realm}") {
                    return code::PROTECT_PRINCIPAL;
                }
            }
        }
        let (name, realm, target, locked) = match self.keychange_auth(caller, op, princ) {
            Ok(v) => v,
            Err(c) => return c,
        };
        if locked {
            caller.log_unauth(op, &target);
            return code::AUTH_CHANGEPW;
        }
        let mut c = self.check_self_keychange(caller, &name, &realm);
        if c == code::OK {
            c = match pass {
                None => code::EINVAL,
                Some(pw) => {
                    match run(match self.admin_ks(caller, ks) {
                        Ok(a) => a,
                        Err(c) => return c,
                    }
                    .change_password_keeping(
                        &name,
                        &realm,
                        Some(pw),
                        clamp_keepold(!self.local && caller.is(&name, &realm), keepold),
                    )) {
                        Ok(_) => code::OK,
                        Err(e) => store_code(&e, code::UNK_PRINC),
                    }
                }
            };
        }
        caller.log_done(op, &target, c);
        c
    }

    /// The current-kvno keys of `name` as kadm5 keyblocks.
    fn current_keys(
        &self,
        caller: &Caller<'_>,
        name: &PrincipalName,
        realm: &str,
        kvno: u32,
    ) -> Result<Vec<krb5_rs::kdc::KeyEntry>, u32> {
        let rec = run(self.admin(caller).get_principal(name, realm))
            .map_err(|e| store_code(&e, code::UNK_PRINC))?;
        let kvno = if kvno == 0 {
            rec.entry.current_kvno().unwrap_or(0)
        } else {
            kvno
        };
        Ok(rec
            .entry
            .keys
            .into_iter()
            .filter(|k| k.kvno == kvno)
            .collect())
    }

    fn chrand(
        &self,
        caller: &Caller<'_>,
        princ: Option<&str>,
        keepold: bool,
        ks: &[kadm5::KeySalt],
    ) -> (u32, Vec<kadm5::KeyBlock>) {
        let op = "kadm5_randkey_principal";
        let (name, realm, target, locked) = match self.keychange_auth(caller, op, princ) {
            Ok(v) => v,
            Err(c) => return (c, Vec::new()),
        };
        let mut c = self.check_self_keychange(caller, &name, &realm);
        let mut keys = Vec::new();
        if c == code::OK {
            c = match run(match self.admin_ks(caller, ks) {
                Ok(a) => a,
                Err(c) => return (c, Vec::new()),
            }
            .change_password_keeping(
                &name,
                &realm,
                None,
                clamp_keepold(!self.local && caller.is(&name, &realm), keepold),
            )) {
                Ok(kvno) => match self.current_keys(caller, &name, &realm, kvno) {
                    Ok(k) => {
                        keys = k
                            .iter()
                            .map(|k| kadm5::KeyBlock {
                                enctype: k.key.keytype,
                                contents: k.key.key_bytes().to_vec(),
                            })
                            .collect();
                        code::OK
                    }
                    Err(c) => c,
                },
                Err(e) => store_code(&e, code::UNK_PRINC),
            };
        }
        // MIT randomizes a lockdown_keys principal but returns no keys.
        if locked {
            keys.clear();
        }
        caller.log_done(op, &target, c);
        (c, keys)
    }

    fn extract_keys(
        &self,
        caller: &Caller<'_>,
        princ: Option<&str>,
        kvno: u32,
    ) -> (u32, Vec<kadm5::KeyData>) {
        let op = "kadm5_get_principal_keys";
        let (name, realm, target) = match self.canon(princ) {
            Ok(v) => v,
            Err(c) => return (c, Vec::new()),
        };
        if caller.changepw
            || !self.permits(
                caller,
                &Request::Extract {
                    target: auth_princ(&name, &realm),
                },
            )
        {
            caller.log_unauth(op, &target);
            return (code::AUTH_EXTRACT, Vec::new());
        }
        // server_stubs.c:1772-1778: lockdown is reported as unauthorized.
        let (c, keys) = match self.lockdown(&name, &realm) {
            Err(c) => (c, Vec::new()),
            Ok(true) => {
                caller.log_unauth(op, &target);
                return (code::AUTH_EXTRACT, Vec::new());
            }
            Ok(false) => match self.current_keys(caller, &name, &realm, kvno) {
                Ok(k) => (
                    code::OK,
                    k.into_iter()
                        .map(|k| kadm5::KeyData {
                            kvno: k.kvno,
                            key: kadm5::KeyBlock {
                                enctype: k.key.keytype,
                                contents: k.key.key_bytes().to_vec(),
                            },
                            salt_type: if k.salt.is_some() {
                                SALTTYPE_SPECIAL
                            } else {
                                SALTTYPE_NORMAL
                            },
                            salt: k.salt.unwrap_or_default(),
                        })
                        .collect(),
                ),
                Err(c) => (c, Vec::new()),
            },
        };
        caller.log_done(op, &target, c);
        (c, keys)
    }

    fn rename_principal(&self, caller: &Caller<'_>, src: Option<&str>, dest: Option<&str>) -> u32 {
        let op = "kadm5_rename_principal";
        let (sname, srealm, starget) = match self.name(src) {
            Ok(v) => v,
            Err(c) => return c,
        };
        let (dname, drealm, dtarget) = match self.name(dest) {
            Ok(v) => v,
            Err(c) => return c,
        };
        let prime = format!("{starget} to {dtarget}");
        if caller.changepw
            || !self.permits(
                caller,
                &Request::RenPrinc {
                    src: auth_princ(&sname, &srealm),
                    dest: auth_princ(&dname, &drealm),
                },
            )
        {
            caller.log_unauth(op, &prime);
            return code::AUTH_INSUFFICIENT;
        }
        let c = match self.lockdown(&sname, &srealm) {
            // server_stubs.c:706-710.
            Ok(true) => {
                caller.log_unauth(op, &prime);
                return code::AUTH_DELETE;
            }
            Err(c) => c,
            Ok(false) if srealm != drealm => code::FAILURE,
            Ok(false) => {
                let modifier = caller.client_name.clone().into_bytes();
                let hooks = &self.modules.hooks;
                let res = hooks.rename(Stage::Precommit, &starget, &dtarget);
                let res = res.and_then(|()| {
                    self.store.rename_raw(&sname, &srealm, |mut e, _| {
                        if tl_bytes(&e, TL_ALIAS_TARGET).is_some() {
                            return Err(StoreError::rejected(ALIAS_UNSUPPORTED));
                        }
                        specialize_salt(&mut e)?;
                        e.principal = dname.clone();
                        e.realm = drealm.clone();
                        set_mod_princ(&mut e, unix_now(), &modifier)?;
                        Ok(e)
                    })
                });
                match res {
                    Ok(()) => {
                        let _ = hooks.rename(Stage::Postcommit, &starget, &dtarget);
                        code::OK
                    }
                    Err(e) => store_code(&e, code::UNK_PRINC),
                }
            }
        };
        caller.log_done(op, &prime, c);
        c
    }

    fn create_alias(&self, caller: &Caller<'_>, alias: Option<&str>, target: Option<&str>) -> u32 {
        let op = "kadm5_create_alias";
        let (aname, arealm, atarget) = match self.name(alias) {
            Ok(v) => v,
            Err(c) => return c,
        };
        let (tname, trealm, ttarget) = match self.name(target) {
            Ok(v) => v,
            Err(c) => return c,
        };
        let prime = format!("{atarget} to {ttarget}");
        if caller.changepw
            || !self.permits(
                caller,
                &Request::AddAlias {
                    alias: auth_princ(&aname, &arealm),
                    target: auth_princ(&tname, &trealm),
                },
            )
        {
            caller.log_unauth(op, &prime);
            return code::AUTH_INSUFFICIENT;
        }
        let c = if arealm != trealm {
            code::ALIAS_REALM
        } else {
            // krb5_dbe_make_alias_entry (lib/kdb/kdb5.c:2826-2870).
            let mut data = ttarget.clone().into_bytes();
            data.push(0);
            let mut e = MitEntry {
                principal: aname.clone(),
                realm: arealm.clone(),
                attributes: PrincipalAttributes::DISALLOW_ALL_TIX.bits(),
                max_life: 0,
                max_renewable_life: 0,
                expiration: 0,
                pw_expiration: 0,
                last_success: 0,
                last_failed: 0,
                fail_auth_count: 0,
                tl_data: vec![TlData {
                    kind: TL_ALIAS_TARGET,
                    data,
                }],
                key_data: Vec::new(),
            };
            match set_mod_princ(&mut e, unix_now(), caller.client_name.as_bytes())
                .and_then(|()| {
                    self.modules
                        .hooks
                        .alias(Stage::Precommit, &atarget, &ttarget)
                })
                .and_then(|()| self.store.create_raw(&e))
            {
                Ok(()) => {
                    let _ = self
                        .modules
                        .hooks
                        .alias(Stage::Postcommit, &atarget, &ttarget);
                    code::OK
                }
                Err(e) => store_code(&e, code::UNK_PRINC),
            }
        };
        caller.log_done(op, &prime, c);
        c
    }

    fn create_principal(
        &self,
        caller: &Caller<'_>,
        rec: &kadm5::PrincipalEnt,
        mask: i32,
        passwd: Option<&str>,
        ks: &[kadm5::KeySalt],
    ) -> u32 {
        use kmask as m;
        let op = "kadm5_create_principal";
        let princ = rec.principal.as_deref().map(String::from_utf8_lossy);
        let (name, realm, target) = match self.name(princ.as_deref()) {
            Ok(v) => v,
            Err(c) => return c,
        };
        let req = Request::AddPrinc {
            target: auth_princ(&name, &realm),
            mask: mask as u32,
            ent: rec,
        };
        let restr = match self.permits_restr(caller, &req) {
            Some(r) if !caller.changepw => r,
            _ => {
                caller.log_unauth(op, &target);
                return code::AUTH_ADD;
            }
        };
        let forbidden = m::MOD_NAME
            | m::MOD_TIME
            | m::LAST_PWD_CHANGE
            | m::MKVNO
            | m::AUX_ATTRIBUTES
            | m::LAST_SUCCESS
            | m::LAST_FAILED
            | m::FAIL_AUTH_COUNT;
        let c = if mask & m::PRINCIPAL == 0
            || mask & forbidden != 0
            || (mask & m::KEY_DATA != 0 && !rec.key_data.is_empty())
            || (mask & m::POLICY != 0 && rec.policy.is_none())
            || (mask & m::POLICY != 0 && mask & m::POLICY_CLR != 0)
            || mask & !m::ALL_PRINC_MASK != 0
        {
            code::BAD_MASK
        } else if mask & m::TL_DATA != 0 && rec.tl_data.iter().any(|t| t.kind < 256) {
            code::BAD_TL_TYPE
        } else {
            let tl = if mask & m::TL_DATA != 0 {
                rec.tl_data.clone()
            } else {
                Vec::new()
            };
            let (mut opts, mask) = principal_options(rec, mask, &restr);
            let mask = mask as i32;
            if mask & m::ATTRIBUTES == 0 {
                opts.attributes = AttrChange {
                    set: self.flags,
                    clear: !self.flags,
                };
            }
            if mask & m::MAX_LIFE == 0 {
                opts.max_life = Some((!self.max_life.is_zero()).then_some(self.max_life));
            }
            if mask & m::MAX_RLIFE == 0 {
                opts.max_renewable_life =
                    Some((!self.max_rlife.is_zero()).then_some(self.max_rlife));
            }
            if mask & m::PRINC_EXPIRE_TIME == 0 {
                opts.expiration = Some(self.expiration);
            }
            match self.admin_with(caller, ks, tl) {
                Err(c) => c,
                Ok(a) => match run(a
                    .with_request_mask(mask)
                    .add_principal(&name, &realm, passwd, &opts))
                {
                    Ok(()) => code::OK,
                    Err(e) => store_code(&e, code::UNK_POLICY),
                },
            }
        };
        caller.log_done(op, &target, c);
        c
    }

    fn modify_principal(&self, caller: &Caller<'_>, rec: &kadm5::PrincipalEnt, mask: i32) -> u32 {
        use kmask as m;
        let op = "kadm5_modify_principal";
        let princ = rec.principal.as_deref().map(String::from_utf8_lossy);
        let (name, realm, target) = match self.canon(princ.as_deref()) {
            Ok(v) => v,
            Err(c) => return c,
        };
        let req = Request::ModPrinc {
            target: auth_princ(&name, &realm),
            mask: mask as u32,
            ent: rec,
        };
        let restr = match self.permits_restr(caller, &req) {
            Some(r) if !caller.changepw => r,
            _ => {
                caller.log_unauth(op, &target);
                return code::AUTH_MODIFY;
            }
        };
        // server_stubs.c modify_principal_2_svc: stub_auth_restrict imposes
        // the ACL restrictions on the record before the lockdown check.
        let mut attributes = rec.attributes;
        let mut sets_attributes = mask & m::ATTRIBUTES != 0;
        for r in &restr {
            if r.mask & krb5_rs::kdc::kdb::restrictions::KADM5_ATTRIBUTES != 0 {
                attributes = (attributes | r.require_attrs) & r.forbid_attrs;
                sets_attributes = true;
            }
        }
        if sets_attributes && attributes & LOCKDOWN_KEYS == 0 {
            match self.lockdown(&name, &realm) {
                Ok(true) => {
                    caller.log_unauth(op, &target);
                    return code::AUTH_MODIFY;
                }
                Ok(false) => {}
                Err(c) => {
                    caller.log_done(op, &target, c);
                    return c;
                }
            }
        }
        let forbidden = m::PRINCIPAL
            | m::LAST_PWD_CHANGE
            | m::MOD_TIME
            | m::MOD_NAME
            | m::MKVNO
            | m::AUX_ATTRIBUTES
            | m::KEY_DATA
            | m::LAST_SUCCESS
            | m::LAST_FAILED;
        let c = if mask & forbidden != 0
            || mask & !m::ALL_PRINC_MASK != 0
            || (mask & m::POLICY != 0 && rec.policy.is_none())
            || (mask & m::POLICY != 0 && mask & m::POLICY_CLR != 0)
        {
            code::BAD_MASK
        } else if mask & m::TL_DATA != 0 && rec.tl_data.iter().any(|t| t.kind < 256) {
            code::BAD_TL_TYPE
        } else if mask & m::FAIL_AUTH_COUNT != 0 && rec.fail_auth_count != 0 {
            code::BAD_SERVER_PARAMS
        } else {
            let tl = if mask & m::TL_DATA != 0 {
                rec.tl_data.clone()
            } else {
                Vec::new()
            };
            let (opts, mask) = principal_options(rec, mask, &restr);
            let admin = match self.admin_with(caller, &[], tl) {
                Ok(a) => a,
                Err(c) => return c,
            };
            match run(admin
                .with_request_mask(mask as i32)
                .modify_principal(&name, &realm, &opts))
            {
                Ok(()) => code::OK,
                Err(e) => store_code(&e, code::UNK_PRINC),
            }
        };
        caller.log_done(op, &target, c);
        c
    }

    fn setkey(
        &self,
        caller: &Caller<'_>,
        princ: Option<&str>,
        keepold: bool,
        keys: kadm5::SetKeys,
    ) -> u32 {
        let op = "kadm5_setkey_principal";
        let (name, realm, target) = match self.canon(princ) {
            Ok(v) => v,
            Err(c) => return c,
        };
        if caller.changepw
            || !self.permits(
                caller,
                &Request::SetKey {
                    target: auth_princ(&name, &realm),
                },
            )
        {
            caller.log_unauth(op, &target);
            return code::AUTH_SETKEY;
        }
        match self.lockdown(&name, &realm) {
            Ok(false) => {}
            Ok(true) => {
                caller.log_unauth(op, &target);
                return code::AUTH_SETKEY;
            }
            Err(c) => {
                caller.log_done(op, &target, c);
                return c;
            }
        }
        let c = match setkey_data(keys) {
            _ if target == format!("kadmin/history@{realm}") => code::PROTECT_PRINCIPAL,
            Err(c) => c,
            Ok(keys) => self.setkey_data(caller, &name, &realm, keepold, &keys),
        };
        caller.log_done(op, &target, c);
        c
    }

    /// `kadm5_setkey_principal_4` (`svr_principal.c:2073-2196`).
    fn setkey_data(
        &self,
        caller: &Caller<'_>,
        name: &PrincipalName,
        realm: &str,
        keepold: bool,
        keys: &[kadm5::KeyData],
    ) -> u32 {
        if keys.is_empty() {
            return code::EINVAL;
        }
        let kvno = keys[0].kvno;
        if keys.iter().any(|k| k.kvno != kvno) {
            return code::SETKEY_BAD_KVNO;
        }
        for (i, a) in keys.iter().enumerate() {
            if keys[i + 1..]
                .iter()
                .any(|b| b.key.enctype == a.key.enctype && b.salt_type == a.salt_type)
            {
                return code::SETKEY_DUP_ENCTYPES;
            }
        }
        // svr_principal.c:2177-2183: the password expiration restarts from
        // the policy's pw_max_life.
        let pw_max_life = match run(self.admin(caller).get_principal(name, realm)) {
            Ok(rec) => match rec
                .entry
                .policy
                .as_deref()
                .map(|p| self.store.raw_policy(p))
            {
                Some(Ok(Some(p))) => p.pw_max_life,
                Some(Err(e)) => return store_code(&e, code::UNK_PRINC),
                _ => 0,
            },
            Err(e) => return store_code(&e, code::UNK_PRINC),
        };
        let modifier = caller.client_name.clone().into_bytes();
        let mut outcome = None;
        let res = self.store.update_raw(name, realm, |e, mk| {
            let kvno = if kvno == 0 {
                e.key_data
                    .iter()
                    .map(|k| u32::from(k.kvno))
                    .max()
                    .unwrap_or(0)
                    + 1
            } else if keepold && e.key_data.iter().any(|k| u32::from(k.kvno) == kvno) {
                outcome = Some(code::SETKEY_BAD_KVNO);
                return Ok(false);
            } else {
                kvno
            };
            let kvno = u16::try_from(kvno)
                .map_err(|_| StoreError::backend("MIT key version exceeds u16"))?;
            let mkvno = entry_mkvno(e)?;
            let master = mk
                .keys
                .iter()
                .find(|(v, _)| *v == mkvno)
                .map(|(_, k)| k)
                .ok_or_else(|| StoreError::backend("master key version not found"))?;
            let mut data = Vec::with_capacity(keys.len() + e.key_data.len());
            for k in keys {
                let etype = i16::try_from(k.key.enctype)
                    .map_err(|_| StoreError::backend("MIT enctype exceeds i16"))?;
                let key = EncryptionKey::new(k.key.enctype, k.key.contents.clone());
                data.push(MitKeyData {
                    ver: 2,
                    kvno,
                    fields: vec![
                        (etype, encrypt_key(master, &key)?),
                        (k.salt_type, k.salt.clone()),
                    ],
                });
            }
            // MIT copies the old keys after the new ones without counting
            // them (svr_principal.c:2146-2160), so keepold only checks the
            // kvno and the old keys are dropped.
            e.key_data = data;
            e.attributes &= !PrincipalAttributes::REQUIRES_PWCHANGE.bits();
            let now = unix_now();
            e.pw_expiration = if pw_max_life == 0 {
                0
            } else {
                now.saturating_add(pw_max_life)
            };
            set_key_change(e, now);
            set_mod_princ(e, now, &modifier)?;
            Ok(true)
        });
        match (res, outcome) {
            (_, Some(c)) => c,
            (Ok(true), None) => code::OK,
            (Ok(false), None) => code::UNK_PRINC,
            (Err(e), None) => store_code(&e, code::UNK_PRINC),
        }
    }

    /// `kadm5_purgekeys` (`svr_principal.c:2008-2071`).
    fn purgekeys(&self, caller: &Caller<'_>, princ: Option<&str>, keepkvno: i32) -> u32 {
        let op = "kadm5_purgekeys";
        let (name, realm, target) = match self.canon(princ) {
            Ok(v) => v,
            Err(c) => return c,
        };
        if caller.changepw
            || !self.permits(
                caller,
                &Request::PurgeKeys {
                    target: auth_princ(&name, &realm),
                },
            )
        {
            caller.log_unauth(op, &target);
            return code::AUTH_MODIFY;
        }
        let modifier = caller.client_name.clone().into_bytes();
        let res = self.store.update_raw(&name, &realm, |e, _| {
            // svr_principal.c kadm5_purgekeys: keepkvno <= 0 keeps the
            // current kvno; `-all` passes INT32_MAX.
            let keep = if keepkvno > 0 {
                i64::from(keepkvno)
            } else {
                i64::from(e.key_data.iter().map(|k| k.kvno).max().unwrap_or(0))
            };
            e.key_data.retain(|k| i64::from(k.kvno) >= keep);
            set_mod_princ(e, unix_now(), &modifier)?;
            Ok(true)
        });
        let c = match res {
            Ok(true) => code::OK,
            Ok(false) => code::UNK_PRINC,
            Err(e) => store_code(&e, code::UNK_PRINC),
        };
        caller.log_done(op, &target, c);
        c
    }

    fn delete_principal(&self, caller: &Caller<'_>, princ: Option<&str>) -> u32 {
        let op = "kadm5_delete_principal";
        let (name, realm, target) = match self.name(princ) {
            Ok(v) => v,
            Err(c) => return c,
        };
        if caller.changepw
            || !self.permits(
                caller,
                &Request::DelPrinc {
                    target: auth_princ(&name, &realm),
                },
            )
        {
            caller.log_unauth(op, &target);
            return code::AUTH_DELETE;
        }
        let c = match self.lockdown(&name, &realm) {
            Ok(true) => {
                caller.log_unauth(op, &target);
                return code::AUTH_DELETE;
            }
            Err(c) => c,
            Ok(false) => match run(self.admin(caller).delete_principal(&name, &realm)) {
                Ok(()) => code::OK,
                Err(e) => store_code(&e, code::UNK_PRINC),
            },
        };
        caller.log_done(op, &target, c);
        c
    }

    fn set_string(
        &self,
        caller: &Caller<'_>,
        princ: Option<&str>,
        key: Option<&str>,
        value: Option<&str>,
    ) -> u32 {
        let op = "kadm5_mod_strings";
        let (name, realm, target) = match self.canon(princ) {
            Ok(v) => v,
            Err(c) => return c,
        };
        if caller.changepw
            || !self.permits(
                caller,
                &Request::SetStr {
                    target: auth_princ(&name, &realm),
                    key: key.unwrap_or(""),
                    value,
                },
            )
        {
            caller.log_unauth(op, &target);
            return code::AUTH_MODIFY;
        }
        let c = match key {
            None => code::EINVAL,
            Some(key) => {
                let modifier = caller.client_name.clone().into_bytes();
                let key = key.as_bytes().to_vec();
                let value = value.map(|v| v.as_bytes().to_vec());
                let res = self.store.update_raw(&name, &realm, move |e, _| {
                    set_string_attr(e, &key, value.as_deref())?;
                    set_mod_princ(e, unix_now(), &modifier)?;
                    Ok(true)
                });
                match res {
                    Ok(true) => code::OK,
                    Ok(false) => code::UNK_PRINC,
                    Err(e) => store_code(&e, code::UNK_PRINC),
                }
            }
        };
        caller.log_done(op, &target, c);
        c
    }

    fn create_policy(
        &self,
        caller: &Caller<'_>,
        api: u32,
        rec: &kadm5::PolicyEnt,
        mask: i32,
    ) -> u32 {
        let op = "kadm5_create_policy";
        let target = rec.policy.as_deref().unwrap_or("(null)");
        let req = Request::AddPol {
            policy: rec.policy.as_deref().unwrap_or(""),
            mask: mask as u32,
            ent: rec,
        };
        if caller.changepw || !self.permits(caller, &req) {
            caller.log_unauth(op, target);
            return code::AUTH_ADD;
        }
        let c = (|| {
            let name = rec.policy.as_deref().ok_or(code::EINVAL)?;
            if name.is_empty() {
                return Err(code::BAD_POLICY);
            }
            if mask & kmask::POLICY == 0 || mask & !kmask::ALL_POLICY_MASK != 0 {
                return Err(code::BAD_MASK);
            }
            let max = (mask & kmask::PW_MAX_LIFE != 0).then_some(rec.pw_max_life);
            // Only kadm5_modify_policy refuses TL types below 256.
            check_policy(rec, mask & !kmask::POLICY_TL_DATA, max)?;
            let mut p = policy_change(rec, mask, api).into_policy(name);
            // MIN_PW_LENGTH, MIN_PW_CLASSES and MIN_PW_HISTORY when unset
            // (svr_policy.c:15-18, 113-134).
            for (m, f) in [
                (kmask::PW_MIN_LENGTH, &mut p.pw_min_length),
                (kmask::PW_MIN_CLASSES, &mut p.pw_min_classes),
                (kmask::PW_HISTORY_NUM, &mut p.pw_history_num),
            ] {
                if mask & m == 0 {
                    *f = 1;
                }
            }
            apply_policy_v4(&mut p, rec, mask, api);
            // kadm5_create_policy stores the list as decoded
            // (svr_policy.c:153-159); MIT's xdr_krb5_tl_data decodes it
            // in reverse order.
            if api >= kadm5::API_VERSION_4 && mask & kmask::POLICY_TL_DATA != 0 {
                p.tl_data = rec.tl_data.iter().rev().map(policy_tl).collect();
            }
            run(self.admin(caller).add_policy(p)).map_err(|e| store_code(&e, code::UNK_POLICY))
        })()
        .map_or_else(|c| c, |()| code::OK);
        caller.log_done(op, target, c);
        c
    }

    fn modify_policy(
        &self,
        caller: &Caller<'_>,
        api: u32,
        rec: &kadm5::PolicyEnt,
        mask: i32,
    ) -> u32 {
        let op = "kadm5_modify_policy";
        let target = rec.policy.as_deref().unwrap_or("(null)");
        let req = Request::ModPol {
            policy: rec.policy.as_deref().unwrap_or(""),
            mask: mask as u32,
            ent: rec,
        };
        if caller.changepw || !self.permits(caller, &req) {
            caller.log_unauth(op, target);
            return code::AUTH_MODIFY;
        }
        let c = (|| {
            let name = rec.policy.as_deref().ok_or(code::EINVAL)?;
            if name.is_empty() {
                return Err(code::BAD_POLICY);
            }
            if mask & kmask::POLICY != 0 || mask & !kmask::ALL_POLICY_MASK != 0 {
                return Err(code::BAD_MASK);
            }
            let current = match self.store.raw_policy(name) {
                Ok(Some(p)) => p,
                Ok(None) => return Err(code::UNK_POLICY),
                Err(e) => return Err(store_code(&e, code::UNK_POLICY)),
            };
            let max = if mask & kmask::PW_MAX_LIFE != 0 {
                rec.pw_max_life
            } else {
                current.pw_max_life as i32
            };
            check_policy(rec, mask, Some(max))?;
            let change = policy_change(rec, mask, api);
            let rec = rec.clone();
            run(self.store.update_policy(name, move |p| {
                change.apply(p);
                apply_policy_v4(p, &rec, mask, api);
                // kadm5_modify_policy: krb5_db_update_tl_data for each
                // element of the reverse-decoded list (svr_policy.c:349-356).
                if api >= kadm5::API_VERSION_4 && mask & kmask::POLICY_TL_DATA != 0 {
                    for t in rec.tl_data.iter().rev() {
                        match p.tl_data.iter_mut().find(|e| e.kind == t.kind) {
                            Some(e) => e.data = t.data.clone(),
                            None => p.tl_data.insert(0, policy_tl(t)),
                        }
                    }
                }
                p.security_epoch += 1;
                Ok(())
            }))
            .map(|_| ())
            .map_err(|e| store_code(&e, code::UNK_POLICY))
        })()
        .map_or_else(|c| c, |()| code::OK);
        caller.log_done(op, target, c);
        c
    }

    fn delete_policy(&self, caller: &Caller<'_>, name: Option<&str>) -> u32 {
        let op = "kadm5_delete_policy";
        let target = name.unwrap_or("(null)");
        if caller.changepw
            || !self.permits(
                caller,
                &Request::DelPol {
                    policy: name.unwrap_or(""),
                },
            )
        {
            caller.log_unauth(op, target);
            return code::AUTH_DELETE;
        }
        let c = match name {
            None => code::EINVAL,
            Some("") => code::BAD_POLICY,
            Some(n) => match run(self.admin(caller).delete_policy(n)) {
                Ok(()) => code::OK,
                Err(e) => store_code(&e, code::UNK_POLICY),
            },
        };
        caller.log_done(op, target, c);
        c
    }
}

impl Kadm5 {
    /// `kadm_1` after authentication: run one kadm5 call for `caller` and
    /// return its XDR results.
    fn handle(&self, caller: &Caller<'_>, proc_: u32, args: &[u8]) -> Result<Vec<u8>, AcceptStat> {
        let _serial = auth::serialize_request();
        let _end = AuthEnd(&self.auth);
        if let Some(parsed) = kadm5::WriteArgs::decode(proc_, args) {
            let Ok(parsed) = parsed else {
                return Err(AcceptStat::GarbageArgs);
            };
            // xdr_krb5_principal fails on names krb5_parse_name rejects.
            if parsed.principals().iter().any(|p| self.parse(p).is_none()) {
                return Err(AcceptStat::GarbageArgs);
            }
            let results = self.write(caller, parsed);
            return Ok(results);
        }
        let Some(parsed) = ReadArgs::decode(proc_, args) else {
            tracing::error!(
                "Invalid KADM5 procedure number: {}, {proc_}",
                caller.from.ip()
            );
            return Err(AcceptStat::ProcUnavail);
        };
        let Ok(parsed) = parsed else {
            return Err(AcceptStat::GarbageArgs);
        };
        // xdr_krb5_principal fails on names krb5_parse_name rejects.
        if let ReadArgs::GetPrincipal { princ: Some(p), .. } = &parsed {
            if self.parse(p).is_none() {
                return Err(AcceptStat::GarbageArgs);
            }
        }
        if let (kadm5::proc_::GET_STRINGS, ReadArgs::Name { name: Some(p), .. }) = (proc_, &parsed)
        {
            if self.parse(p).is_none() {
                return Err(AcceptStat::GarbageArgs);
            }
        }
        let results = match (proc_, parsed) {
            (kadm5::proc_::INIT, ReadArgs::Api(api)) => {
                let c = kadm5::check_api_version(api);
                if c != code::OK {
                    kadm5::generic_ret(0, c)
                } else {
                    tracing::info!(
                        target: "notice",
                        "Request: kadm5_init, {0}, success, client={0}, service={1}, addr={2}, vers={3}, flavor=6",
                        caller.client_name,
                        caller.service_name,
                        caller.from.ip(),
                        api & !kadm5::API_VERSION_MASK
                    );
                    kadm5::generic_ret(api, code::OK)
                }
            }
            (kadm5::proc_::GET_PRIVS, ReadArgs::Api(api)) => {
                let c = kadm5::check_api_version(api);
                if c != code::OK {
                    kadm5::getprivs_ret(0, c, 0)
                } else {
                    caller.log_done("kadm5_get_privs", &caller.client_name, code::OK);
                    // kadm5_get_privs (server_misc.c) reports every privilege.
                    kadm5::getprivs_ret(api, code::OK, !0)
                }
            }
            (
                _,
                ReadArgs::GetPrincipal {
                    api_version,
                    princ,
                    mask,
                },
            ) => self.get_principal(caller, api_version, princ.as_deref(), mask),
            (kadm5::proc_::GET_PRINCS, ReadArgs::Name { api_version, name }) => {
                self.list(caller, api_version, name.as_deref(), true)
            }
            (kadm5::proc_::GET_POLS, ReadArgs::Name { api_version, name }) => {
                self.list(caller, api_version, name.as_deref(), false)
            }
            (kadm5::proc_::GET_POLICY, ReadArgs::Name { api_version, name }) => {
                self.get_policy(caller, api_version, name.as_deref())
            }
            (kadm5::proc_::GET_STRINGS, ReadArgs::Name { api_version, name }) => {
                self.get_strings(caller, api_version, name.as_deref())
            }
            _ => return Err(AcceptStat::GarbageArgs),
        };
        Ok(results)
    }
}

impl Program for Kadm5 {
    fn keys(&self) -> (Db, String) {
        (self.store.clone(), self.realm.clone())
    }

    /// `kadm_1` and `check_rpcsec_auth` (`kadm_rpc_svc.c`).
    fn dispatch(
        &self,
        gss: &mut GssServer,
        call: &Call,
        proc_: u32,
        args: &[u8],
        seq: u32,
        from: &SocketAddr,
    ) -> Result<Vec<u8>, String> {
        let xid = call.header.xid;
        let err =
            |gss: &mut GssServer, stat| gss.reply_error(xid, seq, stat).map_err(|e| e.to_string());
        if call.header.prog != KADM_PROG {
            return err(gss, AcceptStat::ProgUnavail);
        }
        if call.header.vers != KADM_VERS {
            return err(gss, AcceptStat::ProgMismatch(KADM_VERS, KADM_VERS));
        }
        let Some(ctx) = gss.context() else {
            return Ok(Reply::AuthError(AuthStat::BadCred).encode(xid));
        };
        let service = ctx.acceptor().clone();
        let service_name = unparse(&service, &self.realm);
        let ok = matches!(service.name_string.as_slice(),
            [k, h] if k.as_slice() == b"kadmin" && h.as_slice() != b"history");
        if !ok {
            tracing::error!("bad service principal {service_name}");
            tracing::error!(
                "Authentication attempt failed: {}, RPC authentication flavor 6",
                from.ip()
            );
            return Ok(Reply::AuthError(AuthStat::TooWeak).encode(xid));
        }
        let changepw = matches!(service.name_string.as_slice(),
            [_, h] if h.as_slice() == b"changepw");
        let client = ctx.initiator().clone();
        let crealm = ctx.initiator_realm().to_string();
        let caller = Caller {
            client_name: unparse(&client, &crealm),
            client,
            crealm,
            service_name,
            changepw,
            initial: ctx.initial_ticket(),
            from,
        };
        if proc_ == kadm5::proc_::NULL {
            return gss.reply(xid, seq, &[]).map_err(|e| e.to_string());
        }
        match self.handle(&caller, proc_, args) {
            Ok(results) => gss.reply(xid, seq, &results).map_err(|e| e.to_string()),
            Err(stat) => err(gss, stat),
        }
    }
}

async fn serve<P: Program>(
    state: Arc<P>,
    mut stream: TcpStream,
    from: SocketAddr,
) -> Result<(), String> {
    let keys = state.keys();
    let mut gss = GssServer::new(Box::new(move || {
        let source = DbKeys {
            store: keys.0.clone(),
            realm: keys.1.clone(),
        };
        Krb5Acceptor::new(Box::new(source), None, None)
    }));
    while let Some(record) = read_record(&mut stream).await.map_err(|e| e.to_string())? {
        let out = match Call::decode(&record) {
            Ok(call) => {
                // Service-key and ulog reads hit LMDB; keep them off the
                // event loop.
                let st = state.clone();
                let (back, out) = tokio::task::spawn_blocking(move || {
                    let out = match gss.handle(&call) {
                        ServerStep::Send(r) => Ok(r),
                        ServerStep::Dispatch { proc_, args, seq } => {
                            st.dispatch(&mut gss, &call, proc_, &args, seq, &from)
                        }
                    };
                    (gss, out)
                })
                .await
                .map_err(|e| e.to_string())?;
                gss = back;
                out?
            }
            Err(CallError::RpcMismatch(xid)) => Reply::RpcMismatch(2, 2).encode(xid),
            Err(CallError::Garbage(e)) => return Err(format!("undecodable call: {e:?}")),
        };
        write_record(&mut stream, &out)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The resync dump file for one replica, so concurrent resyncs to different
/// hosts never share a file: a readable, length-bounded prefix of the host
/// plus a digest of the full name keeps distinct hosts apart.
fn replica_dump_file(base: &std::path::Path, host: &str) -> PathBuf {
    use sha2::{Digest, Sha256};
    let safe: String = host
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let tag: String = Sha256::digest(host.as_bytes())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut name = base.as_os_str().to_os_string();
    name.push(format!(".{safe}-{tag}"));
    PathBuf::from(name)
}

/// `iprop_listen`, else the wildcard addresses on `iprop_port`
/// (`loop_add_rpc_service`).
fn listen_addrs(listen: Option<String>, port: u16) -> Vec<SocketAddr> {
    let wild = |p: u16| {
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), p),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), p),
        ]
    };
    let Some(listen) = listen else {
        return wild(port);
    };
    let mut out = Vec::new();
    for tok in listen
        .split([',', ';', ' ', '\t'])
        .filter(|t| !t.is_empty() && !t.starts_with('/'))
    {
        if let Ok(p) = tok.parse::<u16>() {
            out.extend(wild(p));
        } else if let Ok(a) = tok.parse::<SocketAddr>() {
            out.push(a);
        } else if let Ok(ip) = tok.trim_matches(['[', ']']).parse::<IpAddr>() {
            out.push(SocketAddr::new(ip, port));
        } else {
            let (host, p) = match tok.rsplit_once(':') {
                Some((h, p)) => (
                    h,
                    p.parse()
                        .unwrap_or_else(|_| die(format!("bad iprop_listen entry {tok}"))),
                ),
                None => (tok, port),
            };
            match (host, p).to_socket_addrs() {
                Ok(addrs) => out.extend(addrs),
                Err(e) => die(format!("{e} while resolving iprop_listen entry {tok}")),
            }
        }
    }
    out
}

fn main() {
    let args = parse_args();
    if !args.nofork {
        daemonize::fork().unwrap_or_else(|e| die(format!("{e} while spawning daemon process")));
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| die(format!("{e} while initializing")))
        .block_on(kadmind(args));
}

async fn kadmind(args: Args) {
    let config = std::env::var_os("KRB5_KDC_PROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(KDC_DIR).join("kdc.conf"));
    let kdc_conf = Profile::load(&config)
        .unwrap_or_else(|e| die(format!("reading {}: {e}", config.display())));
    let krb5 = std::env::var_os("KRB5_CONFIG")
        .map(PathBuf::from)
        .or_else(|| Some(PathBuf::from("/etc/krb5.conf")))
        .filter(|p| p.exists())
        .map(|p| {
            Profile::load(&p).unwrap_or_else(|e| die(format!("reading {}: {e}", p.display())))
        });
    let realm = args
        .realm
        .clone()
        .or_else(|| default_realm(&kdc_conf, krb5.as_ref()))
        .unwrap_or_else(|| die("no realm given and no default realm found"));
    let mut cfg = RealmConfig::from_profiles(&kdc_conf, krb5.as_ref(), &realm)
        .unwrap_or_else(|e| die(format!("while initializing, {e}")));
    cfg.apply_db_args(&args.db_args)
        .unwrap_or_else(|e| die(format!("{e} while initializing, aborting")));
    if args.proponly && !cfg.iprop.enabled {
        die("-proponly can only be used when iprop_enable is true");
    }
    let r = |key: &str| kdc_conf.get_string(&["realms", &realm, key]);
    let acl_file =
        r("acl_file").map_or_else(|| Path::new(KDC_DIR).join("kadm5.acl"), PathBuf::from);
    // krb5_klog_init(context, "admin_server", progname, 1) (ovsec_kadmd.c).
    let log_profiles: Vec<&Profile> = [&kdc_conf].into_iter().chain(krb5.iter()).collect();
    let progname = std::env::args()
        .next()
        .map(|a| a.rsplit('/').next().unwrap_or(&a).to_string())
        .unwrap_or_else(|| "krb5-rs-kadmind".into());
    klog::install(klog::Klog::init(&log_profiles, "admin_server", &progname));
    #[cfg(unix)]
    tokio::spawn(async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut hup) = signal(SignalKind::hangup()) {
            while hup.recv().await.is_some() {
                klog::reopen();
            }
        }
    });
    let profiles: Vec<&Profile> = krb5.iter().chain([&kdc_conf]).collect();
    let acl = Arc::new(auth::load(&profiles, &realm, &acl_file).unwrap_or_else(|e| die(e)));
    let dict_file = r("dict_file").map(PathBuf::from);
    let modules = modules::load(
        &profiles,
        dict_file.as_deref(),
        std::sync::Arc::new(|m: &str| {
            // pwqual_dict.c logs this one at LOG_INFO; module errors are LOG_ERR.
            if m.starts_with("No dictionary file") {
                tracing::info!("{m}")
            } else {
                tracing::error!("{m}")
            }
        }),
    )
    .unwrap_or_else(|e| die(e));
    let iprop_port = cfg.iprop.enabled.then(|| match r("iprop_port") {
        Some(p) => p
            .trim()
            .parse::<u16>()
            .unwrap_or_else(|_| die(format!("invalid iprop_port {p}"))),
        // MIT's default iprop_port is 0: the system picks the port
        // (alt_prof.c:699, loop_add_rpc_service).
        None => 0,
    });
    let master = read_stash_named(&cfg.key_stash_file, &realm, &cfg.master_key_name)
        .unwrap_or_else(|e| die(format!("{e} while reading master key")));
    let db = open_db(&cfg, &realm, &args.db_args, master).await;

    let mut iprop_listeners = Vec::new();
    if let Some(port) = iprop_port {
        bind_tcp(listen_addrs(r("iprop_listen"), port), &mut iprop_listeners).await;
    }
    let mut kpasswd_udp = Vec::new();
    let mut kpasswd_tcp = Vec::new();
    let mut kpasswd_unix = Vec::new();
    if !args.proponly {
        let port = r("kpasswd_port").map_or(KPASSWD_PORT, |p| {
            p.trim()
                .parse::<u16>()
                .unwrap_or_else(|_| die(format!("invalid kpasswd_port {p}")))
        });
        let addrs = listen_addrs(r("kpasswd_listen"), port);
        bind_udp(addrs.clone(), &mut kpasswd_udp).await;
        bind_tcp(addrs, &mut kpasswd_tcp).await;
        // ovsec_kadmd.c:160; a stale socket file is removed first
        // (net-server.c:620-624).
        let listen = r("kpasswd_listen").unwrap_or_default();
        for path in krb5_rs::kdc::parse_listen_paths(&listen) {
            krb5_rs::kdc::remove_stale_socket(&path);
            match tokio::net::UnixListener::bind(&path) {
                Ok(l) => kpasswd_unix.push((l, path)),
                Err(e) => die(format!("{e} while binding {}", path.display())),
            }
        }
    }
    let mut kadm5_listeners = Vec::new();
    if !args.proponly {
        let port = args.port.unwrap_or_else(|| {
            r("kadmind_port").map_or(KADMIND_PORT, |p| {
                p.trim()
                    .parse::<u16>()
                    .unwrap_or_else(|_| die(format!("invalid kadmind_port {p}")))
            })
        });
        bind_tcp(
            listen_addrs(r("kadmind_listen"), port),
            &mut kadm5_listeners,
        )
        .await;
    }
    if iprop_listeners.is_empty()
        && kpasswd_udp.is_empty()
        && kpasswd_tcp.is_empty()
        && kpasswd_unix.is_empty()
        && kadm5_listeners.is_empty()
    {
        die("no sockets set up?");
    }
    // MIT daemonizes once the sockets and ACL are set up (ovsec_kadmd.c:507).
    daemonize::detach().unwrap_or_else(|e| die(format!("{e} while spawning daemon process")));
    if let Some(pid_file) = &args.pid_file {
        if let Err(e) = std::fs::write(pid_file, format!("{}\n", std::process::id())) {
            die(format!(
                "{e} while creating PID file {}",
                pid_file.display()
            ));
        }
    }
    daemonize::ready();
    let local = tokio::task::LocalSet::new();
    let mut tasks = tokio::task::JoinSet::new();
    if iprop_port.is_some() {
        if !db.has_ulog() {
            die("iprop needs db_library klmdb or krb5-rs-file");
        }
        let state = Arc::new(State {
            realm: realm.clone(),
            store: db.clone(),
            ulog: Ulog::map(&cfg.iprop.logfile, cfg.iprop.ulogsize)
                .unwrap_or_else(|e| die(format!("{e} mapping update log"))),
            auth: acl.clone(),
            kdb_util: args.kdb_util.unwrap_or_else(|| sibling("krb5-rs-kdb")),
            kprop: args.kprop.unwrap_or_else(|| sibling("krb5-rs-kprop")),
            kprop_port: args.kprop_port,
            dump_file: args
                .dump_file
                .unwrap_or_else(|| Path::new(KDC_DIR).join("replica_datatrans")),
        });
        spawn_rpc(&mut tasks, &local, &state, iprop_listeners);
    }
    let kadm5 = Arc::new(Kadm5 {
        realm: realm.clone(),
        store: db.clone(),
        auth: acl.clone(),
        modules: modules.clone(),
        keysalts: cfg.supported_keysalts.clone(),
        history_enctype: cfg.master_key_type,
        max_life: cfg.kdc.max_life,
        max_rlife: cfg.admin_max_renewable_life,
        expiration: cfg.default_principal_expiration,
        flags: cfg.default_principal_flags,
        local: false,
    });
    spawn_rpc(&mut tasks, &local, &kadm5, kadm5_listeners);
    let kpasswd = Rc::new(Kpasswd {
        keys: DbKeys {
            store: db.clone(),
            realm: realm.clone(),
        },
        admin: AdminOps::new(db, cfg.supported_keysalts.clone())
            .with_history_enctype(cfg.master_key_type)
            .with_modules(modules),
        realm,
        auth: acl,
        replay: ReplayCache::default(),
        clockskew: cfg.kdc.clockskew,
    });
    for socket in kpasswd_udp {
        tasks.spawn_local_on(serve_kpasswd_udp(kpasswd.clone(), socket), &local);
    }
    for listener in kpasswd_tcp {
        tasks.spawn_local_on(serve_kpasswd_tcp(kpasswd.clone(), listener), &local);
    }
    for (listener, path) in kpasswd_unix {
        tasks.spawn_local_on(serve_kpasswd_unix(kpasswd.clone(), listener, path), &local);
    }
    if args.proponly {
        tracing::info!("starting, iprop service only");
    } else {
        tracing::info!("starting");
    }
    if args.nofork {
        eprintln!("{}: starting...", klog::whoami());
    }
    local
        .run_until(async { while tasks.join_next().await.is_some() {} })
        .await;
}

/// Accept RPC connections for `state` on every listener.
fn spawn_rpc<P: Program>(
    tasks: &mut tokio::task::JoinSet<()>,
    local: &tokio::task::LocalSet,
    state: &Arc<P>,
    listeners: Vec<TcpListener>,
) {
    for listener in listeners {
        let state = state.clone();
        tasks.spawn_local_on(
            async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, from)) => {
                            let state = state.clone();
                            tokio::task::spawn_local(async move {
                                if let Err(e) = serve(state, stream, from).await {
                                    tracing::error!("{from}: {e}");
                                }
                            });
                        }
                        Err(e) => tracing::error!("accept: {e}"),
                    }
                }
            },
            local,
        );
    }
}

/// Open the realm's KDB (`kdb_init` with the stashed master key).
async fn open_db(cfg: &RealmConfig, realm: &str, db_args: &[String], master: EncryptionKey) -> Db {
    #[cfg_attr(not(feature = "cockroach"), allow(unused_variables))]
    let realm = realm.to_string();
    match cfg.db_module.library.as_deref() {
        #[cfg(feature = "cockroach")]
        Some("krb5-rs-cockroach") => {
            if cfg.iprop.enabled {
                die("iprop_enable is not supported with db_library krb5-rs-cockroach");
            }
            let config = krb5_rs_kdb_cockroach::CockroachConfig::from_db_module(&cfg.db_module)
                .unwrap_or_else(|e| die(format!("{e} while initializing database")));
            Db::Cockroach(
                krb5_rs_kdb_cockroach::CockroachStore::open_named(
                    config,
                    master,
                    &realm,
                    &cfg.master_key_name,
                )
                    .await
                    .unwrap_or_else(|e| die(format!("{e} while initializing database"))),
            )
        }
        #[cfg(not(feature = "cockroach"))]
        Some("krb5-rs-cockroach") => die(
            "db_library krb5-rs-cockroach needs a krb5-rs-kadmind built with the `cockroach` feature",
        ),
        #[cfg(feature = "kldap")]
        Some("kldap") => {
            // MIT's kldap has no update log: the directory replicates itself.
            if cfg.iprop.enabled {
                die("iprop_enable is not supported with db_library kldap");
            }
            Db::Ldap(
                krb5_rs_kdb_ldap::LdapStore::open(
                    cfg,
                    db_args,
                    krb5_rs_kdb_ldap::config::ServerType::Admin,
                    &master,
                )
                .await
                .unwrap_or_else(|e| die(format!("{e} while initializing database"))),
            )
        }
        #[cfg(not(feature = "kldap"))]
        Some("kldap") => {
            die("db_library kldap needs a krb5-rs-kadmind built with the `kldap` feature")
        }
        Some("krb5-rs-file") => Db::File(Arc::new(
            krb5_rs::kdc::kdb::FileStore::open_named(&cfg.database_name, &master, &cfg.master_key_name)
                .and_then(|store| store.with_iprop(&cfg.iprop))
                .unwrap_or_else(|e| die(format!("{e} while initializing database"))),
        )),
        #[cfg(feature = "kdb2")]
        Some("db2") => Db::Db2(Arc::new(
            krb5_rs_kdb_db2::Db2Store::open(cfg, &master)
                .unwrap_or_else(|e| die(format!("{e} while initializing database"))),
        )),
        #[cfg(not(feature = "kdb2"))]
        Some("db2") => die("db_library db2 needs a krb5-rs-kadmind built with the `kdb2` feature"),
        None | Some("klmdb") => Db::Lmdb(Arc::new(
            LmdbStore::open(cfg, &master)
                .unwrap_or_else(|e| die(format!("{e} while initializing database"))),
        )),
        Some(other) => die(format!(
            "{} while initializing database",
            cfg.db_module.unknown_library_error(other)
        )),
    }
}

/// `kadmin.local`'s server handle: libkadm5srv runs with every privilege
/// and no ACL check.
struct LocalAuth;

impl krb5_rs::kdc::kdb::kadm5_auth::Kadm5Auth for LocalAuth {
    fn name(&self) -> &str {
        "local"
    }

    fn authorize(
        &self,
        _: Princ<'_>,
        _: &Request<'_>,
    ) -> (
        krb5_rs::kdc::kdb::kadm5_auth::Verdict,
        Option<AclRestrictions>,
    ) {
        (krb5_rs::kdc::kdb::kadm5_auth::Verdict::Pass, None)
    }
}

static LOCAL_ADDR: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::LOCALHOST,
    0,
));

/// A kadm5 call run in-process, from procedure and XDR arguments to the
/// XDR results, or the RPC `accept_stat` that rejected the call.
pub(crate) type LocalCall = Box<dyn FnMut(u32, &[u8]) -> Result<Vec<u8>, AcceptStat>>;

/// `kadm5_init` in `kadmin.local` (server_init.c): open `realm`'s KDB
/// with the stashed master key, or the key from `master_password`, and run
/// each call as `client` with every privilege.
#[allow(dead_code)]
pub(crate) fn local_call(
    realm: &str,
    db_args: &[String],
    master_password: Option<&str>,
    keysalts: Option<&str>,
    (client, crealm): (&PrincipalName, &str),
) -> Result<LocalCall, String> {
    let config = std::env::var_os("KRB5_KDC_PROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(KDC_DIR).join("kdc.conf"));
    let kdc_conf =
        Profile::load(&config).map_err(|e| format!("reading {}: {e}", config.display()))?;
    let krb5 = std::env::var_os("KRB5_CONFIG")
        .map(PathBuf::from)
        .or_else(|| Some(PathBuf::from("/etc/krb5.conf")))
        .filter(|p| p.exists())
        .map(|p| Profile::load(&p).map_err(|e| format!("reading {}: {e}", p.display())))
        .transpose()?;
    let mut cfg =
        RealmConfig::from_profiles(&kdc_conf, krb5.as_ref(), realm).map_err(|e| e.to_string())?;
    cfg.apply_db_args(db_args).map_err(|e| e.to_string())?;
    if let Some(ks) = keysalts {
        cfg.supported_keysalts = krb5_rs::crypto::parse_keysalt_list(ks)
            .map_err(|e| format!("{e} while parsing keysalts {ks}"))?;
    }
    let profiles: Vec<&Profile> = krb5.iter().chain([&kdc_conf]).collect();
    let dict_file = kdc_conf
        .get_string(&["realms", realm, "dict_file"])
        .map(PathBuf::from);
    let modules = modules::load(
        &profiles,
        dict_file.as_deref(),
        // kadmin.local has no klog: only module errors reach the terminal.
        Arc::new(|m: &str| {
            if !m.starts_with("No dictionary file") {
                eprintln!("{m}")
            }
        }),
    )
    .map_err(|e| e.to_string())?;
    let master = match master_password {
        Some(pw) => krb5_rs::kdc::kdb::master::master_key_from_password_named(
            realm,
            &cfg.master_key_name,
            pw,
            cfg.master_key_type,
        ),
        None => read_stash_named(&cfg.key_stash_file, realm, &cfg.master_key_name),
    }
    .map_err(|e| format!("{e} while reading master key"))?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let db = rt.block_on(open_db(&cfg, realm, db_args, master));
    let kadm5 = Kadm5 {
        realm: realm.to_string(),
        store: db,
        auth: Arc::new(Kadm5AuthModules::new(vec![Box::new(LocalAuth)])),
        modules,
        keysalts: cfg.supported_keysalts.clone(),
        history_enctype: cfg.master_key_type,
        max_life: cfg.kdc.max_life,
        max_rlife: cfg.admin_max_renewable_life,
        expiration: cfg.default_principal_expiration,
        flags: cfg.default_principal_flags,
        local: true,
    };
    let client = client.clone();
    let crealm = crealm.to_string();
    let service_name = format!("kadmin/admin@{realm}");
    Ok(Box::new(move |proc_, args| {
        let _rt = rt.enter();
        let caller = Caller {
            client_name: unparse(&client, &crealm),
            client: client.clone(),
            crealm: crealm.clone(),
            service_name: service_name.clone(),
            changepw: false,
            initial: true,
            from: &LOCAL_ADDR,
        };
        kadm5.handle(&caller, proc_, args)
    }))
}

/// Bind every address; a failed `[::]` after another socket is only
/// logged (dual-stack hosts), anything else is fatal.
async fn bind_tcp(addrs: Vec<SocketAddr>, out: &mut Vec<TcpListener>) {
    for addr in addrs {
        match TcpListener::bind(addr).await {
            Ok(l) => out.push(l),
            Err(e) if addr.ip().is_unspecified() && addr.is_ipv6() && !out.is_empty() => {
                tracing::error!("not listening on {addr}: {e}");
            }
            Err(e) => die(format!("{e} while binding {addr}")),
        }
    }
}

/// [`bind_tcp`] for UDP sockets.
async fn bind_udp(addrs: Vec<SocketAddr>, out: &mut Vec<UdpSocket>) {
    for addr in addrs {
        match UdpSocket::bind(addr).await {
            Ok(l) => out.push(l),
            Err(e) if addr.ip().is_unspecified() && addr.is_ipv6() && !out.is_empty() => {
                tracing::error!("not listening on {addr}: {e}");
            }
            Err(e) => die(format!("{e} while binding {addr}")),
        }
    }
}

/// The kpasswd service (`schpw.c` `dispatch`).
struct Kpasswd {
    realm: String,
    admin: AdminOps<Db>,
    keys: DbKeys,
    auth: Arc<Kadm5AuthModules>,
    replay: ReplayCache,
    clockskew: Duration,
}

impl Kpasswd {
    async fn handle(
        &self,
        local: &SocketAddr,
        remote: &krb5_rs::kdc::Peer,
        req: &[u8],
    ) -> Option<Vec<u8>> {
        let authorize = |c: &PrincipalName, cr: &str, t: &PrincipalName, tr: &str| {
            // Not across an await: the guard drops when the closure returns.
            let _serial = auth::serialize_request();
            self.auth
                .authorize(
                    auth_princ(c, cr),
                    &Request::Cpw {
                        target: auth_princ(t, tr),
                    },
                )
                .is_some()
        };
        let svc = Service {
            realm: &self.realm,
            keys: &self.keys,
            replay: Some(&self.replay),
            clockskew: self.clockskew,
            authorize: &authorize,
        };
        let done = process_request(&self.admin, &svc, local, remote, req).await;
        tracing::info!(target: "notice", "{}", done.log);
        done.reply
    }
}

/// `MAX_DGRAM_SIZE` (`net-server.c`).
const MAX_DGRAM_SIZE: usize = 65536;

async fn serve_kpasswd_udp(kpasswd: Rc<Kpasswd>, socket: UdpSocket) {
    let socket = Rc::new(socket);
    let Ok(local) = socket.local_addr() else {
        return;
    };
    loop {
        let mut buf = vec![0u8; MAX_DGRAM_SIZE];
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("kpasswd recvfrom: {e}");
                continue;
            }
        };
        buf.truncate(n);
        let (kpasswd, socket) = (kpasswd.clone(), socket.clone());
        tokio::task::spawn_local(async move {
            if let Some(reply) = kpasswd
                .handle(&local, &krb5_rs::kdc::Peer::Inet(from), &buf)
                .await
            {
                if let Err(e) = socket.send_to(&reply, from).await {
                    tracing::error!("kpasswd sendto {from}: {e}");
                }
            }
        });
    }
}

async fn serve_kpasswd_tcp(kpasswd: Rc<Kpasswd>, listener: TcpListener) {
    loop {
        let (stream, from) = match listener.accept().await {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("accept: {e}");
                continue;
            }
        };
        let Ok(local) = stream.local_addr() else {
            continue;
        };
        let from = krb5_rs::kdc::Peer::Inet(from);
        tokio::task::spawn_local(serve_kpasswd_stream(kpasswd.clone(), stream, local, from));
    }
}

/// kpasswd on a UNIX domain socket (ovsec_kadmd.c:160). MIT logs the
/// socket's own path and replies with a directional address, since the
/// socket has no IP address (net-server.c:1263-1271, schpw.c:289-290).
async fn serve_kpasswd_unix(
    kpasswd: Rc<Kpasswd>,
    listener: tokio::net::UnixListener,
    path: std::path::PathBuf,
) {
    let from = krb5_rs::kdc::Peer::Unix(path.into());
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::error!("accept: {e}");
                continue;
            }
        };
        tokio::task::spawn_local(serve_kpasswd_stream(
            kpasswd.clone(),
            stream,
            local,
            from.clone(),
        ));
    }
}

async fn serve_kpasswd_stream<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    kpasswd: Rc<Kpasswd>,
    mut stream: S,
    local: SocketAddr,
    from: krb5_rs::kdc::Peer,
) {
    let mut len = [0u8; 4];
    if stream.read_exact(&mut len).await.is_err() {
        return;
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_DGRAM_SIZE {
        return;
    }
    let mut req = vec![0u8; len];
    if stream.read_exact(&mut req).await.is_err() {
        return;
    }
    if let Some(reply) = kpasswd.handle(&local, &from, &req).await {
        let mut out = u32::try_from(reply.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(&reply);
        if stream.write_all(&out).await.is_ok() {
            let _ = stream.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn princ(s: &str) -> (PrincipalName, String) {
        parse_name_with_default(s, "R").expect("name")
    }

    #[test]
    fn specialize_salt_stores_every_salt_as_special() {
        use krb5_rs::crypto::SaltType;
        let (name, realm) = princ("alice@R");
        let key = |ver: u16, salt: Option<(i16, &[u8])>| {
            let mut fields = vec![(18, vec![0x5a])];
            fields.extend(salt.map(|(t, c)| (t, c.to_vec())));
            MitKeyData {
                ver,
                kvno: 1,
                fields,
            }
        };
        let mut e = MitEntry {
            principal: name.clone(),
            realm: realm.clone(),
            attributes: 0,
            max_life: 0,
            max_renewable_life: 0,
            expiration: 0,
            pw_expiration: 0,
            last_success: 0,
            last_failed: 0,
            fail_auth_count: 0,
            tl_data: Vec::new(),
            key_data: vec![
                key(1, None),
                key(2, None),
                key(2, Some((SALTTYPE_NORMAL, b"x"))),
                key(2, Some((SALTTYPE_NOREALM, b"x"))),
                key(2, Some((SALTTYPE_ONLYREALM, b"x"))),
                key(2, Some((SALTTYPE_SPECIAL, b"x"))),
                key(2, Some((5, b"afs"))),
            ],
        };
        specialize_salt(&mut e).expect("specialize");
        let normal = salt_bytes(&name, &realm, SaltType::Normal);
        let expected = [
            normal.clone(),
            normal.clone(),
            normal,
            salt_bytes(&name, &realm, SaltType::NoRealm),
            b"R".to_vec(),
            b"x".to_vec(),
            b"afs".to_vec(),
        ];
        for (k, salt) in e.key_data.iter().zip(expected) {
            assert_eq!(k.ver, 2);
            assert_eq!(k.fields, vec![(18, vec![0x5a]), (SALTTYPE_SPECIAL, salt)]);
        }
    }

    fn permits(acl: &str, client: &str) -> bool {
        let entries: Vec<AclEntry> = acl_lines(acl)
            .iter()
            .map(|(_, l)| parse_acl_line(l, "R").expect("line"))
            .collect();
        let (name, realm) = princ(client);
        acl_permits_iprop(&entries, &name, &realm)
    }

    #[test]
    fn each_replica_gets_its_own_resync_dump_file() {
        let base = std::path::Path::new("/var/krb5kdc/replica_datatrans");
        let a = replica_dump_file(base, "replica-1.example.com");
        let a = a.to_str().unwrap();
        assert!(a.starts_with("/var/krb5kdc/replica_datatrans.replica-1.example.com-"));
        assert_eq!(
            a,
            replica_dump_file(base, "replica-1.example.com")
                .to_str()
                .unwrap()
        );
        assert_ne!(
            replica_dump_file(base, "node_a"),
            replica_dump_file(base, "node+a")
        );
        let evil = replica_dump_file(base, "../evil/x");
        assert_eq!(evil.parent(), base.parent());
        let long = "a".repeat(230);
        let name = replica_dump_file(base, &long);
        let file = name.file_name().unwrap().len();
        assert!(file + ".dump_ok".len() + 16 < 255, "{file}");
        assert_ne!(name, replica_dump_file(base, &"a".repeat(231)));
    }

    #[test]
    fn iprop_acl_matches_like_mit() {
        assert!(permits("kiprop/*@R p\n", "kiprop/replica@R"));
        assert!(!permits("kiprop/*@R p\n", "kiprop/a/b@R"));
        assert!(!permits("kiprop/*@R p\n", "kiprop/replica@OTHER"));
        assert!(permits("*/*@* x\n", "kiprop/replica@OTHER"));
        assert!(!permits("kiprop/replica@R admcils\n", "kiprop/replica@R"));
        assert!(!permits("kiprop/replica@R xP\n", "kiprop/replica@R"));
        assert!(permits("kiprop/replica@R Pp\n", "kiprop/replica@R"));
        assert!(!permits(
            "kiprop/replica@R i\nkiprop/*@R p\n",
            "kiprop/replica@R"
        ));
        assert!(permits(
            "kiprop/replica@R p host/x@R\n* p\n",
            "kiprop/replica@R"
        ));
        assert!(permits(
            "# c\n\nkiprop/replica@R \\\n p\n",
            "kiprop/replica@R"
        ));
        assert!(permits("kiprop/replica,p", "kiprop/replica@R"));
    }

    fn permits_cpw(acl: &str, client: &str, target: &str) -> bool {
        let entries: Vec<AclEntry> = acl_lines(acl)
            .iter()
            .map(|(_, l)| parse_acl_line(l, "R").expect("line"))
            .collect();
        let (c, cr) = princ(client);
        let (t, tr) = princ(target);
        acl_check(&entries, ACL_CHANGEPW, (&c, &cr), Some((&t, &tr))).is_some()
    }

    #[test]
    fn changepw_acl_matches_like_mit() {
        assert!(permits_cpw("admin@R c\n", "admin@R", "alice@R"));
        assert!(permits_cpw("admin@R x\n", "admin@R", "alice@R"));
        assert!(!permits_cpw("admin@R xC\n", "admin@R", "alice@R"));
        assert!(!permits_cpw("admin@R e\n", "admin@R", "alice@R"));
        assert!(permits_cpw("admin@R c alice@R\n", "admin@R", "alice@R"));
        assert!(!permits_cpw("admin@R c alice@R\n", "admin@R", "bob@R"));
        assert!(!permits_cpw("admin@R i\nadmin@R c\n", "admin@R", "alice@R"));
        assert!(permits_cpw(
            "admin@R c alice@R\nadmin@R c\n",
            "admin@R",
            "bob@R"
        ));
        assert!(permits_cpw(
            "*/admin@R c *1@R\n",
            "alice/admin@R",
            "alice@R"
        ));
        assert!(!permits_cpw("*/admin@R c *1@R\n", "alice/admin@R", "bob@R"));
        assert!(!permits_cpw(
            "*/admin@R c *2@R\n",
            "alice/admin@R",
            "alice@R"
        ));
        assert!(permits_cpw("*/*@R c *2/*1@R\n", "a/b@R", "b/a@R"));
        assert!(permits_cpw(
            "admin@R c */root@*\n",
            "admin@R",
            "x/root@OTHER"
        ));
        assert!(!permits_cpw(
            "admin@R c */root@R\n",
            "admin@R",
            "x/y/root@R"
        ));
        assert!(!permits("admin@R c alice@R\n", "admin@R"));
    }

    #[test]
    fn iprop_listen_uses_mit_delimiters() {
        let addrs = listen_addrs(Some("127.0.0.1:1;127.0.0.2,127.0.0.3 2".into()), 9);
        let got: Vec<String> = addrs.iter().map(ToString::to_string).collect();
        assert_eq!(
            got,
            [
                "127.0.0.1:1",
                "127.0.0.2:9",
                "127.0.0.3:9",
                "0.0.0.0:2",
                "[::]:2"
            ]
        );
        assert!(listen_addrs(Some(String::new()), 9).is_empty());
    }

    #[test]
    fn bad_acl_lines_are_syntax_errors() {
        assert!(parse_acl_line("kiprop/replica@R q", "R").is_none());
        assert!(parse_acl_line("kiprop/replica@R", "R").is_none());
        assert!(parse_acl_line("a@R c b@R@", "R").is_none());
        let e = parse_acl_line(
            "admin@R ac *@R -policy std,+requires_preauth\t-maxlife 1h ",
            "R",
        )
        .expect("line");
        let rs = e.restrictions.as_ref().expect("restrictions");
        assert_eq!(rs.policy.as_deref(), Some("std"));
        assert_eq!(rs.max_life, 3_600);
        assert!(parse_acl_line("admin@R c * +new_princ -md5", "R")
            .expect("line")
            .restrictions
            .is_some());
        assert!(parse_acl_line("admin@R a * -policy", "R").is_none());
        assert!(parse_acl_line("admin@R a * -frobnicate 1h", "R").is_none());
        assert!(parse_acl_line("admin@R a *", "R")
            .expect("line")
            .restrictions
            .is_none());
        assert_eq!(acl_lines("a p\\\n b\n# x\n  \nc d").len(), 3);
    }
}
