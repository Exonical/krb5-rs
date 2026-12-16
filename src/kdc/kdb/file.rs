//! File-backed principal database.
//!
//! Writes serialise through `<path>.lock` (created exclusively), rewrite the
//! database to `<path>.tmp`, sync it and rename it over the original, so a
//! reader never sees a partial file. Readers reload when the file's
//! modification time or length changes, checked at most once per
//! [`FRESHNESS_INTERVAL`]; this process's own writes reload immediately.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use chrono::Utc;
use rasn::types::{GeneralString, OctetString};

use super::format::{KdbFile, KdbKey, KdbPolicy, KdbPrincipal, KdbTlData, MAGIC, VERSION};
use super::master::master_principal;
use super::mit::mkey::MasterKeys;
use super::mit::ulog::{entry_from_update, update_from_entry, Ulog, Update};
use super::mit::{
    policy_from_entry, policy_to_entry, set_mod_princ, unparse_name, update_tl_data, MitEntry,
    MitPolicy, TlData,
};
use crate::kdc::config::IpropConfig;
use crate::kdc::db::{
    random_keys, store_key, KeyEntry, PrincipalAttributes, PrincipalEntry, StoreKey,
};
use crate::kdc::policy::{kerberos_time, ts};
use crate::kdc::replication::{StoredKey, StoredPrincipal};
use crate::kdc::store::{
    AdminStore, AuthState, AuthStateStore, AuthStateUpdate, HealthCheck, Policy, PolicyStore,
    PrincipalRecord, PrincipalStore, StoreError, StoreErrorKind,
};
use crate::plugin::rpc::off_runtime;
use crate::types::{EncryptionKey, KerberosTime, PrincipalName};

fn err(msg: impl Into<String>) -> StoreError {
    StoreError::backend(msg)
}

fn policy_from_record(p: &KdbPolicy) -> Result<Policy, StoreError> {
    Ok(Policy {
        name: String::from_utf8_lossy(p.name.as_bytes()).to_string(),
        pw_min_life: p.pw_min_life,
        pw_max_life: p.pw_max_life,
        pw_min_length: p.pw_min_length,
        pw_min_classes: p.pw_min_classes,
        pw_history_num: p.pw_history_num,
        pw_max_fail: p.pw_max_fail,
        pw_failcnt_interval: p.pw_failcnt_interval,
        pw_lockout_duration: p.pw_lockout_duration,
        attributes: p.attributes,
        max_life: p.max_life,
        max_renewable_life: p.max_renewable_life,
        allowed_keysalts: p
            .allowed_keysalts
            .as_ref()
            .map(|g| String::from_utf8_lossy(g.as_bytes()).to_string()),
        security_epoch: p.security_epoch.unwrap_or(0),
        tl_data: Policy::tl_data_from_bytes(p.tl_data.as_deref().unwrap_or(&[]))?,
    })
}

fn policy_to_record(p: &Policy) -> Result<KdbPolicy, StoreError> {
    Ok(KdbPolicy {
        name: general(&p.name)?,
        pw_min_life: p.pw_min_life,
        pw_max_life: p.pw_max_life,
        pw_min_length: p.pw_min_length,
        pw_min_classes: p.pw_min_classes,
        pw_history_num: p.pw_history_num,
        pw_max_fail: p.pw_max_fail,
        pw_failcnt_interval: p.pw_failcnt_interval,
        pw_lockout_duration: p.pw_lockout_duration,
        attributes: p.attributes,
        max_life: p.max_life,
        max_renewable_life: p.max_renewable_life,
        allowed_keysalts: p.allowed_keysalts.as_deref().map(general).transpose()?,
        security_epoch: Some(p.security_epoch),
        tl_data: (!p.tl_data.is_empty())
            .then(|| p.tl_data_bytes().map(Into::into))
            .transpose()?,
    })
}

fn general(s: &str) -> Result<GeneralString, StoreError> {
    GeneralString::from_bytes(s.as_bytes()).map_err(|_| err(format!("invalid string {s:?}")))
}

fn general_list(l: &[String]) -> Result<Option<Vec<GeneralString>>, StoreError> {
    if l.is_empty() {
        return Ok(None);
    }
    l.iter()
        .map(|s| general(s))
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn string_list(l: &Option<Vec<GeneralString>>) -> Vec<String> {
    l.iter()
        .flatten()
        .map(|g| String::from_utf8_lossy(g.as_bytes()).to_string())
        .collect()
}

type Stamp = (SystemTime, u64);

/// How long a read trusts the cache before checking the file's stamp again,
/// so a request's several lookups share one `stat`.
pub const FRESHNESS_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Default)]
struct Cache {
    stamp: Option<Stamp>,
    serial: u64,
    records: HashMap<StoreKey, KdbPrincipal>,
    policies: HashMap<String, Policy>,
}

/// Persistent [`PrincipalStore`] in this crate's own file format (not MIT's
/// db2). Keys are encrypted under the master key.
pub struct FileStore {
    path: PathBuf,
    realm: String,
    master: EncryptionKey,
    /// The master key principal (`master_key_name`, default `K/M`).
    master_name: PrincipalName,
    /// Master-key list from `K/M`, reloaded with the cache.
    masters: RwLock<MasterKeys>,
    cache: RwLock<Cache>,
    /// The iprop update log, when `iprop_enable` is set.
    ulog: Option<Ulog>,
    /// Serializes this process's writers, which `<path>.lock` would refuse.
    gate: Mutex<()>,
    /// Origin of `checked_at`.
    epoch: Instant,
    /// Nanoseconds after `epoch` of the last freshness check, plus one;
    /// 0 before the first.
    checked_at: AtomicU64,
}

/// Which principals a write logs to the update log.
enum Log<'a> {
    /// Every principal the write changed; a policy change resets the log.
    Changes,
    /// `load -update`: these principals, after a reset when `reset`.
    Loaded { keys: &'a [StoreKey], reset: bool },
    /// Nothing (`ulog_replay` stores the primary's updates itself).
    Off,
}

fn key_of(p: &KdbPrincipal) -> StoreKey {
    store_key(&p.name, &String::from_utf8_lossy(p.realm.as_bytes()))
}

fn name_of(p: &KdbPrincipal) -> Vec<u8> {
    unparse_name(&p.name, &String::from_utf8_lossy(p.realm.as_bytes()))
}

/// `record` with the kadmin client's `MOD_PRINC` and tl-data, as
/// `kadm5_create_principal`/`kadm5_modify_principal` write them
/// (`svr_principal.c`).
fn stamp(
    record: KdbPrincipal,
    caller: Option<&Caller>,
    keys: &MasterKeys,
) -> Result<KdbPrincipal, StoreError> {
    let Some(caller) = caller else {
        return Ok(record);
    };
    let sp = stored_of(&record);
    let mut raw = mit_of(&record, keys)?;
    let secs = u32::try_from(sp.mod_time.unwrap_or(0))
        .map_err(|_| err("modification time outside u32 range"))?;
    set_mod_princ(&mut raw, secs, &caller.modifier)?;
    update_tl_data(&mut raw, &caller.tl);
    let mut stamped = StoredPrincipal::from_mit(&raw, Some(&sp))?;
    stamped.keys = sp.keys;
    let mut out = kdb_of(&stamped)?;
    set_lockout(&mut out, lockout_of(&record));
    Ok(out)
}

/// The kadmin client a write is for.
#[derive(Clone, Debug)]
struct Caller {
    modifier: Vec<u8>,
    tl: Vec<TlData>,
}

struct LockGuard(PathBuf);

/// How long a lockout update waits for another writer's `<path>.lock`.
const LOCKOUT_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn stamp_of(path: &Path) -> Result<Stamp, StoreError> {
    let md = std::fs::metadata(path).map_err(|e| err(format!("{}: {e}", path.display())))?;
    Ok((md.modified().unwrap_or(SystemTime::UNIX_EPOCH), md.len()))
}

fn read_file(path: &Path) -> Result<(Stamp, KdbFile), StoreError> {
    let stamp = stamp_of(path)?;
    let bytes = std::fs::read(path).map_err(|e| err(format!("{}: {e}", path.display())))?;
    Ok((stamp, parse_image(&bytes)?))
}

/// Decode and sanity-check the bytes of a database file.
fn parse_image(bytes: &[u8]) -> Result<KdbFile, StoreError> {
    let body = bytes
        .strip_prefix(MAGIC.as_slice())
        .ok_or_else(|| StoreError::corrupt("not a krb5-rs database (bad magic)"))?;
    let file: KdbFile = rasn::der::decode(body)
        .map_err(|e| StoreError::corrupt(format!("corrupt database: {e}")))?;
    if file.version != VERSION {
        return Err(StoreError::corrupt(format!(
            "unsupported database version {}",
            file.version
        )));
    }
    Ok(file)
}

fn write_atomic(path: &Path, file: &KdbFile) -> Result<(), StoreError> {
    let tmp = sibling(path, ".tmp");
    let mut bytes = MAGIC.to_vec();
    bytes.extend(rasn::der::encode(file).map_err(|e| err(e.to_string()))?);
    let result = (|| -> std::io::Result<()> {
        let mut f = crate::fsutil::create_private(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    result.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        err(format!("writing {}: {e}", path.display()))
    })
}

/// A file record in the shared stored form: keys stay encrypted.
fn stored_of(r: &KdbPrincipal) -> StoredPrincipal {
    let lossy = |g: &GeneralString| String::from_utf8_lossy(g.as_bytes()).to_string();
    StoredPrincipal {
        name: r.name.clone(),
        realm: lossy(&r.realm),
        attributes: r.attributes,
        max_life: r.max_life,
        max_renewable_life: r.max_renewable_life,
        expiration: r.expiration.as_ref().map(ts),
        pw_expiration: r.pw_expiration.as_ref().map(ts),
        last_pwd_change: r.last_pwd_change.as_ref().map(ts),
        mod_time: r.mod_time.as_ref().map(ts),
        keys: r
            .keys
            .iter()
            .map(|k| StoredKey {
                kvno: k.kvno,
                enctype: k.enctype,
                mkvno: k.mkvno,
                enc_key: k.enc_key.to_vec(),
                salt: k.salt.as_ref().map(|s| s.to_vec()),
                s2kparams: k.s2kparams.as_ref().map(|s| s.to_vec()),
            })
            .collect(),
        allowed_to_delegate_to: string_list(&r.allowed_to_delegate_to),
        allowed_to_delegate_from: string_list(&r.allowed_to_delegate_from),
        policy: r.policy.as_ref().map(lossy),
        security_epoch: r.security_epoch.unwrap_or(0),
        last_admin_unlock: r.last_admin_unlock.as_ref().map(ts),
        tl_data: r
            .tl_data
            .iter()
            .flatten()
            .map(|t| TlData {
                kind: t.kind,
                data: t.data.to_vec(),
            })
            .collect(),
    }
}

/// Inverse of [`stored_of`].
fn kdb_of(sp: &StoredPrincipal) -> Result<KdbPrincipal, StoreError> {
    let keys = sp
        .keys
        .iter()
        .map(|k| KdbKey {
            kvno: k.kvno,
            enctype: k.enctype,
            mkvno: k.mkvno,
            enc_key: OctetString::from(k.enc_key.clone()),
            salt: k.salt.clone().map(OctetString::from),
            s2kparams: k.s2kparams.clone().map(OctetString::from),
        })
        .collect();
    Ok(KdbPrincipal {
        name: sp.name.clone(),
        realm: general(&sp.realm)?,
        attributes: sp.attributes,
        max_life: sp.max_life,
        max_renewable_life: sp.max_renewable_life,
        expiration: sp.expiration.map(kerberos_time),
        pw_expiration: sp.pw_expiration.map(kerberos_time),
        last_pwd_change: sp.last_pwd_change.map(kerberos_time),
        mod_time: sp.mod_time.map(kerberos_time),
        keys,
        allowed_to_delegate_to: general_list(&sp.allowed_to_delegate_to)?,
        allowed_to_delegate_from: general_list(&sp.allowed_to_delegate_from)?,
        policy: sp.policy.as_deref().map(general).transpose()?,
        security_epoch: (sp.security_epoch != 0).then_some(sp.security_epoch),
        last_admin_unlock: sp.last_admin_unlock.map(kerberos_time),
        tl_data: (!sp.tl_data.is_empty()).then(|| {
            sp.tl_data
                .iter()
                .map(|t| KdbTlData {
                    kind: t.kind,
                    data: OctetString::from(t.data.clone()),
                })
                .collect()
        }),
        last_success: None,
        last_failed: None,
        fail_auth_count: None,
    })
}

/// A record's `last_success`, `last_failed` and `fail_auth_count`, which
/// db2 keeps in the principal entry (`plugins/kdb/db2/lockout.c`).
fn lockout_of(r: &KdbPrincipal) -> AuthState {
    AuthState {
        fail_count: r.fail_auth_count.unwrap_or(0),
        last_failed: i64::from(r.last_failed.unwrap_or(0)),
        last_success: i64::from(r.last_success.unwrap_or(0)),
    }
}

fn set_lockout(r: &mut KdbPrincipal, s: AuthState) {
    let secs = |t: i64| u32::try_from(t).ok().filter(|&t| t != 0);
    r.fail_auth_count = (s.fail_count != 0).then_some(s.fail_count);
    r.last_failed = secs(s.last_failed);
    r.last_success = secs(s.last_success);
}

/// `r` as an MIT entry, keys still encrypted, lockout fields included.
fn mit_of(r: &KdbPrincipal, keys: &MasterKeys) -> Result<MitEntry, StoreError> {
    let mut e = stored_of(r).to_mit(keys)?;
    let s = lockout_of(r);
    e.fail_auth_count = s.fail_count;
    e.last_failed = u32::try_from(s.last_failed).unwrap_or(0);
    e.last_success = u32::try_from(s.last_success).unwrap_or(0);
    Ok(e)
}

/// Inverse of [`mit_of`].
fn kdb_of_mit(
    raw: &MitEntry,
    previous: Option<&StoredPrincipal>,
) -> Result<KdbPrincipal, StoreError> {
    let mut r = kdb_of(&StoredPrincipal::from_mit(raw, previous)?)?;
    set_lockout(
        &mut r,
        AuthState {
            fail_count: raw.fail_auth_count,
            last_failed: i64::from(raw.last_failed),
            last_success: i64::from(raw.last_success),
        },
    );
    Ok(r)
}

/// Keep `previous`'s lockout fields in `record`, zeroing `fail_auth_count`
/// when the keys change or the principal is unlocked, as
/// `kadm5_chpass_principal`, `kadm5_randkey_principal`,
/// `kadm5_setkey_principal` and `kadm5_modify_principal` do
/// (`svr_principal.c:677, 1344, 1474, 1736`).
fn carry_lockout(record: &mut KdbPrincipal, previous: &KdbPrincipal, unlock: bool) {
    let mut state = lockout_of(previous);
    let rekeyed = record.keys.len() != previous.keys.len()
        || record.keys.iter().zip(&previous.keys).any(|(a, b)| {
            (a.kvno, a.enctype, a.mkvno, a.enc_key.as_ref())
                != (b.kvno, b.enctype, b.mkvno, b.enc_key.as_ref())
        });
    if rekeyed || unlock {
        state.fail_count = 0;
    }
    set_lockout(record, state);
}

fn is_km(p: &KdbPrincipal, km: &PrincipalName, realm: &str) -> bool {
    p.name == *km && p.realm.as_bytes() == realm.as_bytes()
}

fn to_time(t: &Option<KerberosTime>) -> Option<KerberosTime> {
    *t
}

impl FileStore {
    /// Whether `path` begins with this crate's legacy file-store magic. Used
    /// only by the opt-in klmdb migration path.
    pub fn has_database_magic(path: &Path) -> Result<bool, StoreError> {
        use std::io::Read;

        let mut file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(err(format!("{}: {error}", path.display()))),
        };
        let mut magic = [0; 8];
        match file.read_exact(&mut magic) {
            Ok(()) => Ok(&magic == MAGIC),
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
            Err(error) => Err(err(format!("{}: {error}", path.display()))),
        }
    }

    /// Create a new database holding `K/M@REALM` and `krbtgt/REALM@REALM`
    /// with random keys for the default key/salt list (aes256, aes128).
    pub fn create(path: &Path, realm: &str, master: &EncryptionKey) -> Result<Self, StoreError> {
        Self::create_with(path, realm, master, &[18, 17])
    }

    /// [`FileStore::create`] with explicit krbtgt etypes.
    pub fn create_with(
        path: &Path,
        realm: &str,
        master: &EncryptionKey,
        tgt_etypes: &[i32],
    ) -> Result<Self, StoreError> {
        Self::create_named(path, realm, master, tgt_etypes, "K/M")
    }

    /// [`FileStore::create_with`] with the master key principal
    /// `master_key_name` (without the realm).
    pub fn create_named(
        path: &Path,
        realm: &str,
        master: &EncryptionKey,
        tgt_etypes: &[i32],
        master_key_name: &str,
    ) -> Result<Self, StoreError> {
        if path.exists() {
            return Err(err(format!("database {} already exists", path.display())));
        }
        let mut store = Self::new(path, realm, master, MasterKeys::single(master.clone()));
        store.master_name = super::master::master_principal_named(master_key_name)?;
        let now = kerberos_time(Utc::now().timestamp());
        let km_key = KeyEntry {
            kvno: 1,
            key: master.clone(),
            salt: None,
            s2kparams: None,
        };
        let km = PrincipalEntry {
            allowed_to_delegate_to: Vec::new(),
            allowed_to_delegate_from: Vec::new(),
            require_auth: None,
            otp: None,
            pkinit_cert_match: None,
            session_enctypes: None,
            policy: None,
            security_epoch: 0,
            last_admin_unlock: None,
            name: store.master_name.clone(),
            realm: realm.to_string(),
            attributes: PrincipalAttributes::DISALLOW_ALL_TIX
                | PrincipalAttributes::REQUIRES_PRE_AUTH
                | PrincipalAttributes::LOCKDOWN_KEYS,
            max_life: None,
            max_renewable_life: None,
            expiration: None,
            pw_expiration: None,
            keys: vec![km_key],
        };
        let tgs_name = PrincipalName {
            name_type: 2,
            name_string: vec![general("krbtgt")?, general(realm)?],
        };
        let tgs = PrincipalEntry {
            allowed_to_delegate_to: Vec::new(),
            allowed_to_delegate_from: Vec::new(),
            require_auth: None,
            otp: None,
            pkinit_cert_match: None,
            session_enctypes: None,
            policy: None,
            security_epoch: 0,
            last_admin_unlock: None,
            name: tgs_name,
            realm: realm.to_string(),
            attributes: PrincipalAttributes::empty(),
            max_life: None,
            max_renewable_life: None,
            expiration: None,
            pw_expiration: None,
            keys: random_keys(1, tgt_etypes).map_err(|e| err(e.to_string()))?,
        };
        let principals = vec![
            store.to_record(&km, Some(now), Some(now), None, &store.master_keys(), false)?,
            store.to_record(
                &tgs,
                Some(now),
                Some(now),
                None,
                &store.master_keys(),
                false,
            )?,
        ];
        let file = KdbFile {
            version: VERSION,
            realm: general(realm)?,
            principals,
            serial: Some(1),
            policies: None,
        };
        write_atomic(path, &file)?;
        store.refresh(true)?;
        Ok(store)
    }

    /// Open an existing database. `master` must open the newest `K/M` key,
    /// directly or through `KRB5_TL_MKEY_AUX` (`krb5_db_fetch_mkey_list`).
    pub fn open(path: &Path, master: &EncryptionKey) -> Result<Self, StoreError> {
        Self::open_named(path, master, "K/M")
    }

    /// [`FileStore::open`] with the master key principal `master_key_name`.
    pub fn open_named(
        path: &Path,
        master: &EncryptionKey,
        master_key_name: &str,
    ) -> Result<Self, StoreError> {
        let (_, file) = read_file(path)?;
        let realm = String::from_utf8_lossy(file.realm.as_bytes()).to_string();
        let master_name = super::master::master_principal_named(master_key_name)?;
        let km = file
            .principals
            .iter()
            .find(|p| p.name == master_name && p.realm.as_bytes() == realm.as_bytes())
            .ok_or_else(|| err("database has no K/M principal"))?;
        let keys = stored_of(km)
            .master_keys(master)
            .map_err(|_| err("incorrect master key"))?;
        let mut store = Self::new(path, &realm, master, keys);
        store.master_name = master_name;
        store.refresh(true)?;
        Ok(store)
    }

    fn new(path: &Path, realm: &str, master: &EncryptionKey, masters: MasterKeys) -> Self {
        Self {
            path: path.to_path_buf(),
            realm: realm.to_string(),
            master: master.clone(),
            master_name: master_principal().unwrap_or(PrincipalName {
                name_type: 1,
                name_string: Vec::new(),
            }),
            masters: RwLock::new(masters),
            cache: RwLock::new(Cache::default()),
            ulog: None,
            gate: Mutex::new(()),
            epoch: Instant::now(),
            checked_at: AtomicU64::new(0),
        }
    }

    /// Map the update log when `iprop_enable` is set, so every write logs its
    /// changes as `krb5_db_put_principal` and `krb5_db_delete_principal` do
    /// for db2 (`kdb5.c:981-1051`).
    pub fn with_iprop(mut self, iprop: &IpropConfig) -> Result<Self, StoreError> {
        if iprop.enabled {
            self.ulog = Some(Ulog::map(&iprop.logfile, iprop.ulogsize)?);
        }
        Ok(self)
    }

    /// The update log, when iprop is enabled.
    pub fn ulog(&self) -> Option<&Ulog> {
        self.ulog.as_ref()
    }

    /// The realm this database serves.
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The modification serial: 1 at creation, incremented by every write,
    /// 0 for a file written before serials existed.
    pub fn serial(&self) -> u64 {
        let _ = self.refresh(false);
        self.read_cache().serial
    }

    /// Store `e` with its keys under the active master key; unchanged keys
    /// of `previous` keep their stored form and master key version.
    fn to_record(
        &self,
        e: &PrincipalEntry,
        last_pwd_change: Option<KerberosTime>,
        mod_time: Option<KerberosTime>,
        previous: Option<&KdbPrincipal>,
        keys: &MasterKeys,
        unlock: bool,
    ) -> Result<KdbPrincipal, StoreError> {
        let (pwd, modified) = (last_pwd_change.as_ref().map(ts), mod_time.as_ref().map(ts));
        let sp = match previous {
            Some(p) => StoredPrincipal::from_update(e, pwd, modified, keys, &stored_of(p))?,
            None => StoredPrincipal::from_entry(e, pwd, modified, keys)?,
        };
        let mut record = kdb_of(&sp)?;
        if let Some(p) = previous {
            carry_lockout(&mut record, p, unlock);
        }
        Ok(record)
    }

    fn decrypt_record(&self, r: &KdbPrincipal) -> Result<PrincipalRecord, StoreError> {
        self.decrypt_with(r, &self.master_keys())
    }

    fn decrypt_with(
        &self,
        r: &KdbPrincipal,
        keys: &MasterKeys,
    ) -> Result<PrincipalRecord, StoreError> {
        let sp = stored_of(r);
        let history = sp.password_history()?;
        Ok(PrincipalRecord {
            unlock: false,
            entry: sp.into_entry(keys)?,
            last_pwd_change: to_time(&r.last_pwd_change),
            password_history: Some(history),
            mod_time: to_time(&r.mod_time),
            mod_by: None,
        })
    }

    fn master_keys(&self) -> MasterKeys {
        self.masters
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The master-key list of the `K/M` in `list` (the file read under the
    /// write lock), which becomes the loaded list, so a write never wraps keys
    /// under a stale active key (`kdb_get_active_mkey` rereads `K/M`,
    /// `server_kdb.c:84-98`).
    fn masters_in(&self, list: &[KdbPrincipal]) -> Result<MasterKeys, StoreError> {
        self.masters_of(
            list.iter()
                .find(|p| is_km(p, &self.master_name, &self.realm)),
        )
    }

    /// [`Self::masters_in`] for a list whose `K/M` is `km`.
    fn masters_of(&self, km: Option<&KdbPrincipal>) -> Result<MasterKeys, StoreError> {
        let Some(km) = km else {
            return Ok(self.master_keys());
        };
        let keys = stored_of(km)
            .master_keys(&self.master)
            .map_err(|_| err("incorrect master key"))?;
        *self.masters.write().unwrap_or_else(|e| e.into_inner()) = keys.clone();
        Ok(keys)
    }

    /// The master-key list (`krb5_db_fetch_mkey_list`).
    pub fn master_key_list(&self) -> Result<MasterKeys, StoreError> {
        self.refresh(false)?;
        Ok(self.master_keys())
    }

    /// Every principal as a raw MIT entry with its keys still encrypted,
    /// for the `kdb5_util` master-key commands.
    pub fn raw_entries(&self) -> Result<Vec<MitEntry>, StoreError> {
        self.refresh(false)?;
        let cache = self.read_cache();
        let mut raws = cache
            .records
            .values()
            .map(|r| stored_of(r).to_raw())
            .collect::<Result<Vec<_>, _>>()?;
        raws.sort_by_cached_key(|e| unparse_name(&e.principal, &e.realm));
        Ok(raws)
    }

    /// Read-modify-write one principal's raw MIT entry under the write lock
    /// for the master-key commands; `f` returns false to leave it unchanged.
    pub fn update_raw<F>(&self, name: &PrincipalName, realm: &str, f: F) -> Result<bool, StoreError>
    where
        F: FnOnce(&mut MitEntry, &MasterKeys) -> Result<bool, StoreError>,
    {
        self.update_mit(name, realm, f)
    }

    fn read_cache(&self) -> std::sync::RwLockReadGuard<'_, Cache> {
        self.cache.read().unwrap_or_else(|e| e.into_inner())
    }

    fn since_epoch(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// Whether the file was checked within [`FRESHNESS_INTERVAL`].
    fn checked_recently(&self) -> bool {
        match self.checked_at.load(Ordering::Acquire) {
            0 => false,
            at => {
                let age = self.since_epoch().saturating_sub(at - 1);
                u128::from(age) < FRESHNESS_INTERVAL.as_nanos()
            }
        }
    }

    /// Reload the cache if the file changed (or `force`). Without `force`,
    /// the file is checked at most once per [`FRESHNESS_INTERVAL`].
    fn refresh(&self, force: bool) -> Result<(), StoreError> {
        if !force && self.checked_recently() {
            return Ok(());
        }
        let checked = self.since_epoch().saturating_add(1);
        let current = stamp_of(&self.path)?;
        if !force && self.read_cache().stamp == Some(current) {
            self.checked_at.store(checked, Ordering::Release);
            return Ok(());
        }
        let (stamp, file) = read_file(&self.path)?;
        self.install(stamp, file)
    }

    /// Make `file`, as read or just written at `stamp`, the cache.
    fn install(&self, stamp: Stamp, file: KdbFile) -> Result<(), StoreError> {
        if let Some(km) = file
            .principals
            .iter()
            .find(|p| is_km(p, &self.master_name, &self.realm))
        {
            let keys = stored_of(km)
                .master_keys(&self.master)
                .map_err(|_| err("incorrect master key"))?;
            *self.masters.write().unwrap_or_else(|e| e.into_inner()) = keys;
        }
        let records = file
            .principals
            .into_iter()
            .map(|p| {
                let realm = String::from_utf8_lossy(p.realm.as_bytes()).to_string();
                (store_key(&p.name, &realm), p)
            })
            .collect();
        let policies = file
            .policies
            .iter()
            .flatten()
            .map(|p| {
                let policy = policy_from_record(p)?;
                Ok((policy.name.clone(), policy))
            })
            .collect::<Result<_, StoreError>>()?;
        let mut cache = self.cache.write().unwrap_or_else(|e| e.into_inner());
        *cache = Cache {
            stamp: Some(stamp),
            serial: file.serial.unwrap_or(0),
            records,
            policies,
        };
        self.checked_at
            .store(self.since_epoch().saturating_add(1), Ordering::Release);
        Ok(())
    }

    /// The record for a principal, with bookkeeping fields.
    pub fn get_record(
        &self,
        name: &PrincipalName,
        realm: &str,
    ) -> Result<Option<PrincipalRecord>, StoreError> {
        self.refresh(false)?;
        let raw = self
            .read_cache()
            .records
            .get(&store_key(name, realm))
            .cloned();
        raw.as_ref().map(|r| self.decrypt_record(r)).transpose()
    }

    fn lock(&self) -> Result<LockGuard, StoreError> {
        let path = sibling(&self.path, ".lock");
        crate::fsutil::create_new_private(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                err(format!("database locked ({} exists)", path.display()))
            } else {
                err(format!("creating {}: {e}", path.display()))
            }
        })?;
        Ok(LockGuard(path))
    }

    /// [`Self::lock`], waiting up to [`LOCKOUT_LOCK_WAIT`] for another
    /// writer, as db2's lockout update blocks on the database lock.
    fn lock_waiting(&self) -> Result<LockGuard, StoreError> {
        let path = sibling(&self.path, ".lock");
        let deadline = std::time::Instant::now() + LOCKOUT_LOCK_WAIT;
        loop {
            match crate::fsutil::create_new_private(&path) {
                Ok(_) => return Ok(LockGuard(path)),
                Err(e)
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => return self.lock(),
            }
        }
    }

    /// The persisted lockout state of `name` (`krb5_db_get_principal`'s
    /// `last_success`, `last_failed`, `fail_auth_count`); zero when absent.
    pub fn lockout_state(
        &self,
        name: &PrincipalName,
        realm: &str,
    ) -> Result<AuthState, StoreError> {
        self.refresh(false)?;
        Ok(self
            .read_cache()
            .records
            .get(&store_key(name, realm))
            .map(lockout_of)
            .unwrap_or_default())
    }

    /// `krb5_db2_lockout_audit` (`plugins/kdb/db2/lockout.c`): apply
    /// `update` to the principal's entry and store it, without an iprop
    /// update (the lockout fields are not replicated). A principal that no
    /// longer exists is left alone.
    pub fn apply_lockout(
        &self,
        name: &PrincipalName,
        realm: &str,
        update: &AuthStateUpdate,
    ) -> Result<AuthState, StoreError> {
        off_runtime(|| self.apply_lockout_blocking(name, realm, update))
    }

    fn apply_lockout_blocking(
        &self,
        name: &PrincipalName,
        realm: &str,
        update: &AuthStateUpdate,
    ) -> Result<AuthState, StoreError> {
        let key = store_key(name, realm);
        let _gate = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = self.lock_waiting()?;
        let (_, mut file) = read_file(&self.path)?;
        let Some(record) = file.principals.iter_mut().find(|p| key_of(p) == key) else {
            return Ok(AuthState::default());
        };
        let before = lockout_of(record);
        let mut after = before;
        after.apply(update);
        if after == before {
            return Ok(after);
        }
        set_lockout(record, after);
        let stored = lockout_of(record);
        file.serial = Some(file.serial.unwrap_or(0) + 1);
        write_atomic(&self.path, &file)?;
        self.install(stamp_of(&self.path)?, file)?;
        Ok(stored)
    }

    /// Take the write lock (`<path>.lock`) until the guard drops, so no
    /// file-store writer changes the database meanwhile (klmdb migration).
    /// The next read checks the file, so it sees writes committed before
    /// the lock was taken.
    pub fn write_lock(&self) -> Result<impl Drop, StoreError> {
        let guard = self.lock()?;
        self.checked_at.store(0, Ordering::Release);
        Ok(guard)
    }

    /// Run `f` over the on-disk principal list under the write lock.
    fn modify<R>(
        &self,
        f: impl FnOnce(&mut Vec<KdbPrincipal>) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        self.modify_file(|file| f(&mut file.principals))
    }

    /// Run `f` over the whole on-disk file under the write lock.
    fn modify_file<R>(
        &self,
        f: impl FnOnce(&mut KdbFile) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        self.modify_file_as(Log::Changes, f)
    }

    /// [`FileStore::modify_file`], logging what `log` names. The update log
    /// is locked before the database, and a write the log can't record is
    /// refused before the database changes.
    fn modify_file_as<R>(
        &self,
        log: Log<'_>,
        f: impl FnOnce(&mut KdbFile) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        off_runtime(|| self.modify_file_blocking(log, f))
    }

    fn modify_file_blocking<R>(
        &self,
        log: Log<'_>,
        f: impl FnOnce(&mut KdbFile) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        let _gate = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        let ulog = self.ulog.as_ref().filter(|_| !matches!(log, Log::Off));
        let held = ulog.map(Ulog::lock).transpose()?;
        let _guard = self.lock()?;
        let (_, mut file) = read_file(&self.path)?;
        let before = ulog.map(|_| file.clone());
        let out = f(&mut file)?;
        let (reset, updates) = match &before {
            Some(before) => self.changes(before, &file, &log)?,
            None => (false, Vec::new()),
        };
        if let Some(ulog) = ulog {
            for update in &updates {
                ulog.check_fits(update)?;
            }
        }
        file.serial = Some(file.serial.unwrap_or(0) + 1);
        write_atomic(&self.path, &file)?;
        self.install(stamp_of(&self.path)?, file)?;
        if let (Some(ulog), Some(held)) = (ulog, &held) {
            if reset {
                ulog.init_header_locked(held)?;
            }
            for mut update in updates {
                if let Err(e) = ulog.add_update_locked(held, &mut update) {
                    // The database already changed: make replicas resync in
                    // full rather than miss the rest.
                    ulog.init_header_locked(held)?;
                    return Err(e);
                }
            }
        }
        Ok(out)
    }

    /// The updates `ulog_conv_2logentry` (`kdb_convert.c`) makes for a
    /// write that turned `before` into `after`, and whether a policy change
    /// resets the log instead (`kdb5.c:2441-2525`). A rename is a put of
    /// the new name, then a deletion of the old one.
    fn changes(
        &self,
        before: &KdbFile,
        after: &KdbFile,
        log: &Log<'_>,
    ) -> Result<(bool, Vec<Update>), StoreError> {
        let old: HashMap<StoreKey, &KdbPrincipal> =
            before.principals.iter().map(|p| (key_of(p), p)).collect();
        let new: HashMap<StoreKey, &KdbPrincipal> =
            after.principals.iter().map(|p| (key_of(p), p)).collect();
        let keys = self.masters_in(&after.principals)?;
        let update = |p: &KdbPrincipal| -> Result<Update, StoreError> {
            let current = old
                .get(&key_of(p))
                .map(|o| stored_of(o).to_mit(&keys))
                .transpose()?;
            update_from_entry(current.as_ref(), &stored_of(p).to_mit(&keys)?)
        };
        match log {
            Log::Off => Ok((false, Vec::new())),
            Log::Loaded { keys, reset } => {
                let updates = keys
                    .iter()
                    .filter_map(|k| new.get(k))
                    .map(|p| update(p))
                    .collect::<Result<_, _>>()?;
                Ok((*reset, updates))
            }
            Log::Changes => {
                if before.policies != after.policies {
                    return Ok((true, Vec::new()));
                }
                let mut updates = Vec::new();
                for p in &after.principals {
                    if old.get(&key_of(p)) != Some(&p) {
                        updates.push(update(p)?);
                    }
                }
                for p in &before.principals {
                    if !new.contains_key(&key_of(p)) {
                        updates.push(Update::deletion(name_of(p)));
                    }
                }
                Ok((false, updates))
            }
        }
    }

    /// `ulog_replay` (`lib/kdb/kdb_log.c:401-476`): apply updates received
    /// from the primary without logging them as new changes, then store each
    /// one in the log with its primary serial number. On failure the log is
    /// reinitialized, so the next poll asks for a full resync.
    pub fn replay_updates(&self, updates: &[Update]) -> Result<(), StoreError> {
        let ulog = self
            .ulog
            .as_ref()
            .ok_or_else(|| StoreError::backend("Iprop not enabled"))?;
        let committed: Vec<&Update> = updates.iter().filter(|u| u.commit).collect();
        let result = (|| {
            if committed.is_empty() {
                return Ok(());
            }
            self.modify_file_as(Log::Off, |file| self.replay(file, &committed))?;
            committed
                .iter()
                .try_for_each(|upd| ulog.store_replayed(upd))
        })();
        if result.is_err() {
            let _ = ulog.init_header();
        }
        result
    }

    /// Apply `updates` in order to `file`, as applying each in its own write
    /// would: an existing principal is taken out, and its new record replaces
    /// the one with its key or goes last. Every write bumps the serial.
    fn replay(&self, file: &mut KdbFile, updates: &[&Update]) -> Result<(), StoreError> {
        let mut by_name: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut by_key: HashMap<StoreKey, usize> = HashMap::new();
        for (i, p) in file.principals.iter().enumerate() {
            by_name.entry(name_of(p)).or_insert(i);
            by_key.entry(key_of(p)).or_insert(i);
        }
        let mut slots: Vec<Option<KdbPrincipal>> = std::mem::take(&mut file.principals)
            .into_iter()
            .map(Some)
            .collect();
        let km_key = store_key(&self.master_name, &self.realm);
        let mut keys: Option<MasterKeys> = None;
        for upd in updates {
            let current = by_name
                .remove(&upd.princ_name)
                .and_then(|i| slots[i].take());
            if let Some(r) = &current {
                by_key.remove(&key_of(r));
            }
            if upd.deleted {
                continue;
            }
            if keys.is_none() {
                let km = by_key
                    .get(&km_key)
                    .and_then(|&i| slots[i].as_ref())
                    .filter(|p| is_km(p, &self.master_name, &self.realm));
                keys = Some(self.masters_of(km)?);
            }
            let mit = current
                .as_ref()
                .map(|r| mit_of(r, keys.as_ref().expect("master keys")))
                .transpose()?;
            let current = current.as_ref().map(stored_of);
            let entry = entry_from_update(mit, upd)?;
            let record = kdb_of_mit(&entry, current.as_ref())?;
            if is_km(&record, &self.master_name, &self.realm) {
                keys = None;
            }
            let key = key_of(&record);
            let i = match by_key.get(&key) {
                Some(&i) => {
                    if let Some(old) = &slots[i] {
                        by_name.remove(&name_of(old));
                    }
                    i
                }
                None => {
                    slots.push(None);
                    by_key.insert(key, slots.len() - 1);
                    slots.len() - 1
                }
            };
            by_name.insert(name_of(&record), i);
            slots[i] = Some(record);
        }
        file.principals = slots.into_iter().flatten().collect();
        file.serial = Some(file.serial.unwrap_or(0) + updates.len() as u64 - 1);
        Ok(())
    }

    /// Insert or replace a principal (modification time set to now; the
    /// last password change of an existing record is kept, a new record's is
    /// set to now).
    pub fn put(&self, entry: PrincipalEntry) -> Result<(), StoreError> {
        let existing = self.get_record(&entry.name, &entry.realm)?;
        let pwd = existing
            .and_then(|r| r.last_pwd_change)
            .or_else(|| Some(kerberos_time(Utc::now().timestamp())));
        self.put_record(entry, pwd)
    }

    /// Insert or replace a principal with an explicit last password change.
    pub fn put_record(
        &self,
        entry: PrincipalEntry,
        last_pwd_change: Option<KerberosTime>,
    ) -> Result<(), StoreError> {
        let key = store_key(&entry.name, &entry.realm);
        self.modify(|list| {
            let pos = list.iter().position(|p| {
                let realm = String::from_utf8_lossy(p.realm.as_bytes()).to_string();
                store_key(&p.name, &realm) == key
            });
            let keys = self.masters_in(list)?;
            // A whole-entry write that sets a new unlock time is an unlock.
            let unlock = entry.last_admin_unlock.as_ref().map(|t| t.timestamp())
                != pos.and_then(|i| list[i].last_admin_unlock.as_ref().map(ts));
            let record = self.to_record(
                &entry,
                last_pwd_change,
                Some(kerberos_time(Utc::now().timestamp())),
                pos.map(|i| &list[i]),
                &keys,
                unlock,
            )?;
            match pos {
                Some(i) => list[i] = record,
                None => list.push(record),
            }
            Ok(())
        })
    }

    /// Remove a principal; returns whether it existed.
    pub fn delete(&self, name: &PrincipalName, realm: &str) -> Result<bool, StoreError> {
        let key = store_key(name, realm);
        self.modify(|list| {
            let before = list.len();
            list.retain(|p| {
                let r = String::from_utf8_lossy(p.realm.as_bytes()).to_string();
                store_key(&p.name, &r) != key
            });
            Ok(list.len() != before)
        })
    }

    /// The policy called `name`.
    pub fn get_policy(&self, name: &str) -> Result<Option<Policy>, StoreError> {
        self.refresh(false)?;
        Ok(self.read_cache().policies.get(name).cloned())
    }

    /// Remove a policy; returns whether it existed.
    pub fn delete_policy(&self, name: &str) -> Result<bool, StoreError> {
        self.modify_file(|file| {
            let Some(list) = file.policies.as_mut() else {
                return Ok(false);
            };
            let before = list.len();
            list.retain(|p| p.name.as_bytes() != name.as_bytes());
            Ok(list.len() != before)
        })
    }

    /// Every policy, sorted by name.
    pub fn list_policies(&self) -> Result<Vec<Policy>, StoreError> {
        self.refresh(false)?;
        let mut all: Vec<Policy> = self.read_cache().policies.values().cloned().collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(all)
    }

    /// Every principal's record.
    pub(crate) fn list_records(&self) -> Result<Vec<PrincipalRecord>, StoreError> {
        self.refresh(false)?;
        let raws: Vec<KdbPrincipal> = self.read_cache().records.values().cloned().collect();
        raws.iter().map(|r| self.decrypt_record(r)).collect()
    }

    /// Every principal's name and realm, sorted as [`FileStore::mit_entries`]
    /// sorts them, without decrypting any keys.
    pub fn principal_names(&self) -> Result<Vec<(PrincipalName, String)>, StoreError> {
        self.refresh(false)?;
        let mut names: Vec<(PrincipalName, String)> = self
            .read_cache()
            .records
            .values()
            .map(|r| {
                let realm = String::from_utf8_lossy(r.realm.as_bytes()).to_string();
                (r.name.clone(), realm)
            })
            .collect();
        names.sort_by_cached_key(|(name, realm)| unparse_name(name, realm));
        Ok(names)
    }

    /// Snapshot all principals and policies for migration to another
    /// authoritative backend.
    pub fn export_records(&self) -> Result<(Vec<PrincipalRecord>, Vec<Policy>), StoreError> {
        self.refresh(false)?;
        let (raws, mut policies) = {
            let cache = self.read_cache();
            (
                cache
                    .records
                    .values()
                    .cloned()
                    .collect::<Vec<KdbPrincipal>>(),
                cache.policies.values().cloned().collect::<Vec<Policy>>(),
            )
        };
        policies.sort_by(|a, b| a.name.cmp(&b.name));
        let records = raws
            .iter()
            .map(|r| self.decrypt_record(r))
            .collect::<Result<_, _>>()?;
        Ok((records, policies))
    }

    /// Principals and policies as MIT dump entries in klmdb key order, keys
    /// as stored, with each entry's lockout fields as db2 dumps them.
    pub fn dump_entries(&self) -> Result<(Vec<MitEntry>, Vec<MitPolicy>), StoreError> {
        let entries = self.mit_entries()?;
        let policies = self.list_policies()?;
        Ok((entries, policies.iter().map(policy_to_entry).collect()))
    }

    /// Every principal as the MIT entry kadmind and iprop see, keys still
    /// encrypted, in klmdb key order.
    pub fn mit_entries(&self) -> Result<Vec<MitEntry>, StoreError> {
        self.refresh(false)?;
        let keys = self.master_keys();
        let raws: Vec<KdbPrincipal> = self.read_cache().records.values().cloned().collect();
        let mut entries = raws
            .iter()
            .map(|raw| mit_of(raw, &keys))
            .collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_cached_key(|e| unparse_name(&e.principal, &e.realm));
        Ok(entries)
    }

    /// The MIT entry for `name`, keys still encrypted
    /// (`krb5_db_get_principal`).
    pub fn mit_entry(
        &self,
        name: &PrincipalName,
        realm: &str,
    ) -> Result<Option<MitEntry>, StoreError> {
        self.refresh(false)?;
        let raw = self
            .read_cache()
            .records
            .get(&store_key(name, realm))
            .cloned();
        raw.map(|r| mit_of(&r, &self.master_keys())).transpose()
    }

    /// The policy `name` as an MIT policy record (`krb5_db_get_policy`).
    pub fn mit_policy(&self, name: &str) -> Result<Option<MitPolicy>, StoreError> {
        Ok(self.get_policy(name)?.as_ref().map(policy_to_entry))
    }

    /// Store a new MIT entry, such as an alias (`kdb_put_entry` of a fresh
    /// `krb5_db_entry`); `Conflict` if the name is taken.
    pub fn create_mit(&self, raw: &MitEntry) -> Result<(), StoreError> {
        let record = kdb_of_mit(raw, None)?;
        let key = key_of(&record);
        self.modify(|list| {
            if list.iter().any(|p| key_of(p) == key) {
                return Err(StoreError::conflict(format!(
                    "Principal or policy already exists: {}",
                    String::from_utf8_lossy(&name_of(&record))
                )));
            }
            list.push(record);
            Ok(())
        })
    }

    fn position(
        list: &[KdbPrincipal],
        name: &PrincipalName,
        realm: &str,
    ) -> Result<usize, StoreError> {
        let key = store_key(name, realm);
        list.iter().position(|p| key_of(p) == key).ok_or_else(|| {
            StoreError::not_found(format!("Principal {name}@{realm} does not exist"))
        })
    }

    /// Read-modify-write one principal's MIT entry under the write lock, as
    /// `krb5_db_get_principal` + `krb5_db_put_principal`; `f` returns false
    /// to leave it unchanged.
    pub fn update_mit<F>(&self, name: &PrincipalName, realm: &str, f: F) -> Result<bool, StoreError>
    where
        F: FnOnce(&mut MitEntry, &MasterKeys) -> Result<bool, StoreError>,
    {
        self.modify(|list| {
            let pos = Self::position(list, name, realm)?;
            let keys = self.masters_in(list)?;
            let sp = stored_of(&list[pos]);
            let mut raw = mit_of(&list[pos], &keys)?;
            if !f(&mut raw, &keys)? {
                return Ok(false);
            }
            list[pos] = kdb_of_mit(&raw, Some(&sp))?;
            Ok(true)
        })
    }

    /// `krb5_db_def_rename_principal` (`lib/kdb/kdb_default.c:516-551`):
    /// `f` turns the source entry into the renamed one, which is stored and
    /// the source deleted in one write.
    pub fn rename_mit<F>(&self, name: &PrincipalName, realm: &str, f: F) -> Result<(), StoreError>
    where
        F: FnOnce(MitEntry, &MasterKeys) -> Result<MitEntry, StoreError>,
    {
        self.modify(|list| {
            let pos = Self::position(list, name, realm)?;
            let keys = self.masters_in(list)?;
            let sp = stored_of(&list[pos]);
            let renamed = f(mit_of(&list[pos], &keys)?, &keys)?;
            let record = kdb_of_mit(&renamed, Some(&sp))?;
            let key = key_of(&record);
            if list.iter().any(|p| key_of(p) == key) {
                return Err(StoreError::conflict(format!(
                    "Principal or policy already exists: {}",
                    String::from_utf8_lossy(&name_of(&record))
                )));
            }
            list.remove(pos);
            list.push(record);
            Ok(())
        })
    }

    /// This store, writing principals for the kadmin client `modifier` (an
    /// unparsed principal) as the klmdb store's `CallerStore` does.
    pub fn as_caller(self: &Arc<Self>, modifier: Vec<u8>) -> FileCaller {
        FileCaller {
            store: Arc::clone(self),
            caller: Some(Caller {
                modifier,
                tl: Vec::new(),
            }),
        }
    }

    /// This store as an [`AdminStore`] writing for no kadmin client.
    pub fn admin(self: &Arc<Self>) -> FileCaller {
        FileCaller {
            store: Arc::clone(self),
            caller: None,
        }
    }

    /// Load dump records. Without `update` the new database is written to
    /// `<path>~` and renamed over `path`, like MIT's db2 temporary database
    /// (`plugins/kdb/db2/kdb_db2.c:298,1419-1460`). `master` must open the
    /// dump's `K/M`; entries keep their keys as dumped. With `log` (the
    /// iprop settings and the index of the first principal after the dump's
    /// last policy), an `update` load logs each principal from there, after
    /// resetting the log if the dump has policies, as `krb5_db_put_principal`
    /// and `krb5_db_create_policy` do (`kdb5.c:981-1051, 2441-2525`).
    #[allow(clippy::too_many_arguments)]
    pub fn load_dump(
        path: &Path,
        realm: &str,
        master: &EncryptionKey,
        entries: &[MitEntry],
        policies: &[MitPolicy],
        update: bool,
        merge_nra: bool,
        log: Option<(&IpropConfig, usize)>,
    ) -> Result<(), StoreError> {
        Self::load_dump_named(
            path, realm, master, "K/M", entries, policies, update, merge_nra, log,
        )
    }

    /// [`FileStore::load_dump`] for the master key principal
    /// `master_key_name`.
    #[allow(clippy::too_many_arguments)]
    pub fn load_dump_named(
        path: &Path,
        realm: &str,
        master: &EncryptionKey,
        master_key_name: &str,
        entries: &[MitEntry],
        policies: &[MitPolicy],
        update: bool,
        merge_nra: bool,
        log: Option<(&IpropConfig, usize)>,
    ) -> Result<(), StoreError> {
        let km_name = super::master::master_principal_named(master_key_name)?;
        let dumped_km = entries
            .iter()
            .find(|e| e.principal == km_name && e.realm == realm);
        let store = match (update, log) {
            (true, Some((iprop, _))) => {
                Self::open_named(path, master, master_key_name)?.with_iprop(iprop)?
            }
            (true, None) => Self::open_named(path, master, master_key_name)?,
            (false, _) => {
                let mut store = Self::new(path, realm, master, MasterKeys::single(master.clone()));
                store.master_name = km_name.clone();
                store
            }
        };
        if let Some(km) = dumped_km {
            MasterKeys::fetch(km, master)?;
        }
        let mut principals = Vec::with_capacity(entries.len());
        for entry in entries {
            let record = kdb_of_mit(entry, None)?;
            principals.push((key_of(&record), record));
        }
        let loaded: Vec<StoreKey> = principals
            .iter()
            .skip(log.map_or(0, |(_, from)| from))
            .map(|(key, _)| key.clone())
            .collect();
        let reset = !policies.is_empty();
        let policies = policies
            .iter()
            .map(|p| policy_to_record(&policy_from_entry(p)))
            .collect::<Result<Vec<_>, _>>()?;
        let merge = |file: &mut KdbFile| {
            let mut index: HashMap<StoreKey, usize> = HashMap::new();
            for (i, p) in file.principals.iter().enumerate() {
                let realm = String::from_utf8_lossy(p.realm.as_bytes()).to_string();
                index.insert(store_key(&p.name, &realm), i);
            }
            for (key, record) in principals {
                match index.get(&key) {
                    Some(&i) => file.principals[i] = record,
                    None => {
                        index.insert(key, file.principals.len());
                        file.principals.push(record);
                    }
                }
            }
            let list = file.policies.get_or_insert_with(Vec::new);
            for policy in policies {
                list.retain(|p| p.name.as_bytes() != policy.name.as_bytes());
                list.push(policy);
            }
        };
        if update {
            let log = Log::Loaded {
                keys: &loaded,
                reset,
            };
            return store.modify_file_as(log, |file| {
                merge(file);
                Ok(())
            });
        }
        let _guard = store.lock()?;
        let existing = read_file(path).ok().map(|(_, f)| f);
        let serial = existing.as_ref().map_or(0, |f| f.serial.unwrap_or(0));
        let mut file = KdbFile {
            version: VERSION,
            realm: general(realm)?,
            principals: Vec::new(),
            serial: Some(serial + 1),
            policies: None,
        };
        merge(&mut file);
        // `ctx_merge_nra` (`kdb_db2.c:1404-1412`): keep the lockout fields
        // of principals already in the database being replaced.
        if let Some(existing) = existing.filter(|_| merge_nra) {
            let old: HashMap<StoreKey, AuthState> = existing
                .principals
                .iter()
                .map(|p| (key_of(p), lockout_of(p)))
                .collect();
            for p in &mut file.principals {
                if let Some(state) = old.get(&key_of(p)) {
                    set_lockout(p, *state);
                }
            }
        }
        let temporary = sibling(path, "~");
        write_atomic(&temporary, &file)?;
        std::fs::rename(&temporary, path).map_err(|e| {
            let _ = std::fs::remove_file(&temporary);
            err(format!("renaming {}: {e}", temporary.display()))
        })
    }

    /// Insert a new principal under the write lock; `Conflict` if it exists.
    pub(crate) fn create_record(
        &self,
        entry: PrincipalEntry,
        last_pwd_change: Option<KerberosTime>,
    ) -> Result<(), StoreError> {
        self.create_record_as(entry, last_pwd_change, None)
    }

    fn create_record_as(
        &self,
        entry: PrincipalEntry,
        last_pwd_change: Option<KerberosTime>,
        caller: Option<&Caller>,
    ) -> Result<(), StoreError> {
        let key = store_key(&entry.name, &entry.realm);
        self.modify(|list| {
            let keys = self.masters_in(list)?;
            let record = self.to_record(
                &entry,
                last_pwd_change,
                Some(kerberos_time(Utc::now().timestamp())),
                None,
                &keys,
                false,
            )?;
            let record = stamp(record, caller, &keys)?;
            let exists = list.iter().any(|p| {
                let realm = String::from_utf8_lossy(p.realm.as_bytes()).to_string();
                store_key(&p.name, &realm) == key
            });
            if exists {
                return Err(StoreError::conflict(format!(
                    "Principal or policy already exists: {}@{}",
                    entry.name, entry.realm
                )));
            }
            list.push(record);
            Ok(())
        })
    }

    /// Read-modify-write a principal under the write lock.
    pub(crate) fn update_record(
        &self,
        name: &PrincipalName,
        realm: &str,
        f: impl FnMut(&mut PrincipalRecord) -> Result<(), StoreError>,
    ) -> Result<PrincipalRecord, StoreError> {
        self.update_record_as(name, realm, f, None)
    }

    fn update_record_as(
        &self,
        name: &PrincipalName,
        realm: &str,
        mut f: impl FnMut(&mut PrincipalRecord) -> Result<(), StoreError>,
        caller: Option<&Caller>,
    ) -> Result<PrincipalRecord, StoreError> {
        let key = store_key(name, realm);
        self.modify(|list| {
            let pos = list
                .iter()
                .position(|p| {
                    let r = String::from_utf8_lossy(p.realm.as_bytes()).to_string();
                    store_key(&p.name, &r) == key
                })
                .ok_or_else(|| {
                    StoreError::not_found(format!("Principal {name}@{realm} does not exist"))
                })?;
            let keys = self.masters_in(list)?;
            let mut rec = self.decrypt_with(&list[pos], &keys)?;
            f(&mut rec)?;
            rec.mod_time = Some(kerberos_time(Utc::now().timestamp()));
            let mut record = self.to_record(
                &rec.entry,
                rec.last_pwd_change,
                rec.mod_time,
                Some(&list[pos]),
                &keys,
                rec.unlock,
            )?;
            if let Some(history) = &rec.password_history {
                let mut sp = stored_of(&record);
                sp.set_password_history(history)?;
                let lockout = lockout_of(&record);
                record = kdb_of(&sp)?;
                set_lockout(&mut record, lockout);
            }
            list[pos] = stamp(record, caller, &keys)?;
            Ok(rec)
        })
    }

    /// Insert a new policy under the write lock; `Conflict` if it exists.
    pub(crate) fn create_policy_record(&self, policy: Policy) -> Result<(), StoreError> {
        let record = policy_to_record(&policy)?;
        self.modify_file(|file| {
            let list = file.policies.get_or_insert_with(Vec::new);
            if list
                .iter()
                .any(|p| p.name.as_bytes() == record.name.as_bytes())
            {
                return Err(StoreError::conflict(format!(
                    "Principal or policy already exists: policy {}",
                    policy.name
                )));
            }
            list.push(record);
            Ok(())
        })
    }

    /// Read-modify-write a policy under the write lock.
    pub(crate) fn update_policy_record(
        &self,
        name: &str,
        mut f: impl FnMut(&mut Policy) -> Result<(), StoreError>,
    ) -> Result<Policy, StoreError> {
        self.modify_file(|file| {
            let pos = file
                .policies
                .iter()
                .flatten()
                .position(|p| p.name.as_bytes() == name.as_bytes())
                .ok_or_else(|| {
                    StoreError::not_found(format!("Policy \"{name}\" does not exist"))
                })?;
            let list = file.policies.as_mut().expect("found above");
            let mut policy = policy_from_record(&list[pos])?;
            f(&mut policy)?;
            list[pos] = policy_to_record(&policy)?;
            Ok(policy)
        })
    }

    /// Every principal with decrypted keys.
    pub fn list(&self) -> Result<Vec<PrincipalEntry>, StoreError> {
        self.refresh(false)?;
        let raws: Vec<KdbPrincipal> = self.read_cache().records.values().cloned().collect();
        raws.iter()
            .map(|r| self.decrypt_record(r).map(|rec| rec.entry))
            .collect()
    }
}

impl PrincipalStore for FileStore {
    fn lookup(
        &self,
        name: &PrincipalName,
        realm: &str,
    ) -> impl std::future::Future<Output = Result<Option<PrincipalEntry>, StoreError>> + Send {
        std::future::ready(self.get_record(name, realm).map(|r| r.map(|r| r.entry)))
    }
}

impl PolicyStore for FileStore {
    fn policy(
        &self,
        name: &str,
    ) -> impl std::future::Future<Output = Result<Option<Policy>, StoreError>> + Send {
        std::future::ready(self.get_policy(name))
    }
}

impl AuthStateStore for FileStore {
    fn auth_state(
        &self,
        name: &PrincipalName,
        realm: &str,
    ) -> impl std::future::Future<Output = Result<AuthState, StoreError>> + Send {
        std::future::ready(self.lockout_state(name, realm))
    }

    fn apply(
        &self,
        name: &PrincipalName,
        realm: &str,
        update: &AuthStateUpdate,
    ) -> impl std::future::Future<Output = Result<AuthState, StoreError>> + Send {
        std::future::ready(self.apply_lockout(name, realm, update))
    }
}

impl HealthCheck for FileStore {
    fn health(&self) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(
            self.refresh(false)
                .map_err(|e| StoreError::new(StoreErrorKind::Unavailable, e.message().to_string())),
        )
    }
}

/// The file backend applies each operation under its write lock; the futures
/// complete immediately.
impl AdminStore for FileStore {
    fn get_record(
        &self,
        name: &PrincipalName,
        realm: &str,
    ) -> impl std::future::Future<Output = Result<Option<PrincipalRecord>, StoreError>> + Send {
        std::future::ready(FileStore::get_record(self, name, realm))
    }

    fn create_principal(
        &self,
        entry: PrincipalEntry,
        last_pwd_change: Option<KerberosTime>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.create_record(entry, last_pwd_change))
    }

    fn update_principal<F>(
        &self,
        name: &PrincipalName,
        realm: &str,
        f: F,
    ) -> impl std::future::Future<Output = Result<PrincipalRecord, StoreError>> + Send
    where
        F: FnMut(&mut PrincipalRecord) -> Result<(), StoreError> + Send + 'static,
    {
        std::future::ready(self.update_record(name, realm, f))
    }

    fn delete_principal(
        &self,
        name: &PrincipalName,
        realm: &str,
    ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(self.delete(name, realm))
    }

    fn list_principals(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<PrincipalRecord>, StoreError>> + Send {
        std::future::ready(self.list_records())
    }

    fn list_principal_names(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<(PrincipalName, String)>, StoreError>> + Send
    {
        std::future::ready(self.principal_names())
    }

    fn get_policy(
        &self,
        name: &str,
    ) -> impl std::future::Future<Output = Result<Option<Policy>, StoreError>> + Send {
        std::future::ready(FileStore::get_policy(self, name))
    }

    fn create_policy(
        &self,
        policy: Policy,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.create_policy_record(policy))
    }

    fn update_policy<F>(
        &self,
        name: &str,
        f: F,
    ) -> impl std::future::Future<Output = Result<Policy, StoreError>> + Send
    where
        F: FnMut(&mut Policy) -> Result<(), StoreError> + Send + 'static,
    {
        std::future::ready(self.update_policy_record(name, f))
    }

    fn delete_policy(
        &self,
        name: &str,
    ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(FileStore::delete_policy(self, name))
    }

    fn list_policies(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<Policy>, StoreError>> + Send {
        std::future::ready(FileStore::list_policies(self))
    }
}

/// A [`FileStore`] writing for one kadmin client: new and modified
/// principals record it in `MOD_PRINC` and get its tl-data.
#[derive(Clone)]
pub struct FileCaller {
    store: Arc<FileStore>,
    caller: Option<Caller>,
}

impl FileCaller {
    /// Also add the client's tl-data to principals it creates or modifies.
    pub fn with_tl_data(mut self, tl: Vec<TlData>) -> Self {
        if let Some(caller) = &mut self.caller {
            caller.tl = tl;
        }
        self
    }
}

impl AdminStore for FileCaller {
    fn get_record(
        &self,
        name: &PrincipalName,
        realm: &str,
    ) -> impl std::future::Future<Output = Result<Option<PrincipalRecord>, StoreError>> + Send {
        std::future::ready(FileStore::get_record(&self.store, name, realm))
    }

    fn create_principal(
        &self,
        entry: PrincipalEntry,
        last_pwd_change: Option<KerberosTime>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.store.create_record_as(
            entry,
            last_pwd_change,
            self.caller.as_ref(),
        ))
    }

    fn update_principal<F>(
        &self,
        name: &PrincipalName,
        realm: &str,
        f: F,
    ) -> impl std::future::Future<Output = Result<PrincipalRecord, StoreError>> + Send
    where
        F: FnMut(&mut PrincipalRecord) -> Result<(), StoreError> + Send + 'static,
    {
        std::future::ready(
            self.store
                .update_record_as(name, realm, f, self.caller.as_ref()),
        )
    }

    fn delete_principal(
        &self,
        name: &PrincipalName,
        realm: &str,
    ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(self.store.delete(name, realm))
    }

    fn list_principals(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<PrincipalRecord>, StoreError>> + Send {
        std::future::ready(self.store.list_records())
    }

    fn list_principal_names(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<(PrincipalName, String)>, StoreError>> + Send
    {
        std::future::ready(self.store.principal_names())
    }

    fn get_policy(
        &self,
        name: &str,
    ) -> impl std::future::Future<Output = Result<Option<Policy>, StoreError>> + Send {
        std::future::ready(FileStore::get_policy(&self.store, name))
    }

    fn create_policy(
        &self,
        policy: Policy,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.store.create_policy_record(policy))
    }

    fn update_policy<F>(
        &self,
        name: &str,
        f: F,
    ) -> impl std::future::Future<Output = Result<Policy, StoreError>> + Send
    where
        F: FnMut(&mut Policy) -> Result<(), StoreError> + Send + 'static,
    {
        std::future::ready(self.store.update_policy_record(name, f))
    }

    fn delete_policy(
        &self,
        name: &str,
    ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(FileStore::delete_policy(&self.store, name))
    }

    fn list_policies(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<Policy>, StoreError>> + Send {
        std::future::ready(FileStore::list_policies(&self.store))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn create_and_open_with_a_named_master_key() {
        let path = std::env::temp_dir().join(format!("krb5-rs-named-km-{}", std::process::id()));
        let master =
            super::super::master_key_from_password_named("R", "kdc/master", "pw", 18).expect("key");
        FileStore::create_named(&path, "R", &master, &[18], "kdc/master").expect("create");
        FileStore::open_named(&path, &master, "kdc/master").expect("open named");
        assert!(FileStore::open(&path, &master).is_err());
        for f in [path.clone(), path.with_extension("lock")] {
            let _ = std::fs::remove_file(f);
        }
    }

    use super::*;
    use crate::kdc::kdb::master_key_from_password;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("krb5rs_file_{}_{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join("principal")
    }

    fn user(name: &str) -> PrincipalEntry {
        PrincipalEntry {
            name: PrincipalName::new_principal(name),
            realm: "R".into(),
            attributes: PrincipalAttributes::empty(),
            max_life: None,
            max_renewable_life: None,
            expiration: None,
            pw_expiration: None,
            keys: random_keys(1, &[18]).expect("keys"),
            allowed_to_delegate_to: Vec::new(),
            allowed_to_delegate_from: Vec::new(),
            require_auth: None,
            otp: None,
            pkinit_cert_match: None,
            session_enctypes: None,
            policy: None,
            security_epoch: 0,
            last_admin_unlock: None,
        }
    }

    #[test]
    fn writes_reread_the_master_key_list_another_store_changed() {
        use crate::kdc::kdb::mit::mkey::{
            add_new_mkey, entry_mkvno, lookup_actkvno, now, update_actkvno, use_mkey,
        };
        let path = temp("stale_masters");
        let master = master_key_from_password("R", "master", 18).expect("master");
        let a = FileStore::create(&path, "R", &master).expect("create");
        let b = FileStore::open(&path, &master).expect("open");
        a.create_record(user("alice"), None).expect("alice");
        let km = master_principal().expect("K/M");
        let second = master_key_from_password("R", "second", 18).expect("second");
        b.update_raw(&km, "R", |e, keys| {
            add_new_mkey(e, keys, &second)?;
            Ok(true)
        })
        .expect("add_mkey");
        b.update_raw(&km, "R", |e, _| {
            let mut list = lookup_actkvno(e)?;
            use_mkey(&mut list, 2, 0, now())?;
            update_actkvno(e, &list);
            Ok(true)
        })
        .expect("use_mkey");

        a.create_record(user("carol"), None).expect("carol");
        a.update_record(&PrincipalName::new_principal("alice"), "R", |r| {
            r.entry.keys = random_keys(2, &[18]).expect("keys");
            Ok(())
        })
        .expect("rekey alice");
        std::thread::sleep(FRESHNESS_INTERVAL);
        let mkvno = |n: &str| {
            b.raw_entries()
                .expect("entries")
                .into_iter()
                .find(|e| e.principal == PrincipalName::new_principal(n))
                .map(|e| entry_mkvno(&e).expect("mkvno"))
        };
        assert_eq!(mkvno("carol"), Some(2));
        assert_eq!(mkvno("alice"), Some(2));
    }

    #[tokio::test]
    async fn principal_names_match_the_full_listings() {
        let path = temp("names");
        let master = master_key_from_password("R", "master", 18).expect("master");
        let store = FileStore::create(&path, "R", &master).expect("create");
        for n in ["carol", "alice", "bob"] {
            store.create_record(user(n), None).expect("create");
        }
        let raw: Vec<_> = store
            .mit_entries()
            .expect("entries")
            .into_iter()
            .map(|e| (e.principal, e.realm))
            .collect();
        assert_eq!(store.principal_names().expect("names"), raw);
        let mut listed: Vec<_> = store
            .list_records()
            .expect("records")
            .into_iter()
            .map(|r| (r.entry.name, r.entry.realm))
            .collect();
        let mut names = AdminStore::list_principal_names(&store)
            .await
            .expect("names");
        listed.sort_by_cached_key(|(n, r)| unparse_name(n, r));
        names.sort_by_cached_key(|(n, r)| unparse_name(n, r));
        assert_eq!(names, listed);
    }

    #[test]
    fn password_changes_keep_mit_history_like_db2() {
        use crate::crypto::SaltType;
        use crate::kdc::kdb::admin::{Admin, PrincipalOptions};
        let path = temp("history");
        let master = master_key_from_password("R", "master", 18).expect("master");
        let store = FileStore::create(&path, "R", &master).expect("create");
        let admin = Admin::new(&store, vec![(18, SaltType::Normal)]);
        admin
            .add_policy(Policy {
                name: "hist".into(),
                pw_history_num: 3,
                ..Policy::default()
            })
            .expect("policy");
        let alice = PrincipalName::new_principal("alice");
        let opts = PrincipalOptions {
            policy: Some(Some("hist".into())),
            ..PrincipalOptions::default()
        };
        admin
            .add_principal(&alice, "R", Some("pw-0"), &opts)
            .expect("add");
        let cpw = |pw: &str| admin.change_password(&alice, "R", Some(pw), false);
        for pw in ["pw-a", "pw-b", "pw-c"] {
            cpw(pw).expect(pw);
        }
        // pw_history_num 3 keeps the two previous passwords plus the current.
        for pw in ["pw-a", "pw-b", "pw-c"] {
            let error = cpw(pw).expect_err(pw);
            assert_eq!(error.kind(), StoreErrorKind::Rejected, "{pw}: {error}");
            assert_eq!(error.message(), "Cannot reuse password");
        }
        // The history is kept in the file and dumped in KADM_DATA.
        let reopened = FileStore::open(&path, &master).expect("reopen");
        let history = reopened
            .get_record(&alice, "R")
            .expect("read")
            .expect("alice")
            .password_history
            .expect("history");
        assert_eq!(history.old_keys.len(), 2);
        let (entries, _) = reopened.dump_entries().expect("dump");
        let entry = entries
            .iter()
            .find(|e| e.principal == alice)
            .expect("alice dumped");
        let dumped = crate::kdc::kdb::mit::record_without_keys(entry).expect("record");
        assert_eq!(dumped.password_history, Some(history));
        assert_eq!(dumped.entry.policy.as_deref(), Some("hist"));
        cpw("pw-0").expect("dropped out of the history");
    }

    #[test]
    fn mit_dump_loads_into_and_dumps_from_the_file_store() {
        use crate::kdc::kdb::mit::dump::{read_dump, write_dump, DumpVersion, Record};
        let data = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/mit-dump/v7.dump"
        ))
        .expect("fixture");
        let (_, records, _) = read_dump(&data, "v7", None).expect("parse");
        let (mut entries, mut policies) = (Vec::new(), Vec::new());
        for record in records {
            match record {
                Record::Principal(entry) => entries.push(entry),
                Record::Policy(policy) => policies.push(policy),
            }
        }
        let names = |entries: &[MitEntry]| {
            entries
                .iter()
                .map(|e| unparse_name(&e.principal, &e.realm))
                .collect::<Vec<_>>()
        };
        let realm = "DUMP.TEST";
        let master = master_key_from_password(realm, "master-password-for-dump-fixtures", 18)
            .expect("master");
        let path = temp("dump");
        assert!(FileStore::load_dump(
            &path, realm, &master, &entries, &policies, true, false, None
        )
        .is_err());
        FileStore::load_dump(
            &path, realm, &master, &entries, &policies, false, false, None,
        )
        .expect("load");
        assert!(!path.with_file_name("principal~").exists());

        let store = FileStore::open(&path, &master).expect("open");
        assert!(store
            .get_record(&PrincipalName::new_principal("alice"), realm)
            .expect("alice")
            .is_some());
        let (dumped, dumped_policies) = store.dump_entries().expect("dump");
        assert_eq!(names(&dumped), names(&entries));
        for (ours, theirs) in dumped.iter().zip(&entries) {
            assert_eq!(ours.key_data.len(), theirs.key_data.len());
            assert_eq!(ours.attributes, theirs.attributes);
        }
        let policy_names = |p: &[MitPolicy]| p.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
        assert_eq!(policy_names(&dumped_policies), policy_names(&policies));
        let text = write_dump(DumpVersion::R111, &dumped, &dumped_policies);
        let (_, reread, _) = read_dump(&text, "ours", None).expect("reread");
        assert_eq!(reread.len(), entries.len() + policies.len());

        drop(store);
        FileStore::load_dump(
            &path,
            realm,
            &master,
            &entries[1..2],
            &[],
            true,
            false,
            None,
        )
        .expect("update");
        let (after_update, after_update_policies) = FileStore::open(&path, &master)
            .expect("open")
            .dump_entries()
            .expect("dump");
        assert_eq!(after_update.len(), entries.len());
        assert_eq!(after_update_policies.len(), policies.len());
        FileStore::load_dump(
            &path,
            realm,
            &master,
            &entries[..2],
            &[],
            false,
            false,
            None,
        )
        .expect("replace");
        let (replaced, replaced_policies) = FileStore::open(&path, &master)
            .expect("open")
            .dump_entries()
            .expect("dump");
        assert_eq!(names(&replaced), names(&entries[..2]));
        assert!(replaced_policies.is_empty());
    }

    #[test]
    fn writes_log_their_changes_and_replicas_replay_them() {
        use crate::kdc::kdb::mit::ulog::UpdateStatus;
        let path = temp("ulog");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let iprop = IpropConfig {
            enabled: true,
            logfile: path.with_extension("ulog"),
            ulogsize: 100,
        };
        let primary = FileStore::create(&path, "R", &master)
            .expect("create")
            .with_iprop(&iprop)
            .expect("ulog");
        let replica_path = path.with_file_name("replica");
        let (entries, policies) = primary.dump_entries().expect("dump");
        FileStore::load_dump(
            &replica_path,
            "R",
            &master,
            &entries,
            &policies,
            false,
            false,
            None,
        )
        .expect("load");
        let replica = FileStore::open(&replica_path, &master)
            .expect("open")
            .with_iprop(&IpropConfig {
                logfile: replica_path.with_extension("ulog"),
                ..iprop.clone()
            })
            .expect("replica ulog");
        let log = primary.ulog().expect("ulog");
        let start = log.get_last().expect("last");
        let (alice, bob) = (
            PrincipalName::new_principal("alice"),
            PrincipalName::new_principal("bob"),
        );
        let changed = Some(kerberos_time(1_700_000_000));
        primary
            .create_record(user("alice"), changed)
            .expect("alice");
        primary.create_record(user("bob"), changed).expect("bob");
        primary
            .update_record(&alice, "R", |r| {
                r.entry.max_life = Some(std::time::Duration::from_secs(3600));
                Ok(())
            })
            .expect("modify");
        assert!(primary.delete(&bob, "R").expect("delete"));

        let (status, updates, _) = log.get_entries(&start).expect("entries");
        assert_eq!(status, UpdateStatus::Ok);
        let names: Vec<_> = updates
            .iter()
            .map(|u| (u.princ_name.clone(), u.deleted))
            .collect();
        assert_eq!(
            names,
            [
                (b"alice@R".to_vec(), false),
                (b"bob@R".to_vec(), false),
                (b"alice@R".to_vec(), false),
                (b"bob@R".to_vec(), true),
            ]
        );
        replica.replay_updates(&updates).expect("replay");
        assert_eq!(
            replica.mit_entry(&alice, "R").expect("replica alice"),
            primary.mit_entry(&alice, "R").expect("primary alice")
        );
        assert_eq!(replica.mit_entry(&bob, "R").expect("bob"), None);
        let replica_log = replica.ulog().expect("replica ulog");
        assert_eq!(
            replica_log.get_last().expect("last").sno,
            log.get_last().expect("last").sno
        );

        primary
            .create_policy_record(Policy {
                name: "p".into(),
                ..Policy::default()
            })
            .expect("policy");
        let header = log.header().expect("header");
        assert_eq!((header.num, header.last_sno), (1, 1));
    }

    #[test]
    fn a_replayed_batch_matches_replaying_each_update_alone() {
        let path = temp("batch");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let iprop = |p: &Path| IpropConfig {
            enabled: true,
            logfile: p.with_extension("ulog"),
            ulogsize: 100,
        };
        let primary = FileStore::create(&path, "R", &master)
            .expect("create")
            .with_iprop(&iprop(&path))
            .expect("ulog");
        let changed = Some(kerberos_time(1_700_000_000));
        for name in ["alice", "bob", "carol"] {
            primary.create_record(user(name), changed).expect("create");
        }
        let (entries, policies) = primary.dump_entries().expect("dump");
        let log = primary.ulog().expect("ulog");
        let start = log.get_last().expect("last");
        let replicas: Vec<FileStore> = ["batched", "single"]
            .iter()
            .map(|tag| {
                let p = path.with_file_name(tag);
                FileStore::load_dump(&p, "R", &master, &entries, &policies, false, false, None)
                    .expect("load");
                FileStore::open(&p, &master)
                    .expect("open")
                    .with_iprop(&iprop(&p))
                    .expect("replica ulog")
            })
            .collect();
        let (alice, bob) = (
            PrincipalName::new_principal("alice"),
            PrincipalName::new_principal("bob"),
        );
        primary
            .update_record(&alice, "R", |r| {
                r.entry.max_life = Some(std::time::Duration::from_secs(3600));
                Ok(())
            })
            .expect("modify");
        primary.create_record(user("dave"), changed).expect("dave");
        assert!(primary.delete(&bob, "R").expect("delete"));
        primary
            .update_record(&alice, "R", |r| {
                r.entry.max_life = Some(std::time::Duration::from_secs(7200));
                Ok(())
            })
            .expect("modify again");
        let (_, updates, _) = log.get_entries(&start).expect("entries");
        assert_eq!(updates.len(), 4);

        replicas[0].replay_updates(&updates).expect("batch");
        for upd in &updates {
            replicas[1]
                .replay_updates(std::slice::from_ref(upd))
                .expect("single");
        }
        let (_, batched) = read_file(replicas[0].path()).expect("batched");
        let (_, single) = read_file(replicas[1].path()).expect("single");
        assert_eq!(batched, single);
        assert_eq!(
            batched.principals.iter().map(name_of).collect::<Vec<_>>(),
            single.principals.iter().map(name_of).collect::<Vec<_>>()
        );
        assert_eq!(replicas[0].serial(), replicas[1].serial());
        assert_eq!(
            replicas[0].mit_entry(&alice, "R").expect("replica alice"),
            primary.mit_entry(&alice, "R").expect("primary alice")
        );
        assert_eq!(
            replicas[0]
                .ulog()
                .expect("ulog")
                .get_last()
                .expect("last")
                .sno,
            log.get_last().expect("last").sno
        );
    }

    #[test]
    fn serial_starts_at_one_and_increments_on_every_write() {
        let path = temp("serial");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let store = FileStore::create(&path, "R", &master).expect("create");
        assert_eq!(store.serial(), 1);
        store.put(user("a")).expect("put");
        assert_eq!(store.serial(), 2);
        store
            .delete(&PrincipalName::new_principal("a"), "R")
            .expect("delete");
        assert_eq!(store.serial(), 3);
        assert_eq!(FileStore::open(&path, &master).expect("open").serial(), 3);
    }

    #[test]
    fn a_file_without_a_serial_loads_as_zero_and_gets_one_on_the_next_write() {
        let path = temp("legacy");
        let master = master_key_from_password("R", "m", 18).expect("master");
        drop(FileStore::create(&path, "R", &master).expect("create"));
        let (_, mut file) = read_file(&path).expect("read");
        file.serial = None;
        write_atomic(&path, &file).expect("rewrite without serial");

        let store = FileStore::open(&path, &master).expect("old file opens");
        assert_eq!(store.serial(), 0);
        store.put(user("a")).expect("put");
        assert_eq!(store.serial(), 1);
        assert!(store
            .get_record(&PrincipalName::new_principal("a"), "R")
            .expect("record")
            .is_some());
    }

    #[test]
    fn a_truncated_image_is_corrupt() {
        let path = temp("truncated");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let mut bytes = MAGIC.to_vec();
        bytes.extend([0x30, 0x82, 0x01]);
        std::fs::write(&path, bytes).expect("write truncated image");

        let error = match FileStore::open(&path, &master) {
            Ok(_) => panic!("truncated database unexpectedly opened"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), StoreErrorKind::Corrupt);
    }

    #[test]
    fn an_incorrect_master_key_is_a_backend_error() {
        let path = temp("wrong-master");
        let master = master_key_from_password("R", "m", 18).expect("master");
        drop(FileStore::create(&path, "R", &master).expect("create"));
        let wrong = master_key_from_password("R", "wrong", 18).expect("wrong key");

        let error = match FileStore::open(&path, &wrong) {
            Ok(_) => panic!("database opened with wrong master key"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), StoreErrorKind::Backend);
        assert!(error.message().contains("incorrect master key"));
    }

    fn failure(stamp: i64) -> AuthStateUpdate {
        AuthStateUpdate::Failure {
            stamp,
            failcnt_interval: 0,
            last_admin_unlock: None,
        }
    }

    #[test]
    fn reads_under_the_write_lock_see_writes_committed_before_it() {
        let path = temp("write_lock_fresh");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let a = FileStore::create(&path, "R", &master).expect("create");
        let b = FileStore::open(&path, &master).expect("open");
        assert_eq!(b.export_records().expect("export").0.len(), 2);
        a.create_record(user("late"), None).expect("late");
        let _lock = b.write_lock().expect("lock");
        assert_eq!(b.export_records().expect("export").0.len(), 3);
    }

    #[test]
    fn lockout_fields_persist_in_the_entry_like_db2() {
        let path = temp("lockout");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let store = FileStore::create(&path, "R", &master).expect("create");
        let a = PrincipalName::new_principal("a");
        store.put(user("a")).expect("put");
        assert_eq!(
            store.lockout_state(&a, "R").expect("state"),
            AuthState::default()
        );

        store.apply_lockout(&a, "R", &failure(100)).expect("fail");
        let after = store.apply_lockout(&a, "R", &failure(200)).expect("fail");
        assert_eq!((after.fail_count, after.last_failed), (2, 200));

        let reopened = FileStore::open(&path, &master).expect("open");
        assert_eq!(reopened.lockout_state(&a, "R").expect("state"), after);
        let raw = reopened.mit_entry(&a, "R").expect("entry").expect("a");
        assert_eq!(
            (raw.fail_auth_count, raw.last_failed, raw.last_success),
            (2, 200, 0)
        );
        let (dumped, _) = reopened.dump_entries().expect("dump");
        let dumped = dumped.iter().find(|e| e.principal == a).expect("a dumped");
        assert_eq!((dumped.fail_auth_count, dumped.last_failed), (2, 200));

        let success = AuthStateUpdate::Success {
            stamp: 300,
            clear_failures: true,
            record_success: true,
        };
        reopened.apply_lockout(&a, "R", &success).expect("success");
        std::thread::sleep(FRESHNESS_INTERVAL);
        let state = store.lockout_state(&a, "R").expect("state");
        assert_eq!(
            (state.fail_count, state.last_failed, state.last_success),
            (0, 200, 300)
        );
    }

    #[test]
    fn lockout_update_of_a_missing_principal_writes_nothing() {
        let path = temp("lockout_missing");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let store = FileStore::create(&path, "R", &master).expect("create");
        let serial = store.serial();
        let gone = PrincipalName::new_principal("gone");
        assert_eq!(
            store
                .apply_lockout(&gone, "R", &failure(100))
                .expect("apply"),
            AuthState::default()
        );
        assert_eq!(store.serial(), serial);
    }

    #[test]
    fn lockout_update_waits_for_another_writer() {
        let path = temp("lockout_wait");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let store = Arc::new(FileStore::create(&path, "R", &master).expect("create"));
        let a = PrincipalName::new_principal("a");
        store.put(user("a")).expect("put");
        let lock = sibling(&path, ".lock");
        std::fs::write(&lock, b"").expect("hold lock");
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            std::fs::remove_file(&lock).expect("release");
        });
        let state = store.apply_lockout(&a, "R", &failure(100)).expect("waited");
        releaser.join().expect("join");
        assert_eq!(state.fail_count, 1);
    }

    #[test]
    fn rekey_and_unlock_zero_the_failure_count_other_changes_keep_it() {
        let path = temp("lockout_admin");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let store = FileStore::create(&path, "R", &master).expect("create");
        let a = PrincipalName::new_principal("a");
        store.put(user("a")).expect("put");
        store.apply_lockout(&a, "R", &failure(100)).expect("fail");

        store
            .update_record(&a, "R", |rec| {
                rec.entry.max_life = Some(std::time::Duration::from_secs(3600));
                Ok(())
            })
            .expect("modprinc");
        let kept = store.lockout_state(&a, "R").expect("state");
        assert_eq!((kept.fail_count, kept.last_failed), (1, 100));

        store
            .update_record(&a, "R", |rec| {
                rec.entry.last_admin_unlock = Some(kerberos_time(500));
                rec.unlock = true;
                Ok(())
            })
            .expect("unlock");
        let unlocked = store.lockout_state(&a, "R").expect("state");
        assert_eq!((unlocked.fail_count, unlocked.last_failed), (0, 100));

        store.apply_lockout(&a, "R", &failure(600)).expect("fail");
        store
            .update_record(&a, "R", |rec| {
                rec.entry.keys = random_keys(2, &[18]).expect("keys");
                Ok(())
            })
            .expect("cpw");
        let rekeyed = store.lockout_state(&a, "R").expect("state");
        assert_eq!((rekeyed.fail_count, rekeyed.last_failed), (0, 600));
    }

    #[test]
    fn only_an_unlock_request_zeroes_a_same_second_failure_count() {
        let path = temp("lockout_reunlock");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let store = FileStore::create(&path, "R", &master).expect("create");
        let a = PrincipalName::new_principal("a");
        store.create_record(user("a"), None).expect("a");
        let now = Utc::now().timestamp();
        store
            .update_record(&a, "R", |r| {
                r.entry.last_admin_unlock = Some(kerberos_time(now));
                r.unlock = true;
                Ok(())
            })
            .expect("unlock");
        store.apply_lockout(&a, "R", &failure(now)).expect("fail");
        assert_eq!(store.lockout_state(&a, "R").expect("state").fail_count, 1);
        store
            .update_record(&a, "R", |r| {
                r.entry.max_life = Some(std::time::Duration::from_secs(3600));
                Ok(())
            })
            .expect("ordinary edit");
        assert_eq!(store.lockout_state(&a, "R").expect("state").fail_count, 1);
        store
            .update_record(&a, "R", |r| {
                r.entry.last_admin_unlock = Some(kerberos_time(now));
                r.unlock = true;
                Ok(())
            })
            .expect("unlock again");
        assert_eq!(store.lockout_state(&a, "R").expect("state").fail_count, 0);
    }

    #[test]
    fn load_takes_dumped_lockout_fields_and_merge_nra_keeps_the_current_ones() {
        let path = temp("lockout_load");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let store = FileStore::create(&path, "R", &master).expect("create");
        let a = PrincipalName::new_principal("a");
        store.put(user("a")).expect("put");
        store.apply_lockout(&a, "R", &failure(100)).expect("fail");
        let (mut entries, policies) = store.dump_entries().expect("dump");
        let dumped = entries.iter_mut().find(|e| e.principal == a).expect("a");
        dumped.fail_auth_count = 3;
        dumped.last_failed = 700;
        drop(store);

        FileStore::load_dump(&path, "R", &master, &entries, &policies, false, true, None)
            .expect("merge_nra load");
        let store = FileStore::open(&path, &master).expect("open");
        let merged = store.lockout_state(&a, "R").expect("state");
        assert_eq!((merged.fail_count, merged.last_failed), (1, 100));
        drop(store);

        FileStore::load_dump(&path, "R", &master, &entries, &policies, false, false, None)
            .expect("load");
        let store = FileStore::open(&path, &master).expect("open");
        let loaded = store.lockout_state(&a, "R").expect("state");
        assert_eq!((loaded.fail_count, loaded.last_failed), (3, 700));
    }

    #[test]
    fn replayed_iprop_updates_keep_the_replica_lockout_fields() {
        let path = temp("lockout_replay");
        let master = master_key_from_password("R", "m", 18).expect("master");
        let iprop = IpropConfig {
            enabled: true,
            logfile: path.with_extension("ulog"),
            ulogsize: 100,
        };
        let primary = FileStore::create(&path, "R", &master)
            .expect("create")
            .with_iprop(&iprop)
            .expect("ulog");
        let a = PrincipalName::new_principal("a");
        primary.create_record(user("a"), None).expect("a");
        let replica_path = path.with_file_name("replica");
        let (entries, policies) = primary.dump_entries().expect("dump");
        FileStore::load_dump(
            &replica_path,
            "R",
            &master,
            &entries,
            &policies,
            false,
            false,
            None,
        )
        .expect("load");
        let replica = FileStore::open(&replica_path, &master)
            .expect("open")
            .with_iprop(&IpropConfig {
                logfile: replica_path.with_extension("ulog"),
                ..iprop.clone()
            })
            .expect("replica ulog");
        replica.apply_lockout(&a, "R", &failure(100)).expect("fail");

        let log = primary.ulog().expect("ulog");
        let start = log.get_last().expect("last");
        primary
            .update_record(&a, "R", |r| {
                r.entry.max_life = Some(std::time::Duration::from_secs(3600));
                Ok(())
            })
            .expect("modify");
        let (_, updates, _) = log.get_entries(&start).expect("entries");
        assert_eq!(updates.len(), 1);
        replica.replay_updates(&updates).expect("replay");
        let raw = replica.mit_entry(&a, "R").expect("entry").expect("a");
        assert_eq!((raw.fail_auth_count, raw.last_failed), (1, 100));
        assert_eq!(raw.max_life, 3600);
    }
}
