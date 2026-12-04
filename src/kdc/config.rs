//! kdc.conf realm configuration (MIT kdc/main.c:240-330 and 600-700,
//! lib/apputils/net-server.c listen syntax, include/osconf.hin defaults).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

use super::KdcConfig;
use crate::crypto::{enctype_from_name, parse_enctype_list, parse_keysalt_list, SaltType};
use crate::profile::{Profile, ProfileError};
use crate::types::KerberosTime;

/// MIT `KRB5_DEFAULT_SUPPORTED_ENCTYPES` (osconf.hin:109-111).
const DEFAULT_SUPPORTED_ENCTYPES: &str =
    "aes256-cts-hmac-sha1-96:normal aes128-cts-hmac-sha1-96:normal";
/// MIT `KDC_DIR` (osconf.hin:72, the default `LOCALSTATEDIR` is `/usr/local/var`).
/// Packagers set `KRB5RS_KDC_DIR` at build time, as distributions configure
/// MIT with `--localstatedir` (RHEL: `/var/kerberos/krb5kdc`).
pub const KDC_DIR: &str = match option_env!("KRB5RS_KDC_DIR") {
    Some(dir) => dir,
    None => "/usr/local/var/krb5kdc",
};

/// MIT `DEFAULT_KDC_PROFILE` (osconf.hin): `KDC_DIR/kdc.conf`.
pub fn default_kdc_profile() -> PathBuf {
    std::path::Path::new(KDC_DIR).join("kdc.conf")
}
/// MIT `DEFAULT_KDC_PORTLIST` (osconf.hin:99).
const DEFAULT_KDC_PORTLIST: &str = "88";
/// MIT `KRB5_DEFAULT_PORT`.
const DEFAULT_PORT: u16 = 88;
/// MIT `MAX_DGRAM_SIZE` (osconf.hin:113).
const MAX_DGRAM_SIZE: usize = 65536;

/// `DEF_ULOGENTRIES` (`include/kdb_log.h:42`).
const DEF_ULOGENTRIES: u32 = 1000;
/// MIT `KRB5_KDB_MAX_LIFE` / `KRB5_KDB_MAX_RLIFE` (k5-int.h:132-133), seconds.
const DEFAULT_MAX_LIFE: i32 = 24 * 3600;
const DEFAULT_MAX_RENEWABLE_LIFE: i32 = 7 * 24 * 3600;
/// Default `clockskew` (krb5.conf `[libdefaults]`).
const DEFAULT_CLOCKSKEW: i32 = 300;

/// Configuration error.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A profile value could not be parsed.
    #[error("profile error: {0}")]
    Profile(#[from] ProfileError),
    /// A value is present but unusable.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// kdc.conf `[realms]` keys of the removed `KRB5RS-PROP-1` pull protocol.
const REMOVED_KPROP_KEYS: [&str; 9] = [
    "kprop_listen",
    "kprop_primary",
    "kprop_primary_kdc",
    "kprop_service",
    "kprop_client",
    "kprop_keytab",
    "kprop_password_file",
    "kprop_poll_interval",
    "kprop_acl",
];

/// Reject the removed `kprop_*` keys: propagation is MIT `kprop`/`kpropd`
/// push now, configured on their command lines as in MIT.
fn reject_removed_kprop_keys(kdc_conf: &Profile, realm: &str) -> Result<(), ConfigError> {
    let found: Vec<&str> = REMOVED_KPROP_KEYS
        .iter()
        .copied()
        .filter(|k| !kdc_conf.get_values(&["realms", realm, k]).is_empty())
        .collect();
    if found.is_empty() {
        return Ok(());
    }
    Err(ConfigError::Invalid(format!(
        "{} in [realms] {realm} belonged to the removed KRB5RS-PROP-1 pull protocol; \
         remove them and propagate with krb5-rs-kprop on the primary and \
         krb5-rs-kpropd on each replica (MIT kprop/kpropd)",
        found.join(", ")
    )))
}

/// The realm's database module (`[dbmodules]`, selected by the realm's
/// `database_module`, default the realm name; MIT kdb5.c `get_conf_section`).
/// Without `db_library` the built-in file database is used.
#[derive(Debug, Clone, Default)]
pub struct DbModuleConfig {
    /// `db_library`: the plug-in serving the data (for example `klmdb` or
    /// `krb5-rs-turso`). With no `db_library`, the file store is used.
    pub library: Option<String>,
    /// Every other key of the section, for the plug-in to interpret
    /// (`replica_path`, `turso_pool_size`, ...).
    pub options: std::collections::BTreeMap<String, String>,
    /// `[dbmodules] db_module_dir`: directories searched for a
    /// `db_library` that is not built in, before the default one
    /// (kdb5.c:409-443).
    pub module_dirs: Vec<std::path::PathBuf>,
    /// The `[dbmodules]` subsection name (`database_module`, default the
    /// realm name).
    pub section: String,
    /// db2's `-x hash=` argument: create the principal database as a hash
    /// file instead of a btree (`kdb_db2.c:237-238`).
    pub db2_hash: bool,
}

impl DbModuleConfig {
    /// The value of option `key`.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(String::as_str)
    }

    /// The error for a `db_library` that is not built in. MIT's
    /// `load_library` looks for `<name>.so` in `db_module_dir`, then in
    /// the default directory; a shared library found there can't be
    /// loaded here, since KDB modules are built in.
    pub fn unknown_library_error(&self, name: &str) -> String {
        let found = self
            .module_dirs
            .iter()
            .chain(std::iter::once(&std::path::PathBuf::from(
                DEFAULT_KDB_LIB_PATH,
            )))
            .flat_map(|d| [d.join(format!("{name}.so")), d.join(name)])
            .find(|p| p.is_file());
        match found {
            Some(path) => format!(
                "Unable to load requested database module '{name}': {} is a shared \
                 library, and only built-in database modules can be loaded",
                path.display()
            ),
            None => format!("Unable to find requested database type: {name}"),
        }
    }
}

/// MIT's default KDB module directory (`DEFAULT_KDB_LIB_PATH`).
const DEFAULT_KDB_LIB_PATH: &str = "/usr/local/lib/krb5/plugins/kdb";

/// Keys of a `[dbmodules]` section that plug-ins may read.
const DBMODULE_OPTION_KEYS: &[&str] = &[
    "database_name",
    "mapsize",
    "max_readers",
    "nosync",
    "replica_path",
    "turso_pool_size",
    "turso_checkpoint_threshold",
    "turso_passive_checkpoint",
    "turso_max_retries",
    "cockroach_url",
    "cockroach_ca",
    "cockroach_cert",
    "cockroach_key",
    "cockroach_pool_size",
    "cockroach_pool_idle_timeout",
    "cockroach_connect_timeout",
    "cockroach_statement_timeout",
    "cockroach_transaction_timeout",
    "cockroach_insecure",
    "ldap_kerberos_container_dn",
    "ldap_kdc_dn",
    "ldap_kadmind_dn",
    "ldap_service_password_file",
    "ldap_servers",
    "ldap_conns_per_server",
    "ldap_kdc_sasl_mech",
    "ldap_kdc_sasl_authcid",
    "ldap_kdc_sasl_authzid",
    "ldap_kdc_sasl_realm",
    "ldap_kadmind_sasl_mech",
    "ldap_kadmind_sasl_authcid",
    "ldap_kadmind_sasl_authzid",
    "ldap_kadmind_sasl_realm",
    "disable_last_success",
    "disable_lockout",
    "replication_read",
    "replication_poll_interval",
    "replication_batch_limit",
    "replication_retry_min",
    "replication_retry_max",
    "replication_rebuild",
    "replication_heartbeat_interval",
    "replication_bucket_width",
    "kdc_id",
    "region",
    "consistency_mode",
    "max_staleness",
    "authoritative_timeout",
    "metrics_listen",
];

/// The klmdb `db_args` flags (`-x temporary`, `-x merge_nra`) of MIT
/// `configure_context` (`plugins/kdb/lmdb/kdb_lmdb.c:156-168`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DbArgs {
    /// `temporary`: write to a new database that a load promotes.
    pub temporary: bool,
    /// `merge_nra`: keep the existing lockout attributes on load.
    pub merge_nra: bool,
}

/// Everything the KDC needs to know about one realm.
///
/// `database_name` is the base path used by the selected database module.
#[derive(Debug, Clone)]
pub struct RealmConfig {
    /// KDC behaviour settings.
    pub kdc: KdcConfig,
    /// Path of the principal database (`database_name`).
    pub database_name: PathBuf,
    /// Path of the master key stash (`key_stash_file`).
    pub key_stash_file: PathBuf,
    /// `[realms] master_key_name`: the master key principal's name without
    /// the realm, default `K/M` (`KRB5_KDB_M_NAME`, kdc/main.c:246-252,
    /// alt_prof.c:538).
    pub master_key_name: String,
    /// Master key enctype (`master_key_type`).
    pub master_key_type: i32,
    /// Key/salt combinations generated for new keys (`supported_enctypes`).
    pub supported_keysalts: Vec<(i32, SaltType)>,
    /// `default_principal_expiration` from the realm section
    /// (`lib/kadm5/alt_prof.c:580-594`, `include/k5-int.h:199`).
    pub default_principal_expiration: Option<KerberosTime>,
    /// `max_renewable_life` as kadmind reads it for new principals: unlike
    /// the KDC it defaults to zero (`lib/kadm5/alt_prof.c:577-578`).
    pub admin_max_renewable_life: Duration,
    /// `default_principal_flags`, parsed like `alt_prof.c:596-632`: flag
    /// specs separated by commas or whitespace, stopping at the first
    /// invalid one.
    pub default_principal_flags: u32,
    /// UDP listen addresses (`kdc_listen` / `kdc_ports`).
    pub udp_listen: Vec<SocketAddr>,
    /// TCP listen addresses (`kdc_tcp_listen` / `kdc_tcp_ports`, defaulting
    /// to the UDP list as in kdc/main.c:969-971).
    pub tcp_listen: Vec<SocketAddr>,
    /// UNIX domain socket paths: the pathnames in `kdc_listen`
    /// (kdc/main.c:966, net-server.c:399-409).
    pub unix_listen: Vec<PathBuf>,
    /// `[kdcdefaults] kdc_tcp_listen_backlog`, default 5
    /// (`DEFAULT_TCP_LISTEN_BACKLOG`, kdc/main.c:639-644).
    pub tcp_listen_backlog: u32,
    /// The database module (`[dbmodules]`).
    pub db_module: DbModuleConfig,
    /// Incremental propagation settings.
    pub iprop: IpropConfig,
}

/// The `iprop_*` realm settings (`lib/kadm5/alt_prof.c`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpropConfig {
    /// `iprop_enable`, default false.
    pub enabled: bool,
    /// `iprop_logfile`, default `<database_name>.ulog`.
    pub logfile: PathBuf,
    /// `iprop_ulogsize`, default 1000 entries.
    pub ulogsize: u32,
}

/// The realm to serve when none is given: the only `[realms]` subsection of
/// Why the OTP module fails to initialize (`otp_init`), for the KDC to log
/// as `kdc_preauth.c:212-218` does before skipping it.
pub fn otp_config_error(kdc_conf: &Profile, krb5_conf: Option<&Profile>) -> Option<String> {
    super::otp::token_types(kdc_conf, krb5_conf, std::path::Path::new(KDC_DIR)).err()
}

/// kdc.conf, else krb5.conf `[libdefaults] default_realm`.
pub fn default_realm(kdc_conf: &Profile, krb5_conf: Option<&Profile>) -> Option<String> {
    let realms = kdc_conf.subsection_names(&["realms"]);
    if let [only] = realms.as_slice() {
        return Some(only.clone());
    }
    krb5_conf.and_then(|p| p.get_string(&["libdefaults", "default_realm"]))
}

/// `kdc_listen`, falling back to the old `kdc_ports` name
/// (kdc/main.c:256-266, 621-627).
fn listen_setting(kdc_conf: &Profile, realm: &str, new: &str, old: &str) -> Option<String> {
    let at = |section: &[&str], key: &str| {
        let mut path = section.to_vec();
        path.push(key);
        kdc_conf.get_string(&path)
    };
    at(&["realms", realm], new)
        .or_else(|| at(&["realms", realm], old))
        .or_else(|| at(&["kdcdefaults"], new))
        .or_else(|| at(&["kdcdefaults"], old))
}

/// The pathnames in a listen specifier list, which name UNIX domain
/// sockets (net-server.c:399-409).
pub fn parse_listen_paths(s: &str) -> Vec<PathBuf> {
    s.split([',', ';', ' '])
        .filter(|t| t.starts_with('/'))
        .map(PathBuf::from)
        .collect()
}

/// Parse one MIT listen specifier list (net-server.c:381-430 with
/// ADDRESSES_DELIM ",; " and `k5_parse_host_string`,
/// parse_host_string.c:70-130): `port`, `host`, `host:port`, `[v6]:port`.
/// A bare port or no host binds both wildcard addresses (getaddrinfo with
/// AI_PASSIVE, net-server.c:956-957). Pathnames are skipped.
pub fn parse_listen_addresses(s: &str, default_port: u16) -> Result<Vec<SocketAddr>, ConfigError> {
    let bad = |t: &str| ConfigError::Invalid(format!("bad listen address {t:?}"));
    let mut out: Vec<SocketAddr> = Vec::new();
    for token in s.split([',', ';', ' ']).filter(|t| !t.is_empty()) {
        if token.starts_with('/') {
            continue;
        }
        let (host, port): (Option<&str>, &str) = if token.bytes().all(|b| b.is_ascii_digit()) {
            (None, token)
        } else if let Some(rest) = token.strip_prefix('[') {
            let (h, after) = rest.split_once(']').ok_or_else(|| bad(token))?;
            (Some(h), after.strip_prefix(':').unwrap_or(""))
        } else {
            match token.split_once(':') {
                Some((h, p)) if !h.is_empty() => (Some(h), p),
                Some(_) => return Err(bad(token)),
                None => (Some(token), ""),
            }
        };
        let port: u16 = if port.is_empty() {
            default_port
        } else {
            port.parse().map_err(|_| bad(token))?
        };
        let addrs: Vec<SocketAddr> = match host {
            None => vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            ],
            Some(h) => match h.parse::<IpAddr>() {
                Ok(ip) => vec![SocketAddr::new(ip, port)],
                Err(_) => (h, port)
                    .to_socket_addrs()
                    .map_err(|_| bad(token))?
                    .collect(),
            },
        };
        for a in addrs {
            if !out.contains(&a) {
                out.push(a);
            }
        }
    }
    Ok(out)
}

impl RealmConfig {
    /// Apply `-x` database arguments as the module's `configure_context`
    /// does: `dbname=PATH` replaces `database_name`, `temporary` and
    /// `merge_nra` are returned, and anything else is refused
    /// (`plugins/kdb/lmdb/kdb_lmdb.c:146-168`). The file store takes db2's
    /// arguments (`plugins/kdb/db2/kdb_db2.c:222-247`): `hash=`, `unlockiter`
    /// and `lockiter` choose db2 access methods and change nothing there.
    pub fn apply_db_args(&mut self, args: &[String]) -> Result<DbArgs, String> {
        // kldap parses its own arguments (`krb5_ldap_parse_db_params`).
        if self.db_module.library.as_deref() == Some("kldap") {
            return Ok(DbArgs::default());
        }
        let db2 = matches!(
            self.db_module.library.as_deref(),
            Some("krb5-rs-file" | "db2")
        );
        let mut flags = DbArgs::default();
        for arg in args {
            // `get_db_opt`: an option is the text before `=`.
            let (opt, val) = match arg.split_once('=') {
                Some((opt, val)) => (Some(opt), val),
                None => (None, arg.as_str()),
            };
            match (opt, val) {
                (Some("dbname"), path) => self.database_name = PathBuf::from(path),
                (None, "temporary") => flags.temporary = true,
                (None, "merge_nra") => flags.merge_nra = true,
                (Some("hash"), _) if db2 => self.db_module.db2_hash = true,
                (None, "unlockiter" | "lockiter") if db2 => {}
                _ if db2 => {
                    return Err(format!(
                        "Unsupported argument \"{}\" for db2",
                        opt.unwrap_or(val)
                    ))
                }
                _ => return Err(format!("Unsupported argument \"{arg}\" for LMDB")),
            }
        }
        Ok(flags)
    }

    /// Build the configuration for `realm` (kdc/main.c `init_realm` and
    /// `initialize_realms`). `krb5_conf` supplies `[libdefaults]`
    /// `clockskew` and `permitted_enctypes`; kdc.conf is used if absent.
    pub fn from_profiles(
        kdc_conf: &Profile,
        krb5_conf: Option<&Profile>,
        realm: &str,
    ) -> Result<Self, ConfigError> {
        let r = |key: &str| kdc_conf.get_string(&["realms", realm, key]);
        let libdefaults = krb5_conf.unwrap_or(kdc_conf);

        let max_life = deltat(kdc_conf, &["realms", realm, "max_life"], DEFAULT_MAX_LIFE)?;
        let max_renewable_life = deltat(
            kdc_conf,
            &["realms", realm, "max_renewable_life"],
            DEFAULT_MAX_RENEWABLE_LIFE,
        )?;
        let admin_max_renewable_life =
            deltat(kdc_conf, &["realms", realm, "max_renewable_life"], 0)?;
        let mut default_principal_flags = super::kdb::admin::AttrChange::default();
        if let Some(value) = r("default_principal_flags") {
            for spec in value.split([',', ' ', '\t']).filter(|s| !s.is_empty()) {
                if default_principal_flags.add_spec(spec).is_err() {
                    break;
                }
            }
        }
        let default_principal_expiration = r("default_principal_expiration")
            .map(|value| {
                super::kdb::admin::parse_time(&value)
                    .map_err(|error| ConfigError::Invalid(error.to_string()))
            })
            .transpose()?
            .flatten();
        let clockskew = deltat(
            libdefaults,
            &["libdefaults", "clockskew"],
            DEFAULT_CLOCKSKEW,
        )?;
        let max_dgram = kdc_conf.get_integer(
            &["kdcdefaults", "kdc_max_dgram_reply_size"],
            MAX_DGRAM_SIZE as i64,
        )?;
        let tcp_listen_backlog =
            kdc_conf.get_integer(&["kdcdefaults", "kdc_tcp_listen_backlog"], 5)?;

        let default_etypes = [18, 17, 20, 19];
        let supported_enctypes =
            match libdefaults.get_string(&["libdefaults", "permitted_enctypes"]) {
                Some(s) => {
                    let list = parse_enctype_list(&s, &default_etypes);
                    if list.is_empty() {
                        return Err(ConfigError::Invalid(
                            "permitted_enctypes names no supported enctype".into(),
                        ));
                    }
                    list
                }
                None => default_etypes.to_vec(),
            };

        let keysalts_str =
            r("supported_enctypes").unwrap_or_else(|| DEFAULT_SUPPORTED_ENCTYPES.into());
        let supported_keysalts =
            parse_keysalt_list(&keysalts_str).map_err(|e| ConfigError::Invalid(e.to_string()))?;
        if supported_keysalts.is_empty() {
            return Err(ConfigError::Invalid(
                "supported_enctypes names no supported enctype".into(),
            ));
        }

        let udp_str = listen_setting(kdc_conf, realm, "kdc_listen", "kdc_ports")
            .unwrap_or_else(|| DEFAULT_KDC_PORTLIST.into());
        let tcp_str = listen_setting(kdc_conf, realm, "kdc_tcp_listen", "kdc_tcp_ports")
            .unwrap_or_else(|| udp_str.clone());

        let mut kdc = KdcConfig::new(realm);
        kdc.max_life = non_negative_secs("max_life", max_life)?;
        kdc.max_renewable_life = non_negative_secs("max_renewable_life", max_renewable_life)?;
        kdc.supported_enctypes = supported_enctypes;
        kdc.clockskew = non_negative_secs("clockskew", clockskew)?;
        kdc.max_dgram_reply_size = usize::try_from(max_dgram).unwrap_or(MAX_DGRAM_SIZE);
        kdc.realm_profile = krb5_conf.cloned();
        kdc.host_based_services = service_list(kdc_conf, realm, "host_based_services");
        kdc.no_host_referral = service_list(kdc_conf, realm, "no_host_referral");
        kdc.reject_bad_transit =
            kdc_conf.get_boolean(&["realms", realm, "reject_bad_transit"], true)?;
        kdc.disable_pac = kdc_conf.get_boolean(&["realms", realm, "disable_pac"], false)?;
        kdc.restrict_anonymous_to_tgt =
            kdc_conf.get_boolean(&["realms", realm, "restrict_anonymous_to_tgt"], false)?;
        // spake_kdc.c `spake_init` / groups.c `group_init_state`: the KDC
        // profile is kdc.conf over krb5.conf. A challenge group that is not
        // permitted fails the module's initialization, disabling SPAKE.
        let both = |path: &[&str]| {
            kdc_conf
                .get_string(path)
                .or_else(|| krb5_conf.and_then(|p| p.get_string(path)))
        };
        kdc.spake_groups = crate::spake::parse_groups(
            &both(&["libdefaults", "spake_preauth_groups"]).unwrap_or_default(),
        );
        if let Some(name) = both(&["kdcdefaults", "spake_preauth_kdc_challenge"]) {
            match crate::spake::Group::from_name(&name).filter(|g| kdc.spake_groups.contains(g)) {
                Some(g) => kdc.spake_challenge = Some(g),
                None => kdc.spake_groups.clear(),
            }
        }
        kdc.spake_indicators = kdc_conf.get_values(&["realms", realm, "spake_preauth_indicator"]);
        kdc.encrypted_challenge_indicator =
            kdc_conf.get_string(&["realms", realm, "encrypted_challenge_indicator"]);
        kdc.otp_token_types =
            super::otp::token_types(kdc_conf, krb5_conf, std::path::Path::new(KDC_DIR)).ok();
        // The db2 module options live in `[dbmodules]` under the realm's
        // `database_module`, which defaults to the realm name (MIT
        // kdb5.c `get_conf_section`; kdb_db2.c:267-277).
        let module = r("database_module").unwrap_or_else(|| realm.to_string());
        for (key, slot) in [
            ("disable_lockout", &mut kdc.disable_lockout),
            ("disable_last_success", &mut kdc.disable_last_success),
        ] {
            let path = ["dbmodules", module.as_str(), key];
            *slot = match (
                kdc_conf.get_string(&path),
                krb5_conf.and_then(|p| p.get_string(&path)),
            ) {
                (None, None) => false,
                (Some(_), _) => kdc_conf.get_boolean(&path, false)?,
                (None, Some(_)) => krb5_conf.map_or(Ok(false), |p| p.get_boolean(&path, false))?,
            };
        }
        let module_value = |key: &str| {
            let path = ["dbmodules", module.as_str(), key];
            kdc_conf
                .get_string(&path)
                .or_else(|| krb5_conf.and_then(|p| p.get_string(&path)))
        };
        reject_removed_kprop_keys(kdc_conf, realm)?;
        let db_module = DbModuleConfig {
            section: module.clone(),
            db2_hash: false,
            library: module_value("db_library").or_else(|| Some("klmdb".to_string())),
            options: DBMODULE_OPTION_KEYS
                .iter()
                .filter_map(|k| module_value(k).map(|v| ((*k).to_string(), v)))
                .collect(),
            module_dirs: kdc_conf
                .get_values(&["dbmodules", "db_module_dir"])
                .into_iter()
                .chain(
                    krb5_conf
                        .map_or_else(Vec::new, |p| p.get_values(&["dbmodules", "db_module_dir"])),
                )
                .map(std::path::PathBuf::from)
                .collect(),
        };
        #[cfg(feature = "pkinit")]
        {
            kdc.pkinit = pkinit_settings(kdc_conf, krb5_conf, realm)?;
        }

        let database_name = module_value("database_name")
            .or_else(|| r("database_name"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("{KDC_DIR}/principal")));
        let ulogsize = match ["iprop_ulogsize", "iprop_master_ulogsize"]
            .iter()
            .find_map(|k| r(k).map(|v| (*k, v)))
        {
            None => DEF_ULOGENTRIES,
            Some((key, value)) => value
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| {
                    ConfigError::Invalid(format!(
                        "{key} must be a positive number of entries, not {value:?}"
                    ))
                })?,
        };
        let iprop = IpropConfig {
            enabled: kdc_conf.get_boolean(&["realms", realm, "iprop_enable"], false)?,
            logfile: r("iprop_logfile").map(PathBuf::from).unwrap_or_else(|| {
                let mut name = database_name.clone().into_os_string();
                name.push(".ulog");
                PathBuf::from(name)
            }),
            ulogsize,
        };

        Ok(Self {
            kdc,
            database_name,
            master_key_name: r("master_key_name").unwrap_or_else(|| "K/M".to_string()),
            key_stash_file: r("key_stash_file")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(format!("{KDC_DIR}/.k5.{realm}"))),
            master_key_type: r("master_key_type")
                .and_then(|s| enctype_from_name(&s))
                .unwrap_or(18),
            supported_keysalts,
            default_principal_expiration,
            default_principal_flags: default_principal_flags.set,
            admin_max_renewable_life: non_negative_secs(
                "max_renewable_life",
                admin_max_renewable_life,
            )?,
            udp_listen: parse_listen_addresses(&udp_str, DEFAULT_PORT)?,
            tcp_listen: parse_listen_addresses(&tcp_str, DEFAULT_PORT)?,
            unix_listen: parse_listen_paths(&udp_str),
            tcp_listen_backlog: u32::try_from(tcp_listen_backlog.clamp(0, i64::from(i32::MAX)))
                .unwrap_or(5),
            db_module,
            iprop,
        })
    }
}

/// PKINIT settings from `[realms]`/`[kdcdefaults]` (pkinit_srv.c
/// `pkinit_init_kdc_profile` :958-1040; `pkinit_kdcdefault_*` look in the
/// realm first, then `[kdcdefaults]`). PKINIT is off without
/// `pkinit_identity`; `pkinit_anchors` is then required.
#[cfg(feature = "pkinit")]
fn pkinit_settings(
    kdc_conf: &Profile,
    krb5_conf: Option<&Profile>,
    realm: &str,
) -> Result<Option<std::sync::Arc<crate::pkinit::server::ServerConfig>>, ConfigError> {
    use crate::pkinit::cms::Identity;
    use crate::pkinit::server::ServerConfig;
    use crate::pkinit::x509::TrustStore;

    // The KDC's profile is kdc.conf followed by krb5.conf, and each lookup
    // takes the first file that has the relation (pkinit_profile.c:96-140).
    let profiles: Vec<&Profile> = std::iter::once(kdc_conf).chain(krb5_conf).collect();
    fn sections<'a>(realm: &'a str, key: &'a str) -> [Vec<&'a str>; 2] {
        [vec!["realms", realm, key], vec!["kdcdefaults", key]]
    }
    let one = |key: &str| {
        sections(realm, key)
            .into_iter()
            .find_map(|path| profiles.iter().find_map(|p| p.get_string(&path)))
    };
    let all = |key: &str| {
        sections(realm, key)
            .into_iter()
            .find_map(|path| {
                profiles
                    .iter()
                    .map(|p| p.get_values(&path))
                    .find(|v| !v.is_empty())
            })
            .unwrap_or_default()
    };
    let boolean = |key: &str| -> Result<bool, ConfigError> {
        match one(key) {
            None => Ok(false),
            Some(s) => match s.to_ascii_lowercase().as_str() {
                "true" | "yes" | "on" | "1" => Ok(true),
                "false" | "no" | "off" | "0" => Ok(false),
                _ => Err(ConfigError::Invalid(format!("{key}: not a boolean"))),
            },
        }
    };
    let invalid = |m: String| ConfigError::Invalid(m);

    let Some(identity_spec) = one("pkinit_identity") else {
        return Ok(None);
    };
    let anchors = all("pkinit_anchors");
    if anchors.is_empty() {
        return Err(invalid(format!(
            "No pkinit_anchors supplied for realm {realm}"
        )));
    }
    if one("pkinit_kdc_ocsp").is_some() {
        return Err(invalid(format!("OCSP is not supported: (realm: {realm})")));
    }
    let identity = Identity::from_spec(&identity_spec).map_err(invalid)?;
    let mut store = TrustStore::default();
    for a in anchors {
        store.load(&a, true).map_err(invalid)?;
    }
    for p in all("pkinit_pool") {
        store.load(&p, false).map_err(invalid)?;
    }
    for r in all("pkinit_revoke") {
        store.load_crls(&r).map_err(invalid)?;
    }
    let mut server = ServerConfig::new(identity, store);
    server.dh_min_bits =
        crate::pkinit::kex::parse_dh_min_bits(one("pkinit_dh_min_bits").as_deref());
    server.allow_upn = boolean("pkinit_allow_upn")?;
    server.require_crl_checking = boolean("pkinit_require_crl_checking")?;
    server.require_freshness = boolean("pkinit_require_freshness")?;
    if let Some(eku) = one("pkinit_eku_checking") {
        match eku.to_ascii_lowercase().as_str() {
            "kpclientauth" => {}
            "sclogin" => server.accept_secondary_eku = true,
            "none" => server.require_eku = false,
            _ => {}
        }
    }
    server.indicators = all("pkinit_indicator");
    // load_certauth_plugins, from the KDC's profile (krb5.conf, kdc.conf).
    let profiles: Vec<&Profile> = krb5_conf.into_iter().chain([kdc_conf]).collect();
    server.certauth = crate::pkinit::certauth::load(&profiles).map_err(invalid)?;
    Ok(Some(std::sync::Arc::new(server)))
}

/// A service list: all `[kdcdefaults]` values followed by all realm values
/// (`combine`, kdc/main.c:171-189, over `krb5_aprof_get_string_all`), split
/// on whitespace and commas (`in_list`, do_tgs_req.c:420-435).
fn service_list(kdc_conf: &Profile, realm: &str, key: &str) -> Vec<String> {
    let mut values = kdc_conf.get_values(&["kdcdefaults", key]);
    values.extend(kdc_conf.get_values(&["realms", realm, key]));
    values
        .iter()
        .flat_map(|v| v.split(|c: char| c.is_whitespace() || c == ','))
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

fn deltat(p: &Profile, names: &[&str], default: i32) -> Result<i32, ConfigError> {
    Ok(p.get_deltat(names, default)?)
}

/// Convert a parsed deltat to a `Duration`, rejecting negative values.
fn non_negative_secs(name: &str, secs: i32) -> Result<Duration, ConfigError> {
    u64::try_from(secs)
        .map(Duration::from_secs)
        .map_err(|_| ConfigError::Invalid(format!("{name}: negative duration {secs}s")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// kdc.conf written by tests/kdc/setup.sh.
    const SETUP_KDC_CONF: &str = "[kdcdefaults]\n    kdc_ports = 88\n    kdc_tcp_ports = 88\n\
[realms]\n    TEST.REALM = {\n        database_name = /var/lib/krb5kdc/principal\n        \
admin_keytab = /var/lib/krb5kdc/kadm5.keytab\n        acl_file = /etc/krb5kdc/kadm5.acl\n        \
key_stash_file = /etc/krb5kdc/stash\n        max_life = 24h\n        max_renewable_life = 7d\n        \
supported_enctypes = aes256-cts-hmac-sha1-96:normal aes128-cts-hmac-sha1-96:normal\n        \
default_principal_flags = +preauth\n    }\n";

    fn profile(s: &str) -> Profile {
        Profile::parse(s).expect("parse")
    }

    #[test]
    fn from_profiles_parses_setup_sh_kdc_conf() {
        let cfg = RealmConfig::from_profiles(&profile(SETUP_KDC_CONF), None, "TEST.REALM")
            .expect("config");
        assert_eq!(
            cfg.database_name,
            PathBuf::from("/var/lib/krb5kdc/principal")
        );
        assert_eq!(cfg.key_stash_file, PathBuf::from("/etc/krb5kdc/stash"));
        assert_eq!(cfg.default_principal_flags, 0x80);
        assert_eq!(cfg.kdc.max_life, Duration::from_secs(24 * 3600));
        assert_eq!(
            cfg.kdc.max_renewable_life,
            Duration::from_secs(7 * 24 * 3600)
        );
        assert_eq!(
            cfg.supported_keysalts,
            vec![(18, SaltType::Normal), (17, SaltType::Normal)]
        );
        assert_eq!(cfg.udp_listen.len(), 2);
        assert!(cfg.udp_listen.iter().all(|a| a.port() == 88));
        assert_eq!(cfg.tcp_listen, cfg.udp_listen);
        assert_eq!(cfg.master_key_type, 18);
    }

    #[test]
    fn invalid_iprop_ulogsize_is_an_error() {
        for bad in ["0", "-5", "lots"] {
            let conf = format!("[realms]\n R = {{\n  iprop_ulogsize = {bad}\n }}\n");
            assert!(
                RealmConfig::from_profiles(&profile(&conf), None, "R").is_err(),
                "{bad}"
            );
        }
        let conf = "[realms]\n R = {\n  iprop_ulogsize = 42\n }\n";
        let cfg = RealmConfig::from_profiles(&profile(conf), None, "R").expect("config");
        assert_eq!(cfg.iprop.ulogsize, 42);
    }

    #[test]
    fn from_profiles_applies_mit_defaults() {
        let cfg = RealmConfig::from_profiles(&profile("[realms]\n R = {\n }\n"), None, "R")
            .expect("config");
        assert_eq!(cfg.kdc.max_life, Duration::from_secs(86400));
        assert_eq!(cfg.kdc.max_renewable_life, Duration::from_secs(7 * 86400));
        assert_eq!(cfg.kdc.clockskew, Duration::from_secs(300));
        assert_eq!(cfg.kdc.max_dgram_reply_size, 65536);
        assert_eq!(cfg.kdc.supported_enctypes, vec![18, 17, 20, 19]);
        assert_eq!(
            cfg.database_name,
            PathBuf::from(format!("{KDC_DIR}/principal"))
        );
        assert_eq!(
            cfg.key_stash_file,
            PathBuf::from(format!("{KDC_DIR}/.k5.R"))
        );
        assert_eq!(cfg.supported_keysalts.len(), 2);
    }

    #[test]
    fn from_profiles_realm_overrides_kdcdefaults_and_old_names() {
        let kdc = profile(
            "[kdcdefaults]\n kdc_listen = 1000\n kdc_tcp_listen = 1001\n \
             kdc_max_dgram_reply_size = 1400\n[realms]\n R = {\n kdc_ports = 2000\n }\n",
        );
        let cfg = RealmConfig::from_profiles(&kdc, None, "R").expect("config");
        assert!(cfg.udp_listen.iter().all(|a| a.port() == 2000));
        assert!(cfg.tcp_listen.iter().all(|a| a.port() == 1001));
        assert_eq!(cfg.kdc.max_dgram_reply_size, 1400);
    }

    #[test]
    fn from_profiles_reads_libdefaults_from_krb5_conf() {
        let kdc = profile("[realms]\n R = {\n }\n");
        let krb5 = profile("[libdefaults]\n clockskew = 120\n permitted_enctypes = aes256-cts\n");
        let cfg = RealmConfig::from_profiles(&kdc, Some(&krb5), "R").expect("config");
        assert_eq!(cfg.kdc.clockskew, Duration::from_secs(120));
        assert_eq!(cfg.kdc.supported_enctypes, vec![18]);
    }

    #[test]
    fn from_profiles_rejects_unusable_enctype_settings() {
        let kdc = profile("[realms]\n R = {\n supported_enctypes = rc4-hmac:normal\n }\n");
        assert!(RealmConfig::from_profiles(&kdc, None, "R").is_err());
        let kdc = profile("[realms]\n R = {\n }\n");
        let krb5 = profile("[libdefaults]\n permitted_enctypes = rc4\n");
        assert!(RealmConfig::from_profiles(&kdc, Some(&krb5), "R").is_err());
    }

    #[test]
    fn from_profiles_rejects_negative_durations() {
        for key in ["max_life", "max_renewable_life"] {
            let kdc = profile(&format!("[realms]\n R = {{\n {key} = -1h\n }}\n"));
            let err = RealmConfig::from_profiles(&kdc, None, "R").expect_err(key);
            assert!(
                matches!(err, ConfigError::Invalid(ref m) if m.contains(key)),
                "{err}"
            );
        }
        let kdc = profile("[realms]\n R = {\n }\n");
        let krb5 = profile("[libdefaults]\n clockskew = -5m\n");
        let err = RealmConfig::from_profiles(&kdc, Some(&krb5), "R").expect_err("clockskew");
        assert!(
            matches!(err, ConfigError::Invalid(ref m) if m.contains("clockskew")),
            "{err}"
        );
    }

    #[test]
    fn from_profiles_keeps_zero_durations() {
        let kdc = profile("[realms]\n R = {\n max_life = 0\n max_renewable_life = 0\n }\n");
        let krb5 = profile("[libdefaults]\n clockskew = 0\n");
        let cfg = RealmConfig::from_profiles(&kdc, Some(&krb5), "R").expect("parse");
        assert_eq!(cfg.kdc.max_life, Duration::ZERO);
        assert_eq!(cfg.kdc.max_renewable_life, Duration::ZERO);
        assert_eq!(cfg.kdc.clockskew, Duration::ZERO);
        assert_eq!(cfg.admin_max_renewable_life, Duration::ZERO);
    }

    #[test]
    fn parse_listen_addresses_bare_port_binds_both_wildcards() {
        let got = parse_listen_addresses("88", 88).expect("parse");
        assert_eq!(
            got,
            vec![
                "0.0.0.0:88".parse().expect("v4"),
                "[::]:88".parse().expect("v6")
            ]
        );
    }

    #[test]
    fn parse_listen_addresses_handles_hosts_ports_and_delimiters() {
        let got = parse_listen_addresses("127.0.0.1, [::1]:8888;10.0.0.1:99 /skipped", 88)
            .expect("parse");
        assert_eq!(
            got,
            vec![
                "127.0.0.1:88".parse().expect("a"),
                "[::1]:8888".parse().expect("b"),
                "10.0.0.1:99".parse().expect("c"),
            ]
        );
    }

    #[test]
    fn unix_listen_takes_the_pathnames_in_kdc_listen_only() {
        assert_eq!(
            parse_listen_paths("88, /run/krb5.sock;host:750 /tmp/b.sock"),
            [
                PathBuf::from("/run/krb5.sock"),
                PathBuf::from("/tmp/b.sock")
            ]
        );
        let kdc = Profile::parse(
            "[realms]\n R = {\n  kdc_listen = 1000, /run/u.sock\n  \
             kdc_tcp_listen = /run/t.sock\n }\n",
        )
        .expect("profile");
        let cfg = RealmConfig::from_profiles(&kdc, None, "R").expect("config");
        assert_eq!(cfg.unix_listen, [PathBuf::from("/run/u.sock")]);
        assert!(cfg.udp_listen.iter().all(|a| a.port() == 1000));
    }

    #[test]
    fn parse_listen_addresses_rejects_bad_ports() {
        assert!(parse_listen_addresses("127.0.0.1:99999", 88).is_err());
        assert!(parse_listen_addresses(":88", 88).is_err());
    }

    #[test]
    fn from_profiles_reads_referral_and_transit_settings() {
        let kdc = profile(
            "[kdcdefaults]\n host_based_services = http\n[realms]\n R = {\n \
             host_based_services = ftp, imap\n no_host_referral = *\n \
             reject_bad_transit = false\n disable_pac = true\n restrict_anonymous_to_tgt = true\n }\n",
        );
        let krb5 = profile("[domain_realm]\n .a.com = A.COM\n");
        let cfg = RealmConfig::from_profiles(&kdc, Some(&krb5), "R").expect("config");
        assert_eq!(cfg.kdc.host_based_services, vec!["http", "ftp", "imap"]);
        assert_eq!(cfg.kdc.no_host_referral, vec!["*"]);
        assert!(!cfg.kdc.reject_bad_transit);
        assert!(cfg.kdc.disable_pac);
        assert!(cfg.kdc.restrict_anonymous_to_tgt);
        assert!(cfg.kdc.realm_profile.is_some());
        let plain = RealmConfig::from_profiles(&profile("[realms]\n R = {\n }\n"), None, "R")
            .expect("config");
        assert!(plain.kdc.reject_bad_transit && plain.kdc.realm_profile.is_none());
    }

    #[test]
    fn default_realm_prefers_sole_kdc_conf_realm_then_krb5_conf() {
        let one = profile("[realms]\n A = {\n }\n");
        assert_eq!(default_realm(&one, None), Some("A".into()));
        let two = profile("[realms]\n A = {\n }\n B = {\n }\n");
        assert_eq!(default_realm(&two, None), None);
        let krb5 = profile("[libdefaults]\n default_realm = B\n");
        assert_eq!(default_realm(&two, Some(&krb5)), Some("B".into()));
    }
}

#[cfg(test)]
mod dbmodule_tests {
    use super::*;

    fn config(text: &str, krb5: Option<&str>) -> RealmConfig {
        let kdc = Profile::parse(text).expect("kdc.conf");
        let krb5 = krb5.map(|t| Profile::parse(t).expect("krb5.conf"));
        RealmConfig::from_profiles(&kdc, krb5.as_ref(), "R").expect("config")
    }

    #[test]
    fn lockout_options_default_to_off_and_read_dbmodules_by_realm_name() {
        let c = config("[realms]\n R = {\n }\n", None);
        assert!(!c.kdc.disable_lockout && !c.kdc.disable_last_success && c.kdc.tgs_recheck_client);
        let c = config(
            "[realms]\n R = {\n }\n[dbmodules]\n R = {\n  disable_lockout = true\n }\n",
            None,
        );
        assert!(c.kdc.disable_lockout && !c.kdc.disable_last_success);
    }

    #[test]
    fn database_module_selects_the_dbmodules_section_and_krb5_conf_is_consulted() {
        let c = config(
            "[realms]\n R = {\n  database_module = other\n }\n[dbmodules]\n R = {\n  disable_lockout = true\n }\n \
             other = {\n  disable_last_success = true\n }\n",
            None,
        );
        assert!(!c.kdc.disable_lockout && c.kdc.disable_last_success);
        let c = config(
            "[realms]\n R = {\n }\n",
            Some("[dbmodules]\n R = {\n  disable_lockout = true\n }\n"),
        );
        assert!(c.kdc.disable_lockout);
    }
}

#[cfg(test)]
mod db_module_tests {
    use super::*;

    #[test]
    fn tcp_listen_backlog_and_master_key_name() {
        let kdc = Profile::parse("[realms]\n R = {\n }\n").expect("kdc.conf");
        let c = RealmConfig::from_profiles(&kdc, None, "R").expect("config");
        assert_eq!(c.tcp_listen_backlog, 5);
        assert_eq!(c.master_key_name, "K/M");
        let kdc = Profile::parse(
            "[kdcdefaults]\n kdc_tcp_listen_backlog = 64\n[realms]\n R = {\n  \
             master_key_name = kdc/master\n }\n",
        )
        .expect("kdc.conf");
        let c = RealmConfig::from_profiles(&kdc, None, "R").expect("config");
        assert_eq!(c.tcp_listen_backlog, 64);
        assert_eq!(c.master_key_name, "kdc/master");
    }

    #[test]
    fn db_module_dir_is_searched_for_unknown_db_library() {
        let dir =
            std::env::temp_dir().join(format!("krb5-rs-db-module-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("mymod.so"), b"").expect("so");
        let kdc = Profile::parse(&format!(
            "[realms]\n R = {{\n }}\n[dbmodules]\n db_module_dir = {}\n R = {{\n  \
             db_library = mymod\n }}\n",
            dir.display()
        ))
        .expect("kdc.conf");
        let c = RealmConfig::from_profiles(&kdc, None, "R").expect("config");
        assert_eq!(c.db_module.module_dirs, std::slice::from_ref(&dir));
        let found = c.db_module.unknown_library_error("mymod");
        assert!(
            found.contains("mymod.so") && found.contains("only built-in"),
            "{found}"
        );
        assert_eq!(
            c.db_module.unknown_library_error("other"),
            "Unable to find requested database type: other"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn db_library_and_plugin_options_come_from_dbmodules() {
        let kdc = Profile::parse(
            "[realms]\n R = {\n  database_module = replica\n }\n[dbmodules]\n replica = {\n  \
             db_library = krb5-rs-turso\n  replica_path = /var/lib/krb5-rs/replica\n  \
             database_name = /var/lib/krb5-rs/principal.mdb\n  mapsize = 256\n  \
             max_readers = 80\n  nosync = true\n  turso_pool_size = 16\n  unrelated = x\n }\n",
        )
        .expect("kdc.conf");
        let c = RealmConfig::from_profiles(&kdc, None, "R").expect("config");
        assert_eq!(c.db_module.library.as_deref(), Some("krb5-rs-turso"));
        assert_eq!(
            c.database_name,
            PathBuf::from("/var/lib/krb5-rs/principal.mdb")
        );
        assert_eq!(c.db_module.get("mapsize"), Some("256"));
        assert_eq!(c.db_module.get("max_readers"), Some("80"));
        assert_eq!(c.db_module.get("nosync"), Some("true"));
        assert_eq!(
            c.db_module.get("replica_path"),
            Some("/var/lib/krb5-rs/replica")
        );
        assert_eq!(c.db_module.get("turso_pool_size"), Some("16"));
        assert_eq!(c.db_module.get("unrelated"), None);
        let none = RealmConfig::from_profiles(
            &Profile::parse("[realms]\n R = {\n }\n").expect("kdc.conf"),
            None,
            "R",
        )
        .expect("config");
        assert_eq!(none.db_module.library.as_deref(), Some("klmdb"));
    }

    #[test]
    fn klmdb_database_name_in_dbmodules_overrides_realm_value() {
        let kdc = Profile::parse(
            "[realms]\n R = {\n  database_name = /realm/principal\n  \
             database_module = lmdb\n  default_principal_expiration = 123\n }\n[dbmodules]\n lmdb = {\n  \
             db_library = klmdb\n  database_name = /module/principal\n }\n",
        )
        .expect("kdc.conf");
        let config = RealmConfig::from_profiles(&kdc, None, "R").expect("config");
        assert_eq!(config.db_module.library.as_deref(), Some("klmdb"));
        assert_eq!(config.database_name, PathBuf::from("/module/principal"));
        assert_eq!(
            config
                .default_principal_expiration
                .map(|time| time.timestamp()),
            Some(123)
        );
    }

    #[test]
    fn removed_kprop_keys_are_rejected() {
        let kdc = Profile::parse(
            "[realms]
 R = {
  kprop_primary = h:754
  kprop_acl = a
 }
",
        )
        .expect("kdc.conf");
        let err = RealmConfig::from_profiles(&kdc, None, "R").expect_err("old keys rejected");
        let text = err.to_string();
        assert!(text.contains("kprop_primary, kprop_acl"), "{text}");
        assert!(text.contains("krb5-rs-kpropd"), "{text}");
    }
}

#[cfg(test)]
mod db_args_tests {
    use super::*;

    #[test]
    fn db_args_are_parsed_like_klmdb() {
        let profile = Profile::parse("[realms]\n R = {\n  database_name = /a/principal\n }\n")
            .expect("profile");
        let mut cfg = RealmConfig::from_profiles(&profile, None, "R").expect("config");
        let args = ["merge_nra".to_string(), "dbname=/b/principal".to_string()];
        let flags = cfg.apply_db_args(&args).expect("db args");
        assert_eq!(
            flags,
            DbArgs {
                temporary: false,
                merge_nra: true
            }
        );
        assert_eq!(cfg.database_name, PathBuf::from("/b/principal"));
        assert_eq!(
            cfg.apply_db_args(&["nolock".to_string()]),
            Err("Unsupported argument \"nolock\" for LMDB".to_string())
        );
    }

    #[test]
    fn db_args_are_parsed_like_db2_for_the_file_store() {
        let profile = Profile::parse(
            "[realms]\n R = {\n  database_name = /a/principal\n  database_module = f\n }\n\
             [dbmodules]\n f = {\n  db_library = krb5-rs-file\n }\n",
        )
        .expect("profile");
        let mut cfg = RealmConfig::from_profiles(&profile, None, "R").expect("config");
        let args = [
            "temporary",
            "hash=true",
            "unlockiter",
            "lockiter",
            "dbname=/b/principal",
        ]
        .map(String::from);
        let flags = cfg.apply_db_args(&args).expect("db args");
        assert!(flags.temporary && !flags.merge_nra);
        assert_eq!(cfg.database_name, PathBuf::from("/b/principal"));
        assert_eq!(
            cfg.apply_db_args(&["nolock".to_string()]),
            Err("Unsupported argument \"nolock\" for db2".to_string())
        );
        assert_eq!(
            cfg.apply_db_args(&["mapsize=1".to_string()]),
            Err("Unsupported argument \"mapsize\" for db2".to_string())
        );
    }
}
