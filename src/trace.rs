//! MIT-compatible library tracing (lib/krb5/os/trace.c, include/k5-trace.h).
//!
//! When `KRB5_TRACE` names a file, trace messages are appended to it in
//! MIT's format, `[pid] sec.usec: message`. [`set_trace_callback`] and
//! [`set_trace_filename`] replace the destination, as
//! `krb5_set_trace_callback` and `krb5_set_trace_filename` do. MIT keeps the
//! callback in each `krb5_context`; this crate has no context, so the
//! destination is process-wide.

use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::types::PrincipalName;

/// A trace callback; it receives each complete line, ending in `\n`.
pub type TraceCallback = Arc<dyn Fn(&str) + Send + Sync>;

fn slot() -> &'static RwLock<Option<TraceCallback>> {
    static SLOT: OnceLock<RwLock<Option<TraceCallback>>> = OnceLock::new();
    SLOT.get_or_init(|| {
        // k5_init_trace: KRB5_TRACE names the trace file.
        let cb = std::env::var_os("KRB5_TRACE").and_then(|f| file_callback(f.as_ref()).ok());
        RwLock::new(cb)
    })
}

fn file_callback(path: &std::path::Path) -> std::io::Result<TraceCallback> {
    let mut opts = std::fs::OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let file = Mutex::new(opts.open(path)?);
    Ok(Arc::new(move |msg: &str| {
        let mut f = file.lock().unwrap_or_else(|e| e.into_inner());
        let _ = f.write_all(msg.as_bytes());
    }))
}

/// `krb5_set_trace_callback`: send trace lines to `cb`, or stop tracing
/// with `None`.
pub fn set_trace_callback(cb: Option<TraceCallback>) {
    *slot().write().unwrap_or_else(|e| e.into_inner()) = cb;
}

/// `krb5_set_trace_filename`: append trace lines to `path` (created mode
/// 0600).
pub fn set_trace_filename(path: impl AsRef<std::path::Path>) -> std::io::Result<()> {
    let cb = file_callback(path.as_ref())?;
    set_trace_callback(Some(cb));
    Ok(())
}

/// Whether a trace destination is set; trace points skip formatting
/// otherwise.
pub fn enabled() -> bool {
    slot().read().map(|s| s.is_some()).unwrap_or(false)
}

/// `krb5int_trace`: emit `msg` with MIT's `[pid] sec.usec: ` prefix.
pub fn emit(msg: &str) {
    let cb = match slot().read() {
        Ok(s) => match s.as_ref() {
            Some(cb) => cb.clone(),
            None => return,
        },
        Err(_) => return,
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    cb(&format!(
        "[{}] {}.{:06}: {}\n",
        std::process::id(),
        now.as_secs(),
        now.subsec_micros(),
        msg
    ));
}

/// Emit a trace message built with `format!` arguments, formatting it only
/// when tracing is enabled.
#[macro_export]
#[doc(hidden)]
macro_rules! k5trace {
    ($($arg:tt)*) => {
        if $crate::trace::enabled() {
            $crate::trace::emit(&format!($($arg)*));
        }
    };
}

/// `{str}`/`{data}`/`{lenstr}`: printable bytes as-is, others as `\xNN`.
pub fn data(d: &[u8]) -> String {
    let mut s = String::with_capacity(d.len());
    for &b in d {
        if (32..=126).contains(&b) {
            s.push(b as char);
        } else {
            let _ = write!(s, "\\x{b:02x}");
        }
    }
    s
}

/// `{princ}`: the unparsed principal.
pub fn princ(name: &PrincipalName, realm: &str) -> String {
    crate::ccache::unparse_name(name, realm)
}

/// `{creds}`: `client -> server`.
pub fn creds(client: &PrincipalName, crealm: &str, server: &PrincipalName, srealm: &str) -> String {
    format!("{} -> {}", princ(client, crealm), princ(server, srealm))
}

/// `{kerr}`: `code/message`, `0/Success` for 0.
pub fn kerr(code: i64, msg: &str) -> String {
    if code == 0 {
        "0/Success".into()
    } else {
        format!("{code}/{msg}")
    }
}

/// `{raddr}`: socket type and address (`k5_print_addr_port`).
pub fn raddr(tcp: bool, addr: &std::net::SocketAddr) -> String {
    format!(
        "{} {}",
        if tcp { "stream" } else { "dgram" },
        addr_port(addr)
    )
}

/// `k5_print_addr_port`: `a.b.c.d:port`, `[v6]:port`.
pub fn addr_port(addr: &std::net::SocketAddr) -> String {
    match addr {
        std::net::SocketAddr::V4(a) => format!("{}:{}", a.ip(), a.port()),
        std::net::SocketAddr::V6(a) => format!("[{}]:{}", a.ip(), a.port()),
    }
}

/// `{errno}`: `n/strerror`.
pub fn errno(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(n) => {
            let s = e.to_string();
            let msg = s.split(" (os error").next().unwrap_or(&s);
            format!("{n}/{msg}")
        }
        None => format!("0/{e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Lines from MIT lib/krb5/os/t_trace.ref.
    #[test]
    fn formats_match_t_trace_ref() {
        assert_eq!(data(b"example.data"), "example.data");
        assert_eq!(kerr(0, ""), "0/Success");
        let a = "0.0.0.0:88".parse().expect("addr");
        assert_eq!(raddr(true, &a), "stream 0.0.0.0:88");
        assert_eq!(raddr(false, &a), "dgram 0.0.0.0:88");
        #[cfg(unix)]
        {
            let e = std::io::Error::from_raw_os_error(2);
            assert_eq!(errno(&e), "2/No such file or directory");
        }
        assert_eq!(data(b"a\x01b"), "a\\x01b");
    }

    #[test]
    fn emit_uses_mit_line_format() {
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let l = lines.clone();
        set_trace_callback(Some(Arc::new(move |m: &str| {
            l.lock().expect("lock").push(m.to_string());
        })));
        crate::k5trace!("simple {}", "format");
        set_trace_callback(None);
        crate::k5trace!("dropped");
        let got = lines.lock().expect("lock").clone();
        let ours: Vec<_> = got
            .iter()
            .filter(|l| l.ends_with(": simple format\n"))
            .collect();
        assert_eq!(ours.len(), 1, "{got:?}");
        let l = ours[0];
        let pid = format!("[{}] ", std::process::id());
        assert!(l.starts_with(&pid), "{l}");
        let ts = &l[pid.len()..l.len() - ": simple format\n".len()];
        let (sec, usec) = ts.split_once('.').expect("sec.usec");
        assert!(sec.parse::<u64>().is_ok() && usec.len() == 6, "{l}");
    }
}
