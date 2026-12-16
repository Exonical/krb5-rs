//! MIT db2's files and locks (`kdb_db2.c` `ctx_lock`/`ctx_unlock`,
//! `adb_openclose.c` `osa_adb_get_lock`): `<name>`, `<name>.ok`,
//! `<name>.kadm5` and `<name>.kadm5.lock`. Locks are fcntl record locks on
//! the `.ok` and `.kadm5.lock` files, which interlock with MIT's OFD locks.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime};

use crate::btree::{is_btree, Btree};
use crate::hash::{is_hash, Hash};

pub const SUFFIX_LOCK: &str = ".ok";
pub const SUFFIX_POLICY: &str = ".kadm5";
pub const SUFFIX_POLICY_LOCK: &str = ".kadm5.lock";
const PAGE_SIZE: usize = 4096;
/// Longest a run of overlapping in-process readers keeps the shared fcntl
/// locks before new readers wait for it to drain, so other processes'
/// writers (kadmind, kdb5_util) get a turn.
const MAX_SHARED_HOLD: Duration = Duration::from_millis(50);
/// Read-only principal trees kept open between read guards.
const MAX_IDLE_TREES: usize = 8;
/// Cached pages a kept tree may hold before its cache is dropped.
const MAX_CACHED_PAGES: usize = 512;

pub fn suffixed(base: &Path, suffix: &str) -> PathBuf {
    let mut name = base.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Shared,
    Exclusive,
}

#[cfg(unix)]
fn lock_file(file: &File, mode: Option<Mode>) -> io::Result<()> {
    use rustix::fs::{fcntl_lock, FlockOperation};
    let op = match mode {
        Some(Mode::Shared) => FlockOperation::LockShared,
        Some(Mode::Exclusive) => FlockOperation::LockExclusive,
        None => FlockOperation::Unlock,
    };
    fcntl_lock(file, op).map_err(io::Error::from)
}

#[cfg(not(unix))]
fn lock_file(file: &File, mode: Option<Mode>) -> io::Result<()> {
    use fs2::FileExt;
    match mode {
        Some(Mode::Shared) => FileExt::lock_shared(file),
        Some(Mode::Exclusive) => FileExt::lock_exclusive(file),
        None => FileExt::unlock(file),
    }
}

fn cantlock(e: io::Error) -> io::Error {
    match e.raw_os_error() {
        // EBADF: an exclusive lock on a file opened read-only.
        Some(9) | Some(11) | Some(13) => io::Error::new(
            io::ErrorKind::WouldBlock,
            "Cannot lock database (KRB5_KDB_CANTLOCK_DB)",
        ),
        _ => e,
    }
}

/// A principal database in either libdb2 format.
#[allow(clippy::large_enum_variant)]
pub enum Tree {
    Btree(Btree),
    Hash(Hash),
}

impl Tree {
    pub fn get(&mut self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        match self {
            Tree::Btree(t) => t.get(key),
            Tree::Hash(t) => t.get(key),
        }
    }
    pub fn put(&mut self, key: &[u8], data: &[u8]) -> io::Result<()> {
        match self {
            Tree::Btree(t) => t.put(key, data),
            Tree::Hash(t) => t.put(key, data),
        }
    }
    pub fn delete(&mut self, key: &[u8]) -> io::Result<bool> {
        match self {
            Tree::Btree(t) => t.delete(key),
            Tree::Hash(t) => t.delete(key),
        }
    }
    pub fn for_each(
        &mut self,
        f: impl FnMut(Vec<u8>, Vec<u8>) -> io::Result<bool>,
    ) -> io::Result<()> {
        match self {
            Tree::Btree(t) => t.for_each(f),
            Tree::Hash(t) => t.for_each(f),
        }
    }
    pub fn entries(&mut self) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::new();
        self.for_each(|k, v| {
            out.push((k, v));
            Ok(true)
        })?;
        Ok(out)
    }
    pub fn sync(&mut self) -> io::Result<()> {
        match self {
            Tree::Btree(t) => t.sync(),
            Tree::Hash(t) => t.sync(),
        }
    }
    pub fn is_hash(&self) -> bool {
        matches!(self, Tree::Hash(_))
    }
    fn trim_cache(&mut self, max_pages: usize) {
        match self {
            Tree::Btree(t) => t.trim_cache(max_pages),
            Tree::Hash(t) => t.trim_cache(max_pages),
        }
    }
}

/// What a kept read-only tree was opened against: the `.ok` age, which
/// every MIT and krb5-rs write bumps (`ctx_update_age`), and the database
/// file's identity, size and mtime, which a load (`ctx_promote`) or any
/// in-place write changes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Stamp {
    age: SystemTime,
    modified: SystemTime,
    len: u64,
    #[cfg(unix)]
    file: (u64, u64),
}

/// The in-process holders of the shared fcntl locks. fcntl locks belong to
/// the process, so the first reader takes them and the last releases them.
#[derive(Default)]
struct SharedHold {
    readers: usize,
    since: Option<Instant>,
}

enum Gate<'a> {
    Shared(#[allow(dead_code)] RwLockReadGuard<'a, ()>),
    Exclusive(#[allow(dead_code)] RwLockWriteGuard<'a, ()>),
}

/// `open_db`: try the configured type, then the other one.
fn open_tree(path: &Path, write: bool, hash_first: &AtomicBool) -> io::Result<Tree> {
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .open(path)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("Cannot open DB2 database '{}': {e}", path.display()),
            )
        })?;
    let first = hash_first.load(Ordering::Relaxed);
    let as_hash = |f: File| Hash::open(f).map(Tree::Hash);
    let as_btree = |f: File| Btree::open(f).map(Tree::Btree);
    if is_hash(&file)? {
        hash_first.store(true, Ordering::Relaxed);
        return as_hash(file);
    }
    if is_btree(&file)? {
        hash_first.store(false, Ordering::Relaxed);
        return as_btree(file);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "Cannot open DB2 database '{}': Inappropriate file type or format (tried {} first)",
            path.display(),
            if first { "hash" } else { "btree" }
        ),
    ))
}

/// One open db2 database: its lock files and type guess.
pub struct Db2Files {
    base: PathBuf,
    lock: File,
    policy_lock: Mutex<Option<File>>,
    hash_first: AtomicBool,
    gate: RwLock<()>,
    shared: Mutex<SharedHold>,
    drained: Condvar,
    idle: Mutex<Vec<(Stamp, Tree)>>,
}

impl Db2Files {
    pub fn base(&self) -> &Path {
        &self.base
    }

    /// `ctx_init`: open an existing database's lock files.
    pub fn open(base: &Path, hash_first: bool) -> io::Result<Self> {
        let lf = suffixed(base, SUFFIX_LOCK);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lf)
            .or_else(|_| File::open(&lf))
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("Cannot open DB2 database '{}': {e}", base.display()),
                )
            })?;
        Ok(Db2Files {
            base: base.to_path_buf(),
            lock,
            policy_lock: Mutex::new(Self::open_policy_lock(base)),
            hash_first: AtomicBool::new(hash_first),
            gate: RwLock::new(()),
            shared: Mutex::new(SharedHold::default()),
            drained: Condvar::new(),
            idle: Mutex::new(Vec::new()),
        })
    }

    fn open_policy_lock(base: &Path) -> Option<File> {
        let p = suffixed(base, SUFFIX_POLICY_LOCK);
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&p)
            .or_else(|_| File::open(&p))
            .ok()
    }

    /// `ctx_create_db`: create the four files; fails if the database exists.
    pub fn create(base: &Path, hash: bool) -> io::Result<Self> {
        let db = base;
        if db.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("Cannot open DB2 database '{}': File exists", db.display()),
            ));
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let lock = opts
            .clone()
            .create(true)
            .truncate(true)
            .open(suffixed(base, SUFFIX_LOCK))?;
        lock_file(&lock, Some(Mode::Exclusive))?;
        let mut excl = opts.clone();
        excl.create_new(true);
        let file = excl.open(db)?;
        let mut tree = if hash {
            Tree::Hash(Hash::create(file, PAGE_SIZE as u32, 40, 1)?)
        } else {
            Tree::Btree(Btree::create(file, PAGE_SIZE)?)
        };
        tree.sync()?;
        let mut pol = Btree::create(excl.open(suffixed(base, SUFFIX_POLICY))?, PAGE_SIZE)?;
        pol.sync()?;
        excl.open(suffixed(base, SUFFIX_POLICY_LOCK))?;
        lock_file(&lock, None)?;
        Self::open(base, hash)
    }

    /// `krb5_db2_destroy`: remove every file of the database.
    pub fn destroy(base: &Path) -> io::Result<()> {
        for s in ["", SUFFIX_LOCK, SUFFIX_POLICY, SUFFIX_POLICY_LOCK] {
            match std::fs::remove_file(suffixed(base, s)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    /// `krb5_db2_get_age`: the `.ok` file's modification time.
    pub fn age(&self) -> Option<SystemTime> {
        self.lock.metadata().and_then(|m| m.modified()).ok()
    }

    pub fn read(&self) -> io::Result<Guard<'_>> {
        self.acquire(Mode::Shared)
    }

    pub fn write(&self) -> io::Result<Guard<'_>> {
        self.acquire(Mode::Exclusive)
    }

    /// `ctx_lock`.
    fn acquire(&self, mode: Mode) -> io::Result<Guard<'_>> {
        match mode {
            Mode::Shared => self.acquire_shared(),
            Mode::Exclusive => self.acquire_exclusive(),
        }
    }

    fn acquire_exclusive(&self) -> io::Result<Guard<'_>> {
        let gate = self.gate.write().unwrap_or_else(|p| p.into_inner());
        lock_file(&self.lock, Some(Mode::Exclusive)).map_err(cantlock)?;
        let principal = match open_tree(&self.base, true, &self.hash_first) {
            Ok(t) => t,
            Err(e) => {
                let _ = lock_file(&self.lock, None);
                return Err(e);
            }
        };
        let mut guard = Guard {
            files: self,
            mode: Mode::Exclusive,
            principal: Some(principal),
            stamp: None,
            policy: None,
            policy_locked: false,
            committed: false,
            _gate: Gate::Exclusive(gate),
        };
        guard.lock_policy()?;
        Ok(guard)
    }

    /// Shared guards run concurrently: the in-process gate keeps exclusive
    /// guards out, and the shared fcntl locks are held while any reader is.
    fn acquire_shared(&self) -> io::Result<Guard<'_>> {
        let gate = self.gate.read().unwrap_or_else(|p| p.into_inner());
        let mut first = None;
        {
            let mut hold = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            while hold.readers > 0 && hold.since.is_some_and(|t| t.elapsed() >= MAX_SHARED_HOLD) {
                hold = self.drained.wait(hold).unwrap_or_else(|p| p.into_inner());
            }
            if hold.readers == 0 {
                lock_file(&self.lock, Some(Mode::Shared)).map_err(cantlock)?;
                let tree = match self.reader_tree() {
                    Ok(t) => t,
                    Err(e) => {
                        let _ = lock_file(&self.lock, None);
                        return Err(e);
                    }
                };
                if let Err(e) = self.lock_policy(Mode::Shared) {
                    let _ = lock_file(&self.lock, None);
                    return Err(e);
                }
                hold.since = Some(Instant::now());
                first = Some(tree);
            }
            hold.readers += 1;
        }
        let (principal, stamp) = match first.map_or_else(|| self.reader_tree(), Ok) {
            Ok(t) => t,
            Err(e) => {
                self.release_shared();
                return Err(e);
            }
        };
        Ok(Guard {
            files: self,
            mode: Mode::Shared,
            principal: Some(principal),
            stamp,
            policy: None,
            policy_locked: false,
            committed: false,
            _gate: Gate::Shared(gate),
        })
    }

    fn release_shared(&self) {
        let mut hold = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        hold.readers -= 1;
        if hold.readers == 0 {
            hold.since = None;
            self.unlock_policy();
            let _ = lock_file(&self.lock, None);
            self.drained.notify_all();
        }
    }

    fn stamp(&self) -> Option<Stamp> {
        let age = self.lock.metadata().and_then(|m| m.modified()).ok()?;
        let db = std::fs::metadata(&self.base).ok()?;
        Some(Stamp {
            age,
            modified: db.modified().ok()?,
            len: db.len(),
            #[cfg(unix)]
            file: {
                use std::os::unix::fs::MetadataExt;
                (db.dev(), db.ino())
            },
        })
    }

    /// A read-only principal tree, reusing a kept one (and its page cache)
    /// when nothing has changed since it was opened. Called under the
    /// shared locks.
    fn reader_tree(&self) -> io::Result<(Tree, Option<Stamp>)> {
        let stamp = self.stamp();
        if let Some(stamp) = stamp {
            let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
            idle.retain(|(s, _)| *s == stamp);
            if let Some((_, tree)) = idle.pop() {
                return Ok((tree, Some(stamp)));
            }
        }
        Ok((open_tree(&self.base, false, &self.hash_first)?, stamp))
    }

    fn keep_tree(&self, stamp: Stamp, mut tree: Tree) {
        tree.trim_cache(MAX_CACHED_PAGES);
        let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
        if idle.len() < MAX_IDLE_TREES {
            idle.push((stamp, tree));
        }
    }

    /// `osa_adb_get_lock`.
    fn lock_policy(&self, mode: Mode) -> io::Result<()> {
        let mut pl = self.policy_lock.lock().unwrap_or_else(|p| p.into_inner());
        if pl.is_none() {
            *pl = Db2Files::open_policy_lock(&self.base);
        }
        let Some(file) = pl.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Cannot lock database (KRB5_KDB_CANTLOCK_DB)",
            ));
        };
        lock_file(file, Some(mode)).map_err(cantlock)?;
        if !suffixed(&self.base, SUFFIX_POLICY_LOCK).exists() {
            let _ = lock_file(file, None);
            *pl = None;
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Cannot lock database (KRB5_KDB_CANTLOCK_DB)",
            ));
        }
        Ok(())
    }

    fn unlock_policy(&self) {
        let pl = self.policy_lock.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(f) = pl.as_ref() {
            let _ = lock_file(f, None);
        }
    }
}

/// A held db2 lock with the principal database open under it.
pub struct Guard<'a> {
    files: &'a Db2Files,
    mode: Mode,
    principal: Option<Tree>,
    stamp: Option<Stamp>,
    policy: Option<Btree>,
    policy_locked: bool,
    committed: bool,
    _gate: Gate<'a>,
}

impl Guard<'_> {
    fn lock_policy(&mut self) -> io::Result<()> {
        self.files.lock_policy(self.mode)?;
        self.policy_locked = true;
        Ok(())
    }

    pub fn principal(&mut self) -> &mut Tree {
        self.principal.as_mut().expect("principal tree")
    }

    pub fn writable(&self) -> bool {
        self.mode == Mode::Exclusive
    }

    /// `osa_adb_open_and_lock` on the policy database.
    pub fn policy(&mut self) -> io::Result<&mut Btree> {
        if self.policy.is_none() {
            let path = suffixed(&self.files.base, SUFFIX_POLICY);
            let file = OpenOptions::new()
                .read(true)
                .write(self.writable())
                .open(&path)?;
            self.policy = Some(Btree::open(file)?);
        }
        Ok(self.policy.as_mut().unwrap())
    }

    /// Write changes and update the database age, as each MIT write does
    /// (`ctx_update_age`).
    pub fn commit(mut self) -> io::Result<()> {
        self.flush()?;
        self.committed = true;
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.mode != Mode::Exclusive {
            return Ok(());
        }
        self.principal().sync()?;
        if let Some(p) = self.policy.as_mut() {
            p.sync()?;
        }
        update_age(&self.files.lock);
        Ok(())
    }
}

impl Drop for Guard<'_> {
    /// `ctx_unlock`.
    fn drop(&mut self) {
        if self.mode == Mode::Shared {
            if let (Some(stamp), Some(tree)) = (self.stamp, self.principal.take()) {
                self.files.keep_tree(stamp, tree);
            }
            self.files.release_shared();
            return;
        }
        if !self.committed {
            let _ = self.flush();
        }
        if self.policy_locked {
            self.files.unlock_policy();
        }
        let _ = lock_file(&self.files.lock, None);
    }
}

/// `ctx_update_age`.
fn update_age(lock: &File) {
    let now = SystemTime::now();
    let Ok(mtime) = lock.metadata().and_then(|m| m.modified()) else {
        return;
    };
    let secs = |t: SystemTime| {
        t.duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    };
    let t = if secs(mtime) >= secs(now) {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs(mtime) + 1)
    } else {
        now
    };
    let _ = lock.set_times(std::fs::FileTimes::new().set_accessed(t).set_modified(t));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_guards_overlap_and_kept_trees_see_writes() {
        let dir = tempfile::tempdir().unwrap();
        let files = Db2Files::create(&dir.path().join("principal"), false).unwrap();
        {
            let mut a = files.read().unwrap();
            let mut b = files.read().unwrap();
            assert_eq!(a.principal().get(b"k").unwrap(), None);
            assert_eq!(b.principal().get(b"k").unwrap(), None);
            assert_eq!(files.shared.lock().unwrap().readers, 2);
        }
        assert_eq!(files.shared.lock().unwrap().readers, 0);
        assert_eq!(files.idle.lock().unwrap().len(), 2);
        {
            let mut w = files.write().unwrap();
            w.principal().put(b"k", b"v").unwrap();
            w.commit().unwrap();
        }
        assert_eq!(
            files.read().unwrap().principal().get(b"k").unwrap(),
            Some(b"v".to_vec())
        );
        assert_eq!(files.idle.lock().unwrap().len(), 1);
    }

    #[test]
    fn shared_guards_run_concurrently_across_threads() {
        let dir = tempfile::tempdir().unwrap();
        let files = Db2Files::create(&dir.path().join("principal"), true).unwrap();
        let held = std::sync::Barrier::new(4);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    let mut g = files.read().unwrap();
                    held.wait();
                    assert_eq!(g.principal().get(b"k").unwrap(), None);
                });
            }
        });
        files.write().unwrap().commit().unwrap();
    }
}
