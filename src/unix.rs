//! Unix sockets: the life of a socket's file, and the sites' own listeners on them (`listen
//! unix:/path`). A Unix socket has no SO_REUSEPORT: one task accepts and deals the connections
//! out to the workers in turn, and from there each lives as one from a TCP port does, on one
//! thread, through the same handshake, timeouts, counters and stop.

use std::collections::HashMap;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use socket2::{Domain, SockAddr, Socket, Type};
use tokio::io::{unix::AsyncFd, Interest};
use tokio::sync::{mpsc, oneshot};

use crate::config::UnixListen;

/// The longest path of a socket's file (sun_path less its last zero).
pub const PATH_MAX: usize = 107;

/// The connections a worker may have waiting for it; past that they wait in the kernel's queue.
/// There a full queue refuses a client at once, which TCP's does not, so it is emptied as fast
/// as they come.
const QUEUE: usize = 1024;

/// A listening socket's file: this process's while its device and inode are those it was made
/// with. The socket holds the inode while it is open, so no other file gets the number.
pub struct File {
    path: String,
    id: Option<(u64, u64)>,
}

fn id(path: &str) -> Option<(u64, u64)> {
    std::fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

impl File {
    fn is_abstract(&self) -> bool {
        self.path.starts_with('@')
    }

    /// Whether the path still leads to this socket.
    fn ours(&self) -> bool {
        self.is_abstract() || self.is_at(&self.path)
    }

    /// Whether this socket's file is what a path leads to, through a link to its directory too.
    fn is_at(&self, path: &str) -> bool {
        self.id.is_some() && id(path) == self.id
    }

    /// Takes the file away, unless it is another process's by now. Before its socket closes:
    /// who finds the file finds someone listening.
    pub fn remove(&self) {
        if self.is_abstract() {
            return;
        }
        let _lock = lock(&self.path);
        if self.ours() {
            std::fs::remove_file(&self.path).ok();
        }
    }
}

/// The lock Argentum's processes take on a socket's directory while they look whose the file is
/// and replace or remove it: two that start at once do not take each other's. It goes with the
/// file returned; without one (a directory that cannot be read, one locked by someone for long)
/// the socket is made all the same.
fn lock(path: &str) -> Option<std::fs::File> {
    let dir = std::fs::File::open(Path::new(path).parent()?).ok()?;
    for _ in 0..200 {
        if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Some(dir);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

/// A path's address, or an abstract name's (Linux): `@name`, `@@name` padded with zeros to the
/// full length, as Xray makes it.
fn address(path: &str) -> io::Result<SockAddr> {
    let Some(name) = path.strip_prefix('@') else { return SockAddr::unix(path) };
    if !cfg!(target_os = "linux") {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "abstract sockets are Linux's"));
    }
    let mut b = vec![0u8];
    b.extend_from_slice(name.strip_prefix('@').unwrap_or(name).as_bytes());
    if name.starts_with('@') {
        b.resize(PATH_MAX + 1, 0);
    }
    SockAddr::unix(std::ffi::OsString::from_vec(b))
}

/// Takes away a socket's file nobody listens on any more (its process was killed). One somebody
/// listens on stays, and so does a file that is no socket: both are errors.
fn clear(path: &str, addr: &SockAddr) -> io::Result<()> {
    let in_use = || io::Error::new(io::ErrorKind::AddrInUse, "another process listens on it");
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {}
        Ok(_) => return Err(io::Error::new(io::ErrorKind::AlreadyExists, "there is a file there that is not a socket")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    let probe = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    // Not to wait where the queue is full: that is EAGAIN, and somebody's.
    probe.set_nonblocking(true)?;
    match probe.connect(addr) {
        Ok(()) => Err(in_use()),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => std::fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::EPROTOTYPE) => Err(in_use()),
        Err(e) => Err(e),
    }
}

/// A listening Unix socket, not blocking, with settings.conf's listen_backlog. A stale file is
/// replaced (`clear`); the file has its mode before anyone can connect.
pub fn bind(path: &str, mode: Option<u32>) -> io::Result<(UnixListener, File)> {
    let addr = address(path)?;
    let s = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    s.set_nonblocking(true)?;
    // The kernel caps it at net.core.somaxconn, as on the ports.
    let backlog = crate::tuning::get().listen_backlog;
    let mut file = File { path: path.to_string(), id: None };
    if file.is_abstract() {
        s.bind(&addr)?;
        s.listen(backlog)?;
        return Ok((s.into(), file));
    }
    if let Some(dir) = Path::new(path).parent() {
        std::fs::create_dir_all(dir).ok();
    }
    let _lock = lock(path);
    clear(path, &addr)?;
    s.bind(&addr)?;
    file.id = id(path);
    let ready = match mode {
        Some(m) => std::fs::set_permissions(path, std::fs::Permissions::from_mode(m)),
        None => Ok(()),
    };
    if let Err(e) = ready.and_then(|_| s.listen(backlog)) {
        std::fs::remove_file(path).ok();
        return Err(e);
    }
    Ok((s.into(), file))
}

/// The listener watched by the runtime this is called in; one that cannot be is closed, its file
/// taken away.
fn watch<T: AsRawFd>(l: T, file: &File) -> io::Result<AsyncFd<T>> {
    // SAFETY: the descriptor is the listener's own, open and the same till it is dropped.
    unsafe { AsyncFd::register_with_interest(l, Interest::READABLE) }.map_err(|e| {
        file.remove();
        e.into()
    })
}

/// A connection on its way to a worker.
pub struct Given {
    pub stream: UnixStream,
    /// The `listen` it came to, as the config has it now.
    pub listen: Arc<UnixListen>,
    pub slot: crate::server::OpenSlot,
}

/// A worker's end of the line the connections are dealt to.
pub type Line = mpsc::Receiver<Given>;

struct Live {
    file: File,
    listen: Arc<ArcSwap<UnixListen>>,
    close: oneshot::Sender<()>,
}

impl Live {
    /// The file goes first, then the socket, once those who came before are taken.
    fn close(self) {
        self.file.remove();
        self.close.send(()).ok();
    }
}

/// The sites' Unix sockets that listen now.
pub struct Listeners {
    workers: Arc<[mpsc::Sender<Given>]>,
    live: HashMap<String, Live>,
}

impl Listeners {
    pub fn new(workers: usize) -> (Listeners, Vec<Line>) {
        let (tx, rx): (Vec<_>, Vec<_>) = (0..workers).map(|_| mpsc::channel(QUEUE)).unzip();
        (Listeners { workers: tx.into(), live: HashMap::new() }, rx)
    }

    fn close(&mut self, path: &str) {
        if let Some(l) = self.live.remove(path) {
            l.close();
            crate::log::info(&format!("unix:{path}: closed"));
        }
    }

    pub fn close_all(&mut self) {
        for p in self.live.keys().cloned().collect::<Vec<_>>() {
            self.close(&p);
        }
    }

    /// Closes the socket a path leads to, for another kind of socket (a `stream`) to take it; one
    /// whose file cannot be taken away stays.
    pub fn give_way(&mut self, path: &str) {
        let Some((p, l)) = self.live.iter().find(|(p, l)| *p == path || l.file.is_at(path)) else { return };
        l.file.remove();
        if l.file.is_abstract() || !l.file.ours() {
            let p = p.clone();
            self.close(&p);
        }
    }

    /// Makes the sockets the config's: first the new ones, then those the config has no more
    /// close, their connections running to their end. If a new one cannot be made, those stay:
    /// one that moved to a path it cannot have goes on listening where it was. One that is in both
    /// configs goes on listening, with its new mode and PROXY protocol, and is made anew only if
    /// its file is gone. Errors are a socket's own: the others listen.
    pub fn apply(&mut self, want: &[UnixListen], rt: &tokio::runtime::Handle) -> Vec<String> {
        let _in = rt.enter();
        let wanted = |p: &str| want.iter().any(|w| w.path == p);
        let mut errors = Vec::new();
        let mut all = true;
        for w in want {
            // The same file under another name: the two cannot be there at once.
            if let Some(p) = self.live.iter().find(|(p, l)| !wanted(p) && l.file.is_at(&w.path)).map(|(p, _)| p.clone()) {
                self.close(&p);
            }
            if let Some(l) = self.live.get(&w.path).filter(|l| l.file.ours()) {
                let mode = w.mode.filter(|m| Some(*m) != l.listen.load().mode);
                if let Some(Err(e)) = mode.map(|m| std::fs::set_permissions(&w.path, std::fs::Permissions::from_mode(m))) {
                    errors.push(format!("unix:{}: mode: {e}", w.path));
                }
                l.listen.store(Arc::new(w.clone()));
                continue;
            }
            match bind(&w.path, w.mode).and_then(|(l, file)| Ok((watch(l, &file)?, file))) {
                Ok((l, file)) => {
                    let listen = Arc::new(ArcSwap::from_pointee(w.clone()));
                    let (close, closed) = oneshot::channel();
                    rt.spawn(accept(l, listen.clone(), self.workers.clone(), closed));
                    crate::log::info(&format!("listening on unix:{}", w.path));
                    if let Some(old) = self.live.insert(w.path.clone(), Live { file, listen, close }) {
                        old.close();
                    }
                }
                Err(e) => {
                    all = false;
                    errors.push(format!("unix:{}: {e}", w.path));
                }
            }
        }
        for p in self.live.keys().filter(|p| !wanted(p)).cloned().collect::<Vec<_>>() {
            if all {
                self.close(&p);
            } else {
                errors.push(format!("unix:{p}: not in the config any more, but goes on listening till a reload that makes all the config has"));
            }
        }
        errors
    }
}

/// Accepts till the socket is to close, then takes those already in its queue.
async fn accept(l: AsyncFd<UnixListener>, listen: Arc<ArcSwap<UnixListen>>, workers: Arc<[mpsc::Sender<Given>]>, mut close: oneshot::Receiver<()>) {
    let mut next = 0;
    loop {
        let accepted = tokio::select! {
            a = l.async_io(Interest::READABLE, |l| l.accept()) => a,
            _ = &mut close => break,
        };
        match accepted {
            Ok((s, _)) => give(s, listen.load_full(), &workers, &mut next).await,
            Err(e) => {
                // Out of file descriptors and the like: wait a little rather than spin.
                crate::log::error("accept", &format!("unix:{}: {e}", listen.load().path));
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    let l = l.into_inner();
    while let Ok((s, _)) = l.accept() {
        give(s, listen.load_full(), &workers, &mut next).await;
    }
}

/// To the next worker with room for it; to the next in turn, once it has some, if none has.
async fn give(stream: UnixStream, listen: Arc<UnixListen>, workers: &[mpsc::Sender<Given>], next: &mut usize) {
    if stream.set_nonblocking(true).is_err() {
        return;
    }
    let Some(slot) = crate::server::take_slot() else {
        return crate::log::error("max_connections", &format!("unix:{}: closed, max_connections reached", listen.path));
    };
    let mut g = Given { stream, listen, slot };
    for _ in 0..workers.len() {
        *next = (*next + 1) % workers.len();
        g = match workers[*next].try_send(g) {
            Ok(()) => return,
            Err(mpsc::error::TrySendError::Full(g) | mpsc::error::TrySendError::Closed(g)) => g,
        };
    }
    *next = (*next + 1) % workers.len();
    workers[*next].send(g).await.ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("argentum-unix-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&d).ok();
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_stale_file_is_replaced_and_a_live_one_is_not() {
        let d = dir("life");
        let p = d.join("site.sock").display().to_string();
        let (l, file) = bind(&p, Some(0o640)).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640);
        // Somebody listens: an error, and their socket works on, a full queue or not.
        assert_eq!(bind(&p, None).err().unwrap().kind(), io::ErrorKind::AddrInUse);
        assert!(file.ours());
        UnixStream::connect(&p).unwrap();
        // Closed without its file taken away, as by a kill: the next one replaces it.
        drop(l);
        assert!(Path::new(&p).exists());
        let (l2, file2) = bind(&p, None).unwrap();
        // Its file taken away by somebody, another's made: its end leaves that one alone.
        std::fs::remove_file(&p).unwrap();
        let (l3, file3) = bind(&p, None).unwrap();
        file2.remove();
        assert!(Path::new(&p).exists() && !file2.ours() && file3.ours());
        UnixStream::connect(&p).unwrap();
        file3.remove();
        assert!(!Path::new(&p).exists());
        drop((l2, l3));
        // A file that is no socket stays.
        std::fs::write(&p, "mine").unwrap();
        assert!(bind(&p, None).err().unwrap().to_string().contains("not a socket"));
        assert_eq!(std::fs::read(&p).unwrap(), b"mine");
        std::fs::remove_dir_all(&d).ok();
    }

    /// A socket whose queue is full answers EAGAIN, not a refusal: it is alive.
    #[test]
    fn a_full_queue_is_somebody_s() {
        let d = dir("full");
        let p = d.join("site.sock").display().to_string();
        let addr = SockAddr::unix(&p).unwrap();
        let busy = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        busy.bind(&addr).unwrap();
        busy.listen(0).unwrap();
        let mut held = Vec::new();
        loop {
            let c = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            c.set_nonblocking(true).unwrap();
            if c.connect(&addr).is_err() {
                break;
            }
            held.push(c);
        }
        assert_eq!(bind(&p, None).err().unwrap().kind(), io::ErrorKind::AddrInUse);
        assert!(Path::new(&p).exists());
        std::fs::remove_dir_all(&d).ok();
    }

    /// Many that start at once on a stale file: one gets the socket, and it is the one there.
    #[test]
    fn one_of_many_gets_the_socket() {
        let d = dir("race");
        let p = d.join("site.sock").display().to_string();
        for _ in 0..20 {
            drop(bind(&p, None).unwrap());
            let got: Vec<_> = std::thread::scope(|s| {
                let all: Vec<_> = (0..8).map(|_| s.spawn(|| bind(&p, None).ok())).collect();
                all.into_iter().filter_map(|t| t.join().unwrap()).collect()
            });
            assert_eq!(got.len(), 1);
            assert!(got[0].1.ours());
        }
        std::fs::remove_dir_all(&d).ok();
    }

    /// A listener the runtime cannot watch is an error, and leaves no file behind.
    #[tokio::test]
    async fn a_listener_that_cannot_be_watched() {
        let d = dir("watch");
        let p = d.join("site.sock").display().to_string();
        let (l, file) = bind(&p, None).unwrap();
        // Watched already: the second time is refused.
        let first = watch(std::os::fd::AsFd::as_fd(&l), &file).unwrap();
        assert!(Path::new(&p).exists());
        assert!(watch(std::os::fd::AsFd::as_fd(&l), &file).is_err());
        assert!(!Path::new(&p).exists());
        drop(first);
        std::fs::remove_dir_all(&d).ok();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn abstract_names() {
        for n in ["@argentum-unix-test", "@@argentum-unix-test"] {
            let (l, file) = bind(n, None).unwrap();
            assert!(file.ours());
            assert_eq!(bind(n, None).err().unwrap().kind(), io::ErrorKind::AddrInUse, "{n}");
            drop(l);
            bind(n, None).unwrap();
        }
    }
}
