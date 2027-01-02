#![forbid(unsafe_code)]
//! The same random system calls on `MemFs` and on the real filesystem, in an own temporary folder.
//! A sequence stops at its first difference; every kind of difference is printed with its shortest
//! sequence. The prefixes of the names are explained in `attack_world.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::Path;

use kerf_in_place_world::memfs::{ActorId, Fd, MemFs};
use kerf_in_place_world::wire::PortError;
use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

const NAMES: [&str; 4] = ["a", "b", "d", "e"];

#[derive(Clone, Copy, Debug)]
enum Op {
    Create(usize, usize),
    Write(usize, u8),
    Read(usize),
    Fsync(usize),
    Close(usize),
    OpenFile(usize, usize),
    OpenDir(usize, usize),
    Stat(usize, usize),
    Rename(usize, usize, usize, usize),
    Unlink(usize, usize),
    Flock(usize),
    SymlinkOver(usize),
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n
    }
}

fn random_op(r: &mut Rng) -> Op {
    let (h, n) = (r.below(6), r.below(4));
    match r.below(16) {
        0 | 1 => Op::Create(h, n),
        2 => Op::Write(h, r.below(4) as u8),
        3 => Op::Read(h),
        4 => Op::Fsync(h),
        5 => Op::Close(h),
        6 | 7 => Op::OpenFile(h, n),
        8 => Op::OpenDir(h, n),
        9 => Op::Stat(h, n),
        10..=12 => Op::Rename(h, n, r.below(6), r.below(4)),
        13 => Op::Unlink(h, n),
        14 => Op::Flock(h),
        _ => Op::SymlinkOver(n),
    }
}

fn code(e: Errno) -> String {
    match e {
        Errno::LOOP | Errno::NOTDIR => "E0104".into(), // the mapping of `real_os.rs`
        Errno::WOULDBLOCK => "E0501".into(),
        _ => format!("E0101({e:?})"),
    }
}

fn mem_code(e: PortError) -> String {
    match e {
        PortError::E0101IoError => "E0101",
        PortError::E0104PathEscapeOrSymlink => "E0104",
        PortError::E0105NonRegularFile => "E0105",
        PortError::E0501StaleOrContended => "E0501",
        _ => "other",
    }
    .into()
}

/// A handle of both worlds. Two actors take turns, each open is an own open file description.
struct Pair {
    mem: Fd,
    real: OwnedFd,
    dir: bool,
}

struct Both {
    mem: MemFs,
    root: OwnedFd,
    handles: Vec<Pair>,
}

fn kind_of(b: &Both, dir: &OwnedFd, name: &str) -> &'static str {
    let _ = b;
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(_) => "nothing",
        Ok(s) => match FileType::from_raw_mode(s.st_mode) {
            FileType::Directory => "dir",
            FileType::Symlink => "symlink",
            _ => "file",
        },
    }
}

fn real_open(dir: &OwnedFd, name: &str, flags: OFlags) -> Result<OwnedFd, Errno> {
    rustix::fs::openat(
        dir,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
}

fn outcome<T>(r: &Result<T, String>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.clone(),
    }
}

/// `None`: the operation did not apply. `Some(Err)`: the two worlds differ.
fn apply(b: &mut Both, op: Op, turn: usize) -> Option<Result<(), String>> {
    let actor = ActorId::Kerf((turn % 2) as u32);
    let dir_at = |b: &Both, h: usize| b.handles.get(h).filter(|p| p.dir).map(|_| h);
    let file_at = |b: &Both, h: usize| b.handles.get(h).filter(|p| !p.dir).map(|_| h);
    let differ = |what: String, m: String, r: String| {
        // E0101 stands for many errors: only compare the code, not the errno behind it.
        let same = m == r || (m == "E0101" && r.starts_with("E0101"));
        Some(if same {
            Ok(())
        } else {
            Err(format!("{what}: memfs {m}, linux {r}"))
        })
    };
    match op {
        Op::Create(h, n) => {
            let h = dir_at(b, h)?;
            let kind = kind_of(b, &b.handles[h].real, NAMES[n]);
            let m = b
                .mem
                .create_excl_nofollow(actor, b.handles[h].mem, NAMES[n], 0o600)
                .map_err(mem_code);
            let r = real_open(
                &b.handles[h].real,
                NAMES[n],
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
            )
            .map_err(code);
            let d = differ(format!("create over {kind}"), outcome(&m), outcome(&r));
            if let (Ok(mem), Ok(real)) = (m, r) {
                b.handles.push(Pair {
                    mem,
                    real,
                    dir: false,
                });
            }
            d
        }
        Op::OpenFile(h, n) | Op::OpenDir(h, n) => {
            let h = dir_at(b, h)?;
            let want_dir = matches!(op, Op::OpenDir(..));
            let kind = kind_of(b, &b.handles[h].real, NAMES[n]);
            let (m, r) = if want_dir {
                (
                    b.mem.openat_dir_nofollow(actor, b.handles[h].mem, NAMES[n]),
                    real_open(&b.handles[h].real, NAMES[n], OFlags::DIRECTORY),
                )
            } else {
                (
                    b.mem
                        .openat_file_nofollow(actor, b.handles[h].mem, NAMES[n]),
                    real_open(&b.handles[h].real, NAMES[n], OFlags::empty()),
                )
            };
            let (m, r) = (m.map_err(mem_code), r.map_err(code));
            let verb = if want_dir {
                "open as dir"
            } else {
                "open as file"
            };
            let d = differ(format!("{verb} of {kind}"), outcome(&m), outcome(&r));
            if let (Ok(mem), Ok(real)) = (m, r) {
                b.handles.push(Pair {
                    mem,
                    real,
                    dir: want_dir,
                });
            }
            d
        }
        Op::Write(h, v) => {
            let h = file_at(b, h)?;
            let bytes = vec![b'0' + v; 1 + v as usize];
            let writable =
                rustix::fs::fcntl_getfl(&b.handles[h].real).is_ok_and(|f| f.contains(OFlags::RDWR));
            if !writable {
                return None; // the protocol only writes through the handle it created
            }
            let m = b
                .mem
                .write_all_and_chmod(b.handles[h].mem, &bytes, 0o600, true)
                .map_err(mem_code);
            let r = rustix::fs::ftruncate(&b.handles[h].real, 0)
                .and_then(|()| rustix::io::pwrite(&b.handles[h].real, &bytes, 0))
                .map_err(code);
            differ("write".into(), outcome(&m), outcome(&r))
        }
        Op::Read(h) => {
            let h = file_at(b, h)?;
            let m = b.mem.read_all(b.handles[h].mem).map_err(mem_code);
            let mut buf = [0u8; 64];
            let r = rustix::io::pread(&b.handles[h].real, &mut buf[..], 0)
                .map(|n| buf[..n].to_vec())
                .map_err(code);
            differ("read".into(), format!("{m:?}"), format!("{r:?}"))
        }
        Op::Fsync(h) => {
            let p = b.handles.get(h)?;
            let m = if p.dir {
                b.mem.fsync_dir(p.mem, true)
            } else {
                b.mem.fsync_file(p.mem, true)
            }
            .map_err(mem_code);
            let r = rustix::fs::fsync(&b.handles[h].real).map_err(code);
            differ("fsync".into(), outcome(&m), outcome(&r))
        }
        Op::Close(h) => {
            if h == 0 || h >= b.handles.len() {
                return None;
            }
            let p = b.handles.remove(h);
            b.mem.close(p.mem);
            Some(Ok(()))
        }
        Op::Stat(h, n) => {
            let h = dir_at(b, h)?;
            let kind = kind_of(b, &b.handles[h].real, NAMES[n]);
            let m = b
                .mem
                .statat_nofollow(b.handles[h].mem, NAMES[n])
                .map_err(mem_code);
            let r = rustix::fs::statat(&b.handles[h].real, NAMES[n], AtFlags::SYMLINK_NOFOLLOW)
                .map_err(code);
            differ(format!("stat of {kind}"), outcome(&m), outcome(&r))
        }
        Op::Rename(h1, n1, h2, n2) => {
            let (h1, h2) = (dir_at(b, h1)?, dir_at(b, h2)?);
            let (k1, k2) = (
                kind_of(b, &b.handles[h1].real, NAMES[n1]),
                kind_of(b, &b.handles[h2].real, NAMES[n2]),
            );
            let m = b
                .mem
                .renameat(b.handles[h1].mem, NAMES[n1], b.handles[h2].mem, NAMES[n2])
                .map_err(mem_code);
            let r = rustix::fs::renameat(
                &b.handles[h1].real,
                NAMES[n1],
                &b.handles[h2].real,
                NAMES[n2],
            )
            .map_err(code);
            differ(
                format!("rename of {k1} over {k2}"),
                outcome(&m),
                outcome(&r),
            )
        }
        Op::Unlink(h, n) => {
            let h = dir_at(b, h)?;
            let kind = kind_of(b, &b.handles[h].real, NAMES[n]);
            let m = b.mem.unlinkat(b.handles[h].mem, NAMES[n]).map_err(mem_code);
            let r =
                rustix::fs::unlinkat(&b.handles[h].real, NAMES[n], AtFlags::empty()).map_err(code);
            differ(format!("unlink of {kind}"), outcome(&m), outcome(&r))
        }
        Op::Flock(h) => {
            let h = file_at(b, h)?;
            let m = b.mem.flock_ex_nb(b.handles[h].mem).map_err(mem_code);
            let r = rustix::fs::flock(&b.handles[h].real, FlockOperation::NonBlockingLockExclusive)
                .map_err(code);
            differ("flock".into(), outcome(&m), outcome(&r))
        }
        Op::SymlinkOver(n) => {
            if kind_of(b, &b.root, NAMES[n]) != "file" {
                return None;
            }
            b.mem.outside_replace_with_symlink(NAMES[n], "x").ok()?;
            rustix::fs::unlinkat(&b.root, NAMES[n], AtFlags::empty()).ok()?;
            rustix::fs::symlinkat("x", &b.root, NAMES[n]).ok()?;
            Some(Ok(()))
        }
    }
}

fn start(base: &Path) -> Both {
    std::fs::create_dir(base).unwrap();
    std::fs::write(base.join("a"), b"A").unwrap();
    std::fs::create_dir(base.join("d")).unwrap();
    std::fs::write(base.join("d/a"), b"DA").unwrap();
    std::fs::create_dir(base.join("e")).unwrap();
    let mut mem = MemFs::new();
    mem.seed_file_in_root("a", b"A", 0o644).unwrap();
    mem.seed_file_in_root("d/a", b"DA", 0o644).unwrap();
    mem.mkdir_in_root("e").unwrap();
    let open = || {
        rustix::fs::openat(
            rustix::fs::CWD,
            base,
            OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    };
    let m0 = mem.open_root(ActorId::Kerf(0));
    Both {
        handles: vec![Pair {
            mem: m0,
            real: open(),
            dir: true,
        }],
        root: open(),
        mem,
    }
}

/// There were 12 kinds of difference. The one that is left is meant: the port call refuses a
/// directory in the same call, where Linux opens it and the caller has to look at its kind.
#[test]
fn closed_memfs_differs_from_linux_only_where_it_opens_a_directory_as_a_file() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut found: BTreeMap<String, (usize, Vec<Op>)> = BTreeMap::new();
    let (mut clean, mut applied) = (0usize, 0usize);
    for s in 0..6000 {
        let dir = tmp.path().join(s.to_string());
        let mut b = start(&dir);
        let mut log = Vec::new();
        let mut differs = false;
        for turn in 0..25 {
            let op = random_op(&mut rng);
            match apply(&mut b, op, turn) {
                None => {}
                Some(Ok(())) => {
                    applied += 1;
                    log.push(op);
                }
                Some(Err(what)) => {
                    log.push(op);
                    let e = found.entry(what).or_insert((0, log.clone()));
                    e.0 += 1;
                    if log.len() < e.1.len() {
                        e.1 = log.clone();
                    }
                    differs = true;
                    break;
                }
            }
        }
        clean += usize::from(!differs);
        drop(b);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    println!("6000 sequences, {applied} equal calls, {clean} sequences without a difference");
    for (what, (n, seq)) in &found {
        println!("{n:5}  {what}\n         {seq:?}");
    }
    let kinds: BTreeSet<&str> = found.keys().map(String::as_str).collect();
    println!("{} kinds", kinds.len());
    let meant = BTreeSet::from(["open as file of dir: memfs E0105, linux ok"]);
    assert_eq!(kinds, meant);
}

/// Linux gives a freed inode number to the next file; `MemFs` never does. So `(dev, ino)` is a
/// stronger identity in the world than on a disk. Printed, since it depends on the filesystem.
#[test]
fn measure_inode_numbers_are_used_again() {
    let tmp = tempfile::TempDir::new().unwrap();
    use std::os::unix::fs::MetadataExt;
    let p = tmp.path().join("f");
    let mut again = 0;
    for _ in 0..100 {
        std::fs::write(&p, b"1").unwrap();
        let i = std::fs::metadata(&p).unwrap().ino();
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, b"2").unwrap();
        again += usize::from(std::fs::metadata(&p).unwrap().ino() == i);
        std::fs::remove_file(&p).unwrap();
    }
    println!("same inode number after unlink and create: {again} of 100");
}

/// Two opens of one file by one program: Linux refuses the second lock. `MemFs` used to grant it.
#[test]
fn closed_flock_belongs_to_the_open_file_and_not_to_the_program() {
    let k = ActorId::Kerf(1);
    let mut fs = MemFs::new();
    fs.seed_file_in_root("t", b"x", 0o644).unwrap();
    let d = fs.open_root(k);
    let (m1, m2) = (
        fs.openat_file_nofollow(k, d, "t").unwrap(),
        fs.openat_file_nofollow(k, d, "t").unwrap(),
    );
    fs.flock_ex_nb(m1).unwrap();
    assert!(fs.flock_ex_nb(m2).is_err());
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let (r1, r2) = (
        std::fs::File::open(tmp.path()).unwrap(),
        std::fs::File::open(tmp.path()).unwrap(),
    );
    let lock = FlockOperation::NonBlockingLockExclusive;
    rustix::fs::flock(&r1, lock).unwrap();
    assert_eq!(rustix::fs::flock(&r2, lock), Err(Errno::WOULDBLOCK));
}

/// Kind, mode, bytes and "is this the file that handle `i` holds" for every name below the root.
fn mem_tree(b: &Both) -> BTreeMap<String, String> {
    use kerf_in_place_world::memfs::Inode;
    let mut out = BTreeMap::new();
    let mut todo = vec![(b.mem.root_ino, String::new())];
    while let Some((ino, at)) = todo.pop() {
        let Some(Inode::Dir(d)) = b.mem.inodes.get(&ino) else {
            continue;
        };
        for (name, child) in &d.live_entries {
            let held: Vec<usize> = (0..b.handles.len())
                .filter(|&i| {
                    b.mem
                        .fds
                        .get(&b.handles[i].mem)
                        .is_some_and(|f| f.ino == *child)
                })
                .collect();
            let path = format!("{at}/{name}");
            let what = match b.mem.inodes.get(child) {
                Some(Inode::Dir(_)) => {
                    todo.push((*child, path.clone()));
                    "dir".into()
                }
                Some(Inode::File(f)) => format!("file {:o} {:?}", f.mode, f.live_bytes),
                Some(Inode::Symlink(t)) => format!("link {t}"),
                _ => "?".into(),
            };
            out.insert(path, format!("{what} held by {held:?}"));
        }
    }
    out
}

fn linux_tree(b: &Both, root: &Path) -> BTreeMap<String, String> {
    use std::os::unix::fs::MetadataExt;
    let mut out = BTreeMap::new();
    let mut todo = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, at)) = todo.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let e = e.unwrap();
            let m = std::fs::symlink_metadata(e.path()).unwrap();
            let held: Vec<usize> = (0..b.handles.len())
                .filter(|&i| rustix::fs::fstat(&b.handles[i].real).unwrap().st_ino == m.ino())
                .collect();
            let path = format!("{at}/{}", e.file_name().to_str().unwrap());
            let what = if m.is_dir() {
                todo.push((e.path(), path.clone()));
                "dir".into()
            } else if m.is_symlink() {
                format!("link {}", std::fs::read_link(e.path()).unwrap().display())
            } else {
                format!(
                    "file {:o} {:?}",
                    m.mode() & 0o777,
                    std::fs::read(e.path()).unwrap()
                )
            };
            out.insert(path, format!("{what} held by {held:?}"));
        }
    }
    out
}

/// Another seed, longer sequences, and after every call the whole state left behind.
/// Opening a directory as a file is left out: the double checks the kind in the same call.
#[test]
fn measure_the_state_left_behind_with_three_other_seeds() {
    let mut found: BTreeMap<String, (usize, Vec<Op>)> = BTreeMap::new();
    let mut calls = 0;
    for seed in [3, 0xdead_beef, 0x1234_5678_9abc] {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut rng = Rng(seed);
        for s in 0..1500 {
            let dir = tmp.path().join(s.to_string());
            let mut b = start(&dir);
            let mut log = Vec::new();
            for turn in 0..60 {
                let op = random_op(&mut rng);
                if let Op::OpenFile(h, n) = op
                    && let Some(p) = b.handles.get(h).filter(|p| p.dir)
                    && kind_of(&b, &p.real, NAMES[n]) == "dir"
                {
                    continue;
                }
                let Some(r) = apply(&mut b, op, turn) else {
                    continue;
                };
                calls += 1;
                log.push(op);
                let (m, l) = (mem_tree(&b), linux_tree(&b, &dir));
                let what = match r {
                    Err(e) => e,
                    Ok(()) if m != l => {
                        let k = m
                            .keys()
                            .chain(l.keys())
                            .find(|k| m.get(*k) != l.get(*k))
                            .unwrap();
                        let verb = format!("{op:?}");
                        let verb = verb.split('(').next().unwrap();
                        format!("state after {verb}: {:?} / {:?}", m.get(k), l.get(k))
                    }
                    Ok(()) => continue,
                };
                let e = found.entry(what).or_insert((0, log.clone()));
                e.0 += 1;
                break;
            }
            drop(b);
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
    println!("{calls} calls, {} kinds of difference", found.len());
    for (w, (n, seq)) in found.iter().take(12) {
        println!("{n:5} {w}\n      {seq:?}");
    }
}
