#![forbid(unsafe_code)]

//! Real Linux OS filesystem sandbox replays (`tempfile::TempDir` + safe `rustix::fs` syscalls).
//!
//! Directly reproduces:
//! - PR #33 Replay 1: Two Kerfs in RFC 4 §4.2 order (lost write BEFORE repair; refused AFTER repair)
//! - PR #33 Replay 2 (#26 case 5): Moved parent directory escaping `--root` (mutates outside BEFORE
//!   repair even with SecondLook; refused with E0104 AFTER repair via step 6c root re-walk)
//! - #26 case 4: Foreign swap/overwrite of `.kerf-tmp-*` (installs foreign bytes BEFORE; refused AFTER)
//! - PR #33 Replay 3 (#24 case 4): `flock` granted while another OFD holds `fcntl` exclusive lock
//! - #26 case 2: Symlink directory / leaf refused with `E0104`
//! - #29: `no_change` performs zero writes and leaves real OS `(dev, ino)` unchanged
//! - #31: Pre-existing PID-colliding leftover `.kerf-tmp-*` (fails BEFORE; succeeds AFTER)

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::symlink;

use kerf_in_place_world::real_os::{RealOsConfig, RealOsKerf};
use kerf_in_place_world::wire::PortError;
use rustix::fs::{FlockOperation, Mode, OFlags, flock, openat};
use tempfile::TempDir;

#[test]
fn os_replay_1_two_kerfs_rfc4_lost_write_before_refused_after() {
    // --- BEFORE REPAIR (RFC 4 §4.2 as written: second_look_6b = false) ---
    {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("one_buggy");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("t.toml"), b"v = 0\n").unwrap();

        let cfg = RealOsConfig::baseline_buggy();
        let mut a =
            RealOsKerf::open_target(&root, "t.toml", b"v = 1\n".to_vec(), "a", cfg).unwrap();
        let mut b =
            RealOsKerf::open_target(&root, "t.toml", b"v = 2\n".to_vec(), "b", cfg).unwrap();

        assert!(!a.step1_read().unwrap());
        assert!(!b.step1_read().unwrap());
        a.step2_to_4_stage_and_open_verify().unwrap();
        b.step2_to_4_stage_and_open_verify().unwrap();

        assert!(a.step5_to_6_lock_and_verify().unwrap());
        a.step6b_to_9_commit().unwrap();
        assert_eq!(fs::read(root.join("t.toml")).unwrap(), b"v = 1\n");

        // B locks the OLD replaced inode, passes RFC 4 §4.2(4) inode+hash check,
        // yet second_look would have returned false!
        assert!(b.step5_to_6_lock_and_verify().unwrap());
        assert!(!b.step6b_second_look().unwrap());
        b.step6b_to_9_commit().unwrap();
        // A's reported write (`v = 1\n`) is LOST!
        assert_eq!(fs::read(root.join("t.toml")).unwrap(), b"v = 2\n");
    }

    // --- AFTER REPAIR (Repaired: second_look_6b = true) ---
    {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("one_repaired");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("t.toml"), b"v = 0\n").unwrap();

        let cfg = RealOsConfig::repaired();
        let mut a =
            RealOsKerf::open_target(&root, "t.toml", b"v = 1\n".to_vec(), "a", cfg).unwrap();
        let mut b =
            RealOsKerf::open_target(&root, "t.toml", b"v = 2\n".to_vec(), "b", cfg).unwrap();

        assert!(!a.step1_read().unwrap());
        assert!(!b.step1_read().unwrap());
        a.step2_to_4_stage_and_open_verify().unwrap();
        b.step2_to_4_stage_and_open_verify().unwrap();

        assert!(a.step5_to_6_lock_and_verify().unwrap());
        a.step6b_to_9_commit().unwrap();
        assert_eq!(fs::read(root.join("t.toml")).unwrap(), b"v = 1\n");

        assert!(b.step5_to_6_lock_and_verify().unwrap());
        // Repaired refuses B at step 6b (`E0501`) and preserves A's commit!
        assert_eq!(
            b.step6b_to_9_commit(),
            Err(PortError::E0501StaleOrContended)
        );
        assert_eq!(fs::read(root.join("t.toml")).unwrap(), b"v = 1\n");
    }
}

#[test]
fn os_replay_2_moved_parent_escapes_root_before_refused_after() {
    // --- BEFORE REPAIR (even WITH second_look_6b = true, WITHOUT root_recheck_6c) ---
    {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root.join("sub/t.toml"), b"v = 0\n").unwrap();

        let mut cfg = RealOsConfig::baseline_buggy();
        cfg.second_look_6b = true;
        let mut k =
            RealOsKerf::open_target(&root, "sub/t.toml", b"v = 1\n".to_vec(), "k", cfg).unwrap();
        assert!(!k.step1_read().unwrap());
        k.step2_to_4_stage_and_open_verify().unwrap();
        assert!(k.step5_to_6_lock_and_verify().unwrap());
        assert!(k.step6b_second_look().unwrap());

        // Adversary moves root/sub -> outside/sub and recreates root/sub/t.toml = "v = 0\n"
        fs::rename(root.join("sub"), outside.join("sub")).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub/t.toml"), b"v = 0\n").unwrap();

        // Second look on parent_fd STILL returns true because parent_fd followed the moved dir!
        assert!(k.step6b_second_look().unwrap());
        // Commit succeeds — mutating OUTSIDE `--root` while inside stays `v = 0\n`!
        k.step6b_to_9_commit().unwrap();
        assert_eq!(fs::read(root.join("sub/t.toml")).unwrap(), b"v = 0\n");
        assert_eq!(fs::read(outside.join("sub/t.toml")).unwrap(), b"v = 1\n");
    }

    // --- AFTER REPAIR (Repaired: root_recheck_6c = true) ---
    {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root.join("sub/t.toml"), b"v = 0\n").unwrap();

        let cfg = RealOsConfig::repaired();
        let mut k =
            RealOsKerf::open_target(&root, "sub/t.toml", b"v = 1\n".to_vec(), "k", cfg).unwrap();
        assert!(!k.step1_read().unwrap());
        k.step2_to_4_stage_and_open_verify().unwrap();
        assert!(k.step5_to_6_lock_and_verify().unwrap());

        // Adversary moves root/sub -> outside/sub and recreates root/sub/t.toml
        fs::rename(root.join("sub"), outside.join("sub")).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub/t.toml"), b"v = 0\n").unwrap();

        // Step 6c re-walks from root_fd, sees new directory inode != parent_id, refuses E0104!
        assert!(!k.step6c_root_recheck().unwrap());
        assert_eq!(
            k.step6b_to_9_commit(),
            Err(PortError::E0104PathEscapeOrSymlink)
        );
        assert_eq!(fs::read(root.join("sub/t.toml")).unwrap(), b"v = 0\n");
        assert_eq!(fs::read(outside.join("sub/t.toml")).unwrap(), b"v = 0\n");
    }
}

#[test]
fn os_replay_3_staged_temp_tampering_issue_26_case_4_before_vs_after() {
    // --- BEFORE REPAIR: foreign swap of `.kerf-tmp-*` installs foreign bytes ---
    {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("tamper_buggy");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("t.toml"), b"v = 0\n").unwrap();

        let mut k = RealOsKerf::open_target(
            &root,
            "t.toml",
            b"v = 1\n".to_vec(),
            "k",
            RealOsConfig::baseline_buggy(),
        )
        .unwrap();
        k.step1_read().unwrap();
        let staged = k.step2_to_4_stage_and_open_verify().unwrap();
        k.step5_to_6_lock_and_verify().unwrap();

        // Foreign actor swaps staged temp file with malicious bytes!
        fs::write(root.join("evil"), b"v = EVIL\n").unwrap();
        fs::rename(root.join("evil"), root.join(&staged)).unwrap();

        k.step6b_to_9_commit().unwrap();
        assert_eq!(fs::read(root.join("t.toml")).unwrap(), b"v = EVIL\n");
    }

    // --- AFTER REPAIR: step 6d detects swapped staged inode & refuses ---
    {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("tamper_repaired");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("t.toml"), b"v = 0\n").unwrap();

        let mut k = RealOsKerf::open_target(
            &root,
            "t.toml",
            b"v = 1\n".to_vec(),
            "k",
            RealOsConfig::repaired(),
        )
        .unwrap();
        k.step1_read().unwrap();
        let staged = k.step2_to_4_stage_and_open_verify().unwrap();
        k.step5_to_6_lock_and_verify().unwrap();

        fs::write(root.join("evil"), b"v = EVIL\n").unwrap();
        fs::rename(root.join("evil"), root.join(&staged)).unwrap();

        assert_eq!(k.step6b_to_9_commit(), Err(PortError::StagedFileTampered));
        assert_eq!(fs::read(root.join("t.toml")).unwrap(), b"v = 0\n");
    }
}

#[test]
fn os_replay_4_flock_granted_while_fcntl_lock_held_across_processes_issue_24_case_4() {
    let tmp = TempDir::new().unwrap();
    let p = tmp.path().join("lock_target.toml");
    fs::write(&p, b"x = 0\n").unwrap();

    // Parent holds an exclusive POSIX fcntl(F_SETLK, F_WRLCK) lock on `p`.
    let fd1 = openat(
        rustix::fs::CWD,
        &p,
        OFlags::RDWR | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    rustix::fs::fcntl_lock(&fd1, FlockOperation::NonBlockingLockExclusive).unwrap();

    // Spawn a second OS process (this same test binary running the ignored child probe)
    // to prove: (a) fcntl DOES block across processes, and (b) flock IS STILL GRANTED!
    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            "os_replay_4_child_probe",
            "--ignored",
            "--nocapture",
        ])
        .env("KERF_LOCK_PROBE_PATH", &p)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child lock probe failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "helper child process invoked by os_replay_4_flock_granted_while_fcntl_lock_held_across_processes_issue_24_case_4"]
fn os_replay_4_child_probe() {
    let path = std::env::var("KERF_LOCK_PROBE_PATH").expect("KERF_LOCK_PROBE_PATH must be set");
    let fd2 = openat(
        rustix::fs::CWD,
        path.as_str(),
        OFlags::RDWR | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    assert!(
        rustix::fs::fcntl_lock(&fd2, FlockOperation::NonBlockingLockExclusive).is_err(),
        "second process's fcntl lock MUST contend with parent's exclusive fcntl lock"
    );
    flock(&fd2, FlockOperation::NonBlockingLockExclusive).expect(
        "on Linux, flock is granted even while another process holds an fcntl lock (#24 case 4)",
    );
}

#[test]
fn os_replay_5_symlink_traversal_refused_e0104_issue_26_case_2() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("root");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.toml"), b"secret = true\n").unwrap();

    // Directory symlink inside --root pointing outside
    symlink(&outside, root.join("linkdir")).unwrap();
    let err_dir = RealOsKerf::open_target(
        &root,
        "linkdir/secret.toml",
        b"pwned\n".to_vec(),
        "s1",
        RealOsConfig::repaired(),
    );
    assert_eq!(err_dir.err(), Some(PortError::E0104PathEscapeOrSymlink));

    // Leaf symlink inside --root pointing outside
    symlink(outside.join("secret.toml"), root.join("leaf_link.toml")).unwrap();
    let mut k_leaf = RealOsKerf::open_target(
        &root,
        "leaf_link.toml",
        b"pwned\n".to_vec(),
        "s2",
        RealOsConfig::repaired(),
    )
    .unwrap();
    assert_eq!(
        k_leaf.step1_read(),
        Err(PortError::E0104PathEscapeOrSymlink)
    );
    assert_eq!(
        fs::read(outside.join("secret.toml")).unwrap(),
        b"secret = true\n"
    );
}

#[test]
fn os_replay_6_no_change_zero_writes_real_inode_unchanged_issue_29() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("no_change");
    fs::create_dir_all(&root).unwrap();
    let target = root.join("t.toml");
    fs::write(&target, b"v = 0\n").unwrap();
    let orig_ino = fs::metadata(&target).unwrap().ino();

    let mut k = RealOsKerf::open_target(
        &root,
        "t.toml",
        b"v = 0\n".to_vec(),
        "nc",
        RealOsConfig::repaired(),
    )
    .unwrap();
    let is_no_change = k.step1_read().unwrap();
    assert!(is_no_change);
    // Protocol skips steps 2..9 on no_change: verify real inode unchanged and zero temp files!
    assert_eq!(fs::metadata(&target).unwrap().ino(), orig_ino);
    let entries: Vec<_> = fs::read_dir(&root).unwrap().collect();
    assert_eq!(entries.len(), 1);
}

#[test]
fn os_replay_7_leftover_collision_issue_31_before_vs_after() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("leftover");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("t.toml"), b"v = 0\n").unwrap();

    // Seed exact `.kerf-tmp-<pid>-k` leftover that BaselineBuggy tries to create!
    let pid = std::process::id();
    let leftover = format!(".kerf-tmp-{pid}-k");
    fs::write(root.join(&leftover), b"leftover from prior crash").unwrap();

    // Before repair (BaselineBuggy): fails with EEXIST (E0101)
    let mut buggy = RealOsKerf::open_target(
        &root,
        "t.toml",
        b"v = 1\n".to_vec(),
        "k",
        RealOsConfig::baseline_buggy(),
    )
    .unwrap();
    buggy.step1_read().unwrap();
    assert_eq!(
        buggy.step2_to_4_stage_and_open_verify(),
        Err(PortError::E0101IoError)
    );

    // After repair (Repaired): retries with unique name, commits cleanly, keeps leftover intact!
    let leftover_retry0 = format!(".kerf-tmp-{pid}-k-0");
    fs::write(root.join(&leftover_retry0), b"leftover 2").unwrap();
    let mut rep = RealOsKerf::open_target(
        &root,
        "t.toml",
        b"v = 1\n".to_vec(),
        "k",
        RealOsConfig::repaired(),
    )
    .unwrap();
    rep.step1_read().unwrap();
    rep.step2_to_4_stage_and_open_verify().unwrap();
    assert!(rep.step5_to_6_lock_and_verify().unwrap());
    rep.step6b_to_9_commit().unwrap();
    assert_eq!(fs::read(root.join("t.toml")).unwrap(), b"v = 1\n");
    assert!(root.join(&leftover).exists());
    assert!(root.join(&leftover_retry0).exists());
}
