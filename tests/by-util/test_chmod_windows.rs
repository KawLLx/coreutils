// This file is part of the uutils coreutils package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

// spell-checker:ignore icacls

//! `test_chmod.rs` sets up and checks its files with the Unix API. These tests
//! do it with that of Windows: they open the files, and ask `icacls`.

use rstest::rstest;
use std::fs::{File, OpenOptions};
use std::path::Path;
use std::process::Command;

use uutests::at_and_ucmd;
use uutests::new_ucmd;
use uutests::util::TestScenario;
use uutests::util_name;

const EVERYONE: &str = "*S-1-1-0";
const USERS: &str = "*S-1-5-32-545";
const GUESTS: &str = "*S-1-5-32-546";
const SYSTEM: &str = "*S-1-5-18";

/// Accounts are given by SID, because their names are translated.
fn icacls(path: &Path, args: &[&str]) -> String {
    let output = Command::new("icacls")
        .arg(path)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Whether the tests run as an administrator, as they do on GitHub. Like root,
/// one still opens a file whose mode shuts its owner out.
pub fn is_administrator() -> bool {
    // Not the `whoami` of this project, which may come first in the path.
    let whoami = Path::new(&std::env::var_os("SystemRoot").unwrap()).join("System32/whoami.exe");
    let output = Command::new(whoami).arg("/groups").output().unwrap();
    let groups = String::from_utf8_lossy(&output.stdout);
    // The high and the system integrity level.
    groups.contains("S-1-16-12288") || groups.contains("S-1-16-16384")
}

/// Whether an entry of `path` names the account.
fn has_entry(path: &Path, sid: &str) -> bool {
    // Prints the name of the file if so, and nothing but a summary if not.
    let name = path.file_name().unwrap().to_str().unwrap();
    icacls(path, &["/findsid", sid]).contains(name)
}

/// The mode of `file`, as chmod itself reports it.
fn mode(scene: &TestScenario, file: &str) -> String {
    let result = scene.ucmd().args(&["-v", "u+", file]).succeeds();
    let line = result.stdout_str();
    let (_, mode) = line.split_once("retained as ").expect(line);
    mode[..4].to_string()
}

#[rstest]
#[case("600")]
#[case("400")]
#[case("644")]
#[case("755")]
#[case("777")]
#[case("604")]
#[case("000")]
fn test_mode_is_kept(#[case] wanted: &str) {
    let scene = TestScenario::new(util_name!());
    scene.fixtures.touch("file");
    scene.ucmd().args(&[wanted, "file"]).succeeds().no_output();
    // The group of a file can be its owner, or an account like SYSTEM, which
    // has no bits of its own. It then has those of everybody.
    let read = mode(&scene, "file");
    assert_eq!(read[1..2], wanted[0..1]);
    assert_eq!(read[3..], wanted[2..]);
}

#[test]
fn test_owner_bits_are_enforced() {
    if is_administrator() {
        println!("test skipped: administrators can open every file");
        return;
    }
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.write("file", "content");
    let path = at.plus("file");
    let open = |write: bool| OpenOptions::new().read(!write).write(write).open(&path);

    scene.ucmd().args(&["400", "file"]).succeeds();
    open(false).unwrap();
    open(true).unwrap_err();

    scene.ucmd().args(&["200", "file"]).succeeds();
    open(false).unwrap_err();
    open(true).unwrap();

    // The owner can always go back.
    scene.ucmd().args(&["000", "file"]).succeeds();
    open(false).unwrap_err();
    scene.ucmd().args(&["600", "file"]).succeeds();
    assert_eq!(at.read("file"), "content");
    open(true).unwrap();
}

#[test]
fn test_private_file_keeps_others_out() {
    let scene = TestScenario::new(util_name!());
    scene.fixtures.touch("key");
    let path = scene.fixtures.plus("key");
    // The temporary directory may pass on entries of its own.
    scene.ucmd().args(&["600", "key"]).succeeds();
    for sid in [EVERYONE, USERS, GUESTS, SYSTEM] {
        icacls(&path, &["/grant", &format!("{sid}:(R)")]);
    }
    assert_eq!(mode(&scene, "key"), "0644");

    scene.ucmd().args(&["600", "key"]).succeeds().no_output();
    for sid in [EVERYONE, USERS, GUESTS] {
        assert!(!has_entry(&path, sid), "{sid} is still there");
    }
    assert!(has_entry(&path, SYSTEM));
    assert_eq!(mode(&scene, "key"), "0600");
}

#[test]
fn test_named_account_follows_the_group_bits() {
    let scene = TestScenario::new(util_name!());
    scene.fixtures.touch("shared");
    let path = scene.fixtures.plus("shared");
    scene.ucmd().args(&["600", "shared"]).succeeds();
    icacls(&path, &["/grant", &format!("{GUESTS}:(M)")]);
    assert_eq!(mode(&scene, "shared"), "0670");

    scene.ucmd().args(&["g-wx", "shared"]).succeeds();
    assert_eq!(mode(&scene, "shared"), "0640");
    assert!(has_entry(&path, GUESTS));
    scene.ucmd().args(&["g=", "shared"]).succeeds();
    assert!(!has_entry(&path, GUESTS));
}

#[test]
fn test_same_mode_leaves_the_entries_alone() {
    let scene = TestScenario::new(util_name!());
    scene.fixtures.touch("file");
    let path = scene.fixtures.plus("file");
    let before = icacls(&path, &[]);
    let mode = mode(&scene, "file");
    scene.ucmd().args(&[mode.as_str(), "file"]).succeeds();
    assert_eq!(icacls(&path, &[]), before);
}

#[test]
fn test_plus_w_does_not_let_everybody_write() {
    let scene = TestScenario::new(util_name!());
    scene.fixtures.touch("file");
    scene.ucmd().args(&["444", "file"]).succeeds();
    scene.ucmd().args(&["+w", "file"]).succeeds();
    assert!(mode(&scene, "file").ends_with("644"));
}

#[test]
fn test_plus_w_clears_the_read_only_attribute() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.touch("file");
    let path = at.plus("file");
    let mut permissions = path.metadata().unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&path, permissions).unwrap();
    assert!(mode(&scene, "file").starts_with("05"));

    scene.ucmd().args(&["u+w", "file"]).succeeds();
    assert!(!path.metadata().unwrap().permissions().readonly());
    OpenOptions::new().write(true).open(path).unwrap();
}

#[test]
fn test_no_write_bits_set_the_read_only_attribute() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.touch("file");
    at.mkdir("dir");
    let read_only = |name| at.metadata(name).permissions().readonly();

    scene.ucmd().args(&["444", "file", "dir"]).succeeds();
    assert!(read_only("file"));
    assert!(!read_only("dir"));
}

#[test]
fn test_directory_only_changes_itself() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.mkdir("dir");
    at.touch("dir/old");
    let before = icacls(&at.plus("dir/old"), &[]);

    scene.ucmd().args(&["755", "dir"]).succeeds();
    assert_eq!(icacls(&at.plus("dir/old"), &[]), before);
    // while a new file starts with the permissions of the directory
    File::create(at.plus("dir/new")).unwrap();
    assert!(has_entry(&at.plus("dir/new"), EVERYONE));
}

#[test]
fn test_recursive() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.mkdir_all("dir/sub");
    at.touch("dir/sub/ılık İçerik.txt");
    scene
        .ucmd()
        .args(&["-R", "u=rwX,go=", "dir"])
        .succeeds()
        .no_output();
    assert_eq!(mode(&scene, "dir/sub"), "0700");
    assert!(!has_entry(&at.plus("dir/sub/ılık İçerik.txt"), EVERYONE));
}

#[test]
fn test_reference() {
    let scene = TestScenario::new(util_name!());
    scene.fixtures.touch("ref");
    scene.fixtures.touch("file");
    scene.ucmd().args(&["400", "ref"]).succeeds();
    scene.ucmd().args(&["--reference=ref", "file"]).succeeds();
    assert_eq!(mode(&scene, "file"), "0400");
}

#[rstest]
#[case("u+s")]
#[case("g+s")]
#[case("1777")]
fn test_special_bits_are_refused(#[case] mode: &str) {
    let (at, mut ucmd) = at_and_ucmd!();
    at.touch("file");
    ucmd.args(&[mode, "file"])
        .fails_with_code(1)
        .stderr_contains("changing permissions of 'file'");
}

#[test]
fn test_missing_file() {
    new_ucmd!()
        .args(&["600", "missing"])
        .fails_with_code(1)
        .stderr_contains("missing");
}
