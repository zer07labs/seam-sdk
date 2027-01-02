//! The `decision` command over the runtime's own example files (`fixtures/decision-file/`, byte for byte), each with the
//! answer that `EXPECTED.json` gives for it.

use std::path::{Path, PathBuf};
use std::process::Command;

use seam_verify::decision_file::{archive_key, check, Pins};
use serde_json::Value;

fn examples() -> (PathBuf, Value) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/decision-file");
    let raw = std::fs::read(dir.join("EXPECTED.json")).unwrap();
    (dir, serde_json::from_slice(&raw).unwrap())
}

fn unhex(s: &str) -> Vec<u8> {
    let byte = |i| u8::from_str_radix(&s[i..i + 2], 16).unwrap();
    (0..s.len()).step_by(2).map(byte).collect()
}

#[test]
fn every_example_has_the_answer_that_is_written_for_it() {
    let (dir, expected) = examples();
    let text = |k: &str| expected[k].as_str().unwrap();
    let tmp = std::env::temp_dir().join(format!("seam-decision-file-{}", std::process::id()));
    let files = expected["files"].as_object().unwrap();
    assert_eq!(files.len(), 11);
    for (name, want) in files {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_seam-verify"));
        cmd.arg("decision").arg(dir.join(name));
        cmd.args(["--archive-key", text("archive_key")]);
        cmd.args(["--issuer", text("issuer")]);
        for (path, bytes) in want["attachments"].as_object().unwrap() {
            let path = tmp.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, unhex(bytes.as_str().unwrap())).unwrap();
            cmd.arg("--attachments").arg(&tmp);
        }
        let out = cmd.output().unwrap();
        let said = String::from_utf8(out.stdout).unwrap();
        let code = want["exit_code"].as_i64().unwrap();
        let says = want["says"].as_str().unwrap();
        assert_eq!(
            out.status.code().map(i64::from),
            Some(code),
            "{name}: {said}"
        );
        assert!(said.contains(says), "{name}: {said}");
        assert_eq!(said.contains("  decided  "), code != 2, "{name}: {said}");
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn a_stamp_is_refused_for_every_part_but_its_token() {
    let (dir, expected) = examples();
    let pins = Pins {
        archive_keys: [archive_key(expected["archive_key"].as_str().unwrap()).unwrap()].into(),
        issuer: expected["issuer"].as_str().unwrap().to_owned(),
        attachments: None,
    };
    let raw = std::fs::read(dir.join("stamp_path_v1.json")).unwrap();
    let zeros = "0".repeat(64);
    for (member, value, code) in [
        ("token", Value::from("00"), 3),
        ("form", "path.v2".into(), 3),
        ("salt", zeros.into(), 2),
        ("at_line", 3.into(), 2),
        ("lines", 1.into(), 2),
        ("lines", 1000.into(), 2),
        ("later", vec!["00"].into(), 2),
        ("more", 1.into(), 2),
    ] {
        let mut doc: Value = serde_json::from_slice(&raw).unwrap();
        doc["stamp"][member] = value;
        let said = check(format!("{doc}\n").as_bytes(), &pins, 1_800_000_000);
        assert_eq!(said.exit_code(), code, "{member}: {said}");
    }
}

#[test]
fn a_change_anywhere_in_a_good_file_or_another_pin_is_refused() {
    let (dir, expected) = examples();
    let key = archive_key(expected["archive_key"].as_str().unwrap()).unwrap();
    let mut pins = Pins {
        archive_keys: [key].into(),
        issuer: expected["issuer"].as_str().unwrap().to_owned(),
        attachments: None,
    };
    let now = 1_800_000_000;
    let good = std::fs::read(dir.join("good.json")).unwrap();
    assert_eq!(check(&good, &pins, now).exit_code(), 0);
    let large = vec![b' '; seam_verify::decision_file::FILE_MAX + 1];
    assert!(check(&large, &pins, now).failures[0].starts_with("file: larger"));
    // No hash or key in the file is shorter than 64 digits, so this step meets each of them.
    for at in (0..good.len()).step_by(61) {
        let mut bad = good.clone();
        // Hex stays hex, so that the value itself is checked and not only its spelling.
        bad[at] = if bad[at] == b'0' { b'1' } else { b'0' };
        assert_ne!(check(&bad, &pins, now).exit_code(), 0, "byte {at}");
    }
    let issuer = std::mem::replace(
        &mut pins.issuer,
        "aid:pubkey:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
    );
    assert!(check(&good, &pins, now).failures[0].starts_with("seal_key_cert: "));
    pins.issuer = issuer;
    pins.archive_keys = [[7; 32]].into();
    assert!(check(&good, &pins, now).failures[0].starts_with("statement: "));
}
