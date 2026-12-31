//! What the command line does with a chain that has no rows: UNCHECKED, the reason, exit 1.
#![cfg(feature = "cli")]
use std::path::Path;
use std::process::Command;

/// Runs `verify --format <format> <file>`: its exit code and its output.
fn verify(format: &str, file: &Path, extra: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_byoai-chain"))
        .args(["verify", "--format", format])
        .arg(file)
        .args(extra)
        .output()
        .unwrap();
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

#[test]
fn an_empty_chain_prints_unchecked_and_exits_1() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("empty_chain_cli");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("empty.jsonl"), "").unwrap();
    std::fs::write(dir.join("empty.json"), "[]").unwrap();
    rusqlite::Connection::open(dir.join("empty.db"))
        .unwrap()
        .execute_batch("CREATE TABLE audit(seq INTEGER, body TEXT, prev TEXT, hash TEXT)")
        .unwrap();

    for (format, file) in [
        ("gate", "empty.db"),
        ("verifylog", "empty.jsonl"),
        ("tfx", "empty.jsonl"),
        ("chap", "empty.json"),
    ] {
        let (code, out) = verify(format, &dir.join(file), &[]);
        assert_eq!(code, Some(1), "{format}: {out}");
        assert!(
            out.contains(&format!("UNCHECKED format={format} rows=0 ")),
            "{out}"
        );
        assert!(
            out.contains("EMPTY: no rows, so nothing was checked"),
            "{out}"
        );
        assert!(!out.contains("CHAIN_"), "one verdict word only: {out}");

        let (code, out) = verify(format, &dir.join(file), &["--json"]);
        assert_eq!(code, Some(1), "{format}: {out}");
        assert!(out.contains(r#""ok":false"#), "{format}: {out}");
    }
}
