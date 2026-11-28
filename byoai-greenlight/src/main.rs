//! byoai-greenlight CLI.
//!
//!   byoai-greenlight record --ledger F --protected-file F --repo O/R --pr N --head-sha SHA
//!                           --run-id ID --recorded-at TS --review-ok true|false
//!                           [--verdict F] [--diff F] [--summary F]
//!   byoai-greenlight gate   --ledger F --repo O/R --pr N --head-sha SHA
//!   byoai-greenlight verify --ledger F
//!
//! `record` prints `state=`, `status=`, `reason=` and `description=` lines for $GITHUB_OUTPUT.
//! It exits 0 whenever a receipt was written, whatever the verdict; non-zero means nothing
//! was recorded and the caller must treat the commit as not cleared.
#![forbid(unsafe_code)]

use byoai_greenlight::{append_receipt, decide, gate, landed_shas, parse_protected, started_outcome, Gate, RecordInput};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

const MAX_INPUT_BYTES: u64 = 8 * 1024 * 1024;
/// The ledger grows by one short line per review; this cap is decades of receipts.
const MAX_LEDGER_BYTES: u64 = 512 * 1024 * 1024;

fn die(msg: &str) -> ExitCode {
    eprintln!("byoai-greenlight: {msg}");
    ExitCode::from(2)
}

fn parse_args(args: &[String]) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let Some(name) = k.strip_prefix("--") else { return Err(format!("unexpected argument '{k}'")) };
        let Some(v) = it.next() else { return Err(format!("--{name} needs a value")) };
        if out.insert(name.to_string(), v.clone()).is_some() {
            return Err(format!("--{name} given twice"));
        }
    }
    Ok(out)
}

fn need<'a>(a: &'a HashMap<String, String>, k: &str) -> Result<&'a str, String> {
    a.get(k).map(String::as_str).ok_or_else(|| format!("missing --{k}"))
}

/// Read a review input (verdict or diff) of bounded size. `Ok(None)` when it does not exist.
/// Bytes that are not UTF-8 become U+FFFD instead of stopping the run, so the receipt is
/// still written (a verdict then fails validation; a diff is recorded NO_LAND by `decide`).
fn read_opt(path: &str) -> Result<Option<String>, String> {
    read_capped_bytes(path, MAX_INPUT_BYTES).map(|o| o.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

fn read_ledger(path: &str) -> Result<Option<String>, String> {
    read_capped(path, MAX_LEDGER_BYTES)
}

fn read_capped(path: &str, cap: u64) -> Result<Option<String>, String> {
    match read_capped_bytes(path, cap)? {
        None => Ok(None),
        Some(buf) => String::from_utf8(buf).map(Some).map_err(|_| format!("{path} is not UTF-8")),
    }
}

fn read_capped_bytes(path: &str, cap: u64) -> Result<Option<Vec<u8>>, String> {
    let p = Path::new(path);
    if !p.exists() {
        return Ok(None);
    }
    let f = fs::File::open(p).map_err(|e| format!("open {path}: {e}"))?;
    let mut buf = Vec::new();
    f.take(cap + 1).read_to_end(&mut buf).map_err(|e| format!("read {path}: {e}"))?;
    if buf.len() as u64 > cap {
        return Err(format!("{path} is larger than {cap} bytes"));
    }
    Ok(Some(buf))
}

fn write_atomic(path: &str, text: &str) -> Result<(), String> {
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, text).map_err(|e| format!("write {tmp}: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename {tmp}: {e}"))
}

fn parse_pr(s: &str) -> Result<u64, String> {
    if s.is_empty() || s.len() > 12 || !s.bytes().all(|b| b.is_ascii_digit()) || s.starts_with('0') {
        return Err(format!("bad PR number '{s}'"));
    }
    s.parse().map_err(|_| format!("bad PR number '{s}'"))
}

/// A one-line value safe for $GITHUB_OUTPUT and a commit status description (140 chars).
fn one_line(s: &str, cap: usize) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(cap).collect()
}

/// Markdown fence that cannot be closed by the model-authored text inside it.
fn fence_for(text: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in text.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat((longest + 1).max(3))
}

/// `start`: the STARTED row written before the review begins.
fn start(a: &HashMap<String, String>) -> Result<(), String> {
    let ledger_path = need(a, "ledger")?;
    let pr = parse_pr(need(a, "pr")?)?;
    let diff = match a.get("diff") {
        Some(p) => read_opt(p)?,
        None => None,
    };
    let ledger = read_ledger(ledger_path)?.unwrap_or_default();
    let inp = RecordInput {
        repo: need(a, "repo")?,
        pr,
        head_sha: need(a, "head-sha")?,
        run_id: need(a, "run-id")?,
        recorded_at: need(a, "recorded-at")?,
        verdict_text: None,
        review_ok: false,
        review_cancelled: false,
        diff_text: diff.as_deref(),
        diff_sha_hint: None,
        protected: &[],
    };
    let (text, _) = append_receipt(&ledger, &inp, &started_outcome())?;
    write_atomic(ledger_path, &text)?;
    println!("status=STARTED");
    Ok(())
}

fn record(a: &HashMap<String, String>) -> Result<(), String> {
    let ledger_path = need(a, "ledger")?;
    let protected_path = need(a, "protected-file")?;
    let repo = need(a, "repo")?;
    let pr = parse_pr(need(a, "pr")?)?;
    let head_sha = need(a, "head-sha")?;
    let run_id = need(a, "run-id")?;
    let recorded_at = need(a, "recorded-at")?;
    let (review_ok, review_cancelled) = match need(a, "review-ok")? {
        "true" => (true, false),
        "false" => (false, false),
        "cancelled" => (false, true),
        o => return Err(format!("--review-ok must be true, false or cancelled, not '{o}'")),
    };
    let protected_text =
        read_opt(protected_path)?.ok_or_else(|| format!("protected-paths file {protected_path} is missing"))?;
    let protected = parse_protected(&protected_text);
    if protected.is_empty() {
        return Err("protected-paths file lists nothing; refusing to run without a path stop".into());
    }
    let verdict = match a.get("verdict") {
        Some(p) => read_opt(p)?,
        None => None,
    };
    let diff = match a.get("diff") {
        Some(p) => read_opt(p)?,
        None => None,
    };
    let ledger = read_ledger(ledger_path)?.unwrap_or_default();

    let inp = RecordInput {
        repo,
        pr,
        head_sha,
        run_id,
        recorded_at,
        verdict_text: verdict.as_deref(),
        review_ok,
        review_cancelled,
        diff_text: diff.as_deref(),
        diff_sha_hint: a.get("diff-sha256").map(String::as_str),
        protected: &protected,
    };
    let out = decide(&inp);
    let (text, _row) = append_receipt(&ledger, &inp, &out)?;
    write_atomic(ledger_path, &text)?;

    let state = if out.status == "LAND" { "success" } else { "failure" };
    let desc = match out.status.as_str() {
        "LAND" => "LAND: cleared to merge at this commit".to_string(),
        "NO_LAND" => format!("NO_LAND ({}): needs a human", out.reason),
        _ => format!("FAILED ({}): review did not complete", out.reason),
    };
    println!("state={state}");
    println!("status={}", one_line(&out.status, 16));
    println!("reason={}", one_line(&out.reason, 32));
    println!("description={}", one_line(&desc, 140));

    if let Some(sp) = a.get("summary") {
        let mut md = format!(
            "## Greenlight: {}\n\n- PR #{pr} at `{}`\n- Reason: `{}`\n",
            out.status, head_sha, out.reason
        );
        if !out.note.is_empty() {
            md.push_str(&format!("- Note: {}\n", one_line(&out.note, 300)));
        }
        if !out.overridden.is_empty() {
            md.push_str("- Protected paths in this diff:\n");
            for p in &out.overridden {
                md.push_str(&format!("  - `{}`\n", one_line(&p.replace('`', "'"), 300)));
            }
        }
        if !out.message.is_empty() {
            let f = fence_for(&out.message);
            md.push_str(&format!("\nReviewer message (scrubbed, quoted as data):\n\n{f}text\n{}\n{f}\n", out.message));
        }
        let mut cur = read_opt(sp)?.unwrap_or_default();
        cur.push_str(&md);
        fs::write(sp, cur).map_err(|e| format!("write {sp}: {e}"))?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = argv.split_first() else {
        return die("usage: byoai-greenlight start|record|gate|landed|verify --flag value ...");
    };
    let a = match parse_args(rest) {
        Ok(a) => a,
        Err(e) => return die(&e),
    };
    match cmd.as_str() {
        "record" => match record(&a) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => die(&e),
        },
        "gate" => {
            let run = || -> Result<Gate, String> {
                let ledger = read_ledger(need(&a, "ledger")?)?.unwrap_or_default();
                let pr = parse_pr(need(&a, "pr")?)?;
                Ok(gate(&ledger, need(&a, "repo")?, pr, need(&a, "head-sha")?))
            };
            match run() {
                Ok(Gate::Land) => {
                    println!("LAND");
                    ExitCode::SUCCESS
                }
                Ok(Gate::Refuse(why)) => {
                    println!("REFUSE: {why}");
                    ExitCode::from(1)
                }
                Err(e) => die(&e),
            }
        }
        "start" => match start(&a) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => die(&e),
        },
        "landed" => {
            let run = || -> Result<Vec<String>, String> {
                let ledger = read_ledger(need(&a, "ledger")?)?.unwrap_or_default();
                let pr = parse_pr(need(&a, "pr")?)?;
                let diff = a.get("diff-sha256").map(|s| s.as_str());
                Ok(landed_shas(&ledger, need(&a, "repo")?, pr, diff))
            };
            match run() {
                Ok(v) => {
                    for h in v {
                        println!("{h}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => die(&e),
            }
        }
        "verify" => {
            let ledger = match need(&a, "ledger").and_then(read_ledger) {
                Ok(t) => t.unwrap_or_default(),
                Err(e) => return die(&e),
            };
            let (ok, n, bad, head) = byoai_chain::dialects::verifylog_verify(&ledger);
            if ok {
                println!("OK rows={n} head={head}");
                ExitCode::SUCCESS
            } else {
                println!("BAD rows={n} first_bad={bad:?}");
                ExitCode::from(1)
            }
        }
        other => die(&format!("unknown command '{other}'")),
    }
}
