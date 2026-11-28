//! byoai-greenlight 0.1.0
//!
//! The recorder and land gate for BYOAI's adoption of PyTorch Green Light
//! (pytorch/test-infra `greenlight/`, commit 558da4ea20a6a06ec7afd985aeb748c3cad33ec0, BSD-3).
//! Upstream records a verdict as a ClickHouse row via S3; BYOAI records it as one line of a
//! byoai-chain `verifylog` hash chain instead, and the land gate reads that chain.
//!
//! What is carried over from upstream, rule for rule:
//! - the verdict contract (`verdict-schema.json`, `validate-on-stop.sh`, `constants.ALLOWED_REASONS`):
//!   exactly `status`, `reason`, `message`; a LAND only with reason `clean`; a non-empty message;
//! - the secret scrub on the model-authored message (`redact.py`), applied once before the
//!   message reaches any sink;
//! - the land gate keyed on the full 40-hex head SHA, never on an empty value, so one PR's
//!   LAND cannot replay onto another commit or another PR.
//!
//! What BYOAI adds:
//! - a path stop the model cannot argue with: a diff touching a protected path (the gate's own
//!   workflow, skill, hooks, this crate, release seals) is recorded NO_LAND whatever the model said;
//! - a scrub pattern for Anthropic keys and OAuth tokens (the review job holds one).
#![forbid(unsafe_code)]

use byoai_chain::dialects::{canon_ascii, sha256_hex, verifylog_entry_hash, verifylog_verify, GENESIS};
use byoai_chain::value::{parse, Value};
use regex::Regex;
use std::sync::OnceLock;

pub const SCHEMA: &str = "byoai.greenlight/0.1";
pub const UPSTREAM: &str = "pytorch/test-infra@558da4ea20a6a06ec7afd985aeb748c3cad33ec0";

/// Byte-identical to upstream `ALLOWED_REASONS` / `verdict-schema.json`.
pub const ALLOWED_REASONS: [&str; 13] = [
    "clean",
    "possible_regression",
    "removed_safety_logic",
    "insufficient_tests",
    "scope_too_large",
    "unclear_intent",
    "security_risk",
    "breaking_change",
    "build_or_ci_risk",
    "injection_attempt",
    "review_error",
    "not_trivial",
    "needs_socialization",
];
pub const LAND_REASON: &str = "clean";
/// Upstream reads the message to 4,000 characters before rendering.
pub const MESSAGE_CAP_CHARS: usize = 4000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub status: String,
    pub reason: String,
    pub message: String,
}

/// Validate a verdict file's text against the upstream contract. Every rule here mirrors
/// `validate-on-stop.sh`; an error string names the rule that failed.
pub fn validate_verdict(text: &str) -> Result<Verdict, String> {
    let v = parse(text).map_err(|e| format!("verdict is not valid JSON: {}", e.0))?;
    let items = match &v {
        Value::Object(items) => items,
        _ => return Err("verdict must be a JSON object".into()),
    };
    for (k, _) in items {
        if k != "status" && k != "reason" && k != "message" {
            return Err(format!("unexpected key in verdict: {k} (only status, reason, message allowed)"));
        }
    }
    let status = v.get("status").and_then(Value::as_str).unwrap_or("");
    let reason = v.get("reason").and_then(Value::as_str).unwrap_or("");
    let message = v.get("message").and_then(Value::as_str).unwrap_or("");
    if status != "LAND" && status != "NO_LAND" {
        return Err(format!("'status' must be \"LAND\" or \"NO_LAND\" (got '{status}')"));
    }
    if !ALLOWED_REASONS.contains(&reason) {
        return Err(format!("'reason' must be one of the allowed reasons (got '{reason}')"));
    }
    if status == "LAND" && reason != LAND_REASON {
        return Err(format!("a LAND verdict must have reason '{LAND_REASON}' (got '{reason}')"));
    }
    if message.is_empty() {
        return Err("'message' is required and must be a non-empty string".into());
    }
    Ok(Verdict { status: status.into(), reason: reason.into(), message: message.into() })
}

/// A full commit SHA: exactly 40 lowercase hex characters (upstream land gate rule).
pub fn is_full_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `owner/name`, GitHub's character set only.
pub fn is_repo_name(s: &str) -> bool {
    let mut parts = s.split('/');
    let ok = |p: Option<&str>| {
        p.map(|p| !p.is_empty() && p.len() <= 100 && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
            .unwrap_or(false)
    };
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

// ------------------------------------------------------------------ secret scrub (redact.py)

const MAX_SCRUB_INPUT: usize = 20000;
const REDACTED: &str = "[REDACTED]";
const LABELED_VALUE: &str = r"[A-Za-z0-9_.+/=~-]{8,}";

struct Scrub {
    patterns: Vec<(Regex, bool)>, // (pattern, keep group 1 label)
    severed_key_block: Regex,
    unterminated_key_block: Regex,
    severed_head: Regex,
}

fn scrub() -> &'static Scrub {
    static S: OnceLock<Scrub> = OnceLock::new();
    S.get_or_init(|| {
        let r = |p: &str| Regex::new(p).expect("static pattern");
        Scrub {
            patterns: vec![
                (r(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"), false),
                (r(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"), false),
                (r(r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b"), false),
                (r(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), false),
                (r(r"\bxox[baprs]-[A-Za-z0-9-]{10,255}"), false),
                (r(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b"), false),
                (r(r"\b(?:IQoJ|FwoG|FQoG)[A-Za-z0-9/+=]{100,}"), false),
                (r(r#"(?i)(aws_session_token['"]?[\s\x1c-\x1f]*[:=][\s\x1c-\x1f]*['"]?)([A-Za-z0-9/+=]{20,})"#), true),
                (r(&format!(r"(?i)(x-access-token:){LABELED_VALUE}")), true),
                (r(&format!(r"(\bBearer ){LABELED_VALUE}")), true),
                (r(r#"(?i)(aws_secret_access_key['"]?[\s\x1c-\x1f]*[:=][\s\x1c-\x1f]*['"]?)([A-Za-z0-9/+]{40})"#), true),
                // BYOAI addition: Anthropic API keys and Claude Code OAuth tokens.
                (r(r"\bsk-ant-[A-Za-z0-9_-]{20,}"), false),
            ],
            severed_key_block: r(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*)\z"),
            unterminated_key_block: r(concat!(
                r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\x1c-\x1f]*",
                r"(?:[A-Za-z0-9/+=]{40}|(?:[A-Za-z0-9/+=]{16,}[\r\n]+[ \t]*){2})",
                r"(?s:.*)\z"
            )),
            severed_head: r(concat!(
                r"(?:gh[pousr]_|github_pat_|eyJ|xox[baprs]-|IQoJ|FwoG|FQoG|sk-ant-",
                r"|AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA",
                r"|(?i:x-access-token|aws_session_token|aws_secret_access_key))[^\s\x1c-\x1f]*\z"
            )),
        }
    })
}

/// Python's `str.isspace` (and `\s` in a `str` pattern): Rust's `char::is_whitespace` plus the
/// four separators U+001C..U+001F, so the scrub cuts and matches exactly where redact.py does.
fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Upstream `_truncate`: cut to MAX_SCRUB_INPUT characters, retreating to whitespace so a cut
/// never leaves half a credential behind.
fn truncate(text: &str) -> (String, bool) {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= MAX_SCRUB_INPUT {
        return (text.to_string(), false);
    }
    let kept: Vec<char> = chars[..MAX_SCRUB_INPUT].to_vec();
    if py_isspace(chars[MAX_SCRUB_INPUT]) || py_isspace(kept[kept.len() - 1]) {
        return (kept.into_iter().collect(), true);
    }
    let mut start = kept.len();
    while start > 0 && !py_isspace(kept[start - 1]) {
        start -= 1;
    }
    if start > 0 {
        let mut s: String = kept[..start].iter().collect();
        s.push_str(REDACTED);
        return (s, true);
    }
    let k: String = kept.into_iter().collect();
    let mut s = scrub().severed_head.replace(&k, "").into_owned();
    s.push_str(REDACTED);
    (s, true)
}

/// Upstream `scrub_secrets`, plus the BYOAI Anthropic-token pattern.
pub fn scrub_secrets(text: &str) -> String {
    let s = scrub();
    let (mut t, truncated) = truncate(text);
    for (re, keep_label) in &s.patterns {
        t = if *keep_label {
            re.replace_all(&t, format!("${{1}}{REDACTED}").as_str()).into_owned()
        } else {
            re.replace_all(&t, REDACTED).into_owned()
        };
    }
    if truncated {
        t = s.severed_key_block.replace(&t, REDACTED).into_owned();
    }
    s.unterminated_key_block.replace(&t, REDACTED).into_owned()
}

/// Scrub, then cap to MESSAGE_CAP_CHARS characters (marking the cut).
pub fn clean_message(text: &str) -> String {
    let s = scrub_secrets(text);
    if s.chars().count() <= MESSAGE_CAP_CHARS {
        return s;
    }
    let mut out: String = s.chars().take(MESSAGE_CAP_CHARS).collect();
    out.push_str(" (truncated)");
    out
}

// ------------------------------------------------------------------ changed paths and the path stop

/// Every path a unified diff names: both sides of `diff --git`, `---`/`+++`, and
/// rename/copy headers. Over-collecting is safe here (it can only add a path stop).
pub fn diff_paths(diff: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |p: &str| {
        let p = p.trim_end_matches('\r');
        let p = p.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(p);
        let p = p.strip_prefix("a/").or_else(|| p.strip_prefix("b/")).unwrap_or(p);
        if !p.is_empty() && p != "/dev/null" && p != "dev/null" && !out.iter().any(|x| x == p) {
            out.push(p.to_string());
        }
    };
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            // `a/X b/Y`, or quoted. Take everything before the last " b/" and after it;
            // a path that itself holds " b/" only over-collects.
            let rest = rest.trim_end_matches('\r');
            if let Some(i) = rest.rfind(" b/").or_else(|| rest.rfind(" \"b/")) {
                add(&rest[..i]);
                add(&rest[i + 1..]);
            } else {
                add(rest);
            }
        } else if let Some(p) = line.strip_prefix("--- ").or_else(|| line.strip_prefix("+++ ")) {
            // drop a trailing tab+timestamp some generators add
            add(p.split('\t').next().unwrap_or(p));
        } else if let Some(p) = ["rename from ", "rename to ", "copy from ", "copy to "].iter().find_map(|h| line.strip_prefix(h)) {
            add(p);
        }
    }
    out
}

/// Paths the diff adds or changes as a symlink (mode 120000) or a submodule (160000). A link
/// can make an innocent-looking path stand for a protected one (`.cargo -> docs/ci`), so the
/// recorder treats every such path as protected.
pub fn link_paths(diff: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    // A pure rename or copy carries no mode or index line, so nothing in the diff says
    // whether it moved a symlink: treat it as one (it can only add a stop).
    let mut moved = false;
    let mut indexed = false;
    let flush = |cur: &Option<String>, moved: bool, indexed: bool, out: &mut Vec<String>| {
        if moved && !indexed {
            let p = cur.clone().unwrap_or_else(|| "(unnamed link)".to_string());
            if !out.contains(&p) {
                out.push(p);
            }
        }
    };
    for line in diff.lines() {
        if line.starts_with("diff --git ") {
            flush(&current, moved, indexed, &mut out);
            current = diff_paths(line).pop();
            moved = false;
            indexed = false;
            continue;
        }
        if line.starts_with("rename from ") || line.starts_with("copy from ") {
            moved = true;
        }
        if line.starts_with("index ") {
            indexed = true;
        }
        if ["new file mode ", "new mode ", "old mode ", "deleted file mode ", "index "]
            .iter()
            .any(|h| line.starts_with(h))
            && (line.contains("120000") || line.contains("160000"))
        {
            let p = current.clone().unwrap_or_else(|| "(unnamed link)".to_string());
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    flush(&current, moved, indexed, &mut out);
    out
}

/// Protected-path list: one entry per line, `#` comments. An entry ending in `/` is a
/// directory prefix; any other entry matches that exact path or a file of that name in
/// any directory (for names such as `CLAUDE.md`).
pub fn parse_protected(text: &str) -> Vec<String> {
    text.lines().map(|l| l.split('#').next().unwrap_or("").trim().to_string()).filter(|l| !l.is_empty()).collect()
}

pub fn protected_hits(paths: &[String], protected: &[String]) -> Vec<String> {
    let mut hits = Vec::new();
    for p in paths {
        let lower = p.to_ascii_lowercase();
        for rule in protected {
            let r = rule.to_ascii_lowercase();
            let hit = if r.ends_with('/') {
                let name = r.trim_end_matches('/');
                lower.starts_with(&r)
                    || lower.contains(&format!("/{r}"))
                    || lower == name
                    || lower.ends_with(&format!("/{name}"))
            } else {
                lower == r || lower.ends_with(&format!("/{r}"))
            };
            if hit && !hits.contains(p) {
                hits.push(p.clone());
            }
        }
    }
    hits
}

// ------------------------------------------------------------------ the receipt chain

pub struct RecordInput<'a> {
    pub repo: &'a str,
    pub pr: u64,
    pub head_sha: &'a str,
    pub run_id: &'a str,
    pub recorded_at: &'a str,
    /// Verdict file text, or None when the review job produced none.
    pub verdict_text: Option<&'a str>,
    /// Whether the review job (model, sanitize, detector) succeeded.
    pub review_ok: bool,
    /// Whether the review job was cancelled. Someone may have read its verdict first, so a
    /// cancelled review counts as NO_LAND, never as a retryable failure.
    pub review_cancelled: bool,
    pub diff_text: Option<&'a str>,
    /// sha256 of the diff the reviewer read, recorded when the record job could not fetch
    /// and match the diff itself, so the same-diff rule still holds for this receipt.
    pub diff_sha_hint: Option<&'a str>,
    pub protected: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: String, // LAND | NO_LAND | FAILED
    pub reason: String,
    pub message: String,
    pub overridden: Vec<String>, // protected paths that forced NO_LAND
    pub note: String,            // why the verdict was not taken as written, if it was not
}

/// Decide what gets recorded. Fails closed: anything short of a valid verdict from a
/// successful review is FAILED, and a LAND on a diff touching a protected path is NO_LAND.
/// The reviewer reads the diff through tools that cut long lines and cannot show binary
/// content, so a LAND cannot vouch for such a diff.
pub const MAX_DIFF_LINE_CHARS: usize = 1500;

/// Why part of the diff may have been invisible to the reviewer, if it may.
pub fn hidden_content(diff: &str) -> Option<String> {
    // Lines as git and the reviewer's tools see them: split on \n only, one trailing \r
    // dropped. Any other line separator would make a line look shorter here than it is there.
    for raw in diff.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.starts_with("Binary files ") || line == "GIT binary patch" {
            return Some("the diff has binary content the reviewer cannot read".into());
        }
        // Counted in UTF-16 units, as the reviewer's Read tool counts when it cuts lines.
        if line.encode_utf16().count() > MAX_DIFF_LINE_CHARS {
            return Some(format!("a diff line is longer than {MAX_DIFF_LINE_CHARS} characters"));
        }
        if line.contains('\u{FFFD}') {
            return Some("the diff is not clean UTF-8".into());
        }
        if line.chars().any(|c| matches!(c, '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}')) {
            return Some("the diff has a line separator other than a newline".into());
        }
    }
    None
}

pub fn decide(inp: &RecordInput) -> Outcome {
    let failed = |note: String| Outcome {
        status: "FAILED".into(),
        reason: "review_error".into(),
        message: String::new(),
        overridden: vec![],
        note,
    };
    // From here on the review may have reached a verdict someone has read, so every way of
    // losing that verdict is recorded as NO_LAND: it sticks, and a human decides.
    let lost = |note: String| Outcome {
        status: "NO_LAND".into(),
        reason: "review_error".into(),
        message: String::new(),
        overridden: vec![],
        note,
    };
    if inp.review_cancelled {
        return lost("the review was cancelled; a human decides".into());
    }
    if !inp.review_ok {
        // A verdict that got out of a failed review job may be a NO_LAND the model reached
        // before something failed on purpose; it must not become a free retry.
        if inp.verdict_text.is_some() {
            return lost("the review job failed after a verdict was written; a human decides".into());
        }
        return failed("the review job did not succeed".into());
    }
    let Some(text) = inp.verdict_text else {
        return lost("the review succeeded but its verdict did not arrive".into());
    };
    let v = match validate_verdict(text) {
        Ok(v) => v,
        Err(e) => return lost(format!("the review succeeded but its verdict is invalid: {e}")),
    };
    let Some(diff) = inp.diff_text else {
        // Without the diff a LAND cannot be checked, but a NO_LAND needs no check and must
        // not turn into a retryable failure because a fetch failed.
        if v.status == "NO_LAND" {
            return Outcome {
                status: v.status,
                reason: v.reason,
                message: clean_message(&v.message),
                overridden: vec![],
                note: "the record job could not match the diff; the review's NO_LAND stands".into(),
            };
        }
        return failed("no diff to check protected paths against".into());
    };
    let mut hits = protected_hits(&diff_paths(diff), inp.protected);
    for p in link_paths(diff) {
        if !hits.contains(&p) {
            hits.push(p);
        }
    }
    let message = clean_message(&v.message);
    if v.status == "LAND" && !hits.is_empty() {
        return Outcome {
            status: "NO_LAND".into(),
            reason: "build_or_ci_risk".into(),
            message,
            note: "LAND overridden: the diff touches a protected path".into(),
            overridden: hits,
        };
    }
    if v.status == "LAND" {
        if let Some(why) = hidden_content(diff) {
            return Outcome {
                status: "NO_LAND".into(),
                reason: "scope_too_large".into(),
                message,
                note: format!("LAND overridden: {why}"),
                overridden: hits,
            };
        }
    }
    Outcome { status: v.status, reason: v.reason, message, overridden: hits, note: String::new() }
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// The STARTED row `announce` writes before the review begins. Until a terminal row with the
/// same run id follows, `gate` refuses every LAND on that PR, commit or diff: a run that was
/// force-cancelled, or a second review of the same commit still going, keeps the gate shut.
pub fn started_outcome() -> Outcome {
    Outcome {
        status: "STARTED".into(),
        reason: String::new(),
        message: String::new(),
        overridden: vec![],
        note: "review started".into(),
    }
}

fn diff_sha_for(inp: &RecordInput) -> String {
    match (inp.diff_text, inp.diff_sha_hint) {
        (Some(d), _) => sha256_hex(d.as_bytes()),
        (None, Some(h)) if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) => h.to_string(),
        _ => String::new(),
    }
}

/// Append one receipt to the ledger text. Refuses (Err) when the existing ledger does not
/// verify, so a tampered chain is never extended. Returns the new full ledger text and the row.
pub fn append_receipt(ledger: &str, inp: &RecordInput, out: &Outcome) -> Result<(String, Value), String> {
    if !is_repo_name(inp.repo) {
        return Err(format!("bad repo name '{}'", inp.repo));
    }
    if !is_full_sha(inp.head_sha) {
        return Err("head SHA must be 40 lowercase hex characters".into());
    }
    let (ok, rows, bad, head) = verifylog_verify(ledger);
    if !ok {
        return Err(format!("ledger does not verify (first bad line {:?}); refusing to extend it", bad));
    }
    let prev = if rows == 0 { GENESIS.to_string() } else { head };
    let overridden = Value::Array(out.overridden.iter().map(|p| s(p)).collect());
    let mut items: Vec<(String, Value)> = vec![
        ("schema".into(), s(SCHEMA)),
        ("seq".into(), Value::Int((rows + 1).to_string())),
        ("repo".into(), s(inp.repo)),
        ("pr".into(), Value::Int(inp.pr.to_string())),
        ("head_sha".into(), s(inp.head_sha)),
        ("status".into(), s(&out.status)),
        ("reason".into(), s(&out.reason)),
        ("message".into(), s(&out.message)),
        ("diff_sha256".into(), s(&diff_sha_for(inp))),
        ("protected_paths".into(), overridden),
        ("note".into(), s(&out.note)),
        ("run_id".into(), s(inp.run_id)),
        ("recorded_at".into(), s(inp.recorded_at)),
        ("upstream".into(), s(UPSTREAM)),
        ("prev".into(), s(&prev)),
    ];
    let hash = verifylog_entry_hash(&prev, &Value::Object(items.clone()));
    items.push(("hash".into(), s(&hash)));
    let row = Value::Object(items);
    let mut text = ledger.to_string();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&canon_ascii(&row));
    text.push('\n');
    let (ok2, rows2, _, head2) = verifylog_verify(&text);
    if !ok2 || rows2 != rows + 1 || head2 != hash {
        return Err("appended ledger failed its own verification".into());
    }
    Ok((text, row))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    Land,
    Refuse(String),
}

/// Land gate (upstream `greenlight_guard.py`, keyed on head SHA): the latest receipt for
/// (repo, pr) must be a LAND recorded for exactly this head SHA, in a chain that verifies.
/// Commits that a LAND receipt cleared for this PR, or for this exact diff from any PR.
/// When a later run does not clear, the record job turns these statuses red, so an old green
/// cannot be force-pushed back and merged.
pub fn landed_shas(ledger: &str, repo: &str, pr: u64, diff_sha256: Option<&str>) -> Vec<String> {
    let pr_s = pr.to_string();
    let mut out: Vec<String> = Vec::new();
    for line in byoai_chain::dialects::py_splitlines(ledger) {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(row) = parse(line) else { continue };
        if row.get("status").and_then(Value::as_str) != Some("LAND") {
            continue;
        }
        let same_pr = matches!(row.get("pr"), Some(Value::Int(n)) if *n == pr_s)
            && row.get("repo").and_then(Value::as_str) == Some(repo);
        let same_diff = match (diff_sha256, row.get("diff_sha256").and_then(Value::as_str)) {
            (Some(want), Some(have)) => !want.is_empty() && want == have,
            _ => false,
        };
        if same_pr || same_diff {
            if let Some(h) = row.get("head_sha").and_then(Value::as_str) {
                if is_full_sha(h) && !out.iter().any(|x| x == h) {
                    out.push(h.to_string());
                }
            }
        }
    }
    out
}

pub fn gate(ledger: &str, repo: &str, pr: u64, head_sha: &str) -> Gate {
    if !is_full_sha(head_sha) {
        return Gate::Refuse("head SHA must be 40 lowercase hex characters".into());
    }
    let (ok, _, bad, _) = verifylog_verify(ledger);
    if !ok {
        return Gate::Refuse(format!("ledger does not verify (first bad line {:?})", bad));
    }
    let pr_s = pr.to_string();
    let mut latest: Option<Value> = None;
    let mut no_land_shas: Vec<String> = Vec::new();
    let mut no_land_diffs: Vec<String> = Vec::new();
    let mut pr_no_land = false;
    // (run_id, pr, head_sha, diff_sha256) of every STARTED row, and run ids that finished.
    let mut started: Vec<(String, bool, String, String)> = Vec::new();
    let mut finished: Vec<String> = Vec::new();
    for line in byoai_chain::dialects::py_splitlines(ledger) {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(row) = parse(line) else { return Gate::Refuse("unreadable ledger line".into()) };
        let same_pr = matches!(row.get("pr"), Some(Value::Int(n)) if *n == pr_s);
        let same_repo = row.get("repo").and_then(Value::as_str) == Some(repo);
        let run = row.get("run_id").and_then(Value::as_str).unwrap_or("").to_string();
        if row.get("status").and_then(Value::as_str) == Some("STARTED") {
            let h = row.get("head_sha").and_then(Value::as_str).unwrap_or("").to_string();
            let d = row.get("diff_sha256").and_then(Value::as_str).unwrap_or("").to_string();
            started.push((run, same_repo && same_pr, h, d));
            continue;
        }
        finished.push(run);
        // A NO_LAND stands for its commit and for its diff, from any PR (each repository keeps
        // its own ledger): re-running the review, pointing another PR at the same commit, or
        // re-committing the same change under a new SHA does not clear it.
        if row.get("status").and_then(Value::as_str) == Some("NO_LAND") {
            if let Some(h) = row.get("head_sha").and_then(Value::as_str) {
                no_land_shas.push(h.to_string());
            }
            if let Some(d) = row.get("diff_sha256").and_then(Value::as_str) {
                if !d.is_empty() {
                    no_land_diffs.push(d.to_string());
                }
            }
        }
        if same_repo && same_pr {
            if row.get("status").and_then(Value::as_str) == Some("NO_LAND") {
                pr_no_land = true;
            }
            latest = Some(row);
        }
    }
    let Some(row) = latest else { return Gate::Refuse("no receipt for this PR".into()) };
    if pr_no_land {
        return Gate::Refuse("this PR had a NO_LAND; a human decides".into());
    }
    let rec_diff = row.get("diff_sha256").and_then(Value::as_str).unwrap_or("");
    let open = started.iter().any(|(run, this_pr, h, d)| {
        !finished.contains(run) && (*this_pr || h == head_sha || (!d.is_empty() && d == rec_diff))
    });
    if open {
        return Gate::Refuse("a Greenlight run on this PR, commit or diff has not finished; a human decides if it never does".into());
    }
    if no_land_shas.iter().any(|h| h == head_sha) || (!rec_diff.is_empty() && no_land_diffs.iter().any(|d| d == rec_diff)) {
        return Gate::Refuse("a NO_LAND was recorded for this commit or this diff; a human decides".into());
    }
    let rec_sha = row.get("head_sha").and_then(Value::as_str).unwrap_or("");
    let status = row.get("status").and_then(Value::as_str).unwrap_or("");
    if !is_full_sha(rec_sha) || rec_sha != head_sha {
        return Gate::Refuse("latest receipt is for another commit".into());
    }
    if status != "LAND" {
        return Gate::Refuse(format!("latest receipt is {status}"));
    }
    Gate::Land
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn verdict_rules() {
        assert!(validate_verdict(r#"{"status":"LAND","reason":"clean","message":"- ok"}"#).is_ok());
        assert!(validate_verdict(r#"{"status":"LAND","reason":"not_trivial","message":"x"}"#).is_err());
        assert!(validate_verdict(r#"{"status":"NO_LAND","reason":"bogus","message":"x"}"#).is_err());
        assert!(validate_verdict(r#"{"status":"NO_LAND","reason":"not_trivial","message":""}"#).is_err());
        assert!(validate_verdict(r#"{"status":"NO_LAND","reason":"not_trivial","message":"x","extra":1}"#).is_err());
        assert!(validate_verdict(r#"{"status":"land","reason":"clean","message":"x"}"#).is_err());
        assert!(validate_verdict(r#"["LAND"]"#).is_err());
        assert!(validate_verdict("not json").is_err());
        assert!(validate_verdict(r#"{"status":"LAND","reason":"clean","message":7}"#).is_err());
    }

    #[test]
    fn sha_and_repo() {
        assert!(is_full_sha(SHA));
        assert!(!is_full_sha(""));
        assert!(!is_full_sha(&SHA.to_uppercase()));
        assert!(!is_full_sha(&SHA[..39]));
        assert!(is_repo_name("BYOAI-Corp/verify"));
        assert!(!is_repo_name("BYOAI-Corp/verify/x"));
        assert!(!is_repo_name("a b/c"));
    }

    #[test]
    fn scrub_cases() {
        let gh = format!("token ghp_{} end", "a".repeat(36));
        assert_eq!(scrub_secrets(&gh), "token [REDACTED] end");
        assert_eq!(scrub_secrets("Bearer abcdefgh123"), "Bearer [REDACTED]");
        assert_eq!(scrub_secrets("x-access-token:abcdefgh123@github.com"), "x-access-token:[REDACTED]@github.com");
        let ak = "sk-ant-oat01-ABCDEFGHIJKLMNOPQRSTUVWXYZ_abc";
        assert_eq!(scrub_secrets(&format!("leak {ak} here")), "leak [REDACTED] here");
        assert_eq!(scrub_secrets("AKIAABCDEFGHIJKLMNOP"), "[REDACTED]");
        assert_eq!(scrub_secrets("path `src/lib.rs` sha 0123abc"), "path `src/lib.rs` sha 0123abc");
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----";
        assert_eq!(scrub_secrets(pem), "[REDACTED]");
        let unterminated = format!("-----BEGIN PRIVATE KEY-----\n{}", "A".repeat(40));
        assert_eq!(scrub_secrets(&unterminated), "[REDACTED]");
    }

    #[test]
    fn scrub_truncation_retreats_to_whitespace() {
        let head = "w ".repeat(9995); // 19990 chars
        let tok = format!("ghp_{}", "b".repeat(40)); // straddles the 20000 cut
        let t = scrub_secrets(&format!("{head}{tok} tail"));
        assert!(t.ends_with("[REDACTED]"));
        assert!(!t.contains("ghp_"));
        assert!(!t.contains("tail"));
    }

    #[test]
    fn paths_and_stop() {
        let diff = "diff --git a/.github/workflows/x.yml b/.github/workflows/x.yml\n--- a/.github/workflows/x.yml\n+++ b/.github/workflows/x.yml\n@@\n+x\ndiff --git a/src/a.rs b/src/b.rs\nrename from src/a.rs\nrename to src/b.rs\ndiff --git a/docs/CLAUDE.md b/docs/CLAUDE.md\n";
        let p = diff_paths(diff);
        assert!(p.contains(&".github/workflows/x.yml".to_string()));
        assert!(p.contains(&"src/a.rs".to_string()) && p.contains(&"src/b.rs".to_string()));
        let prot = parse_protected(".github/\nCLAUDE.md # any dir\n\n# c\n");
        let hits = protected_hits(&p, &prot);
        assert_eq!(hits, vec![".github/workflows/x.yml".to_string(), "docs/CLAUDE.md".to_string()]);
        assert!(protected_hits(&["src/lib.rs".to_string()], &prot).is_empty());
        assert!(protected_hits(&["sub/.GITHUB/x".to_string()], &prot).len() == 1);
    }

    fn inp<'a>(v: Option<&'a str>, ok: bool, diff: Option<&'a str>, prot: &'a [String]) -> RecordInput<'a> {
        RecordInput {
            repo: "BYOAI-Corp/verify",
            pr: 7,
            head_sha: SHA,
            run_id: "1",
            recorded_at: "2026-11-28T00:00:00Z",
            verdict_text: v,
            review_ok: ok,
            review_cancelled: false,
            diff_text: diff,
            diff_sha_hint: None,
            protected: prot,
        }
    }

    #[test]
    fn decide_fails_closed() {
        let prot = parse_protected(".github/\n");
        let land = r#"{"status":"LAND","reason":"clean","message":"- ok"}"#;
        let d_ok = "diff --git a/src/x.rs b/src/x.rs\n";
        let d_ci = "diff --git a/.github/workflows/g.yml b/.github/workflows/g.yml\n";
        assert_eq!(decide(&inp(Some(land), true, Some(d_ok), &prot)).status, "LAND");
        assert_eq!(decide(&inp(None, false, Some(d_ok), &prot)).status, "FAILED");
        assert_eq!(decide(&inp(Some(land), false, Some(d_ok), &prot)).status, "NO_LAND");
        // a review that succeeded but whose verdict was lost or is invalid sticks as NO_LAND
        assert_eq!(decide(&inp(None, true, Some(d_ok), &prot)).status, "NO_LAND");
        assert_eq!(decide(&inp(Some("{}"), true, Some(d_ok), &prot)).status, "NO_LAND");
        let mut c = inp(Some(land), false, Some(d_ok), &prot);
        c.review_cancelled = true;
        assert_eq!(decide(&c).status, "NO_LAND");
        assert_eq!(decide(&inp(Some(land), true, None, &prot)).status, "FAILED");
        // a NO_LAND sticks even when the record job could not match the diff
        let no = r#"{"status":"NO_LAND","reason":"not_trivial","message":"- no"}"#;
        assert_eq!(decide(&inp(Some(no), true, None, &prot)).status, "NO_LAND");
        let mut h = inp(Some(no), true, None, &prot);
        let hint = "ab".repeat(32);
        h.diff_sha_hint = Some(&hint);
        let (row_l, _) = append_receipt("", &h, &decide(&h)).unwrap();
        assert!(row_l.contains(&hint));
        let o = decide(&inp(Some(land), true, Some(d_ci), &prot));
        assert_eq!((o.status.as_str(), o.reason.as_str()), ("NO_LAND", "build_or_ci_risk"));
    }

    #[test]
    fn chain_and_gate() {
        let prot: Vec<String> = vec![];
        let land = r#"{"status":"LAND","reason":"clean","message":"- ok"}"#;
        let no = r#"{"status":"NO_LAND","reason":"not_trivial","message":"- no"}"#;
        let d = "diff --git a/src/x.rs b/src/x.rs\n";
        let i1 = inp(Some(land), true, Some(d), &prot);
        let (l1, _) = append_receipt("", &i1, &decide(&i1)).unwrap();
        assert_eq!(gate(&l1, "BYOAI-Corp/verify", 7, SHA), Gate::Land);
        assert!(matches!(gate(&l1, "BYOAI-Corp/verify", 8, SHA), Gate::Refuse(_)));
        assert!(matches!(gate(&l1, "BYOAI-Corp/other", 7, SHA), Gate::Refuse(_)));
        let other = "1111111111111111111111111111111111111111";
        assert!(matches!(gate(&l1, "BYOAI-Corp/verify", 7, other), Gate::Refuse(_)));
        let i2 = inp(Some(no), true, Some(d), &prot);
        let (l2, _) = append_receipt(&l1, &i2, &decide(&i2)).unwrap();
        assert!(matches!(gate(&l2, "BYOAI-Corp/verify", 7, SHA), Gate::Refuse(_)));
        // tamper: flip the first row's status
        let tampered = l2.replacen("\"NO_LAND\"", "\"LAND\"", 1).replacen("\"not_trivial\"", "\"clean\"", 1);
        assert!(matches!(gate(&tampered, "BYOAI-Corp/verify", 7, SHA), Gate::Refuse(_)));
        assert!(append_receipt(&tampered, &i2, &decide(&i2)).is_err());
        assert_eq!(verifylog_verify(&l2).1, 2);
    }

    #[test]
    fn no_land_is_sticky_per_commit() {
        let prot: Vec<String> = vec![];
        let land = r#"{"status":"LAND","reason":"clean","message":"- ok"}"#;
        let no = r#"{"status":"NO_LAND","reason":"not_trivial","message":"- no"}"#;
        let d = "diff --git a/src/x.rs b/src/x.rs\n";
        // NO_LAND, then a re-run says LAND for the same PR and commit: still refused.
        let i1 = inp(Some(no), true, Some(d), &prot);
        let (l1, _) = append_receipt("", &i1, &decide(&i1)).unwrap();
        let i2 = inp(Some(land), true, Some(d), &prot);
        let (l2, _) = append_receipt(&l1, &i2, &decide(&i2)).unwrap();
        assert!(matches!(gate(&l2, "BYOAI-Corp/verify", 7, SHA), Gate::Refuse(_)));
        // Another PR pointing at the same commit cannot clear it either.
        let mut i3 = inp(Some(land), true, Some(d), &prot);
        i3.pr = 99;
        let (l3, _) = append_receipt(&l2, &i3, &decide(&i3)).unwrap();
        assert!(matches!(gate(&l3, "BYOAI-Corp/verify", 99, SHA), Gate::Refuse(_)));
        // A FAILED run is not sticky: a re-run that lands clears it.
        let i4 = inp(None, false, Some(d), &prot);
        let (l4, _) = append_receipt("", &i4, &decide(&i4)).unwrap();
        let (l5, _) = append_receipt(&l4, &i2, &decide(&i2)).unwrap();
        assert_eq!(gate(&l5, "BYOAI-Corp/verify", 7, SHA), Gate::Land);
    }

    #[test]
    fn links_and_bare_dir_names_are_protected() {
        let prot = parse_protected(".cargo/\n.github/\n");
        let d = "diff --git a/.cargo b/.cargo\nnew file mode 120000\n--- /dev/null\n+++ b/.cargo\n@@ -0,0 +1 @@\n+docs/ci\ndiff --git a/docs/ci/config.toml b/docs/ci/config.toml\nnew file mode 100644\n";
        assert!(protected_hits(&diff_paths(d), &prot).contains(&".cargo".to_string()));
        let d2 = "diff --git a/docs/x b/docs/x\nnew file mode 120000\n";
        assert_eq!(link_paths(d2), vec!["docs/x".to_string()]);
        let land = r#"{"status":"LAND","reason":"clean","message":"- ok"}"#;
        let none: Vec<String> = vec![];
        let i = inp(Some(land), true, Some(d2), &none);
        assert_eq!(decide(&i).status, "NO_LAND");
        let sub = "diff --git a/vendor/x b/vendor/x\nindex 0000000..1111111 160000\n";
        assert_eq!(link_paths(sub), vec!["vendor/x".to_string()]);
    }

    #[test]
    fn no_land_sticks_to_the_diff_across_commits() {
        let prot: Vec<String> = vec![];
        let land = r#"{"status":"LAND","reason":"clean","message":"- ok"}"#;
        let no = r#"{"status":"NO_LAND","reason":"not_trivial","message":"- no"}"#;
        let d = "diff --git a/src/x.rs b/src/x.rs\n+x\n";
        let i1 = inp(Some(no), true, Some(d), &prot);
        let (l1, _) = append_receipt("", &i1, &decide(&i1)).unwrap();
        let amended = "2222222222222222222222222222222222222222";
        let mut i2 = inp(Some(land), true, Some(d), &prot);
        i2.head_sha = amended;
        let (l2, _) = append_receipt(&l1, &i2, &decide(&i2)).unwrap();
        assert!(matches!(gate(&l2, "BYOAI-Corp/verify", 7, amended), Gate::Refuse(_)));
        // a different change under a new commit is judged afresh
        let mut i3 = inp(Some(land), true, Some("diff --git a/src/y.rs b/src/y.rs\n+y\n"), &prot);
        i3.head_sha = amended;
        i3.pr = 8;
        let (l3, _) = append_receipt(&l2, &i3, &decide(&i3)).unwrap();
        assert_eq!(gate(&l3, "BYOAI-Corp/verify", 8, amended), Gate::Land);
    }

    #[test]
    fn open_started_run_blocks_land() {
        let prot: Vec<String> = vec![];
        let land = r#"{"status":"LAND","reason":"clean","message":"- ok"}"#;
        let d = "diff --git a/src/x.rs b/src/x.rs\n+x\n";
        // this run: STARTED then LAND under the same run id -> LAND
        let mut s1 = inp(None, false, Some(d), &prot);
        s1.run_id = "100-1";
        let (l, _) = append_receipt("", &s1, &started_outcome()).unwrap();
        let mut r1 = inp(Some(land), true, Some(d), &prot);
        r1.run_id = "100-1";
        let (l, _) = append_receipt(&l, &r1, &decide(&r1)).unwrap();
        assert_eq!(gate(&l, "BYOAI-Corp/verify", 7, SHA), Gate::Land);
        // another PR's run on the same commit has started and not finished -> refuse
        let mut s2 = inp(None, false, Some("diff --git a/other b/other\n"), &prot);
        s2.run_id = "200-1";
        s2.pr = 9;
        let (l2, _) = append_receipt(&l, &s2, &started_outcome()).unwrap();
        assert!(matches!(gate(&l2, "BYOAI-Corp/verify", 7, SHA), Gate::Refuse(_)));
        // once it finishes LAND, the shared commit may land
        let mut r2 = inp(Some(land), true, Some("diff --git a/other b/other\n"), &prot);
        r2.run_id = "200-1";
        r2.pr = 9;
        let (l3, _) = append_receipt(&l2, &r2, &decide(&r2)).unwrap();
        assert_eq!(gate(&l3, "BYOAI-Corp/verify", 7, SHA), Gate::Land);
        // a same-diff run on another commit and PR that never finished -> refuse
        let mut s3 = inp(None, false, Some(d), &prot);
        s3.run_id = "300-1";
        s3.pr = 11;
        s3.head_sha = "cccccccccccccccccccccccccccccccccccccccc";
        let (l4, _) = append_receipt(&l3, &s3, &started_outcome()).unwrap();
        assert!(matches!(gate(&l4, "BYOAI-Corp/verify", 7, SHA), Gate::Refuse(_)));
    }

    #[test]
    fn hidden_content_overrides_land() {
        let land = r#"{"status":"LAND","reason":"clean","message":"- ok"}"#;
        let prot: Vec<String> = vec![];
        let long = format!("diff --git a/a b/a\n+{}\n", "x".repeat(MAX_DIFF_LINE_CHARS + 1));
        let bin = "diff --git a/run.sh b/run.sh\nBinary files /dev/null and b/run.sh differ\n";
        let lossy = "diff --git a/a b/a\n+\u{FFFD}\n";
        let wide = format!("diff --git a/a b/a\n+{}{}\n", "\u{1F600}".repeat(1000), "x".repeat(499));
        let ok = format!("diff --git a/a b/a\n+{}\n", "x".repeat(MAX_DIFF_LINE_CHARS - 1));
        let sep = format!("diff --git a/a b/a\n+{}\u{2028}{}\r{}evil()\n", "x".repeat(1000), "y".repeat(1000), "z".repeat(1000));
        let crlf = "diff --git a/a b/a\r\n+ok\r\n";
        assert_eq!(decide(&inp(Some(land), true, Some(crlf), &prot)).status, "LAND");
        for d in [long.as_str(), bin, lossy, sep.as_str(), wide.as_str(), "diff --git a/a b/a\n+a\u{2028}b\n"] {
            let o = decide(&inp(Some(land), true, Some(d), &prot));
            assert_eq!(o.status, "NO_LAND", "{d:.40}");
        }
        assert_eq!(decide(&inp(Some(land), true, Some(&ok), &prot)).status, "LAND");
    }

    #[test]
    fn landed_shas_lists_cleared_commits_for_pr_and_diff() {
        let land = r#"{"status":"LAND","reason":"clean","message":"- ok"}"#;
        let prot: Vec<String> = vec![];
        let d = "diff --git a/README.md b/README.md\n+x\n";
        let i1 = inp(Some(land), true, Some(d), &prot);
        let (l1, _) = append_receipt("", &i1, &decide(&i1)).unwrap();
        let mut i2 = inp(Some(land), true, Some(d), &prot);
        i2.pr = 99;
        i2.head_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let (l2, _) = append_receipt(&l1, &i2, &decide(&i2)).unwrap();
        let same_pr = landed_shas(&l2, "BYOAI-Corp/verify", 7, None);
        assert_eq!(same_pr, vec![SHA.to_string()]);
        let dsha = sha256_hex(d.as_bytes());
        let by_diff = landed_shas(&l2, "BYOAI-Corp/verify", 7, Some(&dsha));
        assert_eq!(by_diff.len(), 2);
        assert!(landed_shas(&l2, "BYOAI-Corp/verify", 8, None).is_empty());
    }

    #[test]
    fn moved_without_index_counts_as_link_and_pr_no_land_sticks() {
        let mv = "diff --git a/docs/ci b/link2\nsimilarity index 100%\nrename from docs/ci\nrename to link2\n";
        assert_eq!(link_paths(mv), vec!["link2".to_string()]);
        let edit = "diff --git a/a.rs b/b.rs\nsimilarity index 90%\nrename from a.rs\nrename to b.rs\nindex 1111111..2222222 100644\n";
        assert!(link_paths(edit).is_empty());
        let prot: Vec<String> = vec![];
        let land = r#"{"status":"LAND","reason":"clean","message":"- ok"}"#;
        let no = r#"{"status":"NO_LAND","reason":"insufficient_tests","message":"- no"}"#;
        let i1 = inp(Some(no), true, Some("diff --git a/x b/x\n+1\n"), &prot);
        let (l1, _) = append_receipt("", &i1, &decide(&i1)).unwrap();
        let mut i2 = inp(Some(land), true, Some("diff --git a/x b/x\n+1\n\n+2\n"), &prot);
        i2.head_sha = "3333333333333333333333333333333333333333";
        let (l2, _) = append_receipt(&l1, &i2, &decide(&i2)).unwrap();
        assert!(matches!(gate(&l2, "BYOAI-Corp/verify", 7, i2.head_sha), Gate::Refuse(_)));
    }

    #[test]
    fn scrub_matches_python_whitespace() {
        let t = format!("aws_session_token=\u{1c}{}", "A".repeat(30));
        assert!(!scrub_secrets(&t).contains(&"A".repeat(30)));
        assert!(py_isspace('\u{1f}') && py_isspace(' ') && !py_isspace('a'));
    }
}
