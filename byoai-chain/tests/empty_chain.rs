//! A chain with no rows is never ok, in any format: nothing was checked.
use byoai_chain::api::{
    call_json, verify_chap, verify_gate_rows, verify_tfx, verify_verifylog, Verdict,
};
use byoai_chain::dialects::{gate_link, GateRow, GENESIS};
use byoai_chain::value::parse;

fn assert_unchecked(what: &str, v: Verdict) {
    assert_eq!((v.ok, v.rows, v.word()), (false, 0, "UNCHECKED"), "{what}");
    assert_eq!(
        v.problems,
        ["EMPTY: no rows, so nothing was checked"],
        "{what}"
    );
}

#[test]
fn an_empty_chain_is_unchecked_in_every_format() {
    assert_unchecked("gate", verify_gate_rows(&[]));
    assert_unchecked("chap", verify_chap(&[]));
    for text in ["", "\n", " \n\n"] {
        assert_unchecked("verifylog", verify_verifylog(text));
        assert_unchecked("tfx", verify_tfx(text, None).unwrap());
    }
}

#[test]
fn an_anchor_for_no_rows_does_not_make_an_empty_chain_ok() {
    let anchor = parse(&format!(r#"{{"rows":0,"head":"{GENESIS}"}}"#)).unwrap();
    assert_unchecked("tfx", verify_tfx("", Some(&anchor)).unwrap());
}

#[test]
fn an_emptied_chain_is_broken_against_its_anchor() {
    let anchor = parse(&format!(r#"{{"rows":3,"head":"{GENESIS}"}}"#)).unwrap();
    let v = verify_tfx("", Some(&anchor)).unwrap();
    assert_eq!((v.ok, v.word()), (false, "CHAIN_BROKEN"));
}

#[test]
fn a_bad_first_row_is_broken_and_one_sound_row_is_ok() {
    let bad = verify_verifylog("{}\n");
    assert_eq!((bad.rows, bad.word()), (0, "CHAIN_BROKEN"));
    assert_eq!(bad.problems, ["line 1: chain broken"]);

    let body = r#"{"seq":1}"#.to_string();
    let hash = gate_link(GENESIS, &body);
    let row = |hash: String| GateRow {
        seq: 1,
        body: body.clone(),
        prev: GENESIS.to_string(),
        hash,
    };
    assert_eq!(verify_gate_rows(&[row(hash)]).word(), "CHAIN_OK");
    let edited = verify_gate_rows(&[row(GENESIS.to_string())]);
    assert_eq!((edited.rows, edited.word()), (0, "CHAIN_BROKEN"));
    assert_eq!(edited.first_bad, Some(1));
}

#[test]
fn a_broken_chap_chain_is_broken_not_unchecked() {
    let entry = parse(r#"{"seq":1,"prev_hash":"x","envelope":{}}"#).unwrap();
    let v = verify_chap(&[entry]);
    assert_eq!((v.ok, v.word()), (false, "CHAIN_BROKEN"));
}

#[test]
fn the_json_call_says_not_ok_for_an_empty_chain() {
    for input in [
        r#""format":"gate","rows":[]"#,
        r#""format":"verifylog","text":"""#,
        r#""format":"tfx","text":"""#,
        r#""format":"chap","entries":[]"#,
    ] {
        let out = call_json(&format!(r#"{{"op":"verify",{input}}}"#));
        assert!(out.contains(r#""ok":false"#), "{input}: {out}");
        assert!(out.contains("EMPTY: no rows"), "{input}: {out}");
    }
}
