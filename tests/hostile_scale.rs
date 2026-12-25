//! Resource bounds on hostile input: verification must stay linear in the
//! number of keys (a duplicate-key check by linear scan made a 3 MB file take
//! tens of seconds), and deep nesting must fail cleanly. The parser keeps its
//! own stack; only payloads lens.py can walk (498 levels) reach the
//! recursive steps (hashing, NFC checks, output, drop).

use std::time::{Duration, Instant};

use knobe::verify::State;

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = u32::from(c[0]) << 16 | u32::from(*c.get(1).unwrap_or(&0)) << 8 | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            s.push(if i <= c.len() { char::from(A[(n >> (18 - 6 * i) & 63) as usize]) } else { '=' });
        }
    }
    s
}

fn file_with_payload(payload: &str) -> Vec<u8> {
    format!("---\ntitle: T\n---\n\n-----BEGIN KNOBE B64-----\n{}\n-----END KNOBE B64-----\n", b64(payload.as_bytes()))
        .into_bytes()
}

#[test]
fn many_keys_verify_in_linear_time() {
    let keys: Vec<String> = (0..200_000).map(|i| format!("\"k{i}\":\"v\"")).collect();
    let file = file_with_payload(&format!("{{{}}}", keys.join(",")));
    let start = Instant::now();
    let r = knobe::verify_bytes(&file);
    let took = start.elapsed();
    assert_eq!(r.state, State::Failed); // no payload_hash, but fully evaluated
    // Quadratic scanning took minutes at this size; linear takes well under a second.
    assert!(took < Duration::from_secs(10), "200k-key payload took {took:?}");
}

#[test]
fn many_nfc_variant_keys_are_detected_without_blowup() {
    let mut keys: Vec<String> = (0..100_000).map(|i| format!("\"k{i}\":\"v\"")).collect();
    keys.push("\"caf\u{e9}\":\"1\"".into());
    keys.push("\"cafe\u{301}\":\"2\"".into());
    let start = Instant::now();
    let r = knobe::verify_bytes(&file_with_payload(&format!("{{{}}}", keys.join(","))));
    assert_eq!(r.state, State::Unreadable);
    assert!(r.reason.unwrap().contains("collide under NFC"));
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn deep_nesting_is_unreadable_not_a_stack_overflow() {
    let deep = format!("{{\"a\":{}{}}}", "[".repeat(100_000), "]".repeat(100_000));
    let r = knobe::verify_bytes(&file_with_payload(&deep));
    assert_eq!(r.state, State::Unreadable);
    assert_eq!(r.reason.as_deref(), Some("payload could not be decoded or parsed"));
}

/// On a thread with Rust's default stack (2 MB). Measured need: about 700 KB
/// in a debug build, 250 KB in release.
fn on_default_thread(file: Vec<u8>) -> knobe::Report {
    std::thread::Builder::new().stack_size(2 << 20).spawn(move || knobe::verify_bytes(&file)).unwrap().join().unwrap()
}

#[test]
fn the_deepest_payload_lens_py_accepts_verifies_on_a_default_thread() {
    // Arrays, objects and payload_hash (which is printed whole) at 498 levels.
    let arrays = format!("{}{}", "[".repeat(498), "]".repeat(498));
    let objects = format!("{}\"v\"{}", "{\"k\":".repeat(497), "}".repeat(497));
    let payload = format!(r#"{{"spec_version":"1.0","x":{arrays},"y":{objects},"payload_hash":{arrays}}}"#);
    let r = on_default_thread(file_with_payload(&payload));
    assert_eq!(r.state, State::Failed); // fully evaluated: hashed, checked, compared
    assert!(r.to_json().len() > 400_000);
}

#[test]
fn nesting_lens_py_cannot_walk_is_a_verifier_error_with_no_blocks() {
    for (levels, blocks) in [(499, 0), (9997, 0)] {
        let deep = format!("{{\"a\":{}{}}}", "[".repeat(levels), "]".repeat(levels));
        let r = on_default_thread(file_with_payload(&deep));
        assert_eq!(r.reason.as_deref(), Some("verifier error (RecursionError); rejected"), "{levels}");
        assert_eq!((r.state, r.block_count), (State::Unreadable, blocks), "{levels}");
    }
}

// ---------------------------------------------------------------------------
// Line endings, markers and frontmatter (ERRATA E13, E14, E15): one forward
// pass each, whatever the file is padded with
// ---------------------------------------------------------------------------

const FIELDS: &str = r#""spec_version":"1.0","title":"T","summary":"S","content_type":"original","created_date":"2026-01-02","license":"CC0-1.0","privacy_level":"public","quarantine_status":"quarantine","attribution":{"sources":[{"author":"A"}]}"#;
const BEGIN: &str = "-----BEGIN KNOBE B64-----";
const END: &str = "-----END KNOBE B64-----";

/// A sealed block whose payload carries the hash of `body`.
fn sealed_block(body: &str) -> String {
    let fields = format!(r#"{FIELDS},"body_hash":"{}""#, knobe::canon::body_hash(body));
    let unsealed = knobe::json::parse(&format!("{{{fields}}}")).unwrap();
    let hash = knobe::canon::payload_hash(&unsealed).unwrap();
    let payload = format!(r#"{{{fields},"payload_hash":"{hash}"}}"#);
    format!("{BEGIN}\n{}\n{END}\n", b64(payload.as_bytes()))
}

/// Verify `file` and return the state, failing if it took more than `limit`.
fn timed(name: &str, file: &str, limit: Duration) -> State {
    let start = Instant::now();
    let state = knobe::verify_bytes(file.as_bytes()).state;
    let took = start.elapsed();
    assert!(took < limit, "{name} ({} bytes) took {took:?}", file.len());
    state
}

/// Each of these made a backtracking or line-rescanning engine quadratic.
/// At these sizes (4 to 16 MB) a quadratic pass takes hours; a linear one
/// takes well under a second, so the limit is generous for a debug build.
#[test]
fn padded_line_endings_markers_and_frontmatter_verify_in_linear_time() {
    const N: usize = 4_000_000;
    let limit = Duration::from_secs(10);
    let fm = "---\nspec_version: \"1.0\"\n---\n";
    let body = "\nHello.\n";
    let block = sealed_block(body);
    let crs = "\r".repeat(N);
    let blanks = " \t".repeat(N / 2);
    // The marker must start a line, so the padding ends with one LF.
    let padded_body = |pad: &str| {
        let padded = format!("{pad}{body}{pad}\n");
        format!("{fm}{padded}{}", sealed_block(&padded))
    };

    // Runs of CRs: on a delimiter line, in a frontmatter value, in the body
    // (leading, trailing and on every line), before the marker (which then
    // does not start a line) and in the block.
    assert_eq!(
        timed("crs-on-opening", &format!("---{crs}\nspec_version: 1.0\n---{crs}\n{body}{block}"), limit),
        State::Verified
    );
    assert_eq!(
        timed("crs-in-value", &format!("---\nspec_version: 1.0{crs}\n---\n{body}{block}"), limit),
        State::Verified
    );
    assert_eq!(timed("crs-around-body", &padded_body(&crs), limit), State::Verified);
    assert_eq!(timed("cr-lf-lines-around-body", &padded_body(&"\r\r\r\n".repeat(N / 4)), limit), State::Verified);
    assert_eq!(timed("crs-before-marker", &format!("{fm}{body}{crs}{block}"), limit), State::Unreadable);
    assert_eq!(timed("crs-after-begin", &format!("{fm}\n{BEGIN}{crs}\nAAAA\n{END}\n"), limit), State::Unreadable);
    assert_eq!(timed("crs-only", &crs, limit), State::Unreadable);
    assert_eq!(
        timed("crs-in-block", &format!("{fm}{body}{}", block.replace("\n-", &format!("{crs}\n-"))), limit),
        State::Verified
    );

    // Runs of spaces and tabs: around the key, the colon and the value, and in the body.
    assert_eq!(
        timed(
            "blanks-in-declaration",
            &format!("---\n{blanks}spec_version{blanks}:{blanks}1.0{blanks}\n---\n{body}{block}"),
            limit
        ),
        State::Verified
    );
    assert_eq!(
        timed("blank-values", &format!("---\n{}---\n{body}{block}", "spec_version: \"\"\n".repeat(N / 16)), limit),
        State::Verified
    );
    assert_eq!(timed("blanks-around-body", &padded_body(&blanks), limit), State::Verified);
    assert_eq!(timed("blank-lines-around-body", &padded_body(&" \t \n".repeat(N / 4)), limit), State::Verified);
    assert_eq!(timed("dash-lines-in-body", &padded_body(&"--- \n".repeat(N / 4)), limit), State::Verified);

    // Many BEGIN lines and no END, in both line-ending forms and mixed.
    for (name, eol) in [("begins-lf", "\n"), ("begins-crlf", "\r\n"), ("begins-cr", "\r")] {
        let begins = format!("{BEGIN}{eol}").repeat(N / 8);
        assert_eq!(timed(name, &format!("{fm}{begins}"), limit), State::Unreadable);
    }
    let mixed = format!("{BEGIN}\r\n{BEGIN}\r\r\n").repeat(N / 16);
    assert_eq!(timed("begins-mixed", &format!("{fm}{mixed}"), limit), State::Unreadable);
    // Many END lines and no BEGIN, then many whole blocks.
    assert_eq!(timed("ends", &format!("{fm}{}", format!("{END}\n").repeat(N / 8)), limit), State::Unreadable);
    let many = format!("{fm}{body}{}", block.repeat(N / 512));
    assert_eq!(timed("many-blocks", &many, limit), State::Verified);
    assert_eq!(timed("many-blocks-crlf", &many.replace('\n', "\r\n"), limit), State::Verified);
}
