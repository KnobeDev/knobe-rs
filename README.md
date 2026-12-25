# knobe-rs: a KNOBE verifier for Rust

A conformant **KNOBE Protocol v1** verifier, plus a sealer, written in Rust and maintained by KnobeDev. It reproduces every published test vector of [KnobeOne/knobe-protocol](https://github.com/KnobeOne/knobe-protocol): 33 at upstream commit `4f66885` of 15 November 2026 (9 conformance, 17 adversarial and 7 interpretation).

The steward's [governance notes](https://github.com/KnobeOne/knobe-protocol/blob/main/GOVERNANCE.md) keep *conformant* for a verifier that reproduces every published test vector. The `parity` check runs this crate's tests against upstream `main` on every push and every week, so the claim holds for the current set while that check passes. The check failed from 9 November 2026 until the tests were brought up to date ([Changes in 0.2.0](#changes-in-020)).

It is published on crates.io as [`knobe`](https://crates.io/crates/knobe), with API documentation on [docs.rs](https://docs.rs/knobe).

The code after 0.2.0 is not released yet. It follows `lens.py` as it stands in [KnobeOne/knobe-protocol PR #52](https://github.com/KnobeOne/knobe-protocol/pull/52) at commit `249b1a9`, which adds rulings E13, E14 and E15 and is not merged yet (see [Unreleased](#unreleased)). The rest of this README describes that code. It reproduces the 33 published vectors and the 8 that pull request adds. Until the pull request merges, the `parity` check fails on this code, in the tests that compare its output with upstream `main`'s `lens.py`.

| Upstream | What this crate matches |
|---|---|
| `lens.py`, the reference verifier, as it stands in [PR #52](https://github.com/KnobeOne/knobe-protocol/pull/52) | The complete `--json` report and the human report, byte for byte, with the same exit code, on every published file, 202 crafted hostile files and 7 hostile file names. The one exception is documented: the display fixes proposed upstream ([Display](#display)). |
| `knobe-core.js` `createKnobe()`, the sealer | Byte for byte, and it refuses unassigned code points as `createKnobe` does. It also refuses some inputs `createKnobe` accepts ([Sealer refusals](#sealer-refusals)). |

> A match proves integrity, not truth. A `valid` proves conformance, not truth. Inspect before trusting.

## Install

```bash
cargo install knobe
```

This installs the `knobe` command. It needs Rust 1.85 or later.

To build from a clone of this repository instead, run `cargo build --release`. The command is then `./target/release/knobe`.

## Use

```bash
knobe verify --json path/to/file.knobe.md
```

```bash
knobe seal --fields fields.json --body body.md --author "Ada" -o out.knobe.md
```

`verify` prints the same report as `python3 lens.py` and uses the same exit codes:

| Exit code | Meaning |
|---|---|
| 0 | Integrity holds and the file conforms (with or without warnings) |
| 1 | The payload failed its hash, or conformance is invalid |
| 2 | The file is unreadable, or the command was used wrongly |

`seal` takes payload fields as a JSON object. Any missing field gets `createKnobe`'s default. The sealer verifies the finished file itself before writing it.

### As a library

```bash
cargo add knobe
```

```rust
use std::path::Path;

let report = knobe::verify_path(Path::new("file.knobe.md"));
println!("{} / {}", report.state.as_str(), report.conformance.as_str());
for issue in &report.conformance_issues {
    println!("{issue}");
}
```

The crate exports `verify_bytes`, `verify_path`, `create_knobe` and `seal`. The full API is on [docs.rs](https://docs.rs/knobe).

## Scope and limits

**What it does.**
- **Verifies `.knobe.md` files.** It reports integrity (`verified`, `verified-body-modified`, `failed`, `unreadable`), the body check (`yes`, `modified`, `omitted`) and conformance (`valid`, `warnings`, `invalid`), with each issue listed individually (spec §7).
- **Creates sealed files**, with `createKnobe`'s defaults and output.

It runs entirely locally: no network access, no account, no server.

**What it does not do.**
- **It does not establish truth or trust.** A `verified` result does not mean the content is true, the attribution is honest, consent was obtained, or the object is fit for any use. It does not authenticate identity: v1 attribution is self-declared. It does not grant trust: `quarantine_status` is the sender's claim, not your clearance.
- **It does not implement the rest of the KNOBE toolset:** derivation (`transformKnobe`), use-condition evaluation (`permits`), a reader view, or a GUI.
- **It does not check everything the spec describes.** Types of optional fields and SHOULD-level guidance go unchecked, as in `lens.py`. They are listed in [docs/INTERPRETATIONS.md](docs/INTERPRETATIONS.md#not-checked).
- **The sealer refuses some inputs `createKnobe` accepts**; see below.

## How it is tested

`cargo test` needs `python3` and `node`. It also needs a checkout of upstream `main` of the protocol at `../knobe-protocol`; set `KNOBE_PROTOCOL_DIR` to use a different location. The parity tests track upstream `main`, so an older checkout reports differences.

| Test | What it checks |
|---|---|
| `tests/vectors.rs` | Every published vector (33 at upstream `4f66885`; 41 in PR #52 at `249b1a9`) against the expected status, body_verified and conformance in its README table, and fails on a vector with no row. The columns are found by their headers, which needs a checkout at `8d664d3` or later. |
| `tests/lens_parity.rs` | Runs `lens.py` side by side with the built `knobe` command over every published `.knobe.md`, 202 crafted hostile files and 7 hostile file names. The complete `--json` output and the human report must be byte-identical, with the same exit code. The hostile files are hashed by an independent Python oracle (`tests/support/pyhash.py`), never by the code under test. 58 further files cover rulings E13, E14 and E15 ([below](#rulings-e13-e14-and-e15)), compared the same way. |
| `tests/seal_parity.rs` | Feeds the same requests to upstream `createKnobe` (Node) and to `create_knobe`, and requires byte-identical files. `lens.py` must then verify every sealed file. Requests `createKnobe` refuses for an unassigned code point must be refused here for the same code point. Every Unicode code point is then put to upstream `seal` and to `knobe::seal`, one at a time, and the two must refuse the same ones, allowing only for a difference in Unicode version ([Sealer refusals](#sealer-refusals)). |
| `tests/hostile_scale.rs` | Resource bounds: payloads with 200,000 keys verify in linear time, 100,000 levels of nesting are rejected cleanly, and the deepest payload `lens.py` accepts verifies on a thread with Rust's default 2 MB stack. Files padded with millions of CRs, spaces, tabs, blank `spec_version` lines or BEGIN lines with no END verify in linear time too. |

CI runs against upstream `main` with Python 3.13 on every push and weekly, so any upstream change that affects parity shows up immediately. Sixteen hostile cases depend on CPython 3.13's `json.loads` nesting limits (3.12 stops one level earlier); with another Python they are skipped, with a note.

Until upstream merges the display fixes ([Display](#display)), 20 cases are expected to differ from `lens.py`, and the tests require that they still do. The tests detect a `lens.py` that has the fixes; against it, every case must match. To run them that way, point `KNOBE_PROTOCOL_DIR` at a checkout with the patch series applied.

## Rulings E13, E14 and E15

The steward's governance says that where reference behavior conflicts with explicit normative text, the text wins. knobe-rs 0.2.0 and earlier followed the text over `lens.py` on two points, I-1 and I-4. The steward has ruled on both, as E13 and E14, and on CRLF line endings, as E15. `lens.py` implements the three rulings in [KnobeOne/knobe-protocol PR #52](https://github.com/KnobeOne/knobe-protocol/pull/52), which is not merged yet. knobe-rs now does what that `lens.py` does, so no point remains where it departs from `lens.py` on spec grounds. The history of each point is in [docs/INTERPRETATIONS.md](docs/INTERPRETATIONS.md).

| | Ruling | What changes in knobe-rs |
|---|---|---|
| E13 (was I-1) | The frontmatter must declare `spec_version`, or the file is `invalid`. The declaration is the first `spec_version` line before the closing `---` whose value is not empty. | Only spaces and tabs count as whitespace in that line. The key may be written in single or double quotes. A value that is empty or blank once its quotes are stripped, such as `spec_version: "  "`, is not a declaration, and the next `spec_version` line is tried. |
| E14 (was I-4) | The opening `---` is line 1 and the closing one is the next line that is exactly `---`. One leading byte-order mark is skipped and trailing CRs on either line are ignored. | `---` lines are no longer counted from anywhere in the file. A file with a `body_hash` and anything else on line 1 is `unreadable`. A file with a leading byte-order mark and an unchanged body now verifies with `body_verified: yes`. |
| E15 | A BEGIN marker line ends in LF. If no line of the file is a BEGIN marker ending in a bare LF, a BEGIN marker line ending in CRLF is read instead. | A file saved with CRLF line endings throughout verifies, where it was `unreadable`. A file with CR alone as its line ending is still `unreadable`. In a file with an LF-form marker line, a block written with CRLF is ordinary text. |

These rules run against PR #52's `lens.py` and vectors. Against upstream `main` before that merge, the parity tests report the difference. The ERRATA text on that branch is still a draft: its E13 entry says a quoted key does not count, and it has no E15 entry yet. The steward's rulings on [#22](https://github.com/KnobeOne/knobe-protocol/issues/22) and [#32](https://github.com/KnobeOne/knobe-protocol/issues/32), and `lens.py` on the branch, are what knobe-rs follows.

Two earlier points are now settled by ERRATA E12, and knobe-rs and `lens.py` agree on both: I-2, a hash followed by a newline is `invalid`; and I-3, a payload block has ASCII space, tab, CR and LF stripped, as both reference engines do. knobe-rs 0.1.0 stripped only CR and LF. E12 says those four characters "may be stripped". The steward's [grounds for the ruling](https://github.com/KnobeOne/knobe-protocol/pull/12#pullrequestreview-5775198306) call divergent verdicts between conforming verifiers a defect, so knobe-rs now strips the same set.

The same document lists every other interpretive choice and what settled it: test vectors, ERRATA rulings, or `lens.py` for serialization questions.

## Hostile input

Since upstream PR #11, `lens.py` reports hostile input as `unreadable` instead of crashing, and knobe-rs reports exactly what it reports, reason text included:

| Input | Reported as |
|---|---|
| A float that overflows to infinity, such as `1e400`, anywhere in the payload, `payload_hash` included | `unreadable`: non-JSON numeric constant |
| An integer of more than 4300 digits | `unreadable`: payload could not be decoded or parsed |
| A non-string `spec_version`, such as a list | `unreadable`: unsupported spec_version, shown as Python `str()` shows it |
| An unpaired surrogate escape such as `"\ud800"`, in a key or a value | `unreadable`, once the payload has parsed and proved to be an object |
| A value or key nested 499 or more levels below the payload | `unreadable`: `verifier error (RecursionError); rejected`, with a block count of 0 |
| Arrays nested more than 9997 levels below the payload, or an object, a float or NaN/Infinity more than 9995 levels below it (an object with a duplicate key, 9995 or more) | `unreadable`: payload could not be decoded or parsed |
| A file that is not UTF-8 | `unreadable`, with CPython's decoding error, position included |

The nesting limits come from CPython 3.13. `lens.py`'s lone-surrogate check spends two stack frames per level against Python's 1000-frame limit, and `json.loads` stops at its C recursion limit, two levels sooner for a node it hands to one of `lens.py`'s Python hooks. When a payload has several defects, knobe-rs reports the one `lens.py` reports: a duplicate key counts only once its object has closed, as in Python, so an error later in that object comes first.

knobe-rs is built never to crash on any input. Its parser keeps its own stack, so nesting costs heap, not call stack, and the recursive steps (hashing, checks, output) only ever see payloads `lens.py` can walk, at most 498 levels deep. Verifying one that deep needs about 250 KB of stack in a release build (700 KB in a debug build), well within Rust's default of 2 MB per thread. If you call the library on a thread with a custom stack size, give it at least 1 MB. As a last line of defense, as in `lens.py`, `knobe verify` would report an internal error as `unreadable` (`verifier error (panic); rejected`) rather than print a stack trace.

## Display

Every KNOBE verifier escapes text taken from a file before showing it, so that a crafted value cannot spoof the report. They did not all escape the same characters, and `lens.py` crashed on some text it could not print. knobe-rs 0.1.2 follows the fixes proposed upstream in a patch series for `lens.py` and `knobe-core.js` (not yet merged). The rules:

- **`safe()`** writes C0 and C1 controls and DEL as `\xNN`. It writes bidi overrides and isolates and the line and paragraph separators (U+202A to U+202E, U+2066 to U+2069, U+2028, U+2029) as `\uNNNN`, the set `knobe-core.js` already escaped, and an unpaired surrogate as `\udXXX`. Other characters, joiners and emoji included, are shown as they are.
- **Duplicate keys** with an unpaired surrogate are reported, not a crash: `payload contains duplicate JSON key: \ud800 (ambiguous; rejected)`.
- **File names** are shown as Python decodes them: a byte that is not UTF-8 appears as `\udcXX`. "File not found" and "path is a directory" go through `safe()`; any other read error is Python's error text, such as `[Errno 13] Permission denied: '/tmp/x\udcff.knobe.md'`.
- **The human report** shows `stored_hash` and every conformance issue through `safe()`.

No published file's output changes under these rules. Until upstream merges them, `lens.py` differs from knobe-rs on such input: it crashes on an unpaired surrogate in a duplicate key, or on a missing file whose name is not UTF-8, and prints the rest raw.

## Unreleased

- **Rulings E13, E14 and E15.** knobe-rs does what `lens.py` does in [KnobeOne/knobe-protocol PR #52](https://github.com/KnobeOne/knobe-protocol/pull/52) (`249b1a9`), which is not merged yet. The table under [Rulings E13, E14 and E15](#rulings-e13-e14-and-e15) says what changes. 0.2.0 gives a different result on three of the eight vectors that pull request adds: `body-after-preamble`, `crlf-whole-file` and `leading-bom-body-hash`.
- **Tests.** 58 new files for the three rulings, compared with `lens.py` byte for byte. All 41 vectors at `249b1a9` pass, and the `lens.py` comparison matches on all 310 published and hostile files. Against upstream `main` before that pull request merges, four comparison tests report the difference.

## Changes in 0.2.0

0.2.0 brings the sealer and the tests up to date with upstream `main` at `4f66885`. The verifier is the same as in 0.1.2. The version is 0.2.0 and not 0.1.3 because `SealError` has a new variant, so code that matches on every variant needs a new arm.

- **The sealer refuses unassigned code points**, as upstream `createKnobe` has since [PR #34](https://github.com/KnobeOne/knobe-protocol/pull/34). 0.1.2 sealed them. The refusal is `SealError::UnassignedCodePoint`, and `knobe::UNICODE_VERSION` gives the Unicode version it is judged by ([Sealer refusals](#sealer-refusals)).
- **Tests.** Upstream PR #30 added a body_verified column to the core vectors table. The vectors test read the columns by position, so it compared the wrong cells for the nine core vectors and failed. The verifier did not change: 0.1.2 reproduces all 33 vectors. The test now finds each table's columns by their headers and checks body_verified for every vector. The sealer tests compare refusals as well as sealed files.
- **Provenance.** The README and `NOTICE` no longer call knobe-rs independent, which is a defined term in the protocol's governance ([Provenance](#provenance)).

## Changes in 0.1.2

0.1.1 matched upstream's overflow and block-whitespace rules, but not the rest of PR #11's hostile-input handling. 0.1.2 matches it, and its tests now compare complete output rather than verdicts.

- **Check order.** The lone-surrogate check now runs after the parse and the object check, and before the NFC and `spec_version` checks, as in `lens.py`. In 0.1.1 the parser rejected an unpaired surrogate at once, so a later syntax error, a duplicate key, or a payload that is not an object was reported as a surrogate.
- **Nesting.** A value or key 499 or more levels deep is a `RecursionError`, with a block count of 0; containers parse up to 9997 levels. 0.1.1 verified payloads up to 512 levels deep and called deeper ones undecodable.
- **Duplicate keys** are reported when their object closes, so a later error in the same object wins.
- **Long integers.** More than 4300 digits is `unreadable`, as in Python. 0.1.1 accepted any length.
- **Messages.** A non-string `spec_version` is shown as Python `str()` shows it, cut at 300 characters, and so are the human report's `spec_version`, `quarantine_status` and `privacy_level` lines. A file that is not UTF-8 is reported with CPython's error text. `repr()` now escapes exactly what CPython 3.13 does, from its own table.
- **Display.** Escaping follows the rules proposed upstream ([Display](#display)): bidi controls and unpaired surrogates are escaped, file names are shown as Python shows them, and the human report escapes `stored_hash` and conformance issues.
- **Command-line guard.** `knobe verify` reports an internal error as `unreadable` instead of crashing. A file name that is not UTF-8 no longer crashes `knobe`: it is read as the OS gives it.
- **Library.** `json::parse_payload` parses as `lens.py` does and reports unpaired surrogates and excess nesting in `Parsed::scan`. `json::parse` behaves as in 0.1.1: it rejects unpaired surrogates and nesting deeper than 512 levels. `Report::unreadable` is public.
- **Tests.** The complete `--json` output and the human report are compared with `lens.py` byte for byte, through the built command, on every published file, on 202 hostile files (80 new) and on 7 hostile file names.

## Sealer refusals

**Shared with `createKnobe`: unassigned code points.** `knobe seal` refuses a payload key or string that contains a code point with no character assigned to it, and names the code point: `the text contains U+FFFF, a character this software's Unicode version (18.0.0) does not recognize`. `createKnobe` has refused the same since upstream [PR #34](https://github.com/KnobeOne/knobe-protocol/pull/34). The payload hash is taken over NFC-normalized text, and the NFC form of an unassigned code point can change when a later Unicode version assigns it, so two verifiers could compute different hashes for the same file ([issue #33](https://github.com/KnobeOne/knobe-protocol/issues/33)). Private-use code points are assigned and are sealed. The body is not checked, here or in `createKnobe`: it is hashed without NFC.

Each engine judges "unassigned" by its own Unicode tables. This crate's are Unicode 18.0 (`knobe::UNICODE_VERSION`), from the `unicode-normalization` crate it normalizes with. With Node 24.14, whose tables are Unicode 17.0, `createKnobe` refuses 13,007 code points that `knobe seal` accepts: the 13,007 characters Unicode 18.0 added. A JavaScript engine with Unicode 18 tables accepts them too. Nothing else differs between the two. The tests seal one file that holds every one of those code points, and `lens.py` (Python 3.13, Unicode 15.1) and `knobe-core.js` both verify it.

**Beyond `createKnobe`.** The sealer also refuses a few inputs `createKnobe` accepts, rather than emit a file that would lose information or not fully verify:

| Input | `knobe seal` |
|---|---|
| An integer beyond ±(2^53−1), which a JavaScript number cannot hold exactly | Refuses: write the number as a string |
| Keys that collapse to the same key under NFC normalization | Refuses |
| Duplicate keys in the fields JSON | Refuses |
| A line break in any field written to the YAML frontmatter (`title`, `spec_version`, `content_type`, `license`, `created_date`) | Refuses |
| Anything whose result would not verify as `verified`, with body `yes` whenever a body was given | Refuses |

Every malformed payload, whatever its shape, is reported as `unreadable` (exit 2). Hostile input never crashes the verifier.

## Provenance

knobe-rs is maintained by Joshua Hori (KnobeDev). It does not count toward the two-independent-implementations trigger in the protocol's [GOVERNANCE.md](https://github.com/KnobeOne/knobe-protocol/blob/main/GOVERNANCE.md#transition-to-shared-governance). It is not an official or reference KNOBE implementation, and the KNOBE steward did not build, review or endorse it.

It was written with AI assistance (Claude) at the maintainer's direction. As the steward's [governance notes](https://github.com/KnobeOne/knobe-protocol/blob/main/GOVERNANCE.md) ask, the reliance on the reference engines is disclosed:
- **It was first built as a port of `lens.py` and `knobe-core.js`.**
- **It was then checked clause by clause against the specification text** (§3–§10). That check produced the interpretation record, and the two points since ruled as E13 and E14.

The maintainer's own review of each interpretation is tracked by the checkboxes in [docs/INTERPRETATIONS.md](docs/INTERPRETATIONS.md).

## License

Apache-2.0, matching the upstream verifier code. This crate shares no code with upstream. See [NOTICE](NOTICE).
