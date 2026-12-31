//! Checks the worked entry that `docs/wire.md` publishes, by its text alone.
//!
//! It is what somebody without skep would write: it uses none of skep's
//! crates, only one library for ML-DSA-65, one for Ed25519 and one that reads
//! JSON, and each step is taken from the document. It puts the framed bytes
//! together from the entry's parts, holds them to the bytes the document
//! gives, cuts the key and the signature, and asks each half.
//!
//! ```text
//! cargo run -p skep-signature --example check_entry docs/wire.md
//! ```
//!
//! `tests/it/wire_doc.rs` runs [`check`] over the document, and over the
//! document with each part of the entry altered.

use serde_json::Value;

// The test takes `check` alone.
#[allow(dead_code)]
fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "docs/wire.md".to_string());
    let document = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    match check(&document) {
        Ok(()) => println!("good: both halves pass"),
        Err(why) => {
            println!("NOT good: {why}");
            std::process::exit(1);
        }
    }
}

/// Returns whether the document's worked entry is good.
///
/// # Errors
///
/// What is wrong with it, or what of it cannot be read.
pub fn check(document: &str) -> Result<(), String> {
    let row = block(document, "row")?;
    let parts = block(document, "parts")?;

    // What the row says of itself is what is framed.
    if row["attest"]["alg"] != parts["alg"] || row["op"] != parts["op"] {
        return Err("the row names another algorithm or act than the parts do".into());
    }
    if row["docs"] != serde_json::json!([parts["doc"]]) {
        return Err("the row names another document than the parts do".into());
    }
    if parts["alg"] != "mldsa65-ed25519" || parts["op"] != "make_link" {
        return Err("this program checks a `make_link` under tag 1".into());
    }

    // The entry frame: the tag, then each member behind its length.
    let mut board = be64(parts["board"]["position"].as_u64().ok_or("no position")?);
    board.extend(hex(&parts["board"]["chain"])?);
    let mut body = Vec::new();
    for slot in ["ty", "from", "to"] {
        let spans = parts["body"][slot].as_array().ok_or("a slot is a list of spans")?;
        body.push(0x03);
        body.extend(be64(spans.len() as u64));
        for span in spans {
            body.extend(delimited(text(&span["start"])?));
            body.extend(delimited(text(&span["width"])?));
        }
    }
    body.extend(match &parts["body"]["replaces"] {
        Value::Null => delimited(b""),
        named => {
            let mut one = vec![0x01];
            one.extend(be64(1));
            one.extend(delimited(text(named)?));
            delimited(&one)
        }
    });
    let mut frame = b"skep-entry-v1".to_vec();
    let (alg, account) = (text(&parts["alg"])?, text(&parts["account"])?);
    let (doc, op) = (text(&parts["doc"])?, text(&parts["op"])?);
    for member in [alg, &board, account, doc, op, &body] {
        frame.extend(delimited(member));
    }
    if frame != hex(&parts["frame"])? {
        return Err("the parts do not make the framed bytes".into());
    }

    // Cut the key and the signature. Both halves have to pass.
    let (key, signature) = (hex(&parts["key"])?, hex(&row["attest"]["sig"])?);
    let ml_dsa_key: [u8; 1952] = cut(&key, 0, 1984)?;
    let ed25519_key: [u8; 32] = cut(&key, 1952, 1984)?;
    let ml_dsa_signature: [u8; 3309] = cut(&signature, 0, 3373)?;
    let ed25519_signature: [u8; 64] = cut(&signature, 3309, 3373)?;
    match (
        ml_dsa_65_passes(ml_dsa_key, &frame, &ml_dsa_signature),
        ed25519_passes(&ed25519_key, &frame, &ed25519_signature),
    ) {
        (true, true) => Ok(()),
        (ml_dsa, ed25519) => Err(format!("ML-DSA-65 passes: {ml_dsa}; Ed25519 passes: {ed25519}")),
    }
}

/// FIPS 204's `ML-DSA.Verify`, under the empty context.
fn ml_dsa_65_passes(key: [u8; 1952], message: &[u8], signature: &[u8; 3309]) -> bool {
    use fips204::traits::{SerDes, Verifier};
    fips204::ml_dsa_65::PublicKey::try_from_bytes(key)
        .is_ok_and(|key| key.verify(message, signature, &[]))
}

/// Plain Ed25519, by the equation without the cofactor, small order refused.
fn ed25519_passes(key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|key| {
        key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature)).is_ok()
    })
}

/// The JSON of the fenced block behind the document's marker for `name`.
fn block(document: &str, name: &str) -> Result<Value, String> {
    let marker = format!("<!-- wire: worked {name} -->\n```json\n");
    let (_, behind) = document.split_once(&marker).ok_or(format!("no block `{name}`"))?;
    let (json, _) = behind.split_once("```").ok_or(format!("block `{name}` has no end"))?;
    serde_json::from_str(json).map_err(|e| format!("block `{name}`: {e}"))
}

fn be64(n: u64) -> Vec<u8> {
    n.to_be_bytes().to_vec()
}

/// `be32(len) ‖ bytes`.
fn delimited(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
}

fn text(value: &Value) -> Result<&[u8], String> {
    value.as_str().map(str::as_bytes).ok_or(format!("{value} is no text"))
}

fn hex(value: &Value) -> Result<Vec<u8>, String> {
    let digits = text(value)?;
    let bytes = digits.chunks(2).map(|two| match two {
        [_, _] => u8::from_str_radix(std::str::from_utf8(two).ok()?, 16).ok(),
        _ => None,
    });
    bytes.collect::<Option<_>>().ok_or("not hex".to_string())
}

/// `N` bytes of `whole` from `at`, where `whole` is `width` bytes.
fn cut<const N: usize>(whole: &[u8], at: usize, width: usize) -> Result<[u8; N], String> {
    if whole.len() != width {
        return Err(format!("{} bytes, where {width} are due", whole.len()));
    }
    Ok(whole[at..at + N].try_into().expect("N bytes"))
}
