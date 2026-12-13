//! RFC 7616 HTTP Digest Authentication challenge parser and `Authorization` header builder.

use std::collections::HashMap;
use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::XmrWatcherError;
use crate::md5::md5_hex;

/// Build an RFC 7616 `Authorization: Digest ...` header in response to `WWW-Authenticate`.
pub(crate) fn build_digest_header(
    www_authenticate: &str,
    username: &str,
    password: &str,
    method: &str,
    uri: &str,
) -> Result<String, XmrWatcherError> {
    let params = parse_digest_challenge(www_authenticate)?;
    let realm = params
        .get("realm")
        .ok_or(XmrWatcherError::DigestAuth("missing realm in challenge"))?;
    let nonce = params
        .get("nonce")
        .ok_or(XmrWatcherError::DigestAuth("missing nonce in challenge"))?;
    let algo_raw = params.get("algorithm").map_or("MD5", String::as_str);
    let algo_upper = algo_raw.to_ascii_uppercase();
    let use_sha256 = match algo_upper.as_str() {
        "SHA-256" => true,
        "MD5" => false,
        _ => return Err(XmrWatcherError::DigestAuth("unsupported digest algorithm")),
    };

    let ha1 = digest_hash(use_sha256, &format!("{username}:{realm}:{password}"));
    let ha2 = digest_hash(use_sha256, &format!("{method}:{uri}"));
    let has_auth_qop = params.get("qop").is_some_and(|q| {
        q.split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("auth"))
    });

    let mut header = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", algorithm={}",
        escape_quoted(username),
        escape_quoted(realm),
        escape_quoted(nonce),
        escape_quoted(uri),
        if use_sha256 { "SHA-256" } else { "MD5" }
    );

    if has_auth_qop {
        let mut cnonce_raw = [0_u8; 16];
        getrandom::fill(&mut cnonce_raw)
            .map_err(|_| XmrWatcherError::DigestAuth("CSPRNG failure generating cnonce"))?;
        let cnonce = hex::encode(cnonce_raw);
        let nc = "00000001";
        let resp = digest_hash(
            use_sha256,
            &format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}"),
        );
        let _ = write!(
            header,
            ", qop=auth, nc={nc}, cnonce=\"{cnonce}\", response=\"{resp}\""
        );
    } else {
        let resp = digest_hash(use_sha256, &format!("{ha1}:{nonce}:{ha2}"));
        let _ = write!(header, ", response=\"{resp}\"");
    }

    if let Some(opaque) = params.get("opaque") {
        let _ = write!(header, ", opaque=\"{}\"", escape_quoted(opaque));
    }
    Ok(header)
}

fn digest_hash(use_sha256: bool, data: &str) -> String {
    if use_sha256 {
        hex::encode(Sha256::digest(data.as_bytes()))
    } else {
        md5_hex(data.as_bytes())
    }
}

fn parse_digest_challenge(raw: &str) -> Result<HashMap<String, String>, XmrWatcherError> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("Digest ")
        .or_else(|| trimmed.strip_prefix("digest "))
        .ok_or(XmrWatcherError::DigestAuth(
            "WWW-Authenticate is not a Digest challenge",
        ))?;
    let mut map = HashMap::new();
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b',') {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key = rest[key_start..i].trim().to_ascii_lowercase();
        i += 1; // skip '='
        let val = if bytes.get(i) == Some(&b'"') {
            i += 1;
            let mut buf = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    buf.push(char::from(bytes[i + 1]));
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    buf.push(char::from(bytes[i]));
                    i += 1;
                }
            }
            buf
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[start..i].trim().to_owned()
        };
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    Ok(map)
}

fn escape_quoted(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}
