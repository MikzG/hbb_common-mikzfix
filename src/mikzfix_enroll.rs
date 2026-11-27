//! mikzfix: pure, network-free building blocks of the MikzFix Remote enrolment protocol (v1).
//!
//! The contract is `rustdesk-protocolo.md` (sections 3 to 7). Everything here is deterministic
//! except `seal_h1` and `random_nonce`, so it can be unit tested against the protocol's test
//! vector. The loop that decides when to enrol lives in the app
//! (`src/hbbs_http/mikzfix_enroll.rs`).

use crate::ResultType;
use serde_derive::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sodiumoxide::{
    base64,
    crypto::{box_, sealedbox, sign},
};

pub const PROTOCOL_VERSION: i64 = 1;
pub const MESSAGE_HEADER: &str = "MIKZFIX-ENROLL-V1";
pub const FP_HEADER: &str = "MIKZFIX-FP-V1";
pub const OP_ENROLL: &str = "enroll";
pub const OP_REVOKE: &str = "revoke";
pub const MAX_HOSTNAME_LEN: usize = 64;
pub const MAX_OS_LEN: usize = 64;
pub const MAX_VER_LEN: usize = 32;
pub const NONCE_LEN: usize = 16;

/// Standard RFC 4648 base64 with `+/` and `=` padding (never url-safe).
#[inline]
pub fn b64(input: &[u8]) -> String {
    base64::encode(input, base64::Variant::Original)
}

#[inline]
pub fn b64_decode(input: &str) -> Option<Vec<u8>> {
    base64::decode(input, base64::Variant::Original).ok()
}

/// Section 3: replace `\r`, `\n` and `\t` with a space, trim, cut to `max` characters and trim
/// again, so the value the client signs is already in its final, idempotent form.
pub fn clean_field(input: &str, max: usize) -> String {
    let replaced: String = input
        .chars()
        .map(|c| if c == '\r' || c == '\n' || c == '\t' { ' ' } else { c })
        .collect();
    let cut: String = replaced.trim().chars().take(max).collect();
    cut.trim().to_owned()
}

/// Section 4: the 10-line message `M`, joined by a single `\n`, with no trailing `\n`.
#[allow(clippy::too_many_arguments)]
pub fn build_message(
    op: &str,
    id: &str,
    uuid_b64: &str,
    ts: i64,
    nonce_b64: &str,
    sealed_b64: &str,
    hostname: &str,
    os: &str,
    ver: &str,
) -> Vec<u8> {
    let ts = ts.to_string();
    [
        MESSAGE_HEADER,
        op,
        id,
        uuid_b64,
        ts.as_str(),
        nonce_b64,
        sealed_b64,
        hostname,
        os,
        ver,
    ]
    .join("\n")
    .into_bytes()
}

/// Detached Ed25519 (RFC 8032, pure) over `msg` with the libsodium 64-byte `sk` (seed || pk).
pub fn sign_message(msg: &[u8], sk: &[u8]) -> ResultType<String> {
    let Some(sk) = sign::SecretKey::from_slice(sk) else {
        crate::bail!("invalid device secret key length");
    };
    Ok(b64(sign::sign_detached(msg, &sk).as_ref()))
}

/// Section 5: sealed box of the 32 raw bytes of h1 to the server X25519 key (80 bytes).
pub fn seal_h1(h1: &[u8; 32], server_pk_b64: &str) -> ResultType<Vec<u8>> {
    let Some(pk) = b64_decode(server_pk_b64).and_then(|v| box_::PublicKey::from_slice(&v)) else {
        crate::bail!("invalid enrol server public key");
    };
    Ok(sealedbox::seal(h1, &pk))
}

/// Section 6: `fp = hex(SHA256("MIKZFIX-FP-V1\n" + id + "\n" + base64(h1)))`, lowercase.
pub fn fingerprint(id: &str, h1: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(FP_HEADER.as_bytes());
    hasher.update(b"\n");
    hasher.update(id.as_bytes());
    hasher.update(b"\n");
    hasher.update(b64(h1).as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// 16 random bytes (sodiumoxide::randombytes), new for every request including retries.
pub fn random_nonce() -> Vec<u8> {
    sodiumoxide::randombytes::randombytes(NONCE_LEN)
}

/// Section 3: request body, the same shape for `enroll` and `revoke`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnrollRequest {
    pub v: i64,
    pub op: String,
    pub id: String,
    pub uuid: String,
    pub ts: i64,
    pub nonce: String,
    pub sealed: String,
    pub hostname: String,
    pub os: String,
    pub ver: String,
    pub sig: String,
}

/// Inputs of one request. `sealed` is the already sealed h1 for enroll, empty for revoke.
pub struct RequestInput<'a> {
    pub op: &'a str,
    pub id: &'a str,
    pub uuid: &'a [u8],
    pub ts: i64,
    pub nonce: &'a [u8],
    pub sealed: &'a [u8],
    pub hostname: &'a str,
    pub os: &'a str,
    pub ver: &'a str,
}

/// Builds and signs a request. The fields are cleaned before signing, so the JSON carries
/// exactly the values that were signed.
pub fn build_request(input: &RequestInput, sk: &[u8]) -> ResultType<EnrollRequest> {
    let uuid = b64(input.uuid);
    let nonce = b64(input.nonce);
    let sealed = if input.op == OP_REVOKE || input.sealed.is_empty() {
        String::new()
    } else {
        b64(input.sealed)
    };
    let hostname = clean_field(input.hostname, MAX_HOSTNAME_LEN);
    let os = clean_field(input.os, MAX_OS_LEN);
    let ver = clean_field(input.ver, MAX_VER_LEN);
    let msg = build_message(
        input.op, input.id, &uuid, input.ts, &nonce, &sealed, &hostname, &os, &ver,
    );
    let sig = sign_message(&msg, sk)?;
    Ok(EnrollRequest {
        v: PROTOCOL_VERSION,
        op: input.op.to_owned(),
        id: input.id.to_owned(),
        uuid,
        ts: input.ts,
        nonce,
        sealed,
        hostname,
        os,
        ver,
        sig,
    })
}

/// Section 7: what the client makes of a response body.
#[derive(Debug, Clone, PartialEq)]
pub enum EnrollResponse {
    Ok {
        status: String,
        server_time: i64,
        rotate: bool,
    },
    Err {
        error: String,
        server_time: i64,
        retry_after: i64,
    },
    /// Not JSON, or JSON without a boolean `ok` (tunnel 5xx, 413, Cloudflare HTML, timeout).
    Network,
}

pub fn parse_response(body: &str) -> EnrollResponse {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return EnrollResponse::Network;
    };
    let server_time = v["server_time"].as_i64().unwrap_or(0);
    match v["ok"].as_bool() {
        Some(true) => EnrollResponse::Ok {
            status: v["status"].as_str().unwrap_or_default().to_owned(),
            server_time,
            rotate: v["rotate"].as_bool().unwrap_or(false),
        },
        Some(false) => {
            let error = v["error"].as_str().unwrap_or_default().to_owned();
            if error == "internal" {
                // Section 7: `internal` is handled as a network error.
                return EnrollResponse::Network;
            }
            EnrollResponse::Err {
                error,
                server_time,
                retry_after: v["retry_after"].as_i64().unwrap_or(0),
            }
        }
        None => EnrollResponse::Network,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Section 10 test vector (test-only keys, never used in production).
    const SK_B64: &str =
        "sGpLFOeGYfxPrgeSECdox4/8WerFakew/52hra6QLjaQDLaPt/8me1nYbw2ZN3hSAAAVqLYMVUmsgfV2gYmldg==";
    const PK_B64: &str = "kAy2j7f/JntZ2G8NmTd4UgAAFai2DFVJrIH1doGJpXY=";
    const SEED_HEX: &str = "b06a4b14e78661fc4fae0792102768c78ffc59eac56a47b0ff9da1adae902e36";
    const SERVER_SK_B64: &str = "XOHZQIR+c1r9WYBXIPet4u21shyhCX23klOPivOcxzY=";
    const SERVER_PK_B64: &str = "YunbOEtPkp8EqIhSUQEterrs+G/QaK5KQVp/MTMuVQE=";
    const PASSWORD: &str = "TestPassword-123";
    const SALT: &str = "abcdefghijklmnopqrstuvwxyz012345";
    const H1_HEX: &str = "75f457a8d04b66539efe6f8560885e12baef4d7162d70084bcb417b930c88ca9";
    const H1_B64: &str = "dfRXqNBLZlOe/m+FYIheErrvTXFi1wCEvLQXuTDIjKk=";
    const SEALED_B64: &str = "YxpGmnxnXg1Q3a73cTpq5ckW+5KYO+THRaFfU7b9aTS4WZzl3cEe43h2b+U/Q7fyUPb9L0kV3Ruduq3uda3x41ca106V9bKaU5U5oF2c22U=";
    const ID: &str = "123456789";
    const UUID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    const UUID_B64: &str = "MGY4ZmFkNWItZDljYi00NjlmLWExNjUtNzA4Njc3Mjg5NTBl";
    const TS: i64 = 1764000000;
    const NONCE_B64: &str = "AAECAwQFBgcICQoLDA0ODw==";
    const SIG_ENROLL: &str =
        "ojaWepjxBv62VKKc+q4gr9n73qSpy56WS3Yun7MYZeXasu/Ou/84P3jaSlDtuMLmjO1+CwdlM1lDqD/uA96/DA==";
    const SIG_REVOKE: &str =
        "MDxbFPiMa0IWyeghCSERbtJPonmhYtwgDBFGmx09TiJIbEPWOg0MwNkzEPcjEPRTDzWAnpPKRFafh6K9GVznCg==";
    const FP: &str = "1523abbbbe4db1b2dbb6ab1177a86770232a7c981ba86964a2c479186833cbc1";
    const M_ENROLL_SHA256: &str =
        "afe10e7b5e827ec0d455ab51c8d214b93e6db999908e71c91abd6988b93b8264";
    const M_ENROLL_HEX: &str = "4d494b5a4649582d454e524f4c4c2d56310a656e726f6c6c0a3132333435363738390a4d4759345a6d466b4e5749745a446c6a596930304e6a6c6d4c5745784e6a55744e7a41344e6a63334d6a67354e54426c0a313736343030303030300a41414543417751464267634943516f4c4441304f44773d3d0a597870476d6e786e58673151336137336354707135636b572b354b594f2b5448526146665537623961545334575a7a6c3363456534336832622b552f51376679555062394c306b56335275647571337564613378343163613130365639624b61553555356f4632633232553d0a50432d54455354450a57696e646f77732031312050726f0a312e342e39";
    const M_REVOKE_HEX: &str = "4d494b5a4649582d454e524f4c4c2d56310a7265766f6b650a3132333435363738390a4d4759345a6d466b4e5749745a446c6a596930304e6a6c6d4c5745784e6a55744e7a41344e6a63334d6a67354e54426c0a313736343030303030300a41414543417751464267634943516f4c4441304f44773d3d0a0a50432d54455354450a57696e646f77732031312050726f0a312e342e39";

    fn hex(v: &[u8]) -> String {
        v.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn h1() -> [u8; 32] {
        crate::config::compute_permanent_password_h1(PASSWORD, SALT)
    }

    fn sk() -> Vec<u8> {
        b64_decode(SK_B64).unwrap()
    }

    fn input<'a>(op: &'a str, nonce: &'a [u8], sealed: &'a [u8]) -> RequestInput<'a> {
        RequestInput {
            op,
            id: ID,
            uuid: UUID.as_bytes(),
            ts: TS,
            nonce,
            sealed,
            hostname: "PC-TESTE",
            os: "Windows 11 Pro",
            ver: "1.4.9",
        }
    }

    #[test]
    fn t0_keys_match_vector() {
        let (pk, sk) = sign::keypair_from_seed(
            &sign::Seed::from_slice(&(0..32)
                .map(|i| u8::from_str_radix(&SEED_HEX[i * 2..i * 2 + 2], 16).unwrap())
                .collect::<Vec<u8>>())
            .unwrap(),
        );
        assert_eq!(b64(sk.as_ref()), SK_B64);
        assert_eq!(b64(pk.as_ref()), PK_B64);
        assert_eq!(b64(UUID.as_bytes()), UUID_B64);
        assert_eq!(b64(&(0u8..16).collect::<Vec<u8>>()), NONCE_B64);
        // The compiled-in production key decodes to 32 bytes.
        assert_eq!(b64_decode(crate::config::MIKZFIX_ENROLL_PK).unwrap().len(), 32);
    }

    #[test]
    fn t1_h1_matches_vector() {
        assert_eq!(hex(&h1()), H1_HEX);
        assert_eq!(b64(&h1()), H1_B64);
    }

    #[test]
    fn t2_message_matches_vector() {
        let sealed = b64_decode(SEALED_B64).unwrap();
        assert_eq!(sealed.len(), 80);
        let m = build_message(
            OP_ENROLL, ID, UUID_B64, TS, NONCE_B64, SEALED_B64, "PC-TESTE", "Windows 11 Pro",
            "1.4.9",
        );
        assert_eq!(hex(&m), M_ENROLL_HEX);
        assert_eq!(m.len(), 258);
        assert_eq!(hex(&Sha256::digest(&m)), M_ENROLL_SHA256);
        let m = build_message(
            OP_REVOKE, ID, UUID_B64, TS, NONCE_B64, "", "PC-TESTE", "Windows 11 Pro", "1.4.9",
        );
        assert_eq!(hex(&m), M_REVOKE_HEX);
    }

    #[test]
    fn t3_signatures_match_vector() {
        let nonce: Vec<u8> = (0u8..16).collect();
        let sealed = b64_decode(SEALED_B64).unwrap();
        let req = build_request(&input(OP_ENROLL, &nonce, &sealed), &sk()).unwrap();
        assert_eq!(req.sig, SIG_ENROLL);
        let req = build_request(&input(OP_REVOKE, &nonce, &[]), &sk()).unwrap();
        assert_eq!(req.sig, SIG_REVOKE);
        assert_eq!(req.sealed, "");
        // And the signature verifies with the device pk (what S does with the hbbs BLOB).
        let pk = sign::PublicKey::from_slice(&b64_decode(PK_B64).unwrap()).unwrap();
        let sig = sign::Signature::from_bytes(&b64_decode(SIG_REVOKE).unwrap()).unwrap();
        assert!(sign::verify_detached(
            &sig,
            &b64_decode_hex(M_REVOKE_HEX),
            &pk
        ));
    }

    fn b64_decode_hex(h: &str) -> Vec<u8> {
        (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn t4_seal_roundtrip_with_test_server_pair() {
        let sealed = seal_h1(&h1(), SERVER_PK_B64).unwrap();
        assert_eq!(sealed.len(), 80);
        assert_eq!(b64(&sealed).len(), 108);
        let pk = box_::PublicKey::from_slice(&b64_decode(SERVER_PK_B64).unwrap()).unwrap();
        let sk = box_::SecretKey::from_slice(&b64_decode(SERVER_SK_B64).unwrap()).unwrap();
        let opened = sealedbox::open(&sealed, &pk, &sk).unwrap();
        assert_eq!(opened, h1().to_vec());
        // The vector's own sealed box opens to h1 too.
        let opened = sealedbox::open(&b64_decode(SEALED_B64).unwrap(), &pk, &sk).unwrap();
        assert_eq!(hex(&opened), H1_HEX);
    }

    #[test]
    fn t5_fp_matches_vector() {
        assert_eq!(fingerprint(ID, &h1()), FP);
    }

    #[test]
    fn t6_json_has_all_fields() {
        let nonce: Vec<u8> = (0u8..16).collect();
        let sealed = b64_decode(SEALED_B64).unwrap();
        let req = build_request(&input(OP_ENROLL, &nonce, &sealed), &sk()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        let obj = v.as_object().unwrap();
        for k in [
            "v", "op", "id", "uuid", "ts", "nonce", "sealed", "hostname", "os", "ver", "sig",
        ] {
            assert!(obj.contains_key(k), "missing {}", k);
        }
        assert_eq!(obj.len(), 11);
        assert_eq!(v["v"], 1);
        assert_eq!(v["op"], "enroll");
        assert_eq!(v["id"], ID);
        assert_eq!(v["uuid"], UUID_B64);
        assert_eq!(v["ts"], TS);
        assert_eq!(v["nonce"], NONCE_B64);
        assert_eq!(v["sealed"], SEALED_B64);
        assert_eq!(v["hostname"], "PC-TESTE");
        assert_eq!(v["os"], "Windows 11 Pro");
        assert_eq!(v["ver"], "1.4.9");
        assert_eq!(v["sig"].as_str().unwrap().len(), 88);
    }

    #[test]
    fn t7_clean_field() {
        assert_eq!(clean_field("  PC\r\nTESTE\t ", 64), "PC  TESTE");
        assert_eq!(clean_field(&"a".repeat(100), 64).len(), 64);
        assert_eq!(clean_field("abc def", 4), "abc");
        // Idempotent: what the server cleans again is unchanged.
        let once = clean_field(" x\ty ", 64);
        assert_eq!(clean_field(&once, 64), once);
    }

    #[test]
    fn t8_parse_response() {
        assert_eq!(
            parse_response(r#"{"ok": true, "status": "created", "server_time": 1764000003, "rotate": false}"#),
            EnrollResponse::Ok { status: "created".into(), server_time: 1764000003, rotate: false }
        );
        assert_eq!(
            parse_response(r#"{"ok": false, "error": "ts_out_of_window", "server_time": 1764000400, "retry_after": 0}"#),
            EnrollResponse::Err { error: "ts_out_of_window".into(), server_time: 1764000400, retry_after: 0 }
        );
        assert_eq!(parse_response(r#"{"ok":false,"error":"internal"}"#), EnrollResponse::Network);
        assert_eq!(parse_response("<html>502</html>"), EnrollResponse::Network);
        assert_eq!(parse_response(r#"{"status":"created"}"#), EnrollResponse::Network);
        assert_eq!(parse_response(""), EnrollResponse::Network);
    }
}
