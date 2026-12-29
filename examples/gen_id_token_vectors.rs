//! Writes `contract/auth/verify/testcases/id-token.json` again:
//! `cargo run --example gen_id_token_vectors`. The TEST key exists only for these vectors, and a
//! fixed seed makes it, so the bytes change only with the cases.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::SeedableRng;
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::sha2::Sha256;
use rsa::signature::{SignatureEncoding as _, Signer as _};
use rsa::traits::PublicKeyParts as _;
use serde_json::{Value, json};
use std::error::Error;
use std::path::Path;

const ISSUER: &str = "https://auth.example.com";
const CLIENT: &str = "1234567890123456-abcdefghijklmnopqrstuvwxyz012345.app-client.centarisone.com";
const NONCE: &str = "nonce-of-this-attempt";
const KID: &str = "id-token-test-1";
const NOW: i64 = 1_800_000_000;

type Change = fn(&mut Value);

fn main() -> Result<(), Box<dyn Error>> {
    let out =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("contract/auth/verify/testcases/id-token.json");
    let mut rng = ChaCha8Rng::seed_from_u64(7);
    let key = SigningKey::<Sha256>::new(RsaPrivateKey::new(&mut rng, 2048)?);
    let public = key.as_ref();
    let jwks = json!({"keys": [{
        "kid": KID, "kty": "RSA", "alg": "RS256", "use": "sig",
        "n": B64.encode(public.n_bytes()), "e": B64.encode(public.e_bytes()),
    }]});
    let part = |v: &Value| B64.encode(v.to_string());
    let sign = |header: &Value, claims: &Value| {
        let signed = format!("{}.{}", part(header), part(claims));
        let signature = key.sign(signed.as_bytes());
        format!("{signed}.{}", B64.encode(signature.to_bytes()))
    };
    let header = json!({"alg": "RS256", "kid": KID, "typ": "JWT"});
    let claims = json!({
        "iss": ISSUER, "sub": "1000000000000001", "aud": CLIENT, "exp": NOW + 900, "iat": NOW,
        "auth_time": NOW, "nonce": NONCE, "sid": "sid0000000000000000001",
        "email": "person@example.com", "email_verified": true, "name": "Person",
        "org_id": "2000000000000001",
    });
    let mut cases = vec![];

    let good: [(&str, Change, Change); 3] = [
        ("valid", |_| {}, |_| {}),
        (
            "no_typ",
            |h| drop(h.as_object_mut().unwrap().remove("typ")),
            |_| {},
        ),
        ("one_second_left", |_| {}, |c| c["exp"] = json!(NOW + 1)),
    ];
    for (name, on_header, on_claims) in good {
        let (mut h, mut c) = (header.clone(), claims.clone());
        on_header(&mut h);
        on_claims(&mut c);
        cases.push(json!({"name": name, "token": sign(&h, &c), "outcome": "ok", "claims": c}));
    }

    let mut c = claims.clone();
    c["organizations"] = json!([
        {"organization_number": "2000000000000001", "slug": "one", "name": "One"},
    ]);
    c["nbf"] = json!(NOW);
    cases.push(
        json!({"name": "with_organizations", "token": sign(&header, &c), "outcome": "ok", "claims": c}),
    );
    let odd = json!({
        "email": 1, "email_verified": "true", "name": ["Person"], "org_id": 2, "sid": 3,
        "auth_time": "x", "iat": "x", "organizations": "one",
    });
    let (mut sent, mut read) = (claims.clone(), claims.clone());
    for (claim, value) in odd.as_object().ok_or("an object")? {
        sent[claim] = value.clone();
        drop(read.as_object_mut().ok_or("an object")?.remove(claim));
    }
    cases.push(json!({
        "name": "optional_claims_of_a_wrong_type", "token": sign(&header, &sent),
        "outcome": "ok", "claims": read,
    }));

    let mut refuse = |name: &str, reason: &str, token: String| {
        cases.push(json!({"name": name, "token": token, "outcome": "rejected", "reason": reason}));
    };
    for (name, typ) in [("access_token", "at+jwt"), ("logout_token", "logout+jwt")] {
        let mut h = header.clone();
        h["typ"] = json!(typ);
        refuse(name, "wrong_typ", sign(&h, &claims));
    }
    let bad: [(&str, &str, Change); 18] = [
        ("not_yet_valid", "not_yet_valid", |c| {
            c["nbf"] = json!(NOW + 1)
        }),
        ("not_before_as_text", "not_yet_valid", |c| {
            c["nbf"] = json!("1800000000")
        }),
        ("another_issuer", "wrong_issuer", |c| {
            c["iss"] = json!("https://evil.example.com")
        }),
        ("issuer_with_a_slash", "wrong_issuer", |c| {
            c["iss"] = json!("https://auth.example.com/")
        }),
        ("no_issuer", "wrong_issuer", |c| {
            drop(c.as_object_mut().unwrap().remove("iss"))
        }),
        ("the_project_as_audience", "wrong_audience", |c| {
            c["aud"] = json!("1234567890123456")
        }),
        ("a_list_with_another_audience", "wrong_audience", |c| {
            c["aud"] = json!([CLIENT, "x"])
        }),
        ("a_list_with_only_us", "wrong_audience", |c| {
            c["aud"] = json!([CLIENT])
        }),
        ("no_audience", "wrong_audience", |c| {
            drop(c.as_object_mut().unwrap().remove("aud"))
        }),
        ("expired", "expired", |c| c["exp"] = json!(NOW - 1)),
        ("expires_now", "expired", |c| c["exp"] = json!(NOW)),
        ("no_expiry", "expired", |c| {
            drop(c.as_object_mut().unwrap().remove("exp"))
        }),
        ("expiry_as_text", "expired", |c| {
            c["exp"] = json!("1800000900")
        }),
        ("another_nonce", "wrong_nonce", |c| {
            c["nonce"] = json!("nonce-of-another")
        }),
        ("no_nonce", "wrong_nonce", |c| {
            drop(c.as_object_mut().unwrap().remove("nonce"))
        }),
        ("no_subject", "no_subject", |c| {
            drop(c.as_object_mut().unwrap().remove("sub"))
        }),
        ("empty_subject", "no_subject", |c| c["sub"] = json!("")),
        ("subject_as_number", "no_subject", |c| {
            c["sub"] = json!(1000000000000001_i64)
        }),
    ];
    for (name, reason, change) in bad {
        let mut c = claims.clone();
        change(&mut c);
        refuse(name, reason, sign(&header, &c));
    }
    let mut unknown = header.clone();
    unknown["kid"] = json!("not-in-set");
    refuse("unknown_kid", "signature", sign(&unknown, &claims));
    let good = sign(&header, &claims);
    let (signed, signature) = good.rsplit_once('.').ok_or("a token")?;
    let mut changed = claims.clone();
    changed["sub"] = json!("1000000000000002");
    let forged = format!("{}.{}.{signature}", part(&header), part(&changed));
    refuse("changed_after_signing", "signature", forged);
    let none = json!({"alg": "none", "kid": KID, "typ": "JWT"});
    refuse(
        "algorithm_none",
        "signature",
        format!("{}.{}.", part(&none), part(&claims)),
    );
    let hmac = json!({"alg": "HS256", "kid": KID, "typ": "JWT"});
    refuse(
        "algorithm_hs256",
        "signature",
        format!("{}.{}.{signature}", part(&hmac), part(&claims)),
    );
    refuse("no_signature", "signature", format!("{signed}."));

    let vectors = json!({
        "configured_issuer": ISSUER, "client_id": CLIENT, "nonce": NONCE, "now": NOW,
        "jwks": jwks, "cases": cases,
    });
    std::fs::write(
        &out,
        format!("{}\n", serde_json::to_string_pretty(&vectors)?),
    )?;
    Ok(())
}
