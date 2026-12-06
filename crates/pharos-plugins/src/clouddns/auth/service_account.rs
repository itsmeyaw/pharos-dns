//! `service_account` credentials: an RS256 JWT bearer grant (RFC 7523 §2.1).

use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::Deserialize;
use serde_json::json;

use super::{
    DEFAULT_TOKEN_URI,
    oauth::fetch_token,
    token::{AuthError, Fetched, Secret},
};
use crate::clouddns::http::{Http, Request};

// cloud.google.com/go/auth internal/jwt Claims.encode: iat is backdated 10 s for clock skew, exp is one hour later.
const SKEW_SECONDS: u64 = 10;
const LIFETIME_SECONDS: u64 = 3600;

/// RFC 7523 §2.1: the grant type of a JWT bearer assertion.
// RFC 6749 §8.3: an extension grant type is an absolute URI in grant_type (the JWT bearer URN).
const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

#[derive(Deserialize)]
pub(super) struct File {
    client_email: Option<String>,
    private_key: Option<Secret>,
    private_key_id: Option<String>,
    token_uri: Option<String>,
}

pub(crate) struct ServiceAccount {
    client_email: String,
    private_key_id: String,
    key: RsaKeyPair,
    token_uri: String,
    scope: String,
}

impl fmt::Debug for ServiceAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceAccount")
            .field("client_email", &self.client_email)
            .field("token_uri", &self.token_uri)
            .finish_non_exhaustive()
    }
}

impl ServiceAccount {
    pub(super) fn from_file(file: File, scopes: &[&str]) -> Result<Self, AuthError> {
        // cloud.google.com/go/auth Options2LO.validate: the email and the private key are required.
        let client_email = file
            .client_email
            .filter(|email| !email.is_empty())
            .ok_or_else(|| AuthError::new("service_account credentials have no client_email"))?;
        let private_key = file
            .private_key
            .filter(|key| !key.is_empty())
            .ok_or_else(|| AuthError::new("service_account credentials have no private_key"))?;
        Ok(Self {
            client_email,
            private_key_id: file.private_key_id.unwrap_or_default(),
            key: parse_private_key(private_key.expose())?,
            // RFC 6749 §3.3: the scope is a space-delimited list.
            scope: scopes.join(" "),
            // cloud.google.com/go/auth handleServiceAccount: an absent token_uri is the Google token URL.
            token_uri: file
                .token_uri
                .filter(|uri| !uri.is_empty())
                .unwrap_or_else(|| DEFAULT_TOKEN_URI.to_owned()),
        })
    }

    // RFC 7523 §2.1: Send one JWT in the assertion parameter for the jwt-bearer grant.
    pub(crate) async fn fetch(&self, http: &Http) -> Result<Fetched, AuthError> {
        let assertion = self.assertion(now_seconds())?;
        // RFC 6749 §3.2: Send access-token requests with HTTP POST.
        let request = Request::post_form(
            &self.token_uri,
            &[
                // RFC 6749 §A.10: grant_type is a URI-reference, the JWT bearer URN.
                ("grant_type", GRANT_TYPE),
                ("assertion", assertion.expose()),
            ],
        );
        fetch_token(http, request)
            .await
            .map_err(|error| error.within("service account token request"))
    }

    // RFC 7523 §3: iss, aud and exp are required; the scope claim is Google's (Google ADC service account flow).
    fn assertion(&self, now: u64) -> Result<Secret, AuthError> {
        let issued = now.saturating_sub(SKEW_SECONDS);
        // RFC 7518 §3.1: "alg" RS256 names RSASSA-PKCS1-v1_5 using SHA-256.
        let header = json!({"alg": "RS256", "typ": "JWT", "kid": self.private_key_id});
        // RFC 7523 §7: the assertion contains only iss, scope, aud, iat, and exp claims.
        let claims = json!({
            "iss": self.client_email,
            "scope": self.scope,
            "aud": self.token_uri,
            "iat": issued,
            "exp": issued + LIFETIME_SECONDS,
        });
        // RFC 7515 §5.1: the signing input is BASE64URL(header) "." BASE64URL(payload).
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        // RFC 7523 §3: the issuer signs the JWT (RS256 with the service account key).
        let mut signature = vec![0; self.key.public_modulus_len()];
        // RFC 7518 §3.3: RS256 is RSASSA-PKCS1-v1_5 with SHA-256.
        self.key
            .sign(
                // RFC 8017 §A.2.4: DigestInfo uses the id-sha256 OID with NULL parameters.
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut signature,
            )
            .map_err(|_| AuthError::new("cannot sign the JWT assertion"))?;
        // RFC 7515 §7.1: compact form is header "." payload "." signature, each base64url.
        Ok(Secret::new(format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(signature)
        )))
    }
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

// RFC 7468 §10 / RFC 5958: Google key files hold a PKCS#8 "PRIVATE KEY"; cloud.google.com/go/auth internal.ParseKey
// also accepts a PKCS#1 "RSA PRIVATE KEY" (RFC 8017 Appendix A.1.2).
// RFC 7518 §3.3: key must be 2048 bits or larger; aws-lc-rs rejects RSA sizes outside 2048-8192.
fn parse_private_key(pem: &str) -> Result<RsaKeyPair, AuthError> {
    let invalid = || AuthError::new("service_account private_key is not a valid RSA key");
    let (label, der) = pem_decode(pem).ok_or_else(invalid)?;
    let key = match label {
        // RFC 7518 §3.3: aws-lc-rs rejects RS256 keys smaller than 2048 bits.
        "PRIVATE KEY" => RsaKeyPair::from_pkcs8(&der),
        "RSA PRIVATE KEY" => RsaKeyPair::from_der(&der),
        _ => return Err(invalid()),
    };
    key.map_err(|_| invalid())
}

/// RFC 7468 §3: the label and the Base64 body of the first PEM block, whitespace ignored.
fn pem_decode(pem: &str) -> Option<(&str, Vec<u8>)> {
    let begin = pem.find("-----BEGIN ")?;
    let rest = &pem[begin + "-----BEGIN ".len()..];
    let (label, rest) = rest.split_once("-----")?;
    let (body, _) = rest.split_once(&format!("-----END {label}-----"))?;
    let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    // RFC 4648 §4: decode the PEM body with the standard Base64 alphabet.
    Some((label, STANDARD.decode(body).ok()?))
}

#[cfg(test)]
mod tests;
