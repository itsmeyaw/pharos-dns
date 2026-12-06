//! The RFC 8555 client flow for one certificate: account, order, DNS-01 authorization, finalize, download.

use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::digest::{SHA256, digest};
use hyper::Method;
use serde_json::{Value, json};
use tokio::time::{Instant, sleep};

use super::{
    Solver, der,
    http::{Http, Response},
    jws::{AccountKey, Identity, b64},
};

// RFC 8555 §6.2: ACME request bodies are flattened JWS.
const JOSE: &str = "application/jose+json";
/// How long a CA may take to validate or issue before the attempt is abandoned.
const DEADLINE: Duration = Duration::from_secs(120);
/// RFC 8555 §7.5.1 gives no polling interval; use `Retry-After` when sent, else this.
const POLL: Duration = Duration::from_secs(1);

fn fail(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

/// One session with an ACME server under one account.
pub(crate) struct Client<'a> {
    http: &'a Http,
    key: &'a AccountKey,
    new_nonce: String,
    new_account: String,
    new_order: String,
    nonce: Option<String>,
    kid: String,
    secure: bool,
}

/// What a certificate order produced.
pub(crate) struct Issued {
    /// PEM certificate chain, leaf first.
    pub chain: String,
    /// PKCS#8 private key of the leaf.
    pub key: Vec<u8>,
}

// RFC 8555 §7.5.1: a server may send Retry-After; RFC 9110 §10.2.3 allows delay-seconds or an HTTP-date, honoured up to 30 s.
fn retry_after_of(response: &Response) -> Duration {
    retry_delay(response.header("retry-after"), SystemTime::now())
}

fn retry_delay(value: Option<&str>, now: SystemTime) -> Duration {
    let Some(value) = value else { return POLL };
    let seconds = value.parse().ok().or_else(|| {
        http_date(value).map(|at| at.duration_since(now).map_or(0, |wait| wait.as_secs()))
    });
    seconds.map_or(POLL, |seconds: u64| {
        Duration::from_secs(seconds.clamp(1, 30))
    })
}

// RFC 9110 §5.6.7: IMF-fixdate, e.g. `Sun, 06 Nov 1994 08:49:37 GMT`.
// shortcut: the obsolete RFC 850 and asctime forms are not parsed (RFC 9110 §5.6.7 tells recipients to accept them, but senders must not generate them, and ACME CAs do not); they poll after `POLL`.
fn http_date(text: &str) -> Option<SystemTime> {
    let mut parts = text.split(' ');
    let (day_name, day, month, year, time, zone) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    if parts.next().is_some()
        || zone != "GMT"
        || !["Mon,", "Tue,", "Wed,", "Thu,", "Fri,", "Sat,", "Sun,"].contains(&day_name)
        || [day.len(), year.len(), time.len()] != [2, 4, 8]
    {
        return None;
    }
    let month = 1 + [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|name| *name == month)? as i64;
    let digits = |text: &str| {
        text.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| text.parse::<i64>().ok())
            .flatten()
    };
    let (hour, minute, second) = (
        digits(time.get(..2)?)?,
        digits(time.get(3..5)?)?,
        digits(time.get(6..)?)?,
    );
    let (day, year) = (digits(day)?, digits(year)?);
    if time.as_bytes()[2] != b':'
        || time.as_bytes()[5] != b':'
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let seconds =
        der::days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    Some(UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).ok()?))
}

fn field(value: &Value, name: &str) -> io::Result<String> {
    value[name]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| fail(format!("ACME response lacks {name:?}")))
}

fn json_body(response: &Response) -> io::Result<Value> {
    // RFC 8555 §5: Parse the response body only when it is valid UTF-8.
    serde_json::from_slice(&response.body)
        .map_err(|error| fail(format!("ACME response is not JSON: {error}")))
}

impl<'a> Client<'a> {
    /// Fetch the directory (RFC 8555 §7.1.1) and register or find the account (§7.3).
    pub(crate) async fn connect(
        http: &'a Http,
        directory: &str,
        key: &'a AccountKey,
        email: Option<&str>,
    ) -> io::Result<Client<'a>> {
        let response = http
            // RFC 9110 §9.3.1: Fetch directory with GET and no content.
            .request(Method::GET, directory, None, Vec::new())
            .await?;
        if response.status != 200 {
            return Err(fail(format!(
                "ACME directory {directory}: HTTP {}",
                response.status
            )));
        }
        let secure = directory.starts_with("https://");
        let directory = json_body(&response)?;
        let mut client = Client {
            http,
            key,
            // RFC 8555 §7.1: The client needs only newNonce, newAccount, and newOrder resources.
            new_nonce: field(&directory, "newNonce")?,
            new_account: field(&directory, "newAccount")?,
            new_order: field(&directory, "newOrder")?,
            nonce: None,
            kid: String::new(),
            secure,
        };
        // RFC 8555 §7.1.2: newAccount carries termsOfServiceAgreed and optional contact fields.
        let mut payload = json!({"termsOfServiceAgreed": true});
        if let Some(email) = email {
            payload["contact"] = json!([format!("mailto:{email}")]);
        }
        let url = client.new_account.clone();
        let response = client.post(&url, Some(&payload), Identity::Jwk).await?;
        // RFC 8555 §7.3.1: 201 new, 200 existing; both return Location.
        // RFC 9110 §15.3.2: A 201 response names the created account in Location.
        client.kid = response
            .header("location")
            .ok_or_else(|| fail("ACME newAccount response lacks Location"))?
            .to_owned();
        Ok(client)
    }

    // RFC 8555 §6.1: ACME is HTTPS; a CA reached over HTTPS cannot point the client at plain HTTP.
    fn require_https(&self, url: &str) -> io::Result<()> {
        if self.secure && !url.starts_with("https://") {
            return Err(fail(format!("ACME refuses the non-HTTPS URL {url}")));
        }
        Ok(())
    }

    // RFC 8555 §7.2: a nonce comes from a HEAD request to newNonce unless a response supplied one.
    async fn nonce(&mut self) -> io::Result<String> {
        if let Some(nonce) = self.nonce.take() {
            return Ok(nonce);
        }
        self.require_https(&self.new_nonce)?;
        let response = self
            .http
            .request(Method::HEAD, &self.new_nonce, None, Vec::new())
            .await?;
        response
            .header("replay-nonce")
            .map(str::to_owned)
            .ok_or_else(|| fail("ACME newNonce response lacks Replay-Nonce"))
    }

    /// POST a signed request; `payload` of `None` is a POST-as-GET (RFC 8555 §6.3).
    async fn post(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        identity: Identity<'_>,
    ) -> io::Result<Response> {
        self.require_https(url)?;
        for attempt in 0..2 {
            let nonce = self.nonce().await?;
            // RFC 8555 §6.2: Sign ACME requests with non-empty bodies using account key.
            let body = self
                .key
                // RFC 8555 §6.4: Sign and POST the exact server-provided URL.
                .sign(identity, &nonce, url, payload)
                .map_err(|_| fail("signing an ACME request failed"))?;
            let response = self
                .http
                .request(Method::POST, url, Some(JOSE), body.into_bytes())
                .await?;
            // RFC 8555 §6.5: every response may carry the nonce for the next request.
            self.nonce = response.header("replay-nonce").map(str::to_owned);
            if response.status < 400 {
                return Ok(response);
            }
            // RFC 9457 §3: Parse problem-details JSON from error responses.
            let problem: Value = serde_json::from_slice(&response.body).unwrap_or_default();
            // RFC 9457 §3.2: Ignore unrecognized problem-detail members.
            let kind = problem["type"].as_str().unwrap_or("unknown");
            // RFC 8555 §6.5: on badNonce the client retries once with the fresh nonce from the error.
            // RFC 9110 §9.2.2: badNonce means POST was not applied; retry once is safe.
            if kind.ends_with(":badNonce") && attempt == 0 {
                continue;
            }
            // RFC 9457 §3.1.4: Display problem detail as human-readable error context.
            return Err(fail(format!(
                "ACME {url}: HTTP {} {kind}: {}",
                response.status,
                problem["detail"].as_str().unwrap_or("no detail")
            )));
        }
        Err(fail(format!(
            "ACME {url}: the server keeps rejecting nonces"
        )))
    }

    async fn authenticated(&mut self, url: &str, payload: Option<&Value>) -> io::Result<Response> {
        let kid = self.kid.clone();
        self.post(url, payload, Identity::Kid(&kid)).await
    }

    /// Obtain a certificate for `name` (a DNS name, `*.` prefix for a wildcard) by answering DNS-01 with `solver`.
    ///
    /// `propagated` is awaited after the challenge is presented and before the CA is told to validate it.
    pub(crate) async fn obtain<F, Fut>(
        &mut self,
        name: &str,
        solver: &Solver,
        propagated: F,
    ) -> io::Result<Issued>
    where
        F: Fn(String, String) -> Fut,
        Fut: Future<Output = io::Result<()>>,
    {
        let deadline = Instant::now() + DEADLINE;
        // RFC 8555 §7.4: the order lists the identifiers; a wildcard identifier keeps its "*." prefix (§7.1.3).
        let order_payload = json!({"identifiers": [{"type": "dns", "value": name}]});
        let new_order = self.new_order.clone();
        let response = self.authenticated(&new_order, Some(&order_payload)).await?;
        let order_url = response
            .header("location")
            .ok_or_else(|| fail("ACME newOrder response lacks Location"))?
            .to_owned();
        let order = json_body(&response)?;
        let finalize = field(&order, "finalize")?;
        for authorization in order["authorizations"].as_array().into_iter().flatten() {
            let url = authorization
                .as_str()
                .ok_or_else(|| fail("ACME authorization is not a URL"))?;
            self.authorize(url, solver, &propagated, deadline).await?;
        }

        // RFC 8555 §7.4: the CSR is signed by a key the client never shares with the CA, one per certificate.
        let pkcs8 = der::generate_certificate_key()
            .map_err(|_| fail("generating a certificate key failed"))?;
        let key =
            der::certificate_key(&pkcs8).map_err(|_| fail("loading the certificate key failed"))?;
        // RFC 9525 §5: CSR requests one dNSName identifier (DNS-ID) for the order name.
        let csr = der::csr(&key, &[name.to_owned()])
            .map_err(|_| fail("signing the certificate request failed"))?;
        // RFC 8555 §7.4: POST base64url DER CSR to the order finalize URL.
        let response = self
            .authenticated(&finalize, Some(&json!({"csr": b64(csr)})))
            .await?;
        let mut retry_after = retry_after_of(&response);
        let mut order = json_body(&response)?;
        // RFC 8555 §7.4: poll the order until it is "valid" (a certificate URL appears) or "invalid".
        loop {
            // RFC 8555 §7.1.6: Pending/ready/processing are nonterminal; valid/invalid terminal.
            match order["status"].as_str() {
                Some("valid") => break,
                Some("invalid") => {
                    return Err(fail(format!(
                        "ACME order for {name} is invalid: {}",
                        order["error"]
                    )));
                }
                Some("pending" | "ready" | "processing") => {}
                other => return Err(fail(format!("ACME order has unknown status {other:?}"))),
            }
            if Instant::now() >= deadline {
                return Err(fail(format!(
                    "ACME order for {name} did not become valid in time"
                )));
            }
            sleep(retry_after).await;
            let response = self.authenticated(&order_url, None).await?;
            retry_after = retry_after_of(&response);
            order = json_body(&response)?;
        }
        // RFC 8555 §7.4.2: POST-as-GET the order's certificate URL.
        let response = self
            .authenticated(&field(&order, "certificate")?, None)
            .await?;
        let chain = String::from_utf8(response.body)
            .map_err(|_| fail("ACME certificate is not PEM text"))?;
        Ok(Issued { chain, key: pkcs8 })
    }

    // RFC 8555 §7.5 and §8.4: answer the dns-01 challenge of one authorization.
    async fn authorize<F, Fut>(
        &mut self,
        url: &str,
        solver: &Solver,
        propagated: &F,
        deadline: Instant,
    ) -> io::Result<()>
    where
        F: Fn(String, String) -> Fut,
        Fut: Future<Output = io::Result<()>>,
    {
        let response = self.authenticated(url, None).await?;
        let authorization = json_body(&response)?;
        // RFC 8555 §7.1.4: Valid needs no action; pending offers challenges.
        match authorization["status"].as_str() {
            Some("valid") => return Ok(()),
            Some("pending") => {}
            other => return Err(fail(format!("ACME authorization has status {other:?}"))),
        }
        let identifier = authorization["identifier"]["value"]
            .as_str()
            .ok_or_else(|| fail("ACME authorization lacks an identifier"))?;
        let challenge = authorization["challenges"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|challenge| challenge["type"] == "dns-01")
            .ok_or_else(|| {
                fail(format!(
                    "the CA offers no dns-01 challenge for {identifier}"
                ))
            })?;
        let (token, challenge_url) = (field(challenge, "token")?, field(challenge, "url")?);
        // RFC 8555 §8.4: the TXT value is base64url(SHA-256(key authorization)) at _acme-challenge.<identifier>.
        let value = b64(digest(
            &SHA256,
            self.key.key_authorization(&token).as_bytes(),
        ));
        let record = format!("_acme-challenge.{identifier}.");
        solver.present(&record, &value);
        // RFC 8555 §8.4: Remove the TXT record when challenge reaches "valid" or "invalid".
        let _cleanup = Presented {
            solver,
            record: &record,
            value: &value,
        };
        // RFC 8555 §8.2: Wait until TXT propagates or is served in-process before validation.
        propagated(record.clone(), value.clone()).await?;
        // RFC 8555 §7.5.1: an empty JSON object tells the server the challenge is ready.
        self.authenticated(&challenge_url, Some(&json!({}))).await?;
        // RFC 8555 §7.5.1: poll the authorization until "valid" or "invalid".
        loop {
            let response = self.authenticated(url, None).await?;
            let authorization = json_body(&response)?;
            match authorization["status"].as_str() {
                Some("valid") => return Ok(()),
                Some("pending" | "processing") => {}
                other => {
                    let error = authorization["challenges"][0]["error"].to_string();
                    return Err(fail(format!(
                        "ACME authorization for {identifier} is {other:?}: {error}"
                    )));
                }
            }
            if Instant::now() >= deadline {
                return Err(fail(format!(
                    "ACME authorization for {identifier} did not complete in time"
                )));
            }
            sleep(retry_after_of(&response)).await;
        }
    }
}

/// Withdraws a presented challenge when dropped, including when the attempt is cancelled.
struct Presented<'a> {
    solver: &'a Solver,
    record: &'a str,
    value: &'a str,
}

// RFC 8555 §8.4: De-provision the DNS-01 TXT record when the challenge completes.
impl Drop for Presented<'_> {
    fn drop(&mut self) {
        self.solver.clean_up(self.record, self.value);
    }
}

#[cfg(test)]
mod tests;
