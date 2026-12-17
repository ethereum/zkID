//! Client for the go-zkid-verifier challenge server.
//!
//! Fetches cryptographic challenges from the verifier server.

use std::error::Error;

const DEFAULT_SERVER_URL: &str = "http://localhost:8080";
const MAX_RETRIES: usize = 3;

/// Tag that starts every session message; see `circom/SPEC.md`,
/// "Session message format".
pub const SESSION_TAG: &str = "zkid-s:";

/// `POST /challenge` response. `challenge` is the 31-byte session message the
/// card signs; the proof exposes it as `challengePacked`.
#[derive(Debug, serde::Deserialize)]
pub struct ChallengeResponse {
    pub challenge: String,
    pub app_id: String,
    pub expires_at: String,
}

/// Fetch a fresh challenge from the verifier server via `POST /challenge`.
///
/// Retries up to 3 times on transient failures before returning an error.
pub fn create_challenge(server_url: &str) -> Result<ChallengeResponse, Box<dyn Error>> {
    let url = format!("{}/challenge", server_url.trim_end_matches('/'));

    let mut last_err = None;
    for attempt in 1..=MAX_RETRIES {
        match ureq::post(&url).send_bytes(&[]) {
            Ok(resp) => return Ok(resp.into_json()?),
            Err(e) => {
                eprintln!(
                    "Challenge server attempt {}/{} failed: {}",
                    attempt, MAX_RETRIES, e
                );
                last_err = Some(e);
                if attempt < MAX_RETRIES {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            }
        }
    }
    Err(format!(
        "challenge server at {} unreachable after {} attempts: {}",
        server_url,
        MAX_RETRIES,
        last_err.unwrap()
    )
    .into())
}

/// Whether `message` is the tag followed by 24 base64url characters.
pub fn is_session_message(message: &str) -> bool {
    message.strip_prefix(SESSION_TAG).is_some_and(|rest| {
        rest.len() == 24
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Returns the default challenge server URL.
pub fn default_server_url() -> &'static str {
    DEFAULT_SERVER_URL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_challenge_response_deserialization() {
        let json = r#"{
            "app_id": "e775f2805fb993e05a208dbff15d1c1",
            "challenge": "zkid-s:fixtureSessionMessage012",
            "expires_at": "2026-01-01T00:00:00Z"
        }"#;
        let resp: ChallengeResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.app_id, "e775f2805fb993e05a208dbff15d1c1");
        assert_eq!(resp.challenge, "zkid-s:fixtureSessionMessage012");
        assert_eq!(resp.expires_at, "2026-01-01T00:00:00Z");
    }

    #[test]
    fn test_is_session_message() {
        assert!(is_session_message("zkid-s:fixtureSessionMessage012"));
        assert!(!is_session_message("e775f2805fb993e05a208dbff15d1c1"));
        assert!(!is_session_message("zkid-s:tooShort"));
        assert!(!is_session_message("zkid-s:fixtureSessionMessage01!"));
    }

    #[test]
    #[ignore] // requires live challenge server on localhost:8080
    fn test_fetch_challenge_live() {
        let resp = create_challenge(DEFAULT_SERVER_URL).unwrap();
        assert!(!resp.challenge.is_empty());
        assert!(!resp.app_id.is_empty());
    }
}
