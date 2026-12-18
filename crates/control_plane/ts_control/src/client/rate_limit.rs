//! Control asking the client to wait: a `429`, or a `503` with `Retry-After`, from a `/machine/`
//! endpoint (capability versions 137 and 147). Ported from `controlclient/direct.go`
//! (`isRateLimitedResponse`, `parseRateLimitError`) and `auto.go` (`maxRetryWindow`).

use core::time::Duration;
use std::time::SystemTime;

use http::{HeaderMap, StatusCode, header::RETRY_AFTER};

/// The longest a client waits when control asks it to, however long control asks for.
pub const MAX_RETRY_WINDOW: Duration = Duration::from_secs(5 * 60);

/// Whether a response asks the client to wait rather than fail: any `429`, and a `503` that says
/// how long.
pub fn is_rate_limited(status: StatusCode, headers: &HeaderMap) -> bool {
    match status {
        StatusCode::TOO_MANY_REQUESTS => true,
        StatusCode::SERVICE_UNAVAILABLE => headers.contains_key(RETRY_AFTER),
        _ => false,
    }
}

/// How long to wait, from a `Retry-After` value: whole seconds or an HTTP date, as of `now`. A value
/// that is missing, unreadable, not in the future or more than an hour away is 5–10 s at random.
pub fn retry_after(value: Option<&str>, now: SystemTime) -> Duration {
    let asked = value.and_then(|value| {
        let value = value.trim();
        if let Ok(seconds) = value.parse::<u64>() {
            return Some(Duration::from_secs(seconds));
        }
        let at = jiff::fmt::rfc2822::parse(value).ok()?.timestamp();
        let now = jiff::Timestamp::try_from(now).ok()?;
        Duration::try_from(at.duration_since(now)).ok()
    });
    match asked {
        Some(wait) if !wait.is_zero() && wait <= Duration::from_secs(60 * 60) => wait,
        _ => Duration::from_millis(5000 + rand::random_range(0..5000)),
    }
}

/// The wait for a rate-limited response's headers, at most [`MAX_RETRY_WINDOW`].
pub fn wait_for(headers: &HeaderMap) -> Duration {
    let value = headers.get(RETRY_AFTER).and_then(|v| v.to_str().ok());
    retry_after(value, SystemTime::now()).min(MAX_RETRY_WINDOW)
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn random(wait: Duration) -> bool {
        (Duration::from_secs(5)..Duration::from_secs(10)).contains(&wait)
    }

    #[test]
    fn which_responses_ask_to_wait() {
        let mut with = HeaderMap::new();
        with.insert(RETRY_AFTER, HeaderValue::from_static("3"));
        let without = HeaderMap::new();
        assert!(is_rate_limited(StatusCode::TOO_MANY_REQUESTS, &without));
        assert!(is_rate_limited(StatusCode::TOO_MANY_REQUESTS, &with));
        assert!(is_rate_limited(StatusCode::SERVICE_UNAVAILABLE, &with));
        assert!(!is_rate_limited(StatusCode::SERVICE_UNAVAILABLE, &without));
        assert!(!is_rate_limited(StatusCode::INTERNAL_SERVER_ERROR, &with));
        assert!(!is_rate_limited(StatusCode::OK, &with));
    }

    #[test]
    fn retry_after_in_seconds_or_as_a_date() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_445_412_480); // 2015-10-21 07:28:00 UTC
        assert_eq!(retry_after(Some("120"), now), Duration::from_secs(120));
        assert_eq!(retry_after(Some(" 7 "), now), Duration::from_secs(7));
        assert_eq!(
            retry_after(Some("Wed, 21 Oct 2015 07:29:30 GMT"), now),
            Duration::from_secs(90)
        );
        for odd in [
            None,
            Some(""),
            Some("soon"),
            Some("0"),
            Some("-5"),
            Some("3601"),
            Some("Wed, 21 Oct 2015 07:27:00 GMT"),
        ] {
            assert!(random(retry_after(odd, now)), "{odd:?}");
        }
    }

    #[test]
    fn the_wait_is_capped() {
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("3600"));
        assert_eq!(wait_for(&headers), MAX_RETRY_WINDOW);
        headers.insert(RETRY_AFTER, HeaderValue::from_static("2"));
        assert_eq!(wait_for(&headers), Duration::from_secs(2));
    }
}
