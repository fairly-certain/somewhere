//! HTTPS to the services an account belongs to: GitLab, Jenkins, Tailscale and AWS STS.
//! [`Web`] is the seam the checks call, so a test hands them a recorded answer; [`Https`]
//! is the adapter over `reqwest` with rustls that `forged` builds. A request's credential
//! travels in [`Auth`], never in its URL, and neither the request's headers nor its body
//! are ever printed.

use std::fmt;

use jiff::SignedDuration;
use sw_kernel_types::EffectFuture;

/// The most bytes of an answer the client reads; a longer answer is an error, never cut.
pub const ANSWER_LIMIT: usize = 1 << 20;

/// The two methods the checks use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

/// How a request proves who it is.
#[derive(Clone, PartialEq, Eq)]
pub enum Auth {
    None,
    /// A header that carries a token, such as GitLab's `PRIVATE-TOKEN`.
    Header {
        name: &'static str,
        value: String,
    },
    /// HTTP basic authentication, as Jenkins takes its API token.
    Basic {
        user: String,
        password: String,
    },
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Auth::None => f.write_str("None"),
            Auth::Header { name, .. } => write!(f, "Header({name})"),
            Auth::Basic { user, .. } => write!(f, "Basic({user})"),
        }
    }
}

/// One request.
#[derive(Clone, PartialEq, Eq)]
pub struct WebRequest {
    pub method: Method,
    pub url: String,
    pub auth: Auth,
    /// Headers beside the credential, such as a signed request's.
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// How long the whole exchange may take.
    pub timeout: SignedDuration,
}

impl WebRequest {
    /// A GET of `url` with `auth`, within 15 seconds, as the Go checks bound theirs.
    pub fn get(url: impl Into<String>, auth: Auth) -> Self {
        Self {
            method: Method::Get,
            url: url.into(),
            auth,
            headers: Vec::new(),
            body: None,
            timeout: SignedDuration::from_secs(15),
        }
    }

    /// The host the request goes to, for a message.
    pub fn host(&self) -> String {
        host_of(&self.url)
    }
}

impl fmt::Debug for WebRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Headers and bodies carry tokens and signatures, so only their names and sizes print.
        f.debug_struct("WebRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("auth", &self.auth)
            .field(
                "headers",
                &self.headers.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .field("body", &self.body.as_ref().map(Vec::len))
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// The host of `url`, or the URL when it has none.
pub fn host_of(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| url.to_owned())
}

/// An answer: its status and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl WebResponse {
    pub fn success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Why a request had no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebError {
    /// Nothing answered: no route, no name, a refused connection, a TLS failure or the
    /// deadline. An account it concerns is unreachable, never rejected.
    #[error("{host} is unreachable: {message}")]
    Unreachable { host: String, message: String },
    /// The request could not be built, such as a URL that does not parse.
    #[error("the request to {host} is not valid: {message}")]
    Invalid { host: String, message: String },
    /// The answer was longer than [`ANSWER_LIMIT`].
    #[error("{host} answered more than {limit} bytes")]
    TooLarge { host: String, limit: usize },
}

/// HTTPS requests.
pub trait Web: Send + Sync + fmt::Debug {
    fn send(&self, request: WebRequest) -> EffectFuture<'_, Result<WebResponse, WebError>>;
}

/// [`Web`] over `reqwest`: rustls with the system's roots through the platform verifier,
/// the proxy the environment names, no cookies, and no redirects: a token header such as
/// GitLab's `PRIVATE-TOKEN` is not one a client strips when a redirect leaves the host, and
/// none of the APIs the checks call redirects, so a redirect is answered as its status.
#[derive(Debug, Clone)]
pub struct Https {
    client: reqwest::Client,
}

impl Https {
    /// The client `forged` hands the family.
    pub fn new() -> Result<Self, WebError> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("swd/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| WebError::Invalid {
                host: String::new(),
                message: e.to_string(),
            })?;
        Ok(Self { client })
    }
}

impl Web for Https {
    fn send(&self, request: WebRequest) -> EffectFuture<'_, Result<WebResponse, WebError>> {
        Box::pin(async move {
            let host = request.host();
            let unreachable = |e: reqwest::Error| WebError::Unreachable {
                host: host.clone(),
                // The error names the URL, which carries no credential, and the cause.
                message: std::error::Error::source(&e)
                    .map_or_else(|| e.to_string(), |s| format!("{e}: {s}")),
            };
            let url = reqwest::Url::parse(&request.url).map_err(|e| WebError::Invalid {
                host: host.clone(),
                message: e.to_string(),
            })?;
            let method = match request.method {
                Method::Get => reqwest::Method::GET,
                Method::Post => reqwest::Method::POST,
            };
            let timeout = std::time::Duration::try_from(request.timeout)
                .unwrap_or(std::time::Duration::from_secs(15));
            let mut builder = self.client.request(method, url).timeout(timeout);
            builder = match request.auth {
                Auth::None => builder,
                Auth::Header { name, value } => builder.header(name, value),
                Auth::Basic { user, password } => builder.basic_auth(user, Some(password)),
            };
            for (name, value) in request.headers {
                builder = builder.header(name, value);
            }
            if let Some(body) = request.body {
                builder = builder.body(body);
            }
            let mut response = builder.send().await.map_err(unreachable)?;
            let status = response.status().as_u16();
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
                if body.len() + chunk.len() > ANSWER_LIMIT {
                    return Err(WebError::TooLarge {
                        host,
                        limit: ANSWER_LIMIT,
                    });
                }
                body.extend_from_slice(&chunk);
            }
            Ok(WebResponse { status, body })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_never_prints_its_credential_or_body() {
        let mut request = WebRequest::get(
            "https://gitlab.example.com/api/v4/user",
            Auth::Header {
                name: "PRIVATE-TOKEN",
                value: "glpat-secret".into(),
            },
        );
        request
            .headers
            .push(("x-amz-security-token".into(), "token-secret".into()));
        request.body = Some(b"client_secret=tskey-client-secret".to_vec());
        let printed = format!("{request:?}");
        assert!(!printed.contains("secret"), "{printed}");
        assert!(printed.contains("PRIVATE-TOKEN"));
        let basic = Auth::Basic {
            user: "example".into(),
            password: "jenkins-secret".into(),
        };
        assert_eq!(format!("{basic:?}"), "Basic(example)");
        assert_eq!(request.host(), "gitlab.example.com");
    }
}
