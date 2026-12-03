//! The temporary AWS session Forge copies into ticket machines: read from the configured
//! profile on this host or the SSH source, verified with AWS STS, and described as the
//! contract's `AWSSession` row. The session's values are private transport data: they
//! leave this module only inside a [`Usable`] session, which only a verification STS
//! accepted builds, and only on a command's standard input.
//!
//! A session's state is [`SessionState`], an explicit machine decided once per read:
//!
//! - **`NotConfigured`**: no `aws.profile`, so nothing is read.
//! - **`Missing`**: the credentials file or the profile is not there.
//! - **`Unreachable`**: the source or STS could not be asked, so the session is neither
//!   known good nor lost; the contract calls it `unverified`.
//! - **`Invalid`**: the profile is malformed, holds permanent keys, or AWS rejected it.
//! - **`Present`**: STS accepted it, with its expiry when the profile names one.
//! - **`Expiring`**: present, and within [`EXPIRING`] of its expiry.
//! - **`Expired`**: past its expiry, or AWS said the token expired.
//!
//! Reading is a typestate: a [`SourceRead`] holds [`Unverified`] values, which become a
//! [`Session`] only through [`Unverified::verify`], so no session is called present without
//! STS's answer.

use std::fmt;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{ProcessRequest, ProcessRunner};

use crate::sigv4::{self, Keys, Signing};
use crate::web::{Auth, Method, Web, WebError, WebRequest};

/// How long before its expiry a session is about to expire, as the Mac app warns.
pub const EXPIRING: SignedDuration = SignedDuration::from_mins(30);

/// How long reading the profile may take, over SSH included.
const READ_TIMEOUT: SignedDuration = SignedDuration::from_secs(10);

/// The read script's own exit codes. Any other failure, such as ssh's 255, a shell's 127
/// for a missing python3, or a timeout, means the source could not be read at all.
const READ_MISSING: i32 = 2;
const READ_MALFORMED: i32 = 3;

/// Reads only the profile named, from the file named, and prints its keys as JSON. It
/// exits 2 when the file or profile does not exist and 3 when the file is malformed. The
/// Go CLI runs the same script, so a profile reads the same through either.
const READ_PROFILE: &str = r"import configparser,json,os,sys
try:
 p=os.path.expanduser(sys.argv[1]); profile=sys.argv[2]
 if not os.path.isfile(p): sys.exit(2)
 c=configparser.RawConfigParser()
 try:
  with open(p) as f: c.read_file(f)
 except configparser.Error:
  sys.exit(3)
 if not c.has_section(profile): sys.exit(2)
 keys=('aws_access_key_id','aws_secret_access_key','aws_session_token','expiration')
 out={k:c.get(profile,k,fallback='') for k in keys}
 if not out['aws_session_token']: out['aws_session_token']=c.get(profile,'aws_security_token',fallback='')
 print(json.dumps(out))
except Exception:
 sys.exit(1)
";

/// The `aws` section of `forge.yaml`, which the CLI owns and `forged` reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AwsSource {
    /// The temporary profile; none disables the session.
    pub profile: Option<String>,
    /// The region STS is asked in.
    pub region: String,
    /// The SSH destination the profile is read on; none reads this host's.
    pub ssh: Option<String>,
    /// The credentials file on the source host; `~` expands there.
    pub file: String,
    /// The login helper and its arguments, which asks for the MFA code.
    pub login_command: Vec<String>,
}

/// A profile's keys. Never printed or serialised but to the one command they are for.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    #[serde(rename = "aws_access_key_id")]
    access_key: String,
    #[serde(rename = "aws_secret_access_key")]
    secret_key: String,
    #[serde(rename = "aws_session_token")]
    token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    expiration: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials")
    }
}

/// Values read from the source and not yet verified.
#[derive(Debug)]
pub struct Unverified(Credentials);

/// What reading the source found.
#[derive(Debug)]
pub enum SourceRead {
    NotConfigured,
    Read(Unverified),
    Missing(String),
    Invalid(String),
    Unreachable(String),
}

/// A session's state (the module's head says each).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    NotConfigured,
    Missing(String),
    Unreachable(String),
    Invalid(String),
    Present {
        expires_at: Option<Timestamp>,
    },
    Expiring {
        expires_at: Timestamp,
    },
    Expired {
        message: String,
        expires_at: Option<Timestamp>,
    },
}

impl SessionState {
    /// The contract's `AWSState`.
    pub fn wire(&self) -> &'static str {
        match self {
            SessionState::NotConfigured | SessionState::Missing(_) => "missing",
            SessionState::Unreachable(_) => "unverified",
            SessionState::Invalid(_) => "invalid",
            SessionState::Present { .. } | SessionState::Expiring { .. } => "valid",
            SessionState::Expired { .. } => "expired",
        }
    }

    pub fn valid(&self) -> bool {
        matches!(
            self,
            SessionState::Present { .. } | SessionState::Expiring { .. }
        )
    }

    pub fn expires_at(&self) -> Option<Timestamp> {
        match self {
            SessionState::Present { expires_at } | SessionState::Expired { expires_at, .. } => {
                *expires_at
            }
            SessionState::Expiring { expires_at } => Some(*expires_at),
            _ => None,
        }
    }

    /// One sentence for a person.
    pub fn message(&self) -> String {
        match self {
            SessionState::NotConfigured => {
                "Set aws.profile and aws.login_command in config.toml.".into()
            }
            SessionState::Missing(m)
            | SessionState::Unreachable(m)
            | SessionState::Invalid(m)
            | SessionState::Expired { message: m, .. } => m.clone(),
            SessionState::Present { .. } | SessionState::Expiring { .. } => {
                "Temporary AWS credentials accepted by STS.".into()
            }
        }
    }
}

/// A session STS accepted, the only one whose values travel on, to a machine's merge.
#[derive(Debug)]
pub struct Usable {
    credentials: Credentials,
}

impl Usable {
    /// The values as the guest merge reads them on standard input.
    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }
}

/// A read session: its state, and its values only when STS accepted it.
#[derive(Debug)]
pub struct Session {
    pub profile: String,
    pub state: SessionState,
    pub usable: Option<Usable>,
}

impl Unverified {
    /// Asks STS about the values, at `now`: an expiry already past is expired without a
    /// call, and only STS's acceptance makes the session present or expiring.
    pub async fn verify(self, web: &dyn Web, region: &str, now: Timestamp) -> Session {
        let Unverified(credentials) = self;
        let expires_at = if credentials.expiration.is_empty() {
            None
        } else {
            match credentials.expiration.parse::<Timestamp>() {
                Ok(at) => Some(at),
                Err(_) => {
                    return Session::unusable(SessionState::Invalid(
                        "The AWS profile's expiration is not RFC 3339.".into(),
                    ));
                }
            }
        };
        if let Some(at) = expires_at
            && now >= at
        {
            return Session::unusable(SessionState::Expired {
                message: "The AWS session expired; run sw aws login, then sw aws sync --all."
                    .into(),
                expires_at,
            });
        }
        let state = match caller_identity(web, region, &credentials, now).await {
            Sts::Accepted => match expires_at {
                Some(at) if at.duration_since(now) < EXPIRING => {
                    SessionState::Expiring { expires_at: at }
                }
                _ => SessionState::Present { expires_at },
            },
            Sts::Expired => SessionState::Expired {
                message: "The AWS session expired; run sw aws login, then sw aws sync --all."
                    .into(),
                expires_at,
            },
            Sts::Rejected => SessionState::Invalid(
                "AWS rejected this session; run sw aws login, then sw aws sync --all.".into(),
            ),
            Sts::Unreachable => SessionState::Unreachable(
                "Somewhere cannot reach STS to verify the AWS credentials; check network access."
                    .into(),
            ),
        };
        let usable = state.valid().then_some(Usable { credentials });
        Session {
            profile: String::new(),
            state,
            usable,
        }
    }
}

impl Session {
    fn unusable(state: SessionState) -> Session {
        Session {
            profile: String::new(),
            state,
            usable: None,
        }
    }

    /// The contract's `AWSSession` row: no value of the session, only its state.
    pub fn row(&self, contract_version: u32) -> Value {
        let mut row = json!({
            "contract_version": contract_version,
            "profile": self.profile,
            "state": self.state.wire(),
            "message": self.state.message(),
        });
        if let Some(at) = self.state.expires_at() {
            row["expires_at"] = json!(at.to_string());
        }
        if let Some(problem) = self.problem() {
            row["problem"] = problem;
        }
        row
    }

    /// Why the session is not usable, with the button that fixes it.
    fn problem(&self) -> Option<Value> {
        let hint = match &self.state {
            SessionState::Present { .. } | SessionState::Expiring { .. } => return None,
            SessionState::NotConfigured => {
                "Somewhere copies a temporary AWS session into your machines. Set aws.profile to the session profile, and aws.login_command to the helper that asks for your MFA code, in config.toml.".to_owned()
            }
            SessionState::Unreachable(_) => format!(
                "Somewhere could not check the session in {}. Check that the credentials source and the network are reachable; logging in again will not help until they are.",
                self.profile
            ),
            SessionState::Missing(_) | SessionState::Invalid(_) | SessionState::Expired { .. } => {
                format!(
                    "The session in {} is not usable. Log in again; your MFA code stays in the login helper.",
                    self.profile
                )
            }
        };
        let mut problem = json!({
            "code": "failed",
            "message": self.state.message(),
            "hint": hint,
        });
        if matches!(
            self.state,
            SessionState::Missing(_) | SessionState::Invalid(_) | SessionState::Expired { .. }
        ) {
            problem["actions"] =
                json!([{"kind": "login", "title": "Log in to AWS", "account": "aws"}]);
        }
        Some(problem)
    }
}

/// Quotes `word` for a POSIX shell.
fn shell_quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

impl AwsSource {
    /// The profile's name, empty when none is configured, as the `aws` View keys a row.
    pub fn profile_name(&self) -> &str {
        self.profile.as_deref().unwrap_or_default()
    }

    /// `program args…` on the source host: here, or through `ssh` with the command quoted
    /// for the remote shell.
    fn command(&self, program: &str, args: &[&str]) -> (String, Vec<String>) {
        match &self.ssh {
            None => (
                program.to_owned(),
                args.iter().map(|a| (*a).to_owned()).collect(),
            ),
            Some(destination) => {
                let mut words = vec![shell_quote(program)];
                words.extend(args.iter().map(|a| shell_quote(a)));
                (
                    "ssh".to_owned(),
                    vec![
                        "-o".into(),
                        "BatchMode=yes".into(),
                        "-o".into(),
                        "ConnectTimeout=5".into(),
                        "--".into(),
                        destination.clone(),
                        words.join(" "),
                    ],
                )
            }
        }
    }

    /// Reads the profile from its source, without verifying it.
    pub async fn read(&self, runner: &dyn ProcessRunner) -> SourceRead {
        let Some(profile) = &self.profile else {
            return SourceRead::NotConfigured;
        };
        let (program, args) = self.command("python3", &["-c", READ_PROFILE, &self.file, profile]);
        let request = ProcessRequest {
            program: program.into(),
            args,
            stdin: None,
            timeout: READ_TIMEOUT,
            output_cap: 64 << 10,
        };
        let unreachable = || {
            if self.ssh.is_some() {
                SourceRead::Unreachable(
                    "Somewhere cannot reach the AWS credentials source over SSH; check the connection."
                        .into(),
                )
            } else {
                SourceRead::Unreachable(
                    "Somewhere cannot read the AWS credentials file on this host; check Python 3 and the file's permissions."
                        .into(),
                )
            }
        };
        let output = match runner.run(request).await {
            Ok(output) => output,
            // No python3, no route to the source, or past the deadline.
            Err(_) => return unreachable(),
        };
        match output.status {
            0 => decode(&output.stdout),
            READ_MISSING => SourceRead::Missing(format!(
                "The AWS credentials file has no {profile} profile; run sw aws login."
            )),
            READ_MALFORMED => SourceRead::Invalid(
                "The AWS credentials file is malformed; run sw aws login.".into(),
            ),
            _ => unreachable(),
        }
    }

    /// Reads and verifies the session at `now`.
    pub async fn session(
        &self,
        runner: &dyn ProcessRunner,
        web: &dyn Web,
        now: Timestamp,
    ) -> Session {
        let mut session = match self.read(runner).await {
            SourceRead::NotConfigured => Session::unusable(SessionState::NotConfigured),
            SourceRead::Missing(m) => Session::unusable(SessionState::Missing(m)),
            SourceRead::Invalid(m) => Session::unusable(SessionState::Invalid(m)),
            SourceRead::Unreachable(m) => Session::unusable(SessionState::Unreachable(m)),
            SourceRead::Read(values) => values.verify(web, &self.region, now).await,
        };
        session.profile = self.profile_name().to_owned();
        session
    }
}

/// Reads the script's JSON, refusing permanent keys and incomplete profiles.
fn decode(stdout: &[u8]) -> SourceRead {
    match serde_json::from_slice::<Credentials>(stdout) {
        Err(_) => SourceRead::Invalid("Somewhere cannot read the selected AWS profile.".into()),
        Ok(c) if c.access_key.is_empty() || c.secret_key.is_empty() || c.token.is_empty() => {
            SourceRead::Invalid(
                "The selected profile must hold temporary access keys and a session token; run sw aws login."
                    .into(),
            )
        }
        Ok(c) => SourceRead::Read(Unverified(c)),
    }
}

/// What STS said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sts {
    Accepted,
    Expired,
    Rejected,
    Unreachable,
}

/// The form `GetCallerIdentity` posts; every member is plain, so it needs no encoding.
const STS_BODY: &str = "Action=GetCallerIdentity&Version=2011-06-15";

/// Asks STS who the values belong to, signed with them, and classifies the answer: a 4xx
/// whose code says the token expired is expired, any other 4xx rejected, and no answer or
/// a 5xx unreachable, since AWS then said nothing about the session.
async fn caller_identity(
    web: &dyn Web,
    region: &str,
    credentials: &Credentials,
    now: Timestamp,
) -> Sts {
    let region = if region.is_empty() {
        "us-east-1"
    } else {
        region
    };
    let host = format!("sts.{region}.amazonaws.com");
    let date = sigv4::amz_date(now);
    let content_type = "application/x-www-form-urlencoded; charset=utf-8";
    let signing = Signing {
        method: "POST",
        path: "/",
        query: "",
        headers: &[
            ("content-type", content_type),
            ("host", &host),
            ("x-amz-date", &date),
            ("x-amz-security-token", &credentials.token),
        ],
        body: STS_BODY.as_bytes(),
        region,
        service: "sts",
    };
    let keys = Keys {
        access_key: &credentials.access_key,
        secret_key: &credentials.secret_key,
    };
    let Ok(authorization) = sigv4::authorization(&signing, keys, now) else {
        return Sts::Rejected;
    };
    let request = WebRequest {
        method: Method::Post,
        url: format!("https://{host}/"),
        auth: Auth::Header {
            name: "authorization",
            value: authorization,
        },
        headers: vec![
            ("content-type".into(), content_type.into()),
            ("x-amz-date".into(), date.clone()),
            ("x-amz-security-token".into(), credentials.token.clone()),
        ],
        body: Some(STS_BODY.as_bytes().to_vec()),
        timeout: SignedDuration::from_secs(10),
    };
    match web.send(request).await {
        Err(WebError::Unreachable { .. } | WebError::TooLarge { .. }) => Sts::Unreachable,
        Err(WebError::Invalid { .. }) => Sts::Rejected,
        Ok(answer) if answer.success() => Sts::Accepted,
        Ok(answer) if answer.status >= 500 => Sts::Unreachable,
        Ok(answer) => {
            let body = String::from_utf8_lossy(&answer.body);
            let code = body
                .split_once("<Code>")
                .and_then(|(_, rest)| rest.split_once("</Code>"))
                .map(|(code, _)| code.trim());
            if matches!(code, Some("ExpiredToken" | "ExpiredTokenException")) {
                Sts::Expired
            } else {
                Sts::Rejected
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use sw_compute::{ProcessError, ProcessOutput};
    use sw_kernel_types::EffectFuture;

    use super::*;
    use crate::web::WebResponse;

    #[derive(Debug)]
    struct Reads(Mutex<Vec<ProcessRequest>>, ProcessOutput);

    impl ProcessRunner for Reads {
        fn run(
            &self,
            request: ProcessRequest,
        ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
            self.0.lock().unwrap().push(request);
            let answer = self.1.clone();
            Box::pin(async move { Ok(answer) })
        }
    }

    #[derive(Debug)]
    struct Answers(Mutex<Vec<WebRequest>>, Result<WebResponse, WebError>);

    impl Web for Answers {
        fn send(&self, request: WebRequest) -> EffectFuture<'_, Result<WebResponse, WebError>> {
            self.0.lock().unwrap().push(request);
            let answer = self.1.clone();
            Box::pin(async move { answer })
        }
    }

    fn source(ssh: Option<&str>) -> AwsSource {
        AwsSource {
            profile: Some("example-dev-mfa".into()),
            region: "eu-west-1".into(),
            ssh: ssh.map(str::to_owned),
            file: "~/.aws/credentials".into(),
            login_command: vec!["true".into()],
        }
    }

    fn profile(expiration: &str) -> ProcessOutput {
        ProcessOutput {
            status: 0,
            stdout: format!(r#"{{"aws_access_key_id":"ASIAEXAMPLE","aws_secret_access_key":"secret-key","aws_session_token":"session-token","expiration":"{expiration}"}}"#).into_bytes(),
            stderr: Vec::new(),
            truncated: 0,
        }
    }

    fn exit(status: i32) -> ProcessOutput {
        ProcessOutput {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
            truncated: 0,
        }
    }

    fn sts(status: u16, body: &str) -> Answers {
        Answers(
            Mutex::default(),
            Ok(WebResponse {
                status,
                body: body.as_bytes().to_vec(),
            }),
        )
    }

    const NOW: &str = "2026-11-07T09:00:00Z";

    async fn read(output: ProcessOutput, web: &Answers) -> Session {
        let runner = Reads(Mutex::default(), output);
        source(None)
            .session(&runner, web, NOW.parse().unwrap())
            .await
    }

    #[tokio::test]
    async fn the_session_states_follow_the_source_and_sts() {
        let accepted = sts(200, "<GetCallerIdentityResponse/>");
        let session = read(profile("2026-11-07T12:00:00Z"), &accepted).await;
        assert_eq!(
            session.state,
            SessionState::Present {
                expires_at: Some("2026-11-07T12:00:00Z".parse().unwrap())
            }
        );
        assert!(session.usable.is_some());
        {
            let signed = &accepted.0.lock().unwrap()[0];
            assert_eq!(signed.url, "https://sts.eu-west-1.amazonaws.com/");
            assert!(
                matches!(&signed.auth, Auth::Header { value, .. } if value.starts_with("AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE/20261107/eu-west-1/sts/aws4_request"))
            );
        }

        let expiring = read(profile("2026-11-07T09:20:00Z"), &accepted).await;
        assert!(matches!(expiring.state, SessionState::Expiring { .. }));
        assert_eq!(expiring.state.wire(), "valid");

        // An expiry already past is expired without asking STS.
        let quiet = sts(200, "");
        let expired = read(profile("2026-11-07T08:00:00Z"), &quiet).await;
        assert!(matches!(expired.state, SessionState::Expired { .. }));
        assert!(expired.usable.is_none());
        assert!(quiet.0.lock().unwrap().is_empty());

        let token = sts(
            403,
            "<ErrorResponse><Error><Type>Sender</Type><Code>ExpiredToken</Code><Message>The security token included in the request is expired</Message></Error></ErrorResponse>",
        );
        assert_eq!(read(profile(""), &token).await.state.wire(), "expired");
        let rejected = sts(
            403,
            "<ErrorResponse><Error><Code>InvalidClientTokenId</Code></Error></ErrorResponse>",
        );
        assert_eq!(read(profile(""), &rejected).await.state.wire(), "invalid");
        let down = Answers(
            Mutex::default(),
            Err(WebError::Unreachable {
                host: "sts.eu-west-1.amazonaws.com".into(),
                message: "dns".into(),
            }),
        );
        let unverified = read(profile(""), &down).await;
        assert_eq!(unverified.state.wire(), "unverified");
        assert!(unverified.usable.is_none());

        assert_eq!(read(exit(2), &quiet).await.state.wire(), "missing");
        assert_eq!(read(exit(3), &quiet).await.state.wire(), "invalid");
        assert_eq!(read(exit(255), &quiet).await.state.wire(), "unverified");
        let permanent = ProcessOutput {
            stdout: br#"{"aws_access_key_id":"AKIA","aws_secret_access_key":"k","aws_session_token":""}"#.to_vec(),
            ..exit(0)
        };
        assert_eq!(read(permanent, &quiet).await.state.wire(), "invalid");
    }

    #[tokio::test]
    async fn the_ssh_source_quotes_the_script_and_the_row_names_no_value() {
        let runner = Reads(Mutex::default(), profile("2026-11-07T08:00:00Z"));
        let session = source(Some("mac"))
            .session(&runner, &sts(200, ""), NOW.parse().unwrap())
            .await;
        {
            let asked = &runner.0.lock().unwrap()[0];
            assert_eq!(asked.program.to_str(), Some("ssh"));
            assert_eq!(
                &asked.args[..6],
                ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "--", "mac"]
            );
            assert!(asked.args[6].starts_with("'python3' '-c' 'import configparser"));
            assert!(asked.args[6].ends_with("'~/.aws/credentials' 'example-dev-mfa'"));
        }
        let row = session.row(7).to_string();
        assert!(
            !row.contains("secret-key") && !row.contains("session-token") && !row.contains("ASIA")
        );
        assert_eq!(session.row(7)["problem"]["actions"][0]["kind"], "login");
        assert_eq!(session.row(7)["expires_at"], "2026-11-07T08:00:00Z");
        assert!(!format!("{session:?}").contains("secret-key"));
        let none = AwsSource::default();
        let unconfigured = none
            .session(&runner, &sts(200, ""), NOW.parse().unwrap())
            .await;
        assert_eq!(unconfigured.state, SessionState::NotConfigured);
        assert_eq!(unconfigured.row(7)["state"], "missing");
    }
}
