use crate::signing;
use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::SigningKey;
use reqwest::{
    Url,
    blocking::{Body, Client, RequestBuilder, Response},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Seek, Take},
    path::Path,
    time::Duration,
};

#[derive(Clone)]
pub struct Registry {
    base: Url,
    client: Client,
}

#[derive(Deserialize, Serialize)]
pub struct Session {
    pub slug: String,
    pub token: String,
    pub device_key: String,
}

#[derive(Deserialize)]
pub struct App {
    pub slug: String,
    pub name: String,
    pub visibility: String,
}

#[derive(Deserialize)]
pub struct Device {
    pub public_key: String,
    pub name: String,
}

#[derive(Deserialize)]
struct Page {
    apps: Vec<App>,
    next_after: Option<String>,
}

#[derive(Deserialize)]
pub struct Published {
    pub name: String,
    pub slug: String,
    pub release: Release,
}

#[derive(Deserialize)]
pub struct Release {
    pub version: String,
}

pub enum PublicationProgress {
    Signing,
    Upload { sent: u64, total: u64 },
}

pub type PublicationReporter = Box<dyn FnMut(PublicationProgress) + Send>;

struct UploadReader {
    archive: Take<File>,
    total: u64,
    sent: u64,
    report: PublicationReporter,
}

impl Read for UploadReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.archive.read(buffer)?;
        if count > 0 {
            self.sent += count as u64;
            (self.report)(PublicationProgress::Upload {
                sent: self.sent,
                total: self.total,
            });
        }
        Ok(count)
    }
}

#[derive(Deserialize)]
struct ApiError {
    error: String,
}

#[derive(Debug)]
pub enum HandleError {
    Invalid,
    Reserved,
    Taken,
}

impl std::fmt::Display for HandleError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Invalid => {
                "Use up to 96 lowercase letters or digits, with single hyphens between words."
            }
            Self::Reserved => "This slug is reserved. Choose a different one.",
            Self::Taken => "That developer handle is already taken. Try another one.",
        })
    }
}

impl std::error::Error for HandleError {}

impl Registry {
    pub fn new(base: &str) -> Result<Self> {
        let mut base = Url::parse(base).context("Enter a valid Registry address")?;
        ensure!(
            base.scheme() == "https"
                || (base.scheme() == "http"
                    && matches!(base.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))),
            "Use HTTPS for a remote Registry. HTTP is available on localhost."
        );
        ensure!(
            base.host().is_some()
                && base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "Use a Registry base address without credentials or a query"
        );
        if !base.path().ends_with('/') {
            base.path_segments_mut()
                .map_err(|_| anyhow::anyhow!("invalid Registry address"))?
                .push("");
        }
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { base, client })
    }

    pub fn address(&self) -> &str {
        self.base.as_str()
    }

    pub fn check_developer_handle(&self, slug: &str) -> Result<()> {
        checked(
            self.client
                .get(self.base.join("v1/developers/availability")?)
                .query(&[("slug", slug)])
                .timeout(Duration::from_secs(3)),
        )?;
        Ok(())
    }

    pub fn register(
        &self,
        name: &str,
        slug: &str,
        email: &str,
        recovery: &SigningKey,
        device: &SigningKey,
    ) -> Result<Session> {
        let session = checked(self.client.post(self.base.join("v1/developers")?)
            .json(&serde_json::json!({ "name": name, "slug": slug, "email": email,
                "recovery_key": signing::public_key(recovery), "device_key": signing::public_key(device) })))?.json()?;
        Ok(with_device(session, device))
    }

    pub fn recover(
        &self,
        slug: &str,
        recovery: &SigningKey,
        device: &SigningKey,
    ) -> Result<Session> {
        #[derive(Deserialize)]
        struct Challenge {
            nonce: String,
        }
        let url = self.endpoint(&["v1", "developers", slug, "recovery"])?;
        let challenge: Challenge = checked(self.client.post(url.clone()))?.json()?;
        let nonce = challenge.nonce;
        let device_key = signing::public_key(device);
        let signature = signing::sign(
            recovery,
            &format!("pas-recover-v1\n{slug}\n{nonce}\n{device_key}"),
        );
        let session = checked(self.client.put(url).json(&serde_json::json!({
            "nonce": nonce, "device_key": device_key, "signature": signature
        })))?
        .json()?;
        Ok(with_device(session, device))
    }

    pub fn change_ci_key(
        &self,
        session: &Session,
        app: &App,
        public_key: &str,
        revoke: bool,
    ) -> Result<()> {
        let device = session.signing_key()?;
        let slug = &session.slug;
        let app = &app.slug;
        let action = if revoke { "revoke" } else { "create" };
        let signature = signing::sign(
            &device,
            &format!("pas-ci-key-v1\n{action}\n{slug}\n{app}\n{public_key}"),
        );
        checked(
            self.client
                .post(self.endpoint(&["v1", "developers", slug, "apps", app, "ci-keys"])?)
                .bearer_auth(&session.token)
                .json(&serde_json::json!({
                    "public_key": public_key, "device_key": signing::public_key(&device),
                    "signature": signature, "revoke": revoke
                })),
        )?;
        Ok(())
    }

    pub fn start_device_pairing(
        &self,
        slug: &str,
        name: &str,
        device: &SigningKey,
    ) -> Result<(String, Session)> {
        #[derive(Deserialize)]
        struct Started {
            code: String,
            #[serde(flatten)]
            session: IssuedSession,
        }
        let public_key = signing::public_key(device);
        let signature = signing::sign(
            device,
            &format!("pas-device-request-v1\n{slug}\n{public_key}\n{name}"),
        );
        let started: Started = checked(self.client
            .post(self.endpoint(&["v1", "developers", slug, "device-pairing"])? )
            .json(&serde_json::json!({"name": name, "public_key": public_key, "signature": signature})))?.json()?;
        Ok((started.code, with_device(started.session, device)))
    }

    pub fn device_approved(&self, session: &Session) -> Result<bool> {
        let response = self
            .client
            .get(self.endpoint(&["v1", "developers", &session.slug, "devices"])?)
            .bearer_auth(&session.token)
            .send()
            .context("Could not reach the Registry")?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Ok(false);
        }
        checked_response(response)?;
        Ok(true)
    }

    pub fn devices(&self, session: &Session) -> Result<Vec<Device>> {
        Ok(checked(
            self.client
                .get(self.endpoint(&["v1", "developers", &session.slug, "devices"])?)
                .bearer_auth(&session.token),
        )?
        .json()?)
    }

    pub fn approve_device(&self, session: &Session, code: &str) -> Result<()> {
        let device = session.signing_key()?;
        let slug = &session.slug;
        let proof = signing::sign(&device, &format!("pas-device-approve-v1\n{slug}\n{code}"));
        checked(self.client.post(self.endpoint(&["v1", "developers", slug, "device-pairing", "approve"])? )
            .bearer_auth(&session.token)
            .json(&serde_json::json!({"code": code, "public_key": signing::public_key(&device), "signature": proof})))?;
        Ok(())
    }

    pub fn revoke_device(&self, session: &Session, target: &str) -> Result<()> {
        let device = session.signing_key()?;
        let slug = &session.slug;
        let proof = signing::sign(&device, &format!("pas-device-revoke-v1\n{slug}\n{target}"));
        checked(self.client.post(self.endpoint(&["v1", "developers", slug, "devices", target, "revoke"])? )
            .bearer_auth(&session.token)
            .json(&serde_json::json!({"public_key": signing::public_key(&device), "signature": proof})))?;
        Ok(())
    }

    pub fn publish(
        &self,
        slug: &str,
        key: &SigningKey,
        archive: &Path,
        mut report: PublicationReporter,
    ) -> Result<Published> {
        report(PublicationProgress::Signing);
        let mut file = File::open(archive).context("Open the app archive")?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && (1..=268_435_456).contains(&metadata.len()),
            "Select an archive of at most 256 MiB"
        );
        let mut sha = Sha256::new();
        let mut reader = (&mut file).take(metadata.len() + 1);
        let mut buffer = [0; 64 * 1024];
        let mut size = 0;
        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            sha.update(&buffer[..count]);
            size += count as u64;
        }
        ensure!(
            size == metadata.len(),
            "The archive changed while it was being signed"
        );
        let digest = hex::encode(sha.finalize());
        file.rewind()?;
        let signature = signing::sign(key, &format!("pas-release-v1\n{slug}\n{digest}\n{size}"));
        report(PublicationProgress::Upload {
            sent: 0,
            total: size,
        });
        let upload = UploadReader {
            archive: file.take(size),
            total: size,
            sent: 0,
            report,
        };
        checked(
            self.client
                .post(self.endpoint(&["v1", "developers", slug, "apps"])?)
                .timeout(Duration::from_secs(660))
                .header("pas-public-key", signing::public_key(key))
                .header("pas-sha256", digest)
                .header("pas-signature", signature)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(Body::sized(upload, size)),
        )?
        .json()
        .context("Read the publication response")
    }

    pub fn apps(&self, session: &Session) -> Result<Vec<App>> {
        let mut url = self.apps_url(session)?;
        let mut apps = Vec::new();
        loop {
            let page: Page =
                checked(self.client.get(url.clone()).bearer_auth(&session.token))?.json()?;
            apps.extend(page.apps);
            let Some(after) = page.next_after else {
                return Ok(apps);
            };
            url.set_query(None);
            url.query_pairs_mut().append_pair("after", &after);
        }
    }

    pub fn set_visibility(&self, session: &Session, app: &App, visibility: &str) -> Result<()> {
        let mut url = self.apps_url(session)?;
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("invalid Registry address"))?
            .push(&app.slug);
        checked(
            self.client
                .patch(url)
                .bearer_auth(&session.token)
                .json(&serde_json::json!({ "visibility": visibility })),
        )?;
        Ok(())
    }

    fn apps_url(&self, session: &Session) -> Result<Url> {
        self.endpoint(&["v1", "developers", &session.slug, "apps"])
    }

    fn endpoint(&self, segments: &[&str]) -> Result<Url> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("invalid Registry address"))?
            .pop_if_empty()
            .extend(segments.iter().copied());
        Ok(url)
    }
}

impl Session {
    pub fn signing_key(&self) -> Result<SigningKey> {
        signing::load_key(&self.device_key)
    }
}

#[derive(Deserialize)]
struct IssuedSession {
    slug: String,
    token: String,
}

fn with_device(session: IssuedSession, key: &SigningKey) -> Session {
    Session {
        slug: session.slug,
        token: session.token,
        device_key: hex::encode(key.to_bytes()),
    }
}

fn checked(request: RequestBuilder) -> Result<Response> {
    checked_response(request.send().context("Could not reach the Registry")?)
}

fn checked_response(response: Response) -> Result<Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let retry_after = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let code = response.json::<ApiError>().ok().map(|error| error.error);
    let explanation = match code.as_deref() {
        Some("developer_slug_taken") => bail!(HandleError::Taken),
        Some("slug_reserved") => bail!(HandleError::Reserved),
        Some("invalid_slug") => bail!(HandleError::Invalid),
        Some("invalid_name") => "Enter a display name between 1 and 120 characters.",
        Some("invalid_token") => "The credential or recovery proof is invalid, expired or revoked.",
        Some("invalid_email") => "A valid contact email is required.",
        Some("invalid_device_name") => "Enter a device name between 1 and 80 characters.",
        Some("invalid_pairing_code") => {
            "Enter the 16-character pairing code shown on the new device."
        }
        Some("pairing_unavailable") => "The pairing code is invalid, expired or already used.",
        Some("pairing_limit") => {
            "Too many pending pairing requests. Wait for them to expire and retry."
        }
        Some("device_limit") => {
            "This account already has 10 devices. Revoke a device before adding another."
        }
        Some("device_not_found") => "This device is no longer active.",
        Some("invalid_signature" | "signature_required") => {
            "The release signature is missing or invalid."
        }
        Some("forbidden") => "This access token cannot manage the selected developer.",
        Some("app_owned_by_another_developer") => "This app belongs to another developer.",
        Some("version_conflict") => {
            "This version already exists with different contents. Build a new version."
        }
        Some("version_not_newer") => "Choose a version newer than the current release.",
        Some("app_quota_reached") => "A developer account can own at most 5 apps.",
        Some("publish_cooldown") => "A developer account can publish once every 30 minutes.",
        Some("upload_attempt_limit") => {
            "This developer account has reached its upload attempt limit."
        }
        Some("developer_upload_in_progress") => {
            "This developer account already has an upload in progress."
        }
        Some("uploads_busy" | "registry_busy") => "The Registry is busy.",
        _ if status == reqwest::StatusCode::TOO_MANY_REQUESTS => {
            "The Registry request limit was reached."
        }
        Some("archive_too_large") => "The archive exceeds the 256 MiB upload limit.",
        Some("invalid_app_archive") => {
            "The Registry could not read this package. Choose a Pioneer .tar.gz archive with app.json."
        }
        Some("upload_timeout") => "The upload timed out. Try again.",
        _ => bail!("Registry returned HTTP {status}"),
    };
    if let Some(seconds) = retry_after {
        bail!("{explanation} Try again in {seconds}s.");
    }
    bail!("{explanation}")
}
