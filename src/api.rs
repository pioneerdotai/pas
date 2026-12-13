use crate::signing;
use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::SigningKey;
use reqwest::{
    Url,
    blocking::{Body, Client, RequestBuilder, Response},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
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
    Checking,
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
                "Use 1 to 96 lowercase letters or digits, with single hyphens between words."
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
        let session = read_response(self.client.post(self.base.join("v1/developers")?)
            .json(&serde_json::json!({ "name": name, "slug": slug, "email": email,
                "recovery_key": signing::public_key(recovery), "device_key": signing::public_key(device) })))?;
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
        let challenge: Challenge = read_response(self.client.post(url.clone()))?;
        let nonce = challenge.nonce;
        let device_key = signing::public_key(device);
        let signature = signing::sign(
            recovery,
            &format!("pas-recover-v1\n{slug}\n{nonce}\n{device_key}"),
        );
        let response = self
            .client
            .put(url)
            .json(&serde_json::json!({
                "nonce": nonce, "device_key": device_key, "signature": signature
            }))
            .send()
            .map_err(request_error)?;
        let session = decode(checked_response_with_auth(
            response,
            "The Registry could not verify recovery for this handle. Check the handle and recovery phrase, then restart recovery.",
        )?)?;
        Ok(with_device(session, device))
    }

    pub fn ci_keys(&self, session: &Session, app: &App) -> Result<Vec<String>> {
        let url = self.endpoint(&[
            "v1",
            "developers",
            &session.slug,
            "apps",
            &app.slug,
            "ci-keys",
        ])?;
        let mut keys = Vec::<String>::new();
        loop {
            let mut request = self.client.get(url.clone()).bearer_auth(&session.token);
            if let Some(after) = keys.last() {
                request = request.query(&[("after", after)]);
            }
            let page: Vec<String> = read_response(request)?;
            if page.is_empty() {
                return Ok(keys);
            }
            keys.extend(page);
        }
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
        let started: Started = read_response(self.client
            .post(self.endpoint(&["v1", "developers", slug, "device-pairing"])? )
            .json(&serde_json::json!({"name": name, "public_key": public_key, "signature": signature})))?;
        Ok((started.code, with_device(started.session, device)))
    }

    pub fn device_approved(&self, session: &Session) -> Result<bool> {
        let response = self
            .client
            .get(self.endpoint(&["v1", "developers", &session.slug, "devices"])?)
            .bearer_auth(&session.token)
            .send()
            .map_err(request_error)?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Ok(false);
        }
        checked_response(response)?;
        Ok(true)
    }

    pub fn devices(&self, session: &Session) -> Result<Vec<Device>> {
        read_response(
            self.client
                .get(self.endpoint(&["v1", "developers", &session.slug, "devices"])?)
                .bearer_auth(&session.token),
        )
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
        let mut file = File::open(archive)
            .context("Could not open the app archive. Check the path and read permissions")?;
        let metadata = file
            .metadata()
            .context("Could not read the app archive details")?;
        ensure!(
            metadata.is_file() && (1..=268_435_456).contains(&metadata.len()),
            "Select an archive of at most 256 MiB"
        );
        let mut sha = Sha256::new();
        let mut reader = (&mut file).take(metadata.len() + 1);
        let mut buffer = [0; 64 * 1024];
        let mut size = 0;
        loop {
            let count = reader.read(&mut buffer).context("Could not read the app archive. Check read permissions or copy it to a local folder")?;
            if count == 0 {
                break;
            }
            sha.update(&buffer[..count]);
            size += count as u64;
        }
        ensure!(
            size == metadata.len(),
            "The archive changed while it was being signed. Let the build finish and select the archive again."
        );
        let digest = hex::encode(sha.finalize());
        file.rewind()
            .context("Could not reopen the app archive for upload")?;
        let signature = signing::sign(key, &format!("pas-release-v1\n{slug}\n{digest}\n{size}"));
        let signed_request = |endpoint| {
            self.client
                .post(endpoint)
                .header("pas-public-key", signing::public_key(key))
                .header("pas-sha256", &digest)
                .header("pas-signature", &signature)
        };
        report(PublicationProgress::Checking);
        let check =
            signed_request(self.endpoint(&["v1", "developers", slug, "publication", "check"])?)
                .header("pas-archive-size", size)
                .send()
                .map_err(request_error)?;
        checked_publication_response(check)?;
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
        let response = signed_request(self.endpoint(&["v1", "developers", slug, "apps"])?)
            .timeout(Duration::from_secs(660))
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::sized(upload, size))
            .send()
            .map_err(request_error)
            .context("Publication status is unknown. Check Manage my apps before retrying")?;
        decode(checked_publication_response(response)?)
            .context("Could not confirm publication. Check Manage my apps before retrying")
    }

    pub fn apps(&self, session: &Session) -> Result<Vec<App>> {
        let mut url = self.apps_url(session)?;
        let mut apps = Vec::new();
        loop {
            let page: Page =
                read_response(self.client.get(url.clone()).bearer_auth(&session.token))?;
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
    checked_response(request.send().map_err(request_error)?)
}

fn read_response<T: DeserializeOwned>(request: RequestBuilder) -> Result<T> {
    decode(checked(request)?)
}

fn decode<T: DeserializeOwned>(response: Response) -> Result<T> {
    response.json().map_err(request_error)
}

fn request_error(error: reqwest::Error) -> anyhow::Error {
    let message = if error.is_timeout() {
        "The Registry request timed out. Check your connection and try again."
    } else if error.is_connect() {
        "Could not connect to the Registry. Check the Registry address and your connection."
    } else if error.is_decode() {
        "The Registry returned an unexpected response. Check the Registry address and try again."
    } else if error.is_body() {
        "The request or response was interrupted before it finished."
    } else if error.is_builder() {
        "PAS could not prepare the request. Check the supplied values and try again."
    } else {
        "The Registry request failed. Check your connection and try again."
    };
    anyhow::anyhow!(message)
}

fn checked_response(response: Response) -> Result<Response> {
    checked_response_with_auth(
        response,
        "This device's credential is invalid, expired or revoked. Link the device again or restore developer access.",
    )
}

fn checked_publication_response(response: Response) -> Result<Response> {
    checked_response_with_auth(
        response,
        "The signing key is invalid, expired or revoked. Use a connected PAS device or an active CI signing key for this app.",
    )
}

fn checked_response_with_auth(response: Response, auth_help: &str) -> Result<Response> {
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
        Some("invalid_token") => auth_help,
        Some("invalid_email") => {
            "A valid contact email is required. Enter an address such as name@example.com."
        }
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
        Some("device_not_found") => {
            "This device is no longer active. Reopen Manage devices to refresh the list."
        }
        Some("app_not_found") => {
            "This app is unavailable. Reopen Manage my apps to refresh the list."
        }
        Some("invalid_signing_key") => {
            "The signing key is invalid. Check the public key you entered or reconnect this device."
        }
        Some("invalid_signature" | "signature_required") => {
            "The signature is missing or invalid. Check the signing key and try again."
        }
        Some("forbidden") => {
            "This credential cannot manage the selected developer. Check the developer handle and use a credential for that account."
        }
        Some("app_owned_by_another_developer") => {
            "This app belongs to another developer. Publish under an available app slug or use the owning account."
        }
        Some("version_conflict") => {
            "This version already exists with different contents. Build a new version."
        }
        Some("version_not_newer") => "Choose a version newer than the current release.",
        Some("app_quota_reached") => {
            "This developer account has reached its app limit. You can still publish a new version of an existing app."
        }
        Some("publish_cooldown") => "A developer account can publish once every 30 minutes.",
        Some("upload_attempt_limit") => {
            "This developer account has reached its upload attempt limit."
        }
        Some("developer_upload_in_progress") => {
            "This developer account already has an upload in progress."
        }
        Some("uploads_busy" | "registry_busy") => "The Registry is busy.",
        Some("developer_service_unavailable") => {
            "The developer API is temporarily unavailable. Try again later."
        }
        Some("archive_digest_mismatch" | "invalid_archive_digest" | "invalid_archive_size") => {
            "The archive size or checksum is invalid. Rebuild the package and try again."
        }
        Some("upload_failed") => {
            "The Registry did not receive the complete archive. Check your connection and try again."
        }
        Some("upload_rate_limit") => "Too many uploads recently started from this connection.",
        Some("registration_rate_limit") => "Too many registration attempts from this connection.",
        Some("recovery_rate_limit") => "Too many recovery attempts from this connection.",
        Some("pairing_rate_limit") => "Too many device pairing attempts from this connection.",
        _ if status == reqwest::StatusCode::TOO_MANY_REQUESTS => {
            "The Registry request limit was reached."
        }
        Some("archive_too_large") => {
            "The archive exceeds the 256 MiB upload limit. Reduce the archive size and try again."
        }
        Some("invalid_app_archive") => {
            "The Registry could not read this package. Choose a Pioneer .tar.gz archive with app.json."
        }
        Some("upload_timeout") => "The upload timed out. Try again.",
        _ => match status.as_u16() {
            300..=399 | 404 | 405 => {
                "This Registry endpoint is unavailable. Check the Registry address and update PAS if needed."
            }
            400 | 422 => {
                "The Registry could not accept this request. Check the entered values and try again."
            }
            401 | 403 => {
                "The Registry denied access. Check that you are using the correct developer account or signing key."
            }
            408 | 504 => "The Registry timed out processing the request. Try again later.",
            409 => "The Registry found a conflict. Refresh the relevant list before trying again.",
            413 => {
                "The request exceeds the Registry upload limit. Reduce the package size and try again."
            }
            500..=599 => "The Registry could not process the request. Try again later.",
            _ => bail!(
                "The Registry returned HTTP {status}. Check the Registry address and try again."
            ),
        },
    };
    if let Some(seconds) = retry_after {
        let minutes = seconds / 60;
        let seconds = seconds % 60;
        if minutes > 0 {
            bail!("{explanation} Try again in {minutes}m {seconds}s.");
        }
        bail!("{explanation} Try again in {seconds}s.");
    }
    bail!("{explanation}")
}
