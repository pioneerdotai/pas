use crate::ui;
use anyhow::{Context, Result, bail, ensure};
use reqwest::blocking::{Client, Response};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    env,
    io::{Read, Write},
    path::Path,
    time::Duration,
};

const LATEST: &str = "https://api.github.com/repos/pioneerdotai/pas/releases/latest";
const DOWNLOADS: &str = "https://github.com/pioneerdotai/pas/releases/download";
const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
}

pub fn run() -> Result<bool> {
    let current = Version::parse(env!("CARGO_PKG_VERSION"))?;
    let updated = ui::wait("Checking for PAS updates…", || install_latest(&current))?;
    if let Some(version) = updated {
        ui::success(format!(
            "Updated PAS to v{version}. Run pas again to continue."
        ))?;
        Ok(true)
    } else {
        ui::status(format!("PAS v{current} is up to date."))?;
        Ok(false)
    }
}

fn install_latest(current: &Version) -> Result<Option<Version>> {
    let client = Client::builder()
        .user_agent(concat!("pas/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .timeout(Duration::from_secs(120))
        .build()?;
    let release: Release = download(&client, LATEST)?
        .json()
        .context("GitHub returned an unexpected PAS release. Try again later")?;
    let version = release
        .tag_name
        .strip_prefix('v')
        .and_then(|tag| Version::parse(tag).ok())
        .filter(|version| version.pre.is_empty())
        .context("GitHub returned an invalid PAS release version")?;
    if version <= *current {
        return Ok(None);
    }

    let asset_url = format!("{DOWNLOADS}/v{version}/{}", platform_asset()?);
    let mut checksum = String::new();
    download(&client, &format!("{asset_url}.sha256"))?
        .take(1024)
        .read_to_string(&mut checksum)
        .context("Could not read the PAS release checksum")?;
    let expected = checksum
        .split_whitespace()
        .next()
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .context("The PAS release checksum is invalid. Try again later")?;

    let mut binary = tempfile::NamedTempFile::new().context("Could not stage the PAS update")?;
    let mut response = download(&client, &asset_url)?.take(MAX_BINARY_BYTES + 1);
    let mut hash = Sha256::new();
    let mut size = 0;
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = response
            .read(&mut buffer)
            .context("Could not download the complete PAS update. Try again")?;
        if count == 0 {
            break;
        }
        binary
            .write_all(&buffer[..count])
            .context("Could not write the staged PAS update")?;
        hash.update(&buffer[..count]);
        size += count as u64;
    }
    ensure!(
        (1..=MAX_BINARY_BYTES).contains(&size),
        "The PAS release binary has an invalid size. Try again later."
    );
    ensure!(
        hex::encode(hash.finalize()).eq_ignore_ascii_case(expected),
        "PAS update checksum did not match. Try again later."
    );

    replace_executable(&binary.into_temp_path()).context(
        "Could not replace the PAS executable. Check its directory permissions or reinstall PAS",
    )?;
    Ok(Some(version))
}

#[cfg(not(windows))]
fn replace_executable(replacement: &Path) -> Result<()> {
    Ok(self_replace::self_replace(replacement)?)
}

#[cfg(windows)]
fn replace_executable(replacement: &Path) -> Result<()> {
    use std::{fs, io};

    let executable = env::current_exe()?.canonicalize()?;
    let directory = executable
        .parent()
        .context("PAS has no installation directory")?;
    let backup = tempfile::NamedTempFile::new_in(directory)?.into_temp_path();
    // Windows moves the running executable aside before placing the new file.
    fs::copy(&executable, &backup).context("Could not stage a backup of PAS")?;
    if let Err(error) = self_replace::self_replace(replacement) {
        if fs::metadata(&executable).is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
            backup
                .persist_noclobber(executable)
                .context("Could not restore the previous PAS executable. Reinstall PAS")?;
        }
        return Err(error.into());
    }
    Ok(())
}

fn download(client: &Client, url: &str) -> Result<Response> {
    let response = client.get(url).send().context(
        "Could not download the PAS update from GitHub. Check your connection and try again",
    )?;
    if !response.status().is_success() {
        bail!(
            "GitHub returned HTTP {} while checking or downloading the PAS update. Try again later.",
            response.status()
        );
    }
    Ok(response)
}

fn platform_asset() -> Result<String> {
    let arch = match env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        _ => bail!("PAS releases are available for ARM64 and x64."),
    };
    let (os, extension) = match env::consts::OS {
        "macos" => ("darwin", ""),
        "linux" => ("linux", ""),
        "windows" => ("windows", ".exe"),
        _ => bail!("PAS releases are available for macOS, Linux, and Windows."),
    };
    Ok(format!("pas-{os}-{arch}{extension}"))
}
