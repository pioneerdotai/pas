mod api;
mod devices;
mod signing;
mod ui;
mod update;

use anyhow::{Context, Result, bail};
use api::{HandleError, Published, Registry, Session};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::{self},
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(name = "pas", version, args_conflicts_with_subcommands = true)]
/// Register, publish and manage Pioneer apps.
struct Cli {
    /// Open the menu with a separate development profile.
    #[arg(long)]
    dev: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Install the latest stable version of PAS.
    Update,
    /// Publish an app package using the Registry URL and signing credentials from the environment.
    Publish {
        /// App package archive (.tar.gz).
        archive: PathBuf,
    },
}

#[derive(Deserialize, Serialize)]
struct Profile {
    registry: String,
    session: Session,
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Some(Command::Publish { archive }) => publish_ci(&archive),
        Some(Command::Update) => update::run().map(|_| ()),
        None => run_menu(cli.dev),
    };
    if let Err(error) = result {
        let _ = ui::blank_line();
        eprintln!("  {error:#}");
        std::process::exit(1);
    }
}

fn publish_ci(archive: &Path) -> Result<()> {
    let registry = Registry::new(
        &env::var("PIONEER_APPS_REGISTRY_URL").context("Set PIONEER_APPS_REGISTRY_URL")?,
    )?;
    let developer = env::var("PAS_DEVELOPER").context("Set PAS_DEVELOPER")?;
    let key = signing::load_key(
        &env::var("PAS_SIGNING_KEY").context("Set PAS_SIGNING_KEY in CI secrets")?,
    )?;
    let app = publish_archive(&registry, &developer, &key, archive)?;
    println!(
        "Published {} {} ({}).",
        app.name, app.release.version, app.slug
    );
    Ok(())
}

fn run_menu(development: bool) -> Result<()> {
    ui::intro()?;
    let config = config_path(development)?;
    let saved = load(&config)?;
    let address = match env::var("PIONEER_APPS_REGISTRY_URL") {
        Ok(address) => address,
        Err(_) => match &saved {
            Some(profile) => profile.registry.clone(),
            None if !development => "https://registry.getpioneer.dev/apps".into(),
            None => match ui::prompt("Registry address", Some("http://127.0.0.1:8080"))? {
                Some(input) => input,
                None => return ui::outro(),
            },
        },
    };
    let registry = Registry::new(&address)?;
    let mut profile = saved.filter(|profile| profile.registry == registry.address());
    ui::status(format!("Registry: {}", registry.address()))?;
    loop {
        if let Some(active) = &profile {
            ui::info(format!("Developer: @{}", active.session.slug))?;
            match ui::choose(
                "What would you like to do?",
                &[
                    "Publish an app — upload a package archive",
                    "Manage my apps — visibility and CI keys",
                    "Restore access — replace all device keys",
                    "Manage devices — approve or revoke a device",
                    "Update PAS",
                ],
            )? {
                Some(0) => show_error(publish(&registry, &active.session)),
                Some(1) => show_error(manage(&registry, &active.session)),
                Some(2) => match restore(&registry) {
                    Ok(Some(session)) => {
                        profile = Some(save_session(&config, &registry, session)?);
                        continue;
                    }
                    Ok(None) => {}
                    Err(error) => ui::show_error(&error),
                },
                Some(3) => show_error(devices::manage(&registry, &active.session)),
                Some(4) => {
                    if update_from_menu() {
                        return Ok(());
                    }
                }
                _ => return ui::outro(),
            }
            ui::blank_line()?;
        } else {
            match ui::choose(
                "Get started",
                &[
                    "Register a developer profile",
                    "Restore developer access — use a recovery phrase",
                    "Link this computer — pair with a connected device",
                    "Update PAS",
                ],
            )? {
                Some(3) => {
                    if update_from_menu() {
                        return Ok(());
                    }
                }
                Some(choice) => {
                    let result = match choice {
                        0 => register(&registry),
                        1 => restore(&registry),
                        _ => devices::link(&registry),
                    };
                    match result {
                        Ok(Some(session)) => {
                            profile = Some(save_session(&config, &registry, session)?);
                        }
                        Ok(None) => {}
                        Err(error) => ui::show_error(&error),
                    }
                }
                None => return ui::outro(),
            }
        }
    }
}

fn update_from_menu() -> bool {
    match update::run() {
        Ok(updated) => updated,
        Err(error) => {
            ui::show_error(&error);
            false
        }
    }
}

fn register(registry: &Registry) -> Result<Option<Session>> {
    let Some(name) = ui::prompt("Public developer name", None)? else {
        return Ok(None);
    };
    if name.is_empty() {
        bail!("Enter a public developer name.");
    }
    let suggested = name
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase();
    let default = (!suggested.is_empty()).then_some(suggested.as_str());
    let Some(mut slug) = developer_handle(registry, default)? else {
        return Ok(None);
    };
    let Some(keys) = prepare_keys()? else {
        return Ok(None);
    };
    loop {
        match registry.register(&name, &slug, &keys.email, &keys.recovery, &keys.device) {
            Ok(session) => return Ok(Some(session)),
            Err(error) if error.is::<HandleError>() => {
                ui::show_error(&error);
                let Some(next) = developer_handle(registry, None)? else {
                    return Ok(None);
                };
                slug = next;
            }
            Err(error) => return Err(error),
        }
    }
}

fn developer_handle(registry: &Registry, default: Option<&str>) -> Result<Option<String>> {
    let registry = registry.clone();
    ui::validated_prompt("Developer handle", default, move |slug| {
        validate_handle_format(slug)?;
        registry.check_developer_handle(slug)
    })
}

fn validate_handle_format(slug: &str) -> Result<()> {
    anyhow::ensure!(
        !slug.is_empty()
            && slug.len() <= 96
            && !slug.starts_with('-')
            && !slug.ends_with('-')
            && !slug.contains("--")
            && slug
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
        HandleError::Invalid
    );
    Ok(())
}

struct PreparedKeys {
    email: String,
    recovery: ed25519_dalek::SigningKey,
    device: ed25519_dalek::SigningKey,
}

fn prepare_keys() -> Result<Option<PreparedKeys>> {
    let email = loop {
        let Some(email) = ui::prompt("Private contact email", None)? else {
            return Ok(None);
        };
        if email.len() <= 254
            && email.split_once('@').is_some_and(|(local, domain)| {
                !local.is_empty() && !domain.is_empty() && !domain.contains('@')
            })
            && !email
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            break email;
        }
        ui::show_error(&anyhow::anyhow!("A valid contact email is required."));
    };
    let phrase = signing::new_phrase()?;
    let recovery = signing::recovery_key(&phrase);
    let device = signing::new_key()?;
    ui::show_recovery_phrase(&phrase)?;
    if ui::choose(
        "Have you saved your recovery phrase?",
        &["Yes, continue registration"],
    )? != Some(0)
    {
        return Ok(None);
    }
    Ok(Some(PreparedKeys {
        email,
        recovery,
        device,
    }))
}

fn restore(registry: &Registry) -> Result<Option<Session>> {
    let Some(slug) = ui::prompt("Developer handle (without @)", None)? else {
        return Ok(None);
    };
    let phrase = loop {
        let Some(input) = ui::secret("Enter your 12-word recovery phrase")? else {
            return Ok(None);
        };
        match signing::parse_recovery_phrase(&input) {
            Ok(phrase) => break phrase,
            Err(error) => ui::show_error(&error),
        }
    };
    let device = signing::new_key()?;
    Ok(Some(registry.recover(
        &slug,
        &signing::recovery_key(&phrase),
        &device,
    )?))
}

fn save_session(config: &Path, registry: &Registry, session: Session) -> Result<Profile> {
    let profile = Profile {
        registry: registry.address().into(),
        session,
    };
    save(config, &profile).with_context(|| {
        format!("The Registry issued a session, but PAS could not save {}. Check write permissions, then link this device or restore access", config.display())
    })?;
    ui::success(format!("Connected as @{}.", profile.session.slug))?;
    Ok(profile)
}

fn publish(registry: &Registry, session: &Session) -> Result<()> {
    let Some(input) = ui::prompt("Path to your Pioneer app archive (.tar.gz)", None)? else {
        return Ok(());
    };
    if input.is_empty() {
        return Ok(());
    }
    let input = input
        .strip_prefix('"')
        .and_then(|path| path.strip_suffix('"'))
        .unwrap_or(&input);
    let path = Path::new(input);
    let key = session.signing_key()?;
    let app = publish_archive(registry, &session.slug, &key, path)?;
    ui::success(format!(
        "Published {} {} ({}).",
        app.name, app.release.version, app.slug
    ))?;
    Ok(())
}

fn publish_archive(
    registry: &Registry,
    developer: &str,
    key: &ed25519_dalek::SigningKey,
    path: &Path,
) -> Result<Published> {
    let name = path
        .file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy();
    ui::publication(&name, |report| {
        registry.publish(developer, key, path, report)
    })
}

fn manage(registry: &Registry, session: &Session) -> Result<()> {
    let apps = registry.apps(session)?;
    if apps.is_empty() {
        ui::status("No apps yet. Publish an archive to get started.")?;
        return Ok(());
    }
    let labels: Vec<_> = apps
        .iter()
        .map(|app| format!("{} · {} · {}", app.name, app.slug, app.visibility))
        .collect();
    let labels: Vec<_> = labels.iter().map(String::as_str).collect();
    let Some(selected) = ui::choose("Select an app", &labels)? else {
        return Ok(());
    };
    let app = &apps[selected];
    match ui::choose("Manage this app", &["Change visibility", "Manage CI keys"])? {
        Some(0) => {}
        Some(1) => {
            return manage_ci_keys(registry, session, app);
        }
        _ => return Ok(()),
    }

    let Some(selected) = ui::choose(
        "Choose visibility",
        &[
            "Public — shown in the catalog",
            "Unlisted — available by link",
            "Private — visible to you",
        ],
    )?
    else {
        return Ok(());
    };
    let visibility = ["public", "unlisted", "private"][selected];
    registry.set_visibility(session, app, visibility)?;
    ui::success(format!("{} is now {}.", app.name, visibility))?;
    Ok(())
}

fn manage_ci_keys(registry: &Registry, session: &Session, app: &api::App) -> Result<()> {
    let keys = registry.ci_keys(session, app)?;
    if keys.is_empty() {
        ui::status("This app has no active CI signing keys.")?;
    }
    let mut options = vec!["Create a CI signing key"];
    options.extend(keys.iter().map(String::as_str));
    match ui::choose("Manage CI keys · choose a key to revoke it", &options)? {
        Some(0) => {
            let key = signing::new_key()?;
            let public_key = signing::public_key(&key);
            registry.change_ci_key(session, app, &public_key, false)?;
            ui::status("Save the private key as PAS_SIGNING_KEY in your CI secrets.")?;
            println!("Public key: {public_key}");
            println!("PAS_SIGNING_KEY: {}", hex::encode(key.to_bytes()));
        }
        Some(index) => {
            let public_key = &keys[index - 1];
            if ui::choose(
                &format!("Revoke this CI key for {}?", app.name),
                &["Revoke key"],
            )? == Some(0)
            {
                registry.change_ci_key(session, app, public_key, true)?;
                ui::success("CI signing key revoked.")?;
            }
        }
        None => {}
    }
    Ok(())
}

fn show_error(result: Result<()>) {
    if let Err(error) = result {
        ui::show_error(&error);
    }
}

fn config_path(development: bool) -> Result<PathBuf> {
    if let Some(path) = env::var_os("PIONEER_APPS_CONFIG") {
        return Ok(PathBuf::from(path));
    }
    let home = dirs::home_dir().context("Could not find your home directory")?;
    let root = if development { ".pas.dev" } else { ".pas" };
    Ok(home.join(root).join("developer.json"))
}

fn load(path: &Path) -> Result<Option<Profile>> {
    match fs::read(path) {
        Ok(data) => serde_json::from_slice(&data)
            .map(Some)
            .with_context(|| format!("The saved PAS profile at {} is unreadable. Restore a backup or use another profile path via PIONEER_APPS_CONFIG", path.display())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("Could not open the saved PAS profile at {}. Check the path and read permissions", path.display())),
    }
}

fn save(path: &Path, profile: &Profile) -> Result<()> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut temp, profile)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    Ok(())
}
