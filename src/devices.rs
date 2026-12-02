use crate::{
    api::{Registry, Session},
    signing, ui,
};
use anyhow::{Result, bail, ensure};
use std::time::{Duration, Instant};

pub fn link(registry: &Registry) -> Result<Option<Session>> {
    let Some(slug) = ui::prompt("Developer handle (without @)", None)? else {
        return Ok(None);
    };
    let default = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok();
    let Some(name) = ui::prompt("Name this computer", default.as_deref())? else {
        return Ok(None);
    };
    let key = signing::new_key()?;
    let (code, session) = registry.start_device_pairing(&slug, &name, &key)?;
    ensure!(
        code.len() == 16 && code.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "Invalid pairing code from Registry"
    );
    let display = format!(
        "{}-{}-{}-{}",
        &code[..4],
        &code[4..8],
        &code[8..12],
        &code[12..]
    );
    ui::status(format!("Pairing code: {display}"))?;
    ui::info(
        "On a connected computer, open Manage devices and choose Approve a new device. The code expires in 5 minutes.",
    )?;
    ui::wait("Waiting for device approval (Ctrl+C to cancel)…", || {
        let deadline = Instant::now() + Duration::from_secs(300);
        while Instant::now() < deadline {
            if registry.device_approved(&session)? {
                return Ok(Some(session));
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        bail!("The pairing code expired. Start linking this computer again.")
    })
}

pub fn manage(registry: &Registry, session: &Session) -> Result<()> {
    let current = signing::public_key(&session.signing_key()?);
    let devices = registry.devices(session)?;
    if !devices.is_empty() {
        ui::blank_line()?;
    }
    for device in &devices {
        let is_current = if device.public_key == current {
            " · this computer"
        } else {
            ""
        };
        ui::info(format!(
            "{} · {}{is_current}",
            device.name,
            fingerprint(&device.public_key)
        ))?;
    }
    match ui::choose(
        "Manage devices",
        &["Approve a new device", "Revoke a device"],
    )? {
        Some(0) => {
            let Some(code) = ui::secret("Pairing code shown on the new computer")? else {
                return Ok(());
            };
            let code = code.replace('-', "").to_ascii_lowercase();
            ensure!(
                code.len() == 16 && code.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "Enter the 16-character pairing code shown on the new computer."
            );
            if ui::choose(
                "Grant this device access to your developer account?",
                &["Approve device"],
            )? == Some(0)
            {
                registry.approve_device(session, &code)?;
                ui::success("Device approved.")?;
            }
        }
        Some(1) => {
            let other: Vec<_> = devices
                .iter()
                .filter(|device| device.public_key != current)
                .collect();
            if other.is_empty() {
                ui::status("There are no other devices attached to this account.")?;
                return Ok(());
            }
            let labels: Vec<_> = other
                .iter()
                .map(|device| format!("{} · {}", device.name, fingerprint(&device.public_key)))
                .collect();
            let labels: Vec<_> = labels.iter().map(String::as_str).collect();
            let Some(index) = ui::choose("Select the device to revoke", &labels)? else {
                return Ok(());
            };
            let device = other[index];
            if ui::choose(
                &format!("Revoke access for {}?", labels[index]),
                &["Revoke access"],
            )? == Some(0)
            {
                registry.revoke_device(session, &device.public_key)?;
                ui::success(format!("Access revoked for {}.", device.name))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn fingerprint(public_key: &str) -> &str {
    public_key.get(..8).unwrap_or(public_key)
}
