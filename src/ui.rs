use crate::api::{PublicationProgress, PublicationReporter};
use anyhow::Result;
use indicatif::{ProgressBar, ProgressStyle};
use inquire::{
    InquireError, Password, PasswordDisplayMode, Select, Text, set_global_render_config,
    ui::RenderConfig, validator::Validation,
};
use std::{
    io::{self, IsTerminal, Write},
    sync::{Arc, Mutex},
    time::Duration,
};

fn interactive() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

pub fn blank_line() -> Result<()> {
    if interactive() {
        writeln!(io::stderr())?;
    }
    Ok(())
}

pub fn intro() -> Result<()> {
    if interactive() {
        let mut render_config = RenderConfig::default();
        render_config.prompt_prefix.content = "◆";
        render_config.answered_prompt_prefix.content = "◇";
        set_global_render_config(render_config);
        writeln!(io::stderr(), "Pioneer Application Services")?;
    }
    Ok(())
}

pub fn outro() -> Result<()> {
    if interactive() {
        writeln!(io::stderr(), "\nSee you next time!")?;
    }
    Ok(())
}

pub fn choose(label: &str, options: &[&str]) -> Result<Option<usize>> {
    if interactive() {
        let mut choices = options.to_vec();
        choices.push("Back / Exit");
        let mut menu = Select::new(label, choices)
            .without_filtering()
            .with_formatter(&|choice| format!("  {}", choice.value))
            .with_help_message("↑/↓ to move · Enter to select · Esc to go back");
        menu.render_config.answer_from_new_line = true;
        writeln!(io::stderr())?;
        let selected = menu.raw_prompt();
        return Ok(prompt_result(selected)?
            .map(|choice| choice.index)
            .filter(|&index| index < options.len()));
    }

    println!("\n{label}");
    for (index, option) in options.iter().enumerate() {
        println!("  {}. {option}", index + 1);
    }
    println!("  0. Back / Exit");
    loop {
        let Some(input) = plain_prompt("Choose a number")? else {
            return Ok(None);
        };
        match input.parse::<usize>() {
            Ok(0) => return Ok(None),
            Ok(index) if index <= options.len() => return Ok(Some(index - 1)),
            _ => println!("Enter a number from 0 to {}.", options.len()),
        }
    }
}

pub fn prompt(label: &str, default: Option<&str>) -> Result<Option<String>> {
    if interactive() {
        return read_text(text_prompt(&format!("{label}:"), default));
    }
    let label = match default {
        Some(default) => format!("{label} [{default}]"),
        None => label.to_owned(),
    };
    Ok(plain_prompt(&label)?.map(|value| {
        if value.is_empty() {
            default.unwrap_or_default().to_owned()
        } else {
            value
        }
    }))
}

pub fn validated_prompt(
    label: &str,
    default: Option<&str>,
    on_submit: impl Fn(&str) -> Result<()> + Clone + 'static,
) -> Result<Option<String>> {
    if interactive() {
        let label = format!("{label}:");
        return read_text(
            text_prompt(&label, default).with_validator(move |value: &str| {
                Ok(match on_submit(value.trim()) {
                    Ok(()) => Validation::Valid,
                    Err(error) => Validation::Invalid(format!("{error:#}").into()),
                })
            }),
        );
    }
    while let Some(value) = prompt(label, default)? {
        match on_submit(&value) {
            Ok(()) => return Ok(Some(value)),
            Err(error) => show_error(&error),
        }
    }
    Ok(None)
}

fn text_prompt<'a>(label: &'a str, default: Option<&'a str>) -> Text<'a, 'a> {
    let input = Text::new(label);
    match default {
        Some(value) => input.with_default(value),
        None => input,
    }
}

fn read_text(input: Text<'_, '_>) -> Result<Option<String>> {
    writeln!(io::stderr())?;
    Ok(prompt_result(input.prompt())?.map(|value| value.trim().to_owned()))
}

pub fn secret(label: &str) -> Result<Option<String>> {
    if interactive() {
        writeln!(io::stderr())?;
        return prompt_result(
            Password::new(&format!("{label}:"))
                .without_confirmation()
                .with_display_mode(PasswordDisplayMode::Hidden)
                .prompt(),
        );
    }
    anyhow::ensure!(
        !io::stdin().is_terminal(),
        "Keep terminal output enabled to enter a token securely."
    );
    plain_prompt(label)
}

fn prompt_result<T>(result: Result<T, InquireError>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(InquireError::OperationCanceled | InquireError::OperationInterrupted) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn plain_prompt(label: &str) -> Result<Option<String>> {
    print!("{label}: ");
    io::stdout().flush()?;
    let mut input = String::new();
    if io::stdin().read_line(&mut input)? == 0 {
        return Ok(None);
    }
    Ok(Some(input.trim().to_owned()))
}

pub fn info(message: impl AsRef<str>) -> Result<()> {
    if interactive() {
        writeln!(io::stderr(), "{}", message.as_ref())?;
    } else {
        println!("{}", message.as_ref());
    }
    Ok(())
}

pub fn status(message: impl AsRef<str>) -> Result<()> {
    blank_line()?;
    info(message)
}

pub fn show_recovery_phrase(phrase: &bip39::Mnemonic) -> Result<()> {
    const TITLE: &str = "Recovery phrase (12 words)";
    const INSTRUCTIONS: &str =
        "Save these words in a secure place, in the order shown. Keep them private.";
    const LOSS: &str = "If you lose this phrase and access to your registered device,";
    const CONSEQUENCE: &str =
        "you will be unable to recover your developer account or manage its apps.";

    if interactive() {
        let title = console::style(TITLE).bold().for_stderr();
        let words = console::style(phrase).bold().for_stderr();
        let mut output = io::stderr().lock();
        writeln!(output, "\n  {title}\n\n  {words}\n")?;
        writeln!(output, "  {INSTRUCTIONS}")?;
        writeln!(output, "  {LOSS}\n  {CONSEQUENCE}")?;
    } else {
        println!("{INSTRUCTIONS}");
        writeln!(io::stderr(), "Warning: {LOSS} {CONSEQUENCE}")?;
        println!("{TITLE}: {phrase}");
    }
    Ok(())
}

pub fn success(message: impl AsRef<str>) -> Result<()> {
    if interactive() {
        writeln!(io::stderr(), "\n✓ {}", message.as_ref())?;
    } else {
        println!("{}", message.as_ref());
    }
    Ok(())
}

pub fn show_error(error: &anyhow::Error) {
    let _ = blank_line();
    eprintln!("Error: {error:#}");
}

pub fn publication<T>(
    name: &str,
    publish: impl FnOnce(PublicationReporter) -> Result<T>,
) -> Result<T> {
    let display = Arc::new(Mutex::new(Some(PublicationDisplay {
        name: name.to_owned(),
        terminal: interactive(),
        bar: None,
        checkpoint: 0,
    })));
    let updates = display.clone();
    let result = publish(Box::new(move |event| {
        if let Some(display) = updates.lock().expect("publication display").as_mut() {
            display.update(event);
        }
    }));
    if let Some(display) = display.lock().expect("publication display").take()
        && let Some(bar) = display.bar
    {
        bar.finish_and_clear();
    }
    result
}

pub fn wait<T>(message: &str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    if !interactive() {
        println!("{message}");
        return action();
    }
    let spinner = spinner(message.to_owned());
    let result = action();
    spinner.finish_and_clear();
    result
}

struct PublicationDisplay {
    name: String,
    terminal: bool,
    bar: Option<ProgressBar>,
    checkpoint: u64,
}

impl PublicationDisplay {
    fn update(&mut self, event: PublicationProgress) {
        match event {
            PublicationProgress::Signing if self.terminal => {
                let bar = spinner(format!("Signing {}…", self.name));
                bar.set_style(
                    ProgressStyle::with_template("\n{spinner} {msg}")
                        .expect("valid signing progress template"),
                );
                self.bar = Some(bar);
            }
            PublicationProgress::Signing => self.spinner(format!("Signing {}…", self.name)),
            PublicationProgress::Checking => {
                if let Some(bar) = self.bar.take() {
                    bar.finish_and_clear();
                }
                self.spinner("Checking whether the Registry can accept this upload…".into());
            }
            PublicationProgress::Upload { sent: 0, total } if self.terminal => {
                if let Some(bar) = self.bar.take() {
                    bar.finish_and_clear();
                    eprintln!("\n✓ Signed {}", self.name);
                }
                let bar = ProgressBar::new(total).with_style(
                    ProgressStyle::with_template(
                        "{msg} [{wide_bar:.cyan/blue}] {percent}% ({binary_bytes}/{binary_total_bytes})",
                    )
                    .expect("valid upload progress template"),
                );
                bar.set_message(format!("Uploading {}…", self.name));
                self.bar = Some(bar);
            }
            PublicationProgress::Upload { sent, total } => {
                if self.terminal {
                    if let Some(bar) = &self.bar {
                        bar.set_position(sent);
                    }
                } else if sent == 0 || sent * 4 / total > self.checkpoint {
                    self.checkpoint = sent * 4 / total;
                    eprintln!(
                        "Uploading {}… {}% ({}/{})",
                        self.name,
                        sent * 100 / total,
                        byte_count(sent),
                        byte_count(total),
                    );
                }
                if sent == total {
                    if let Some(bar) = self.bar.take() {
                        bar.finish_and_clear();
                        eprintln!("✓ Archive transfer 100% ({})", byte_count(total));
                    }
                    self.spinner("Waiting for Registry response…".into());
                }
            }
        }
    }

    fn spinner(&mut self, message: String) {
        if self.terminal {
            self.bar = Some(spinner(message));
        } else {
            eprintln!("{message}");
        }
    }
}

fn spinner(message: String) -> ProgressBar {
    let bar = ProgressBar::new_spinner();
    bar.set_message(message);
    bar.enable_steady_tick(Duration::from_millis(100));
    bar
}

fn byte_count(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * KIB;
    match bytes {
        MIB.. => format!("{:.1} MiB", bytes as f64 / MIB as f64),
        KIB.. => format!("{:.1} KiB", bytes as f64 / KIB as f64),
        _ => format!("{bytes} B"),
    }
}
