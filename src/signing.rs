use anyhow::{Result, anyhow, bail, ensure};
use bip39::{Error as MnemonicError, Language, Mnemonic};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

pub fn new_phrase() -> Result<Mnemonic> {
    let mut entropy = [0; 16];
    getrandom::fill(&mut entropy).map_err(|error| anyhow!("generate recovery phrase: {error}"))?;
    Ok(Mnemonic::from_entropy(&entropy)?)
}

pub fn parse_recovery_phrase(input: &str) -> Result<Mnemonic> {
    let words: Vec<_> = input.split_whitespace().collect();
    ensure!(
        words.len() == 12,
        "A recovery phrase must contain 12 words. You entered {}.",
        words.len()
    );
    let unknown: Vec<_> = words
        .iter()
        .enumerate()
        .filter(|(_, word)| Language::English.find_word(word).is_none())
        .map(|(index, _)| (index + 1).to_string())
        .collect();
    if !unknown.is_empty() {
        bail!(
            "Check the spelling at word positions {}.",
            unknown.join(", ")
        );
    }
    match Mnemonic::parse_in_normalized(Language::English, &words.join(" ")) {
        Ok(phrase) => Ok(phrase),
        Err(MnemonicError::InvalidChecksum) => bail!(
            "The recovery phrase checksum is invalid. Check the spelling and order of all 12 words against your backup."
        ),
        Err(_) => bail!("Could not read the recovery phrase. Check it against your backup."),
    }
}

pub fn recovery_key(phrase: &Mnemonic) -> SigningKey {
    let mut digest = Sha256::new();
    digest.update(b"pas-recovery-ed25519-v1\0");
    digest.update(phrase.to_seed(""));
    SigningKey::from_bytes(&digest.finalize().into())
}

pub fn new_key() -> Result<SigningKey> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|error| anyhow!("generate signing key: {error}"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub fn load_key(secret: &str) -> Result<SigningKey> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(secret, &mut bytes).map_err(|_| anyhow!("Invalid PAS signing key"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub fn public_key(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().as_bytes())
}

pub fn sign(key: &SigningKey, message: &str) -> String {
    hex::encode(key.sign(message.as_bytes()).to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_errors_report_positions_without_echoing_words() {
        let phrase = Mnemonic::from_entropy(&[0; 16]).unwrap().to_string();
        assert!(parse_recovery_phrase(&phrase).is_ok());
        let mut words: Vec<_> = phrase.split_whitespace().collect();
        words[2] = "not-a-dictionary-word";
        let error = parse_recovery_phrase(&words.join(" "))
            .unwrap_err()
            .to_string();
        assert_eq!(error, "Check the spelling at word positions 3.");
        let error = parse_recovery_phrase(&["abandon"; 12].join(" "))
            .unwrap_err()
            .to_string();
        assert!(error.contains("checksum is invalid"));
        assert!(!error.contains("abandon"));
    }
}
