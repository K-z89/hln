//! HLN VAULT — identity seed encrypted at rest: Argon2id + XChaCha20-Poly1305.
use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
use hln_crypt::{decrypt, encrypt, from_hex, random_bytes, to_hex};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct VaultFile { pub version: u32, pub salt: String, pub ciphertext_hex: String }

fn derive(password: &str, salt: &SaltString) -> Result<[u8; 32], String> {
    let hash = Argon2::default().hash_password(password.as_bytes(), salt)
        .map_err(|e| e.to_string())?;
    let bytes = hash.hash.ok_or("no hash output")?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes.as_bytes()[..32]);
    Ok(key)
}
pub fn seal(password: &str, seed: &[u8; 32]) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    let key = derive(password, &salt)?;
    let ct = encrypt(&key, seed, b"hln-vault-v1").map_err(|e| e.to_string())?;
    serde_json::to_string_pretty(&VaultFile { version: 1, salt: salt.to_string(), ciphertext_hex: to_hex(&ct) })
        .map_err(|e| e.to_string())
}
pub fn open(password: &str, contents: &str) -> Result<[u8; 32], String> {
    let vault: VaultFile = serde_json::from_str(contents).map_err(|e| e.to_string())?;
    if vault.version != 1 { return Err("unsupported vault version".into()); }
    let salt = SaltString::from_b64(&vault.salt).map_err(|e| e.to_string())?;
    let key = derive(password, &salt)?;
    let ct = from_hex(&vault.ciphertext_hex).map_err(|e| e.to_string())?;
    decrypt(&key, &ct, b"hln-vault-v1").map_err(|_| "wrong password or corrupted vault".to_string())?
        .try_into().map_err(|_| "bad seed length".to_string())
}
pub fn random_salt_note() -> String { to_hex(&random_bytes::<8>()) }
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn vault_roundtrip_wrong_password() {
        let seed = [9u8; 32];
        let sealed = seal("correct horse", &seed).unwrap();
        assert!(!sealed.contains(&to_hex(&seed)));
        assert_eq!(open("correct horse", &sealed).unwrap(), seed);
        assert!(open("wrong", &sealed).is_err());
    }
}
