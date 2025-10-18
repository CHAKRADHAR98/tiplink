use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use argon2::Argon2;
use serde::{Deserialize, Serialize};
use std::env;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum EncryptionError {
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),
    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),
    #[error("Invalid key format: {0}")]
    InvalidKeyFormat(String),
    #[error("Key derivation failed: {0}")]
    KeyDerivationFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedData {
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub salt: Vec<u8>,
}

#[derive(Clone)]
pub struct EncryptionManager {
    master_key: Vec<u8>,
}

impl EncryptionManager {
    pub fn new() -> Result<Self, EncryptionError> {
        let master_key = env::var("MASTER_ENCRYPTION_KEY")
            .unwrap_or_else(|_| {
                "default_master_key_change_in_production_32bytes".to_string()
            });
        
        if master_key.len() < 32 {
            return Err(EncryptionError::InvalidKeyFormat(
                "Master key must be at least 32 bytes".to_string()
            ));
        }

        Ok(Self {
            master_key: master_key.into_bytes(),
        })
    }

    fn derive_key(&self, user_id: &str, node_id: u32, salt: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        let argon2 = Argon2::default();
        let input = format!("{}:node_{}:{}", user_id, node_id, 
                          String::from_utf8_lossy(&self.master_key[..16]));
        
        let mut key = vec![0u8; 32];
        
        argon2.hash_password_into(
            input.as_bytes(),
            salt,
            &mut key
        ).map_err(|e| EncryptionError::KeyDerivationFailed(e.to_string()))?;
        
        Ok(key)
    }

    pub fn encrypt_key_share(
        &self,
        key_share_data: &[u8],
        user_id: &str,
        node_id: u32,
    ) -> Result<String, EncryptionError> {
        let salt: [u8; 32] = rand::random();

        let derived_key = self.derive_key(user_id, node_id, &salt)?;
        let key = Key::<Aes256Gcm>::from_slice(&derived_key);
        let cipher = Aes256Gcm::new(key);

        let nonce = Aes256Gcm::generate_nonce(&mut rand::thread_rng());
        
        let ciphertext = cipher
            .encrypt(&nonce, key_share_data)
            .map_err(|e| EncryptionError::EncryptionFailed(e.to_string()))?;

         let encrypted_data = EncryptedData {
            ciphertext,
            nonce: nonce.to_vec(),
            salt: salt.to_vec(),
        };

        let json_data = serde_json::to_vec(&encrypted_data)
            .map_err(|e| EncryptionError::EncryptionFailed(e.to_string()))?;
        
        use base64::engine::general_purpose;
        use base64::Engine;
        
        Ok(general_purpose::STANDARD.encode(json_data))
    }

    pub fn decrypt_key_share(
        &self,
        encrypted_data_str: &str,
        user_id: &str,
        node_id: u32,
    ) -> Result<Vec<u8>, EncryptionError> {
        use base64::engine::general_purpose;
        use base64::Engine;
        
        let json_data = general_purpose::STANDARD.decode(encrypted_data_str)
            .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))?;
        
        let encrypted_data: EncryptedData = serde_json::from_slice(&json_data)
            .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))?;

        let derived_key = self.derive_key(user_id, node_id, &encrypted_data.salt)?;
        let key = Key::<Aes256Gcm>::from_slice(&derived_key);
        let cipher = Aes256Gcm::new(key);

        let nonce = Nonce::from_slice(&encrypted_data.nonce);
        
        let plaintext = cipher
            .decrypt(nonce, encrypted_data.ciphertext.as_ref())
            .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))?;

        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_encryption_roundtrip() {
        let manager = EncryptionManager::new().unwrap();
        let user_id = Uuid::new_v4().to_string();
        let node_id = 1;
        let test_data = b"test_key_share_data_12345";

        // Encrypt
        let encrypted = manager.encrypt_key_share(test_data, &user_id, node_id).unwrap();
        
        // Decrypt
        let decrypted = manager.decrypt_key_share(&encrypted, &user_id, node_id).unwrap();
        
        assert_eq!(test_data, decrypted.as_slice());
    }

    #[test]
    fn test_different_users_different_encryption() {
        let manager = EncryptionManager::new().unwrap();
        let user1 = Uuid::new_v4().to_string();
        let user2 = Uuid::new_v4().to_string();
        let node_id = 1;
        let test_data = b"same_key_share_data";

        let encrypted1 = manager.encrypt_key_share(test_data, &user1, node_id).unwrap();
        let encrypted2 = manager.encrypt_key_share(test_data, &user2, node_id).unwrap();
        
        // Should be different due to different derived keys
        assert_ne!(encrypted1, encrypted2);
        
        // But should decrypt to the same data
        let decrypted1 = manager.decrypt_key_share(&encrypted1, &user1, node_id).unwrap();
        let decrypted2 = manager.decrypt_key_share(&encrypted2, &user2, node_id).unwrap();
        
        assert_eq!(decrypted1, decrypted2);
        assert_eq!(decrypted1, test_data);
    }
}