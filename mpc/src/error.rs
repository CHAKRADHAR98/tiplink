use std::fmt::{Display, Formatter};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Network error: {0}")]
    WrongNetwork(String),
    
    #[error("Base58 decoding error: {0}")]
    BadBase58(#[from] bs58::decode::Error),
    
    #[error("Key pair error: {0}")]
    WrongKeyPair(#[from] ed25519_dalek::SignatureError),
    
    #[error("Airdrop failed: {0}")]
    AirdropFailed(String),
    
    #[error("Failed to get recent hash: {0}")]
    RecentHashFailed(String),
    
    #[error("Transaction confirmation failed: {0}")]
    ConfirmingTransactionFailed(String),
    
    #[error("Balance check failed: {0}")]
    BalanceFailed(String),
    
    #[error("Transaction sending failed: {0}")]
    SendTransactionFailed(String),
    
    #[error("Deserialization failed for {field_name}: {error}")]
    DeserializationFailed {
        error: Box<dyn std::error::Error + Send + Sync>,
        field_name: &'static str,
    },
    
    #[error("Message mismatch between parties")]
    MismatchMessages,
    
    #[error("Invalid signature produced")]
    InvalidSignature,
    
    #[error("Keypair not found in the provided keys list")]
    KeyPairIsNotInKeys,
    
    #[error("Invalid transaction: transaction must use aggregated public key")]
    InvalidTransaction,
    
    #[error("Serialization error: {0}")]
    SerializationError(String),
    
    #[error("Encryption error: {0}")]
    EncryptionError(#[from] crate::encryption::EncryptionError),
    
    #[error("JSON error: {0}")]
    JsonError(#[from] serde_json::Error),
    
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
}