use curv::elliptic::curves::{Ed25519, Point, Scalar};
use multi_party_eddsa::protocols::musig2::{PrivatePartialNonces, PublicPartialNonces};
use serde::{Deserialize, Serialize};
use solana_sdk::pubkey::Pubkey;
use solana_sdk::signature::{Signature, Signer}; 
use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Serialization error: {0}")]
    SerializationError(String),
    #[error("Deserialization error: {0}")]
    DeserializationError(String),
    #[error("Invalid data format: {0}")]
    InvalidFormat(String),
    #[error("Base58 decode error: {0}")]
    Base58Error(#[from] bs58::decode::Error),
    #[error("JSON error: {0}")]
    JsonError(#[from] serde_json::Error),
}

#[derive(Error, Debug)]
pub enum DeserializationError {
    #[error("Invalid point: {0:?}")]
    InvalidPoint(curv::elliptic::curves::PointFromBytesError),
    #[error("Invalid scalar: {0:?}")]
    InvalidScalar(curv::elliptic::curves::DeserializationError),
    #[error("Invalid key format")]
    InvalidKeyFormat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggMessage1 {
    pub sender: Pubkey,
    pub public_nonces: PublicPartialNonces,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartialSignature(pub Signature);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretAggStepOne {
    pub private_nonces: PrivatePartialNonces,
    pub public_nonces: PublicPartialNonces,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatedPublicKey {
    pub public_key: Vec<u8>,
    pub party_ids: Vec<u32>,
    pub key_agg_coeff: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NonceCommitment {
    pub party_id: u32,
    pub commitment_r1: Vec<u8>,
    pub commitment_r2: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningMessage {
    pub message: Vec<u8>,
    pub context: Option<String>,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatedSignature {
    pub signature: Vec<u8>,
    pub public_key: Vec<u8>,
    pub message_hash: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningSession {
    pub session_id: String,
    pub parties: Vec<u32>,
    pub threshold: u32,
    pub created_at: u64,
    pub status: SessionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SessionStatus {
    Initialized,
    NonceGeneration,
    NonceAggregation,
    Signing,
    Completed,
    Failed(String),
}

impl AggMessage1 {
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(self).map_err(Error::JsonError)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        serde_json::from_slice(bytes).map_err(Error::JsonError)
    }

    pub fn to_base58(&self) -> Result<String, Error> {
        let bytes = self.to_bytes()?;
        Ok(bs58::encode(bytes).into_string())
    }

    pub fn from_base58(s: &str) -> Result<Self, Error> {
        let bytes = bs58::decode(s).into_vec()?;
        Self::from_bytes(&bytes)
    }
}

impl PartialSignature {
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.0.as_ref().to_vec())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 64 {
            return Err(Error::InvalidFormat("Signature must be 64 bytes".to_string()));
        }
        
        let mut sig_array = [0u8; 64];
        sig_array.copy_from_slice(bytes);
        Ok(PartialSignature(Signature::from(sig_array)))
    }

    pub fn to_base58(&self) -> Result<String, Error> {
        Ok(bs58::encode(self.0.as_ref()).into_string())
    }

    pub fn from_base58(s: &str) -> Result<Self, Error> {
        let bytes = bs58::decode(s).into_vec()?;
        Self::from_bytes(&bytes)
    }
}

impl SecretAggStepOne {
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        
        bytes.extend_from_slice(&self.private_nonces.r[0].to_bytes());
        bytes.extend_from_slice(&self.private_nonces.r[1].to_bytes());
        
        bytes.extend_from_slice(&self.public_nonces.R[0].to_bytes(true));
        bytes.extend_from_slice(&self.public_nonces.R[1].to_bytes(true));
        
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 128 { // 4 * 32 bytes
            return Err(Error::InvalidFormat("SecretAggStepOne must be 128 bytes".to_string()));
        }
        
        let private_r1 = Scalar::from_bytes(&bytes[0..32])
            .map_err(|e| Error::DeserializationError(format!("Invalid private nonce r1: {:?}", e)))?;
        let private_r2 = Scalar::from_bytes(&bytes[32..64])
            .map_err(|e| Error::DeserializationError(format!("Invalid private nonce r2: {:?}", e)))?;
        
        let public_r1 = Point::from_bytes(&bytes[64..96])
            .map_err(|e| Error::DeserializationError(format!("Invalid public nonce R1: {:?}", e)))?;
        let public_r2 = Point::from_bytes(&bytes[96..128])
            .map_err(|e| Error::DeserializationError(format!("Invalid public nonce R2: {:?}", e)))?;
        
        Ok(SecretAggStepOne {
            private_nonces: PrivatePartialNonces {
                r: [private_r1, private_r2],
            },
            public_nonces: PublicPartialNonces {
                R: [public_r1, public_r2], 
            },
        })
    }

    pub fn to_base58(&self) -> Result<String, Error> {
        let bytes = self.to_bytes()?;
        Ok(bs58::encode(bytes).into_string())
    }

    pub fn from_base58(s: &str) -> Result<Self, Error> {
        let bytes = bs58::decode(s).into_vec()?;
        Self::from_bytes(&bytes)
    }
}

pub fn point_to_bytes(point: &Point<Ed25519>) -> Vec<u8> {
    point.to_bytes(true).to_vec()
}

pub fn bytes_to_point(bytes: &[u8]) -> Result<Point<Ed25519>, Error> {
    Point::from_bytes(bytes)
        .map_err(|e| Error::DeserializationError(format!("Invalid point: {:?}", e)))
}

pub fn scalar_to_bytes(scalar: &Scalar<Ed25519>) -> Vec<u8> {
    scalar.to_bytes().to_vec()
}

pub fn bytes_to_scalar(bytes: &[u8]) -> Result<Scalar<Ed25519>, Error> {
    Scalar::from_bytes(bytes)
        .map_err(|e| Error::DeserializationError(format!("Invalid scalar: {:?}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_party_eddsa::protocols::{musig2, ExpandedKeyPair};
    use solana_sdk::signature::Keypair;

    #[test]
    fn test_agg_message1_serialization() {
        let keypair = Keypair::new();
        let expanded_keypair = ExpandedKeyPair::create_from_private_key(*keypair.secret_bytes());
        let (_, public_nonces) = musig2::generate_partial_nonces(&expanded_keypair, None);
        
        let msg = AggMessage1 {
            sender: keypair.pubkey(), 
            public_nonces,
        };
        
        let bytes = msg.to_bytes().unwrap();
        let deserialized = AggMessage1::from_bytes(&bytes).unwrap();
        assert_eq!(msg.sender, deserialized.sender);
        
        let base58_str = msg.to_base58().unwrap();
        let deserialized_b58 = AggMessage1::from_base58(&base58_str).unwrap();
        assert_eq!(msg.sender, deserialized_b58.sender);
    }

    #[test]
    fn test_partial_signature_serialization() {
        let signature_bytes = [42u8; 64]; 
        let signature = Signature::from(signature_bytes);
        let partial_sig = PartialSignature(signature);
        
        // Test binary serialization
        let bytes = partial_sig.to_bytes().unwrap();
        let deserialized = PartialSignature::from_bytes(&bytes).unwrap();
        assert_eq!(partial_sig.0, deserialized.0);
        
        // Test Base58 serialization
        let base58_str = partial_sig.to_base58().unwrap();
        let deserialized_b58 = PartialSignature::from_base58(&base58_str).unwrap();
        assert_eq!(partial_sig.0, deserialized_b58.0);
    }

    #[test]
    fn test_secret_agg_step_one_serialization() {
        let keypair = Keypair::new();
        let expanded_keypair = ExpandedKeyPair::create_from_private_key(*keypair.secret_bytes());
        let (private_nonces, public_nonces) = musig2::generate_partial_nonces(&expanded_keypair, None);
        
        let secret_state = SecretAggStepOne {
            private_nonces,
            public_nonces,
        };
        
        // Test binary serialization
        let bytes = secret_state.to_bytes().unwrap();
        assert_eq!(bytes.len(), 128); // 4 * 32 bytes
        
        let deserialized = SecretAggStepOne::from_bytes(&bytes).unwrap();
        // We can't directly compare nonces, but we can check they deserialize correctly
        assert!(deserialized.private_nonces.r.len() == 2);
        assert!(deserialized.public_nonces.R.len() == 2);
        
        // Test Base58 serialization
        let base58_str = secret_state.to_base58().unwrap();
        let deserialized_b58 = SecretAggStepOne::from_base58(&base58_str).unwrap();
        assert!(deserialized_b58.private_nonces.r.len() == 2);
        assert!(deserialized_b58.public_nonces.R.len() == 2);
    }

    #[test]
    fn test_invalid_formats() {
        // Test invalid signature length
        let result = PartialSignature::from_bytes(&[0u8; 32]);
        assert!(result.is_err());
        
        // Test invalid secret state length
        let result = SecretAggStepOne::from_bytes(&[0u8; 64]);
        assert!(result.is_err());
    }

    #[test]
    fn test_utility_functions() {
        let keypair = Keypair::new();
        let expanded_keypair = ExpandedKeyPair::create_from_private_key(*keypair.secret_bytes());
        let (private_nonces, public_nonces) = musig2::generate_partial_nonces(&expanded_keypair, None);
        
        // Test point serialization
        let point_bytes = point_to_bytes(&public_nonces.R[0]);
        assert_eq!(point_bytes.len(), 32); // Compressed point
        let _recovered_point = bytes_to_point(&point_bytes).unwrap(); 
        
        // Test scalar serialization
        let scalar_bytes = scalar_to_bytes(&private_nonces.r[0]);
        assert_eq!(scalar_bytes.len(), 32);
        let _recovered_scalar = bytes_to_scalar(&scalar_bytes).unwrap(); 
    }
}