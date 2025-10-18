use reqwest::Client;
use serde::{Deserialize, Serialize};
use solana_sdk::{hash::Hash, pubkey::Pubkey, transaction::Transaction};
use thiserror::Error;
use uuid::Uuid;
use store::MPCKeyShare; 

#[derive(Error, Debug)]
pub enum MPCClientError {
    #[error("HTTP request failed: {0}")]
    RequestFailed(#[from] reqwest::Error),
    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),
    #[error("MPC node error: {0}")]
    NodeError(String),
    #[error("Key aggregation failed")]
    KeyAggregationFailed,
    #[error("Signing failed: {0}")]
    SigningFailed(String),
}

const MPC_NODES: [&str; 3] = [
    "http://127.0.0.1:8081",
    "http://127.0.0.1:8082", 
    "http://127.0.0.1:8083"
];

#[derive(Debug, Serialize)]
struct GenerateKeyRequest {
    user_id: String,
}

#[derive(Debug, Deserialize)]
struct GenerateKeyResponse {
    public_key: String,
    encrypted_key_share: String,
    node_id: u32,
}

#[derive(Debug, Serialize)]
struct AggregateKeysRequest {
    public_keys: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AggregateKeysResponse {
    aggregated_public_key: String,
}

#[derive(Debug, Serialize)]
struct StepOneRequest {
    user_id: String,
    encrypted_key_share: String, 
}

#[derive(Debug, Deserialize)]
struct StepOneResponse {
    message: String,
    session_id: String,
}

#[derive(Debug, Serialize)]
struct StepTwoRequest {
    user_id: String,
    session_id: String,
    transaction_data: String,
    recent_blockhash: String,
    all_public_keys: Vec<String>,
    other_messages: Vec<String>,
    encrypted_key_share: String, 
}

#[derive(Debug, Deserialize)]
struct StepTwoResponse {
    partial_signature: String,
}

#[derive(Debug, Serialize)]
struct AggregateSignaturesRequest {
    transaction_data: String,
    recent_blockhash: String,
    public_keys: Vec<String>,
    signatures: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AggregateSignaturesResponse {
    signed_transaction: String,
}

#[derive(Debug, Deserialize)]
struct ErrorResponse {
    error: String,
}

pub struct MPCClient {
    client: Client,
}

impl MPCClient {
    pub fn new() -> Self {
        Self {
            client: Client::new(),
        }
    }

    pub async fn generate_user_keys(&self, user_id: Uuid) -> Result<Vec<(u32, String, String)>, MPCClientError> {
        let mut results = Vec::new();
        
        for (i, node_url) in MPC_NODES.iter().enumerate() {
            let request = GenerateKeyRequest {
                user_id: user_id.to_string(),
            };

            let response = self
                .client
                .post(&format!("{}/generate", node_url))
                .json(&request)
                .send()
                .await?;

            if response.status().is_success() {
                let key_response: GenerateKeyResponse = response.json().await?;
                results.push((key_response.node_id, key_response.public_key, key_response.encrypted_key_share));
            } else {
                let error: ErrorResponse = response.json().await?;
                return Err(MPCClientError::NodeError(format!("Node {}: {}", i + 1, error.error)));
            }
        }

        Ok(results)
    }

    pub async fn aggregate_public_keys(&self, public_keys: Vec<String>) -> Result<Pubkey, MPCClientError> {
        let request = AggregateKeysRequest { public_keys };

        let response = self
            .client
            .post(&format!("{}/aggregate-keys", MPC_NODES[0]))
            .json(&request)
            .send()
            .await?;

        if response.status().is_success() {
            let agg_response: AggregateKeysResponse = response.json().await?;
            agg_response.aggregated_public_key.parse()
                .map_err(|_| MPCClientError::KeyAggregationFailed)
        } else {
            let error: ErrorResponse = response.json().await?;
            Err(MPCClientError::NodeError(error.error))
        }
    }

    pub async fn sign_transaction(
        &self,
        user_id: Uuid,
        transaction: Transaction,
        recent_blockhash: Hash,
        public_keys: Vec<String>,
        key_shares: Vec<MPCKeyShare>, 
    ) -> Result<Transaction, MPCClientError> {
        let mut step_one_results = Vec::new();
        
        for (i, node_url) in MPC_NODES.iter().enumerate() {
            let key_share = &key_shares[i]; // Get the key share for this node
            
            let request = StepOneRequest {
                user_id: user_id.to_string(),
                encrypted_key_share: key_share.encrypted_key_share.clone(), // Send the encrypted key share
            };

            let response = self
                .client
                .post(&format!("{}/step-one", node_url))
                .json(&request)
                .send()
                .await?;

            if response.status().is_success() {
                let step_one_response: StepOneResponse = response.json().await?;
                step_one_results.push((node_url, step_one_response));
            } else {
                let error: ErrorResponse = response.json().await?;
                return Err(MPCClientError::SigningFailed(format!("Step 1 failed: {}", error.error)));
            }
        }

        let mut partial_signatures = Vec::new();
        
        use base64::engine::general_purpose;
        use base64::Engine;
        let transaction_data = general_purpose::STANDARD.encode(&bincode::serialize(&transaction).unwrap());

        for (i, (node_url, step_one_result)) in step_one_results.iter().enumerate() {
            let key_share = &key_shares[i]; // Get the key share for this node
            
            let other_messages: Vec<String> = step_one_results
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, (_, result))| result.message.clone())
                .collect();

            let request = StepTwoRequest {
                user_id: user_id.to_string(),
                session_id: step_one_result.session_id.clone(),
                transaction_data: transaction_data.clone(),
                recent_blockhash: recent_blockhash.to_string(),
                all_public_keys: public_keys.clone(),
                other_messages,
                encrypted_key_share: key_share.encrypted_key_share.clone(), // Send the encrypted key share
            };

            let response = self
                .client
                .post(&format!("{}/step-two", node_url))
                .json(&request)
                .send()
                .await?;

            if response.status().is_success() {
                let step_two_response: StepTwoResponse = response.json().await?;
                partial_signatures.push(step_two_response.partial_signature);
            } else {
                let error: ErrorResponse = response.json().await?;
                return Err(MPCClientError::SigningFailed(format!("Step 2 failed: {}", error.error)));
            }
        }

        let request = AggregateSignaturesRequest {
            transaction_data,
            recent_blockhash: recent_blockhash.to_string(),
            public_keys,
            signatures: partial_signatures,
        };

        let response = self
            .client
            .post(&format!("{}/aggregate-signatures", MPC_NODES[0]))
            .json(&request)
            .send()
            .await?;

        if response.status().is_success() {
            let final_response: AggregateSignaturesResponse = response.json().await?;
            let tx_bytes = general_purpose::STANDARD.decode(&final_response.signed_transaction)
                .map_err(|_| MPCClientError::SigningFailed("Invalid transaction encoding".to_string()))?;
            
            let signed_tx: Transaction = bincode::deserialize(&tx_bytes)
                .map_err(|_| MPCClientError::SigningFailed("Invalid transaction format".to_string()))?;
            
            Ok(signed_tx)
        } else {
            let error: ErrorResponse = response.json().await?;
            Err(MPCClientError::SigningFailed(error.error))
        }
    }

    pub async fn health_check(&self) -> Result<Vec<bool>, MPCClientError> {
        let mut results = Vec::new();
        
        for node_url in &MPC_NODES {
            match self.client.get(&format!("{}/health", node_url)).send().await {
                Ok(response) => results.push(response.status().is_success()),
                Err(_) => results.push(false),
            }
        }
        
        Ok(results)
    }
}