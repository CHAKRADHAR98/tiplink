use reqwest::Client;
use serde::{Deserialize, Serialize};
use solana_sdk::{pubkey::Pubkey, transaction::Transaction};
use thiserror::Error;
use uuid::Uuid;

#[derive(Error, Debug)]
pub enum JupiterError {
    #[error("HTTP request failed: {0}")]
    RequestFailed(#[from] reqwest::Error),
    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),
    #[error("Jupiter API error: {0}")]
    ApiError(String),
    #[error("Invalid response format")]
    InvalidResponse,
    #[error("Transaction decode error: {0}")]
    TransactionDecodeError(String),
}

#[derive(Debug, Serialize)]
pub struct JupiterQuoteRequest {
    #[serde(rename = "inputMint")]
    pub input_mint: String,
    #[serde(rename = "outputMint")]
    pub output_mint: String,
    pub amount: u64,
    #[serde(rename = "slippageBps")]
    pub slippage_bps: u16, // 50 = 0.5%
    #[serde(rename = "swapMode")]
    pub swap_mode: String, // "ExactIn"
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct JupiterQuoteResponse {
    #[serde(rename = "inputMint")]
    pub input_mint: String,
    #[serde(rename = "inAmount")]
    pub in_amount: String,
    #[serde(rename = "outputMint")]
    pub output_mint: String,
    #[serde(rename = "outAmount")]
    pub out_amount: String,
    #[serde(rename = "otherAmountThreshold")]
    pub other_amount_threshold: String,
    #[serde(rename = "swapMode")]
    pub swap_mode: String,
    #[serde(rename = "slippageBps")]
    pub slippage_bps: u16,
    #[serde(rename = "platformFee")]
    pub platform_fee: Option<PlatformFee>,
    #[serde(rename = "priceImpactPct")]
    pub price_impact_pct: String,
    #[serde(rename = "routePlan")]
    pub route_plan: Vec<RoutePlan>,
    #[serde(rename = "contextSlot")]
    pub context_slot: Option<u64>,
    #[serde(rename = "timeTaken")]
    pub time_taken: Option<f64>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PlatformFee {
    pub amount: String,
    #[serde(rename = "feeBps")]
    pub fee_bps: u16,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RoutePlan {
    #[serde(rename = "swapInfo")]
    pub swap_info: SwapInfo,
    pub percent: u8,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SwapInfo {
    #[serde(rename = "ammKey")]
    pub amm_key: String,
    pub label: String,
    #[serde(rename = "inputMint")]
    pub input_mint: String,
    #[serde(rename = "outputMint")]
    pub output_mint: String,
    #[serde(rename = "inAmount")]
    pub in_amount: String,
    #[serde(rename = "outAmount")]
    pub out_amount: String,
    #[serde(rename = "feeAmount")]
    pub fee_amount: String,
    #[serde(rename = "feeMint")]
    pub fee_mint: String,
}

#[derive(Debug, Serialize)]
pub struct JupiterSwapRequest {
    #[serde(rename = "userPublicKey")]
    pub user_public_key: String,
    #[serde(rename = "quoteResponse")]
    pub quote_response: JupiterQuoteResponse,
    #[serde(rename = "wrapAndUnwrapSol")]
    pub wrap_and_unwrap_sol: bool,
    #[serde(rename = "useSharedAccounts")]
    pub use_shared_accounts: bool,
    #[serde(rename = "prioritizationFeeLamports")]
    pub prioritization_fee_lamports: Option<PrioritizationFee>,
    #[serde(rename = "dynamicComputeUnitLimit")]
    pub dynamic_compute_unit_limit: bool,
    #[serde(rename = "skipUserAccountsRpcCalls")]
    pub skip_user_accounts_rpc_calls: bool,
    #[serde(rename = "asLegacyTransaction")]
    pub as_legacy_transaction: bool,
}

#[derive(Debug, Serialize)]
pub struct PrioritizationFee {
    #[serde(rename = "priorityLevelWithMaxLamports")]
    pub priority_level_with_max_lamports: PriorityLevel,
}

#[derive(Debug, Serialize)]
pub struct PriorityLevel {
    #[serde(rename = "maxLamports")]
    pub max_lamports: u64,
    #[serde(rename = "priorityLevel")]
    pub priority_level: String, // "medium", "high", "veryHigh"
}

#[derive(Debug, Deserialize)]
pub struct JupiterSwapResponse {
    #[serde(rename = "swapTransaction")]
    pub swap_transaction: String, // Base64 encoded transaction
    #[serde(rename = "lastValidBlockHeight")]
    pub last_valid_block_height: u64,
    #[serde(rename = "prioritizationFeeLamports")]
    pub prioritization_fee_lamports: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct StoredQuote {
    pub id: Uuid,
    pub quote_response: JupiterQuoteResponse,
    pub user_id: Uuid,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

pub struct JupiterClient {
    client: Client,
    base_url: String,
}

impl JupiterClient {
    pub fn new() -> Self {
        Self {
            client: Client::new(),
            base_url: "https://lite-api.jup.ag/swap/v1".to_string(),
        }
    }

    pub async fn get_quote(
        &self,
        input_mint: &str,
        output_mint: &str,
        amount: u64,
    ) -> Result<JupiterQuoteResponse, JupiterError> {
        let url = format!("{}/quote", self.base_url);
        
        let response = self
            .client
            .get(&url)
            .query(&[
                ("inputMint", input_mint),
                ("outputMint", output_mint),
                ("amount", &amount.to_string()),
                ("slippageBps", "50"), // 0.5% slippage as required
                ("swapMode", "ExactIn"),
                ("asLegacyTransaction", "true"), // Request legacy transaction format
            ])
            .header("Accept", "application/json")
            .send()
            .await?;

        if !response.status().is_success() {
            let error_text = response.text().await.unwrap_or_else(|_| "Unknown error".to_string());
            return Err(JupiterError::ApiError(format!("Jupiter API error: {}", error_text)));
        }

        let quote_response: JupiterQuoteResponse = response.json().await?;
        Ok(quote_response)
    }

    pub async fn get_swap_transaction(
        &self,
        user_public_key: Pubkey,
        quote_response: JupiterQuoteResponse,
    ) -> Result<JupiterSwapResponse, JupiterError> {
        let url = format!("{}/swap", self.base_url);

        let swap_request = JupiterSwapRequest {
            user_public_key: user_public_key.to_string(),
            quote_response,
            wrap_and_unwrap_sol: true,
            use_shared_accounts: true,
            prioritization_fee_lamports: Some(PrioritizationFee {
                priority_level_with_max_lamports: PriorityLevel {
                    max_lamports: 1000000, // 0.001 SOL max priority fee
                    priority_level: "medium".to_string(),
                },
            }),
            dynamic_compute_unit_limit: true,
            skip_user_accounts_rpc_calls: false,
            as_legacy_transaction: true, // Force legacy transaction format
        };

        let response = self
            .client
            .post(&url)
            .json(&swap_request)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .send()
            .await?;

        if !response.status().is_success() {
            let error_text = response.text().await.unwrap_or_else(|_| "Unknown error".to_string());
            return Err(JupiterError::ApiError(format!("Jupiter swap error: {}", error_text)));
        }

        let swap_response: JupiterSwapResponse = response.json().await?;
        Ok(swap_response)
    }

    pub fn decode_transaction(&self, base64_tx: &str) -> Result<Transaction, JupiterError> {
        use base64::engine::general_purpose;
        use base64::Engine;

        let tx_bytes = general_purpose::STANDARD
            .decode(base64_tx)
            .map_err(|e| JupiterError::TransactionDecodeError(format!("Base64 decode error: {}", e)))?;

        let transaction: Transaction = bincode::deserialize(&tx_bytes)
            .map_err(|e| JupiterError::TransactionDecodeError(format!("Transaction deserialize error: {}", e)))?;

        Ok(transaction)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_jupiter_client_creation() {
        let client = JupiterClient::new();
        assert_eq!(client.base_url, "https://lite-api.jup.ag/swap/v1");
    }

    #[tokio::test]
    async fn test_quote_request_serialization() {
        let request = JupiterQuoteRequest {
            input_mint: "So11111111111111111111111111111111111111112".to_string(),
            output_mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string(),
            amount: 1000000,
            slippage_bps: 50,
            swap_mode: "ExactIn".to_string(),
        };

        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains("inputMint"));
        assert!(json.contains("slippageBps"));
    }
}