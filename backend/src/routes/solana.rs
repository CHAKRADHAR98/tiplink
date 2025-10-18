use actix_web::{web, HttpRequest, HttpResponse, Result};
use serde::{Deserialize, Serialize};
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    message::Message,
    pubkey::Pubkey,
    instruction::Instruction,
};
use solana_system_interface::instruction;
use spl_token::instruction as token_instruction;
use spl_associated_token_account::{
    instruction as ata_instruction,
    get_associated_token_address,
};
use crate::middleware::auth::extract_user_id_from_request;
use crate::mpc_client::MPCClient;
use crate::AppState;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct QuoteRequest {
    #[serde(rename = "inputMint")]
    pub input_mint: String,
    #[serde(rename = "outputMint")]
    pub output_mint: String,
    #[serde(rename = "inAmount")]
    pub in_amount: u64, 
}

#[derive(Serialize, Deserialize)]
pub struct QuoteResponse {
    #[serde(rename = "outAmount")]
    pub out_amount: u64,
    pub id: String, 
}

#[derive(Deserialize)]
pub struct SwapRequest {
    pub id: String, 
}

#[derive(Deserialize)]
pub struct SendRequest {
    pub to: String,      
    pub amount: u64,     
    pub mint: Option<String>, 
}

#[derive(Serialize)]
pub struct BalanceResponse {
    pub balance: u64, 
}

#[derive(Serialize)]
pub struct TokenBalance {
    pub balance: u64,
    #[serde(rename = "tokenMint")]
    pub token_mint: String,
    pub symbol: String,
    pub decimals: i32,
}

#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

fn get_rpc_url(network: &str) -> &'static str {
    match network {
        "mainnet" => "https://api.mainnet-beta.solana.com",
        "devnet" => "https://api.devnet.solana.com",
        "testnet" => "https://api.testnet.solana.com",
        _ => "https://api.mainnet-beta.solana.com", 
    }
}

#[actix_web::post("/quote")]
pub async fn quote(
    req: HttpRequest,
    quote_req: web::Json<QuoteRequest>,
    data: web::Data<AppState>,
) -> Result<HttpResponse> {
    let user_id = match extract_user_id_from_request(&req) {
        Some(id) => id,
        None => {
            return Ok(HttpResponse::Unauthorized().json(ErrorResponse {
                error: "Unauthorized".to_string(),
            }));
        }
    };

    
    if quote_req.in_amount == 0 {
        return Ok(HttpResponse::BadRequest().json(ErrorResponse {
            error: "Amount must be greater than 0".to_string(),
        }));
    }

    // SAFETY CHECK: Prevent large swaps accidentally
    const MAX_SOL_AMOUNT: u64 = 10_000_000; // 0.01 SOL max for testing
    const MAX_USDC_AMOUNT: u64 = 100_000; // $0.10 USDC max for testing
    
    
    if quote_req.input_mint == "So11111111111111111111111111111111111111112" {
        if quote_req.in_amount > MAX_SOL_AMOUNT {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: format!("Amount too large for testing. Max: {} lamports (0.01 SOL)", MAX_SOL_AMOUNT),
            }));
        }
    }
    
    
    if quote_req.input_mint == "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" {
        if quote_req.in_amount > MAX_USDC_AMOUNT {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: format!("Amount too large for testing. Max: {} micro-USDC ($0.10)", MAX_USDC_AMOUNT),
            }));
        }
    }

    
    if quote_req.input_mint.parse::<Pubkey>().is_err() {
        return Ok(HttpResponse::BadRequest().json(ErrorResponse {
            error: "Invalid input mint address".to_string(),
        }));
    }

    if quote_req.output_mint.parse::<Pubkey>().is_err() {
        return Ok(HttpResponse::BadRequest().json(ErrorResponse {
            error: "Invalid output mint address".to_string(),
        }));
    }

    match check_user_balance(&data.store, user_id, &quote_req.input_mint, quote_req.in_amount).await {
        Ok(false) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Insufficient balance".to_string(),
            }));
        }
        Err(e) => {
            eprintln!("Error checking balance: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to check balance".to_string(),
            }));
        }
        Ok(true) => {}
    }

    match data.jupiter_client.get_quote(
        &quote_req.input_mint,
        &quote_req.output_mint,
        quote_req.in_amount,
    ).await {
        Ok(jupiter_quote) => {
            let out_amount = jupiter_quote.out_amount.parse::<u64>()
                .unwrap_or(0);

            let quote_id = data.quote_storage.store_quote(jupiter_quote, user_id);

            let response = QuoteResponse {
                out_amount,
                id: quote_id.to_string(),
            };

            Ok(HttpResponse::Ok().json(response))
        }
        Err(e) => {
            eprintln!("Jupiter quote error: {}", e);
            Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to get quote from Jupiter".to_string(),
            }))
        }
    }
}

#[actix_web::post("/swap")]
pub async fn swap(
    req: HttpRequest,
    swap_req: web::Json<SwapRequest>,
    data: web::Data<AppState>,
) -> Result<HttpResponse> {
    let user_id = match extract_user_id_from_request(&req) {
        Some(id) => id,
        None => {
            return Ok(HttpResponse::Unauthorized().json(ErrorResponse {
                error: "Unauthorized".to_string(),
            }));
        }
    };

    let quote_id = match Uuid::parse_str(&swap_req.id) {
        Ok(id) => id,
        Err(_) => {
            eprintln!("DEBUG: Invalid quote ID format: {}", swap_req.id);
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Invalid quote ID".to_string(),
            }));
        }
    };

    let stored_quote = match data.quote_storage.get_quote(quote_id, user_id) {
        Some(stored_quote) => {
            eprintln!("DEBUG: Quote found and valid");
            stored_quote
        },
        None => {
            eprintln!("DEBUG: Quote not found or expired for ID: {}, User: {}", quote_id, user_id);
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Quote not found or expired".to_string(),
            }));
        }
    };

    let user_public_key = match data.store.get_user_aggregated_public_key(user_id).await {
        Ok(Some(pubkey_str)) => {
            match pubkey_str.parse::<Pubkey>() {
                Ok(pubkey) => pubkey,
                Err(_) => {
                    return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                        error: "Invalid user public key".to_string(),
                    }));
                }
            }
        }
        Ok(None) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "User wallet not initialized".to_string(),
            }));
        }
        Err(e) => {
            eprintln!("Failed to get user public key: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to get user wallet".to_string(),
            }));
        }
    };

    let swap_response = match data.jupiter_client.get_swap_transaction(
        user_public_key,
        stored_quote.quote_response.clone(),
    ).await {
        Ok(response) => response,
        Err(e) => {
            eprintln!("Jupiter swap error: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to create swap transaction".to_string(),
            }));
        }
    };

    eprintln!("Jupiter response: {}", swap_response.swap_transaction);
    eprintln!("Transaction length: {}", swap_response.swap_transaction.len());

    let mut transaction = match data.jupiter_client.decode_transaction(&swap_response.swap_transaction) {
        Ok(tx) => tx,
        Err(e) => {
            eprintln!("Transaction decode error: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to decode swap transaction".to_string(),
            }));
        }
    };

    let rpc_url = get_rpc_url("mainnet").to_string();
    let recent_blockhash = match tokio::task::spawn_blocking(move || {
        let rpc_client = RpcClient::new(rpc_url);
        rpc_client.get_latest_blockhash()
    }).await {
        Ok(Ok(hash)) => hash,
        Ok(Err(e)) => {
            eprintln!("Failed to get recent blockhash: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to get recent blockhash".to_string(),
            }));
        }
        Err(e) => {
            eprintln!("Task join error: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Internal error".to_string(),
            }));
        }
    };

    transaction.message.recent_blockhash = recent_blockhash;

    let key_shares = match data.store.get_user_key_shares(user_id).await {
        Ok(shares) => shares,
        Err(e) => {
            eprintln!("Failed to get user key shares: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to get wallet keys".to_string(),
            }));
        }
    };

    if key_shares.len() != 3 {
        return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
            error: "Incomplete wallet configuration".to_string(),
        }));
    }

    let public_keys: Vec<String> = key_shares.iter().map(|share| share.public_key.clone()).collect();

    let mpc_client = MPCClient::new();
    eprintln!("DEBUG: Starting MPC signing process");
    
    match mpc_client.sign_transaction(user_id, transaction, recent_blockhash, public_keys, key_shares).await {
        Ok(signed_transaction) => {
            eprintln!("DEBUG: MPC signing successful, broadcasting transaction");
            
            let rpc_url_clone = get_rpc_url("mainnet").to_string();
            let signed_tx_clone = signed_transaction.clone();
            
            match tokio::task::spawn_blocking(move || {
                let rpc_client = RpcClient::new(rpc_url_clone);
                rpc_client.send_transaction(&signed_tx_clone)
            }).await {
                Ok(Ok(signature)) => {
                    eprintln!("DEBUG: Transaction broadcast successful: {}", signature);
                    
                    data.quote_storage.remove_quote(quote_id);
                    eprintln!("DEBUG: Quote removed from storage after successful broadcast");
                    
                    Ok(HttpResponse::Ok().finish())
                }
                Ok(Err(e)) => {
                    eprintln!("Failed to broadcast swap transaction: {}", e);
                    Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                        error: format!("Failed to broadcast transaction: {}", e),
                    }))
                }
                Err(e) => {
                    eprintln!("Task join error during transaction broadcast: {}", e);
                    Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                        error: "Internal error during transaction broadcast".to_string(),
                    }))
                }
            }
        }
        Err(e) => {
            eprintln!("MPC signing failed: {}", e);
            Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to sign transaction".to_string(),
            }))
        }
    }
}

#[actix_web::post("/send")]
pub async fn send(
    req: HttpRequest,
    send_req: web::Json<SendRequest>,
    data: web::Data<AppState>,
) -> Result<HttpResponse> {
    let user_id = match extract_user_id_from_request(&req) {
        Some(id) => id,
        None => {
            return Ok(HttpResponse::Unauthorized().json(ErrorResponse {
                error: "Unauthorized".to_string(),
            }));
        }
    };

    let user_public_key = match data.store.get_user_aggregated_public_key(user_id).await {
        Ok(Some(pubkey_str)) => {
            match pubkey_str.parse::<Pubkey>() {
                Ok(pubkey) => pubkey,
                Err(_) => {
                    return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                        error: "Invalid user public key".to_string(),
                    }));
                }
            }
        }
        Ok(None) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "User wallet not initialized".to_string(),
            }));
        }
        Err(e) => {
            eprintln!("Failed to get user public key: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to get user wallet".to_string(),
            }));
        }
    };

    let recipient_pubkey = match send_req.to.parse::<Pubkey>() {
        Ok(pubkey) => pubkey,
        Err(_) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Invalid recipient address".to_string(),
            }));
        }
    };

    let rpc_url = get_rpc_url("mainnet").to_string();

    let rpc_url_clone = rpc_url.clone();
    let recent_blockhash = match tokio::task::spawn_blocking(move || {
        let rpc_client = RpcClient::new(rpc_url_clone);
        rpc_client.get_latest_blockhash()
    }).await {
        Ok(Ok(hash)) => hash,
        Ok(Err(e)) => {
            eprintln!("Failed to get recent blockhash: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to get recent blockhash".to_string(),
            }));
        }
        Err(e) => {
            eprintln!("Task join error: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Internal error".to_string(),
            }));
        }
    };

    let transaction = if send_req.mint.is_none() {
        let instruction = instruction::transfer(&user_public_key, &recipient_pubkey, send_req.amount);
        let message = Message::new(&[instruction], Some(&user_public_key));
        solana_sdk::transaction::Transaction::new_unsigned(message)
    } else {
        let mint_str = send_req.mint.as_ref().unwrap();
        let mint_pubkey = match mint_str.parse::<Pubkey>() {
            Ok(pubkey) => pubkey,
            Err(_) => {
                return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                    error: "Invalid token mint address".to_string(),
                }));
            }
        };

        match create_spl_transfer_transaction(
            &user_public_key,
            &recipient_pubkey,
            &mint_pubkey,
            send_req.amount,
            &rpc_url,
        ).await {
            Ok(tx) => tx,
            Err(e) => {
                eprintln!("Failed to create SPL token transfer: {}", e);
                return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                    error: format!("Failed to create token transfer: {}", e),
                }));
            }
        }
    };

    let key_shares = match data.store.get_user_key_shares(user_id).await {
        Ok(shares) => shares,
        Err(e) => {
            eprintln!("Failed to get user key shares: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to get wallet keys".to_string(),
            }));
        }
    };

    if key_shares.len() != 3 {
        return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
            error: "Incomplete wallet configuration".to_string(),
        }));
    }

    let public_keys: Vec<String> = key_shares.iter().map(|share| share.public_key.clone()).collect();

    let mpc_client = MPCClient::new();
    match mpc_client.sign_transaction(user_id, transaction, recent_blockhash, public_keys, key_shares).await {
        Ok(signed_transaction) => {
            let rpc_url_clone = rpc_url.clone();
            let signed_tx_clone = signed_transaction.clone();
            
            match tokio::task::spawn_blocking(move || {
                let rpc_client = RpcClient::new(rpc_url_clone);
                rpc_client.send_transaction(&signed_tx_clone)
            }).await {
                Ok(Ok(_signature)) => {
                    Ok(HttpResponse::Ok().finish())
                }
                Ok(Err(e)) => {
                    eprintln!("Failed to broadcast transaction: {}", e);
                    Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                        error: format!("Failed to broadcast transaction: {}", e),
                    }))
                }
                Err(e) => {
                    eprintln!("Task join error during transaction broadcast: {}", e);
                    Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                        error: "Internal error during transaction broadcast".to_string(),
                    }))
                }
            }
        }
        Err(e) => {
            eprintln!("MPC signing failed: {}", e);
            Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to sign transaction".to_string(),
            }))
        }
    }
}

async fn create_spl_transfer_transaction(
    sender: &Pubkey,
    recipient: &Pubkey,
    mint: &Pubkey,
    amount: u64,
    rpc_url: &str,
) -> Result<solana_sdk::transaction::Transaction, Box<dyn std::error::Error>> {
    let sender_spl = spl_token::solana_program::pubkey::Pubkey::new_from_array(sender.to_bytes());
    let recipient_spl = spl_token::solana_program::pubkey::Pubkey::new_from_array(recipient.to_bytes());
    let mint_spl = spl_token::solana_program::pubkey::Pubkey::new_from_array(mint.to_bytes());
    
    let sender_ata = get_associated_token_address(&sender_spl, &mint_spl);
    let recipient_ata = get_associated_token_address(&recipient_spl, &mint_spl);
    
    let recipient_ata_sdk = Pubkey::new_from_array(recipient_ata.to_bytes());
    
    let rpc_url_clone = rpc_url.to_string();
    
    let recipient_ata_exists = match tokio::task::spawn_blocking(move || {
        let rpc_client = RpcClient::new(rpc_url_clone);
        rpc_client.get_account(&recipient_ata_sdk).is_ok()
    }).await {
        Ok(exists) => exists,
        Err(_) => false,
    };

    let mut instructions = Vec::new();
    
    if !recipient_ata_exists {
        let create_ata_ix = ata_instruction::create_associated_token_account(
            &sender_spl,      // payer
            &recipient_spl,   // wallet
            &mint_spl,        // mint
            &spl_token::id(), // token program
        );
        instructions.push(create_ata_ix);
    }
    
    let transfer_ix = token_instruction::transfer(
        &spl_token::id(),
        &sender_ata,
        &recipient_ata,
        &sender_spl,
        &[],
        amount,
    )?;
    instructions.push(transfer_ix);

    let sdk_instructions: Vec<Instruction> = instructions
        .into_iter()
        .map(|ix| Instruction {
            program_id: Pubkey::new_from_array(ix.program_id.to_bytes()),
            accounts: ix.accounts.into_iter().map(|acc| solana_sdk::instruction::AccountMeta {
                pubkey: Pubkey::new_from_array(acc.pubkey.to_bytes()),
                is_signer: acc.is_signer,
                is_writable: acc.is_writable,
            }).collect(),
            data: ix.data,
        })
        .collect();

    let message = Message::new(&sdk_instructions, Some(sender));
    let transaction = solana_sdk::transaction::Transaction::new_unsigned(message);
    
    Ok(transaction)
}

#[actix_web::get("/balance/sol")]
pub async fn sol_balance(
    req: HttpRequest,
    data: web::Data<AppState>,
) -> Result<HttpResponse> {
    let user_id = match extract_user_id_from_request(&req) {
        Some(id) => id,
        None => {
            return Ok(HttpResponse::Unauthorized().json(ErrorResponse {
                error: "Unauthorized".to_string(),
            }));
        }
    };

    match data.store.get_sol_balance(user_id).await {
        Ok(balance) => {
            let response = BalanceResponse { balance: balance as u64 };
            Ok(HttpResponse::Ok().json(response))
        }
        Err(err) => {
            eprintln!("Error getting SOL balance: {}", err);
            Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to get balance".to_string(),
            }))
        }
    }
}

#[actix_web::get("/balance/tokens")]
pub async fn token_balance(
    req: HttpRequest,
    data: web::Data<AppState>,
) -> Result<HttpResponse> {
    let user_id = match extract_user_id_from_request(&req) {
        Some(id) => id,
        None => {
            return Ok(HttpResponse::Unauthorized().json(ErrorResponse {
                error: "Unauthorized".to_string(),
            }));
        }
    };

    match data.store.get_user_balances(user_id).await {
        Ok(balances) => {
            let token_balances: Vec<TokenBalance> = balances
                .into_iter()
                .map(|b| TokenBalance {
                    balance: b.balance as u64,
                    token_mint: b.mint_address,
                    symbol: b.symbol,
                    decimals: b.decimals,
                })
                .collect();

            Ok(HttpResponse::Ok().json(token_balances))
        }
        Err(err) => {
            eprintln!("Error getting token balances: {}", err);
            Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to get balances".to_string(),
            }))
        }
    }
}

async fn check_user_balance(
    store: &store::Store,
    user_id: Uuid,
    mint_address: &str,
    required_amount: u64,
) -> Result<bool, Box<dyn std::error::Error>> {
    let target_mint = match mint_address {
        "So11111111111111111111111111111111111111112" => "So11111111111111111111111111111111111111112",
        other => other,
    };
    
    let balances = store.get_user_balances(user_id).await?;
    for balance in balances {
        if balance.mint_address == target_mint {
            return Ok(balance.balance as u64 >= required_amount);
        }
    }
    Ok(false)
}