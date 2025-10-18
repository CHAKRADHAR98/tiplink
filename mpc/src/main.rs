use actix_web::{web, App, HttpResponse, HttpServer, Result as ActixResult, middleware::Logger};
use serde::{Deserialize, Serialize};
use solana_sdk::{
    hash::Hash, 
    pubkey::Pubkey, 
    signature::{Keypair, Signer},
    transaction::Transaction
};
use std::env;
use uuid::Uuid;

mod error;
mod serialization;
mod tss;
mod encryption;

use serialization::{AggMessage1, SecretAggStepOne, PartialSignature};
use encryption::EncryptionManager;

#[derive(Clone)]
struct MPCConfig {
    node_id: u32,
    port: u16,
    encryption_manager: EncryptionManager,
}

#[derive(Debug, Deserialize)]
struct GenerateKeyRequest {
    user_id: String,
}

#[derive(Debug, Serialize)]
struct GenerateKeyResponse {
    public_key: String,
    encrypted_key_share: String,
    node_id: u32,
}

#[derive(Debug, Deserialize)]
struct AggregateKeysRequest {
    public_keys: Vec<String>, // Base58 encoded public keys
}

#[derive(Debug, Serialize)]
struct AggregateKeysResponse {
    aggregated_public_key: String,
}

#[derive(Debug, Deserialize)]
struct StepOneRequest {
    user_id: String,
    encrypted_key_share: String, 
}

#[derive(Debug, Serialize)]
struct StepOneResponse {
    message: String, // Base58 encoded AggMessage1
    session_id: String, // For tracking the signing session
}

#[derive(Debug, Deserialize)]
struct StepTwoRequest {
    user_id: String,
    session_id: String,
    transaction_data: String, // Base64 encoded transaction
    recent_blockhash: String,
    all_public_keys: Vec<String>, // All participant public keys
    other_messages: Vec<String>, // Base58 encoded messages from other nodes
    encrypted_key_share: String, 
}

#[derive(Debug, Serialize)]
struct StepTwoResponse {
    partial_signature: String, // Base64 encoded
}

#[derive(Debug, Deserialize)]
struct AggregateSignaturesRequest {
    transaction_data: String,
    recent_blockhash: String,
    public_keys: Vec<String>,
    signatures: Vec<String>, // Base64 encoded partial signatures
}

#[derive(Debug, Serialize)]
struct AggregateSignaturesResponse {
    signed_transaction: String, // Base64 encoded final transaction
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

type SessionStorage = Arc<Mutex<HashMap<String, (SecretAggStepOne, Vec<u8>)>>>;


async fn generate_key(
    req: web::Json<GenerateKeyRequest>,
    config: web::Data<MPCConfig>,
) -> ActixResult<HttpResponse> {
    let keypair = Keypair::new();
    
    let key_share_bytes = keypair.to_bytes().to_vec();
    
    match config.encryption_manager.encrypt_key_share(
        &key_share_bytes,
        &req.user_id,
        config.node_id,
    ) {
        Ok(encrypted_key_share) => {
            let response = GenerateKeyResponse {
                public_key: keypair.pubkey().to_string(),
                encrypted_key_share,
                node_id: config.node_id,
            };
            Ok(HttpResponse::Ok().json(response))
        }
        Err(e) => {
            eprintln!("Encryption error: {}", e);
            Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to encrypt key share".to_string(),
            }))
        }
    }
}

async fn aggregate_keys(
    req: web::Json<AggregateKeysRequest>,
    _config: web::Data<MPCConfig>,
) -> ActixResult<HttpResponse> {
    let public_keys: Result<Vec<Pubkey>, _> = req
        .public_keys
        .iter()
        .map(|pk_str| pk_str.parse::<Pubkey>())
        .collect();
    
    match public_keys {
        Ok(pubkeys) => {
            match tss::key_agg(pubkeys, None) {
                Ok(agg_key) => {
                    let agg_pubkey_bytes = agg_key.agg_public_key.to_bytes(true);
                    let agg_pubkey_array: [u8; 32] = agg_pubkey_bytes
                        .as_ref()
                        .try_into()
                        .expect("agg_public_key bytes should be 32 bytes");
                    let agg_pubkey = Pubkey::new_from_array(agg_pubkey_array);
                    
                    let response = AggregateKeysResponse {
                        aggregated_public_key: agg_pubkey.to_string(),
                    };
                    Ok(HttpResponse::Ok().json(response))
                }
                Err(e) => {
                    eprintln!("Key aggregation error: {}", e);
                    Ok(HttpResponse::BadRequest().json(ErrorResponse {
                        error: format!("Key aggregation failed: {}", e),
                    }))
                }
            }
        }
        Err(e) => {
            Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: format!("Invalid public key format: {}", e),
            }))
        }
    }
}

async fn step_one(
    req: web::Json<StepOneRequest>,
    config: web::Data<MPCConfig>,
    sessions: web::Data<SessionStorage>,
) -> ActixResult<HttpResponse> {
    let keypair = match config.encryption_manager.decrypt_key_share(
        &req.encrypted_key_share,
        &req.user_id,
        config.node_id,
    ) {
        Ok(key_bytes) => {
            if key_bytes.len() == 64 {
                let key_array: [u8; 64] = match key_bytes.try_into() {
                    Ok(array) => array,
                    Err(_) => {
                        return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                            error: "Failed to convert key bytes".to_string(),
                        }));
                    }
                };
                match Keypair::try_from(key_array.as_slice()) {
                    Ok(kp) => kp,
                    Err(_) => {
                        return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                            error: "Failed to reconstruct keypair from key share".to_string(),
                        }));
                    }
                }
            } else {
                return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                    error: "Invalid key share length".to_string(),
                }));
            }
        }
        Err(e) => {
            eprintln!("Failed to decrypt key share: {}", e);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to decrypt key share".to_string(),
            }));
        }
    };

    let keypair_bytes = keypair.to_bytes().to_vec();
    
    let (agg_message, secret_state) = tss::step_one(keypair);
    
    let session_id = Uuid::new_v4().to_string();
    {
        let mut storage = sessions.lock().unwrap();
        storage.insert(session_id.clone(), (secret_state, keypair_bytes));
    }
    
    match agg_message.to_base58() {
        Ok(message_b58) => {
            let response = StepOneResponse {
                message: message_b58,
                session_id,
            };
            Ok(HttpResponse::Ok().json(response))
        }
        Err(e) => {
            eprintln!("Serialization error: {}", e);
            Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to serialize message".to_string(),
            }))
        }
    }
}

async fn step_two(
    req: web::Json<StepTwoRequest>,
    config: web::Data<MPCConfig>,
    sessions: web::Data<SessionStorage>,
) -> ActixResult<HttpResponse> {
    let session_data = {
        let storage = sessions.lock().unwrap();
        storage.get(&req.session_id).map(|(secret_state, keypair_bytes)| {
            (secret_state.clone(), keypair_bytes.clone())
        })
    };
    
    let (secret_state, keypair_bytes) = match session_data {
        Some(data) => data,
        None => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Invalid session ID".to_string(),
            }));
        }
    };
    
    let keypair_array: [u8; 64] = match keypair_bytes.try_into() {
        Ok(array) => array,
        Err(_) => {
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Invalid keypair data".to_string(),
            }));
        }
    };
    
    let keypair = Keypair::try_from(keypair_array.as_slice()).map_err(|_| {
        actix_web::error::ErrorInternalServerError("Failed to reconstruct keypair")
    })?;
    
    match config.encryption_manager.decrypt_key_share(
        &req.encrypted_key_share,
        &req.user_id,
        config.node_id,
    ) {
        Ok(verification_bytes) => {
            if verification_bytes != keypair.to_bytes().to_vec() {
                return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                    error: "Key share verification failed".to_string(),
                }));
            }
        }
        Err(_) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Failed to verify key share".to_string(),
            }));
        }
    }
    
    use base64::engine::general_purpose;
    use base64::Engine;
    
    let transaction_bytes = match general_purpose::STANDARD.decode(&req.transaction_data) {
        Ok(bytes) => bytes,
        Err(_) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Invalid transaction data encoding".to_string(),
            }));
        }
    };
    
    let transaction: Transaction = match bincode::deserialize(&transaction_bytes) {
        Ok(tx) => tx,
        Err(_) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Invalid transaction format".to_string(),
            }));
        }
    };
    
    let recent_blockhash: Hash = match req.recent_blockhash.parse() {
        Ok(hash) => hash,
        Err(_) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Invalid blockhash format".to_string(),
            }));
        }
    };
    
    let public_keys: Result<Vec<Pubkey>, _> = req
        .all_public_keys
        .iter()
        .map(|pk_str| pk_str.parse::<Pubkey>())
        .collect();
    
    let pubkeys = match public_keys {
        Ok(keys) => keys,
        Err(_) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Invalid public key format".to_string(),
            }));
        }
    };
    
    let other_messages: Result<Vec<AggMessage1>, _> = req
        .other_messages
        .iter()
        .map(|msg_str| AggMessage1::from_base58(msg_str))
        .collect();
    
    let messages = match other_messages {
        Ok(msgs) => msgs,
        Err(e) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: format!("Invalid message format: {}", e),
            }));
        }
    };

    match tss::step_two(keypair, transaction, recent_blockhash, pubkeys, messages, secret_state) {
        Ok(partial_sig) => {
            match partial_sig.to_bytes() {
                Ok(sig_bytes) => {
                    let response = StepTwoResponse {
                        partial_signature: general_purpose::STANDARD.encode(sig_bytes),
                    };
                    Ok(HttpResponse::Ok().json(response))
                }
                Err(e) => {
                    eprintln!("Serialization error: {}", e);
                    Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                        error: "Failed to serialize signature".to_string(),
                    }))
                }
            }
        }
        Err(e) => {
            eprintln!("Step two error: {}", e);
            Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: format!("Step two failed: {}", e),
            }))
        }
    }
}

async fn aggregate_signatures(
    req: web::Json<AggregateSignaturesRequest>,
    _config: web::Data<MPCConfig>,
) -> ActixResult<HttpResponse> {
    use base64::engine::general_purpose;
    use base64::Engine;
    
    let transaction_bytes = match general_purpose::STANDARD.decode(&req.transaction_data) {
        Ok(bytes) => bytes,
        Err(_) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Invalid transaction data encoding".to_string(),
            }));
        }
    };
    
    let transaction: Transaction = match bincode::deserialize(&transaction_bytes) {
        Ok(tx) => tx,
        Err(_) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Invalid transaction format".to_string(),
            }));
        }
    };
    
    let recent_blockhash: Hash = match req.recent_blockhash.parse() {
        Ok(hash) => hash,
        Err(_) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Invalid blockhash format".to_string(),
            }));
        }
    };
    
    let public_keys: Result<Vec<Pubkey>, _> = req
        .public_keys
        .iter()
        .map(|pk_str| pk_str.parse::<Pubkey>())
        .collect();
    
    let pubkeys = match public_keys {
        Ok(keys) => keys,
        Err(_) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: "Invalid public key format".to_string(),
            }));
        }
    };
    
    let signatures: Result<Vec<PartialSignature>, _> = req
        .signatures
        .iter()
        .map(|sig_str| {
            let sig_bytes = general_purpose::STANDARD.decode(sig_str)
                .map_err(|_| serialization::Error::DeserializationError("Invalid base64".to_string()))?;
            PartialSignature::from_bytes(&sig_bytes)
        })
        .collect();
    
    let partial_sigs = match signatures {
        Ok(sigs) => sigs,
        Err(e) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: format!("Invalid signature format: {}", e),
            }));
        }
    };
    
    match tss::sign_and_broadcast(transaction, recent_blockhash, pubkeys, partial_sigs) {
        Ok(final_tx) => {
            match bincode::serialize(&final_tx) {
                Ok(tx_bytes) => {
                    let response = AggregateSignaturesResponse {
                        signed_transaction: general_purpose::STANDARD.encode(tx_bytes),
                    };
                    Ok(HttpResponse::Ok().json(response))
                }
                Err(e) => {
                    eprintln!("Serialization error: {}", e);
                    Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                        error: "Failed to serialize transaction".to_string(),
                    }))
                }
            }
        }
        Err(e) => {
            eprintln!("Signature aggregation error: {}", e);
            Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: format!("Signature aggregation failed: {}", e),
            }))
        }
    }
}

async fn health_check() -> ActixResult<HttpResponse> {
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "status": "healthy",
        "service": "mpc-node",
        "timestamp": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    })))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init();

    let node_id: u32 = env::var("MPC_NODE_ID")
        .unwrap_or_else(|_| "1".to_string())
        .parse()
        .expect("Invalid MPC_NODE_ID");

    let port: u16 = env::var("MPC_PORT")
        .unwrap_or_else(|_| match node_id {
            1 => "8081",
            2 => "8082", 
            3 => "8083",
            _ => "8081",
        }.to_string())
        .parse()
        .expect("Invalid MPC_PORT");

    let encryption_manager = EncryptionManager::new()
        .expect("Failed to initialize encryption manager");

    let config = MPCConfig {
        node_id,
        port,
        encryption_manager,
    };

    let sessions: SessionStorage = Arc::new(Mutex::new(HashMap::new()));

    println!("Starting MPC Node {} on port {}", node_id, port);

    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(config.clone()))
            .app_data(web::Data::new(sessions.clone()))
            .wrap(Logger::default())
            .route("/health", web::get().to(health_check))
            .route("/generate", web::post().to(generate_key))
            .route("/aggregate-keys", web::post().to(aggregate_keys))
            .route("/step-one", web::post().to(step_one))
            .route("/step-two", web::post().to(step_two))
            .route("/aggregate-signatures", web::post().to(aggregate_signatures))
    })
    .bind(format!("127.0.0.1:{}", port))?
    .run()
    .await
}