use actix_web::{web, HttpRequest, HttpResponse, Result};
use serde::{Deserialize, Serialize};
use store::user::{CreateUserRequest, SignInRequest as StoreSignInRequest, UserError};
use store::CreateMPCKeyShareRequest;
use crate::middleware::auth::extract_user_id_from_request;
use crate::mpc_client::MPCClient;
use crate::AppState;

#[derive(Deserialize)]
pub struct SignUpRequest {
    pub username: String,  
    pub password: String,
}

#[derive(Deserialize)]
pub struct ApiSignInRequest {  
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct UserResponse {
    pub email: String,  
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub token: String,
}

#[derive(Serialize)]
pub struct SignupResponse {
    pub message: String,  
}

#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[actix_web::post("/signup")]
pub async fn sign_up(
    req: web::Json<SignUpRequest>,
    data: web::Data<AppState>,
) -> Result<HttpResponse> {
    let create_request = CreateUserRequest {
        email: req.username.clone(),  
        password: req.password.clone(),
    };

    let user_profile = match data.store.create_user(create_request).await {
        Ok(profile) => profile,
        Err(UserError::UserExists) => {
            return Ok(HttpResponse::Conflict().json(ErrorResponse {
                error: "User already exists".to_string(),
            }));
        }
        Err(UserError::InvalidInput(msg)) => {
            return Ok(HttpResponse::BadRequest().json(ErrorResponse {
                error: msg,
            }));
        }
        Err(err) => {
            eprintln!("User creation error: {}", err);
            return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Internal server error".to_string(),
            }));
        }
    };

    let mpc_client = MPCClient::new();
    let key_generation_result = mpc_client.generate_user_keys(user_profile.id).await;

    match key_generation_result {
        Ok(key_shares) => {
            let mut public_keys = Vec::new();
            let mut all_shares_stored = true;

            for (node_id, public_key, encrypted_key_share) in key_shares {
                public_keys.push(public_key.clone());
                
                let key_share_request = CreateMPCKeyShareRequest {
                    user_id: user_profile.id,
                    mpc_node_id: node_id as i32,
                    public_key: public_key.clone(),
                    encrypted_key_share,
                };

                if let Err(e) = data.store.create_mpc_key_share(key_share_request).await {
                    eprintln!("Failed to store key share for node {}: {}", node_id, e);
                    all_shares_stored = false;
                    break;
                }
            }

            if !all_shares_stored {
                return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                    error: "Failed to store key shares".to_string(),
                }));
            }

            match mpc_client.aggregate_public_keys(public_keys).await {
                Ok(aggregated_pubkey) => {
                    let pubkey_str = aggregated_pubkey.to_string();
                    if let Err(e) = data.store.update_user_aggregated_public_key(user_profile.id, &pubkey_str).await {
                        eprintln!("Failed to update user public key: {}", e);
                        return Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                            error: "Failed to finalize wallet creation".to_string(),
                        }));
                    }

                    let response = SignupResponse {
                        message: "signed up successfully".to_string(),
                    };
                    Ok(HttpResponse::Ok().json(response))
                }
                Err(e) => {
                    eprintln!("Key aggregation failed: {}", e);
                    Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                        error: "Failed to create wallet address".to_string(),
                    }))
                }
            }
        }
        Err(e) => {
            eprintln!("MPC key generation failed: {}", e);
            
            Ok(HttpResponse::InternalServerError().json(ErrorResponse {
                error: "Failed to generate wallet keys".to_string(),
            }))
        }
    }
}

#[actix_web::post("/signin")]
pub async fn sign_in(
    req: web::Json<ApiSignInRequest>,  
    data: web::Data<AppState>,
) -> Result<HttpResponse> {
    let signin_request = StoreSignInRequest {  
        email: req.username.clone(),  
        password: req.password.clone(),
    };

    match data.store.authenticate_user(signin_request).await {
        Ok(user_profile) => {
            
            match data.jwt_manager.create_token(user_profile.id, &user_profile.email) {
                Ok(token) => {
                    let response = AuthResponse { token };
                    Ok(HttpResponse::Ok().json(response))
                }
                Err(_) => {
                    let error_response = ErrorResponse {
                        error: "Failed to create token".to_string(),
                    };
                    Ok(HttpResponse::InternalServerError().json(error_response))
                }
            }
        }
        Err(UserError::InvalidCredentials) => {
            let error_response = ErrorResponse {
                error: "Invalid credentials".to_string(),
            };
            Ok(HttpResponse::Unauthorized().json(error_response))
        }
        Err(err) => {
            eprintln!("Authentication error: {}", err);
            let error_response = ErrorResponse {
                error: "Internal server error".to_string(),
            };
            Ok(HttpResponse::InternalServerError().json(error_response))
        }
    }
}

#[actix_web::get("/user")]
pub async fn get_user(
    req: HttpRequest,
    data: web::Data<AppState>,
) -> Result<HttpResponse> {
    let user_id = match extract_user_id_from_request(&req) {
        Some(id) => id,
        None => {
            let error_response = ErrorResponse {
                error: "Unauthorized".to_string(),
            };
            return Ok(HttpResponse::Unauthorized().json(error_response));
        }
    };

    match data.store.get_user_by_id(user_id).await {
        Ok(user_profile) => {
            let user_response = UserResponse {
                email: user_profile.email,
            };
            Ok(HttpResponse::Ok().json(user_response))
        }
        Err(UserError::UserNotFound) => {
            let error_response = ErrorResponse {
                error: "User not found".to_string(),
            };
            Ok(HttpResponse::NotFound().json(error_response))
        }
        Err(err) => {
            eprintln!("Get user error: {}", err);
            let error_response = ErrorResponse {
                error: "Internal server error".to_string(),
            };
            Ok(HttpResponse::InternalServerError().json(error_response))
        }
    }
}