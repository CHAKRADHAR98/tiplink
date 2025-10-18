use actix_web::{middleware::Logger, web, App, HttpServer};
use sqlx::postgres::PgPoolOptions;
use std::env;
use tokio::time::{interval, Duration};

mod routes;
mod middleware;
mod mpc_client;
mod jupiter_client;
mod quote_storage;

use middleware::auth::AuthMiddleware;
use routes::*;
use store::{Store, auth::JwtManager};
use jupiter_client::JupiterClient;
use quote_storage::QuoteStorage;

pub struct AppState {
    pub store: Store,
    pub jwt_manager: JwtManager,
    pub jupiter_client: JupiterClient,
    pub quote_storage: QuoteStorage,
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init();

    let database_url = env::var("DATABASE_URL")
        .unwrap_or_else(|_| "Your_Database_URL".to_string());

    let jwt_secret = env::var("JWT_SECRET")
        .unwrap_or_else(|_| "JWT_SECRET".to_string());

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await
        .expect("Failed to create database pool");

    let store = Store::new(pool);
    store.run_migrations().await.expect("Failed to run migrations");

    let jwt_manager = JwtManager::new(jwt_secret.as_bytes());

    let jupiter_client = JupiterClient::new();

    let quote_storage = QuoteStorage::new();

    let quote_storage_cleanup = quote_storage.clone();

    tokio::spawn(async move {
        let mut cleanup_interval = interval(Duration::from_secs(300)); // Every 5 minutes
        loop {
            cleanup_interval.tick().await;
            quote_storage_cleanup.cleanup_expired_quotes();
            println!("Cleaned up expired quotes. Current count: {}", quote_storage_cleanup.len());
        }
    });

    let app_state = web::Data::new(AppState {
        store,
        jwt_manager: jwt_manager.clone(),
        jupiter_client,
        quote_storage,
    });

    println!("Starting backend server at http://127.0.0.1:8080");
    println!("Make sure MPC nodes are running on ports 8081, 8082, 8083");
    println!("Jupiter integration enabled for swap functionality");

    HttpServer::new(move || {
        App::new()
            .app_data(app_state.clone())
            .wrap(Logger::default())
            .wrap(AuthMiddleware::new(jwt_manager.clone()))
            .service(
                web::scope("/api/v1")
                    .service(sign_up)
                    .service(sign_in)
                    .service(get_user)
                    .service(quote)
                    .service(swap)
                    .service(send)
                    .service(sol_balance)
                    .service(token_balance)
            )
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}