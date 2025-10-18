use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{RwLock, mpsc};
use futures::StreamExt;
use sqlx::{PgPool, Row};
use solana_sdk::pubkey::Pubkey;
use tonic::transport::ClientTlsConfig;
use yellowstone::GeyserGrpcClient;
use yellowstone_grpc_proto::{
    geyser::{
        CommitmentLevel, SubscribeRequest, SubscribeRequestFilterAccounts,
        SubscribeRequestFilterAccountsFilter, SubscribeRequestFilterAccountsFilterMemcmp,
        subscribe_request_filter_accounts_filter::Filter,
        subscribe_request_filter_accounts_filter_memcmp::Data, 
        subscribe_update::UpdateOneof,
    },
};
use uuid::Uuid;
use chrono::{DateTime, Utc};

pub mod yellowstone;

const TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022_PROGRAM_ID: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEuBvf9Ss623VQ5DA";
const SOL_MINT: &str = "So11111111111111111111111111111111111111112";

#[derive(Debug, Clone)]
pub struct UserWallet {
    pub user_id: Uuid,
    pub address: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct BalanceUpdate {
    pub user_id: Uuid,
    pub mint_address: String,
    pub balance: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug)]
pub struct TokenAccountData {
    pub mint: Pubkey,
    pub owner: Pubkey,
    pub amount: u64,
    pub state: u8,
}

pub struct IndexerState {
    pub monitored_addresses: Arc<RwLock<HashSet<String>>>,
    pub user_addresses: Arc<RwLock<HashMap<String, Uuid>>>, // address -> user_id
    pub db_pool: PgPool,
    pub balance_sender: mpsc::UnboundedSender<BalanceUpdate>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenv::dotenv().ok();
    env_logger::init();

    let database_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL environment variable not set");
    let x_token = std::env::var("X_TOKEN")
        .expect("X_TOKEN environment variable not set");

    let db_pool = sqlx::PgPool::connect(&database_url).await?;
    
    create_indexer_tables(&db_pool).await?;

    let (balance_sender, balance_receiver) = mpsc::unbounded_channel::<BalanceUpdate>();

    let state = Arc::new(IndexerState {
        monitored_addresses: Arc::new(RwLock::new(HashSet::new())),
        user_addresses: Arc::new(RwLock::new(HashMap::new())),
        db_pool: db_pool.clone(),
        balance_sender,
    });

    load_existing_addresses(&state).await?;

    let db_state = state.clone();
    tokio::spawn(async move {
        handle_balance_updates(db_state, balance_receiver).await;
    });

    let refresh_state = state.clone();
    tokio::spawn(async move {
        refresh_user_addresses_periodically(refresh_state).await;
    });

    let tls_config = ClientTlsConfig::new().with_enabled_roots();
    
    let mut client = GeyserGrpcClient::build_from_shared("https://grpc.fra.shyft.to")?
        .x_token(Some(x_token))?
        .tls_config(tls_config)?
        .connect()
        .await?;

    println!("Connected to Yellowstone gRPC");

    let health_response = client.health_check().await?;
    println!("Yellowstone service health: {:?}", health_response);

    monitor_all_addresses(&mut client, state).await?;

    Ok(())
}

async fn create_indexer_tables(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(r#"
        CREATE TABLE IF NOT EXISTS user_addresses (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id UUID NOT NULL,
            address VARCHAR(44) NOT NULL UNIQUE,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    "#)
    .execute(pool)
    .await?;

    sqlx::query("CREATE INDEX IF NOT EXISTS idx_user_addresses_address ON user_addresses(address)")
        .execute(pool)
        .await?;

    Ok(())
}

async fn load_existing_addresses(state: &Arc<IndexerState>) -> Result<(), sqlx::Error> {
    let rows = sqlx::query(r#"
        SELECT u.id as user_id, u.public_key as address
        FROM users u 
        WHERE u.public_key IS NOT NULL
    "#)
    .fetch_all(&state.db_pool)
    .await?;

    let mut monitored = state.monitored_addresses.write().await;
    let mut user_map = state.user_addresses.write().await;

    for row in rows.iter() {  
        let user_id: Uuid = row.get("user_id");
        let address: String = row.get("address");
        
        monitored.insert(address.clone());
        user_map.insert(address.clone(), user_id);

        sqlx::query(r#"
            INSERT INTO user_addresses (user_id, address)
            VALUES ($1, $2)
            ON CONFLICT (address) DO NOTHING
        "#)
        .bind(user_id)
        .bind(&address)
        .execute(&state.db_pool)
        .await?;
    }

    println!("Loaded {} existing user addresses for monitoring", rows.len());
    Ok(())
}

async fn refresh_user_addresses_periodically(state: Arc<IndexerState>) {
    let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(30));
    
    loop {
        interval.tick().await;
        
        if let Err(e) = refresh_user_addresses(&state).await {
            eprintln!("Error refreshing user addresses: {}", e);
        }
    }
}

async fn refresh_user_addresses(state: &Arc<IndexerState>) -> Result<(), sqlx::Error> {
    let rows = sqlx::query(r#"
        SELECT u.id as user_id, u.public_key as address
        FROM users u 
        WHERE u.public_key IS NOT NULL
        AND u.public_key NOT IN (SELECT address FROM user_addresses)
    "#)
    .fetch_all(&state.db_pool)
    .await?;

    let row_count = rows.len();
    if !rows.is_empty() {
        let mut monitored = state.monitored_addresses.write().await;
        let mut user_map = state.user_addresses.write().await;

        for row in rows.iter() {  
            let user_id: Uuid = row.get("user_id");
            let address: String = row.get("address");
            
            monitored.insert(address.clone());
            user_map.insert(address.clone(), user_id);

            sqlx::query(r#"
                INSERT INTO user_addresses (user_id, address)
                VALUES ($1, $2)
                ON CONFLICT (address) DO NOTHING
            "#)
            .bind(user_id)
            .bind(&address)
            .execute(&state.db_pool)
            .await?;
        }

        println!("Added {} new user addresses for monitoring", row_count);
    }

    Ok(())
}

async fn monitor_all_addresses(
    client: &mut GeyserGrpcClient<impl tonic::service::Interceptor>,
    state: Arc<IndexerState>,
) -> Result<(), Box<dyn std::error::Error>> {
    let monitored_addresses = state.monitored_addresses.read().await;
    let address_list: Vec<String> = monitored_addresses.iter().cloned().collect();
    drop(monitored_addresses);

    if address_list.is_empty() {
        println!("No addresses to monitor yet. Waiting for users to sign up...");
        tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;
        return Ok(());
    }

    println!("Starting to monitor {} addresses", address_list.len());

    let mut accounts_filter = HashMap::new();

    accounts_filter.insert(
        "sol_accounts".to_string(),
        SubscribeRequestFilterAccounts {
            account: address_list.clone(),
            owner: vec![],
            filters: vec![],
            nonempty_txn_signature: Some(true),
        },
    );

    for address in &address_list {
        accounts_filter.insert(
            format!("tokens_{}", address),
            SubscribeRequestFilterAccounts {
                account: vec![],
                owner: vec![TOKEN_PROGRAM_ID.to_string()],
                filters: vec![
                    SubscribeRequestFilterAccountsFilter {
                        filter: Some(Filter::Memcmp(SubscribeRequestFilterAccountsFilterMemcmp {
                            offset: 32,
                            data: Some(Data::Base58(address.to_string())),
                        })),
                    },
                ],
                nonempty_txn_signature: Some(true),
            },
        );
    }

    let subscribe_request = SubscribeRequest {
        accounts: accounts_filter,
        slots: HashMap::new(),
        transactions: HashMap::new(),
        transactions_status: HashMap::new(),
        blocks: HashMap::new(),
        blocks_meta: HashMap::new(),
        entry: HashMap::new(),
        commitment: Some(CommitmentLevel::Confirmed as i32),
        accounts_data_slice: vec![],
        ping: None,
        from_slot: None,
    };

    let (_sink, mut stream) = client
        .subscribe_with_request(Some(subscribe_request))
        .await?;

    println!("Successfully subscribed to account updates");

    while let Some(update) = stream.next().await {
        match update {
            Ok(update) => {
                if let Some(update_oneof) = update.update_oneof {
                    match update_oneof {
                        UpdateOneof::Account(account_update) => {
                            process_account_update(&state, account_update).await;
                        }
                        _ => {}
                    }
                }
            }
            Err(e) => {
                eprintln!("Error receiving update: {}", e);
                // Attempt to reconnect after a delay
                tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
                break;
            }
        }
    }

    Ok(())
}

async fn process_account_update(
    state: &Arc<IndexerState>,
    account_update: yellowstone_grpc_proto::geyser::SubscribeUpdateAccount,
) {
    if let Some(account_info) = account_update.account {
        let pubkey = Pubkey::new_from_array(
            account_info.pubkey.as_slice().try_into().unwrap_or_default(),
        );
        let pubkey_str = pubkey.to_string();

        let user_map = state.user_addresses.read().await;

        if let Some(&user_id) = user_map.get(&pubkey_str) {
            let balance_update = BalanceUpdate {
                user_id,
                mint_address: SOL_MINT.to_string(),
                balance: account_info.lamports as i64,
                updated_at: Utc::now(),
            };

            if let Err(e) = state.balance_sender.send(balance_update) {
                eprintln!("Failed to send SOL balance update: {}", e);
            } else {
                println!("SOL balance update: {} -> {} lamports", pubkey_str, account_info.lamports);
            }
        } else {
            if let Ok(token_data) = parse_token_account_data(&account_info.data) {
                let owner_str = token_data.owner.to_string();
                if let Some(&user_id) = user_map.get(&owner_str) {
                    let balance_update = BalanceUpdate {
                        user_id,
                        mint_address: token_data.mint.to_string(),
                        balance: token_data.amount as i64,
                        updated_at: Utc::now(),
                    };

                    if let Err(e) = state.balance_sender.send(balance_update) {
                        eprintln!("Failed to send token balance update: {}", e);
                    } else {
                        println!("Token balance update: {} -> {} (mint: {})", 
                            owner_str, token_data.amount, token_data.mint);
                    }
                }
            }
        }
    }
}

async fn handle_balance_updates(
    state: Arc<IndexerState>,
    mut receiver: mpsc::UnboundedReceiver<BalanceUpdate>,
) {
    while let Some(update) = receiver.recv().await {
        if let Err(e) = update_balance_in_db(&state.db_pool, &update).await {
            eprintln!("Failed to update balance in database: {}", e);
        }
    }
}

async fn update_balance_in_db(
    pool: &PgPool,
    update: &BalanceUpdate,
) -> Result<(), sqlx::Error> {
    let asset_id = sqlx::query_scalar!(
        "SELECT id FROM assets WHERE mint_address = $1",
        update.mint_address
    )
    .fetch_optional(pool)
    .await?;

    let asset_id = match asset_id {
        Some(id) => id,
        None => {
            let symbol = if update.mint_address == SOL_MINT { "SOL" } else { "UNKNOWN" };
            let name = if update.mint_address == SOL_MINT { "Solana" } else { "Unknown Token" };
            let decimals = if update.mint_address == SOL_MINT { 9 } else { 6 };

            sqlx::query_scalar!(
                r#"
                INSERT INTO assets (mint_address, symbol, name, decimals)
                VALUES ($1, $2, $3, $4)
                RETURNING id
                "#,
                update.mint_address,
                symbol,
                name,
                decimals
            )
            .fetch_one(pool)
            .await?
        }
    };

    sqlx::query!(
        r#"
        INSERT INTO balances (user_id, asset_id, amount, updated_at)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (user_id, asset_id)
        DO UPDATE SET amount = $3, updated_at = $4
        "#,
        update.user_id,
        asset_id,
        update.balance,
        update.updated_at
    )
    .execute(pool)
    .await?;

    Ok(())
}

fn parse_token_account_data(data: &[u8]) -> Result<TokenAccountData, Box<dyn std::error::Error>> {
    if data.len() < 165 {
        return Err("Invalid token account data length".into());
    }

    let mint = Pubkey::new_from_array(data[0..32].try_into()?);
    let owner = Pubkey::new_from_array(data[32..64].try_into()?);
    let amount = u64::from_le_bytes(data[64..72].try_into()?);
    let state = data[105];

    Ok(TokenAccountData {
        mint,
        owner,
        amount,
        state,
    })
}