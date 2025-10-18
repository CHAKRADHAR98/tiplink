use crate::Store;
use uuid::Uuid;
use chrono::{DateTime, Utc};

#[derive(Debug, Clone)]
pub struct Asset {
    pub id: Uuid,
    pub mint_address: String,
    pub decimals: i32,
    pub name: String,
    pub symbol: String,
    pub logo_url: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug)]
pub struct CreateAssetRequest {
    pub mint_address: String,
    pub decimals: i32,
    pub name: String,
    pub symbol: String,
    pub logo_url: Option<String>,
}

#[derive(Debug)]
pub enum AssetError {
    AssetExists,
    NotFound,
    InvalidInput(String),
    DatabaseError(String),
}

impl std::fmt::Display for AssetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssetError::AssetExists => write!(f, "Asset already exists"),
            AssetError::NotFound => write!(f, "Asset not found"),
            AssetError::InvalidInput(msg) => write!(f, "Invalid input: {}", msg),
            AssetError::DatabaseError(msg) => write!(f, "Database error: {}", msg),
        }
    }
}

impl std::error::Error for AssetError {}

impl Store {
    pub async fn create_asset(&self, request: CreateAssetRequest) -> Result<Asset, AssetError> {
        if request.mint_address.is_empty() || request.mint_address.len() > 44 {
            return Err(AssetError::InvalidInput("Invalid mint address".to_string()));
        }

        let existing = sqlx::query!(
            "SELECT id FROM assets WHERE mint_address = $1",
            request.mint_address
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AssetError::DatabaseError(e.to_string()))?;

        if existing.is_some() {
            return Err(AssetError::AssetExists);
        }

        let asset_id = Uuid::new_v4();
        let now = Utc::now();

        sqlx::query!(
            r#"
            INSERT INTO assets (id, mint_address, decimals, name, symbol, logo_url, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
            asset_id,
            request.mint_address,
            request.decimals,
            request.name,
            request.symbol,
            request.logo_url,
            now,
            now
        )
        .execute(&self.pool)
        .await
        .map_err(|e| AssetError::DatabaseError(e.to_string()))?;

        Ok(Asset {
            id: asset_id,
            mint_address: request.mint_address,
            decimals: request.decimals,
            name: request.name,
            symbol: request.symbol,
            logo_url: request.logo_url,
            created_at: now,
            updated_at: now,
        })
    }

    pub async fn get_asset_by_mint(&self, mint_address: &str) -> Result<Asset, AssetError> {
        let asset_row = sqlx::query!(
            "SELECT id, mint_address, decimals, name, symbol, logo_url, created_at, updated_at FROM assets WHERE mint_address = $1",
            mint_address
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AssetError::DatabaseError(e.to_string()))?;

        let asset_row = asset_row.ok_or(AssetError::NotFound)?;

        Ok(Asset {
            id: asset_row.id,
            mint_address: asset_row.mint_address,
            decimals: asset_row.decimals,
            name: asset_row.name,
            symbol: asset_row.symbol,
            logo_url: asset_row.logo_url,
            created_at: asset_row.created_at.unwrap_or_else(|| Utc::now()),
            updated_at: asset_row.updated_at.unwrap_or_else(|| Utc::now()),
        })
    }

    pub async fn get_all_assets(&self) -> Result<Vec<Asset>, AssetError> {
        let asset_rows = sqlx::query!(
            "SELECT id, mint_address, decimals, name, symbol, logo_url, created_at, updated_at FROM assets ORDER BY symbol"
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AssetError::DatabaseError(e.to_string()))?;

        let assets = asset_rows
            .into_iter()
            .map(|row| Asset {
                id: row.id,
                mint_address: row.mint_address,
                decimals: row.decimals,
                name: row.name,
                symbol: row.symbol,
                logo_url: row.logo_url,
                created_at: row.created_at.unwrap_or_else(|| Utc::now()),
                updated_at: row.updated_at.unwrap_or_else(|| Utc::now()),
            })
            .collect();

        Ok(assets)
    }
}