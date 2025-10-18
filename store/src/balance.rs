use crate::Store;
use uuid::Uuid;
use chrono::{DateTime, Utc};

#[derive(Debug, Clone)]
pub struct Balance {
    pub id: Uuid,
    pub user_id: Uuid,
    pub asset_id: Uuid,
    pub amount: i64, 
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct BalanceWithAsset {
    pub balance: i64,
    pub mint_address: String,
    pub symbol: String,
    pub decimals: i32,
    pub name: String,
}

#[derive(Debug)]
pub enum BalanceError {
    NotFound,
    DatabaseError(String),
}

impl std::fmt::Display for BalanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BalanceError::NotFound => write!(f, "Balance not found"),
            BalanceError::DatabaseError(msg) => write!(f, "Database error: {}", msg),
        }
    }
}

impl std::error::Error for BalanceError {}

impl Store {
    pub async fn get_user_balances(&self, user_id: Uuid) -> Result<Vec<BalanceWithAsset>, BalanceError> {
        let balances = sqlx::query_as!(
            BalanceWithAsset,
            r#"
            SELECT 
                b.amount as balance,
                a.mint_address,
                a.symbol,
                a.decimals,
                a.name
            FROM balances b
            JOIN assets a ON b.asset_id = a.id
            WHERE b.user_id = $1 AND b.amount > 0
            ORDER BY a.symbol
            "#,
            user_id
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| BalanceError::DatabaseError(e.to_string()))?;

        Ok(balances)
    }

    pub async fn get_sol_balance(&self, user_id: Uuid) -> Result<i64, BalanceError> {
        let balance = sqlx::query!(
            r#"
            SELECT b.amount
            FROM balances b
            JOIN assets a ON b.asset_id = a.id
            WHERE b.user_id = $1 AND a.symbol = 'SOL'
            "#,
            user_id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| BalanceError::DatabaseError(e.to_string()))?;

        match balance {
            Some(record) => Ok(record.amount),
            None => Ok(0), 
        }
    }

    pub async fn update_balance(
        &self,
        user_id: Uuid,
        mint_address: &str,
        new_amount: i64,
    ) -> Result<(), BalanceError> {
       
        let asset_id = sqlx::query!(
            "SELECT id FROM assets WHERE mint_address = $1",
            mint_address
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| BalanceError::DatabaseError(e.to_string()))?;

        let asset_id = match asset_id {
            Some(record) => record.id,
            None => {
                return Err(BalanceError::DatabaseError(
                    "Asset not found".to_string()
                ));
            }
        };

        sqlx::query!(
            r#"
            INSERT INTO balances (user_id, asset_id, amount)
            VALUES ($1, $2, $3)
            ON CONFLICT (user_id, asset_id)
            DO UPDATE SET amount = $3, updated_at = NOW()
            "#,
            user_id,
            asset_id,
            new_amount
        )
        .execute(&self.pool)
        .await
        .map_err(|e| BalanceError::DatabaseError(e.to_string()))?;

        Ok(())
    }
}