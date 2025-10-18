pub mod user;
pub mod balance;
pub mod asset;
pub mod keyshare;
pub mod auth;
pub mod mpc;

use sqlx::PgPool;

pub struct Store {
    pub pool: PgPool,
}

impl Store {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn run_migrations(&self) -> Result<(), sqlx::Error> {
        self.create_tables().await
    }

    async fn create_tables(&self) -> Result<(), sqlx::Error> {
        sqlx::query(r#"
            CREATE TABLE IF NOT EXISTS users (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                email VARCHAR(255) UNIQUE NOT NULL,
                password_hash VARCHAR(255) NOT NULL,
                public_key VARCHAR(255),
                created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
            )
        "#)
        .execute(&self.pool)
        .await?;

        sqlx::query(r#"
            CREATE TABLE IF NOT EXISTS assets (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                mint_address VARCHAR(255) UNIQUE NOT NULL,
                decimals INTEGER NOT NULL,
                name VARCHAR(255) NOT NULL,
                symbol VARCHAR(255) NOT NULL,
                logo_url VARCHAR(255),
                created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
            )
        "#)
        .execute(&self.pool)
        .await?;

        sqlx::query(r#"
            CREATE TABLE IF NOT EXISTS balances (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
                amount BIGINT NOT NULL DEFAULT 0,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
                UNIQUE(user_id, asset_id)
            )
        "#)
        .execute(&self.pool)
        .await?;

        sqlx::query(r#"
            CREATE TABLE IF NOT EXISTS keyshares (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                mpc_node_id INTEGER NOT NULL,
                public_key VARCHAR(255) NOT NULL,
                encrypted_key_share TEXT NOT NULL,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
                UNIQUE(user_id, mpc_node_id)
            )
        "#)
        .execute(&self.pool)
        .await?;

        self.create_indexes().await?;

        self.create_triggers().await?;

        self.insert_default_assets().await?;

        Ok(())
    }

    async fn create_indexes(&self) -> Result<(), sqlx::Error> {
        let indexes = vec![
            "CREATE INDEX IF NOT EXISTS idx_balances_user_id ON balances(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_balances_asset_id ON balances(asset_id)",
            "CREATE INDEX IF NOT EXISTS idx_keyshares_user_id ON keyshares(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)",
        ];

        for index_sql in indexes {
            sqlx::query(index_sql).execute(&self.pool).await?;
        }

        Ok(())
    }

    async fn create_triggers(&self) -> Result<(), sqlx::Error> {
        sqlx::query(r#"
            CREATE OR REPLACE FUNCTION update_updated_at_column()
            RETURNS TRIGGER AS $$
            BEGIN
                NEW.updated_at = NOW();
                RETURN NEW;
            END;
            $$ language 'plpgsql'
        "#)
        .execute(&self.pool)
        .await?;

        let triggers = vec![
            r#"
            CREATE TRIGGER update_users_updated_at 
            BEFORE UPDATE ON users 
            FOR EACH ROW EXECUTE FUNCTION update_updated_at_column()
            "#,
            r#"
            CREATE TRIGGER update_assets_updated_at 
            BEFORE UPDATE ON assets 
            FOR EACH ROW EXECUTE FUNCTION update_updated_at_column()
            "#,
            r#"
            CREATE TRIGGER update_balances_updated_at 
            BEFORE UPDATE ON balances 
            FOR EACH ROW EXECUTE FUNCTION update_updated_at_column()
            "#,
        ];

        for trigger_sql in triggers {
            let trigger_name = if trigger_sql.contains("update_users_updated_at") {
                "update_users_updated_at"
            } else if trigger_sql.contains("update_assets_updated_at") {
                "update_assets_updated_at"
            } else {
                "update_balances_updated_at"
            };

            let table_name = if trigger_sql.contains("ON users") {
                "users"
            } else if trigger_sql.contains("ON assets") {
                "assets"
            } else {
                "balances"
            };

            sqlx::query(&format!(
                "DROP TRIGGER IF EXISTS {} ON {}",
                trigger_name, table_name
            ))
            .execute(&self.pool)
            .await?;

            sqlx::query(trigger_sql).execute(&self.pool).await?;
        }

        Ok(())
    }

    async fn insert_default_assets(&self) -> Result<(), sqlx::Error> {
        sqlx::query(r#"
            INSERT INTO assets (mint_address, decimals, name, symbol) 
            VALUES ('11111111111111111111111111111112', 9, 'Solana', 'SOL')
            ON CONFLICT (mint_address) DO NOTHING
        "#)
        .execute(&self.pool)
        .await?;

        sqlx::query(r#"
            INSERT INTO assets (mint_address, decimals, name, symbol) 
            VALUES ('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', 6, 'USD Coin', 'USDC')
            ON CONFLICT (mint_address) DO NOTHING
        "#)
        .execute(&self.pool)
        .await?;

        sqlx::query(r#"
            INSERT INTO assets (mint_address, decimals, name, symbol) 
            VALUES ('Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', 6, 'Tether USD', 'USDT')
            ON CONFLICT (mint_address) DO NOTHING
        "#)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn health_check(&self) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    pub async fn get_stats(&self) -> Result<DatabaseStats, sqlx::Error> {
        let user_count = sqlx::query_scalar!("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?
            .unwrap_or(0);

        let asset_count = sqlx::query_scalar!("SELECT COUNT(*) FROM assets")
            .fetch_one(&self.pool)
            .await?
            .unwrap_or(0);

        let balance_count = sqlx::query_scalar!("SELECT COUNT(*) FROM balances WHERE amount > 0")
            .fetch_one(&self.pool)
            .await?
            .unwrap_or(0);

        Ok(DatabaseStats {
            user_count,
            asset_count,
            active_balance_count: balance_count,
        })
    }
}

#[derive(Debug)]
pub struct DatabaseStats {
    pub user_count: i64,
    pub asset_count: i64,
    pub active_balance_count: i64,
}

pub use user::{User, UserProfile, CreateUserRequest, SignInRequest, UserError};
pub use balance::{Balance, BalanceWithAsset, BalanceError};
pub use asset::{Asset, CreateAssetRequest, AssetError};
pub use keyshare::{Keyshare, CreateKeyshareRequest, KeyshareError};
pub use auth::{JwtManager, Claims, AuthError};
pub use mpc::{MPCKeyShare, CreateMPCKeyShareRequest, MPCSigningRequest, MPCError};