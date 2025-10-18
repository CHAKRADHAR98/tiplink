use crate::Store;
use uuid::Uuid;
use chrono::{DateTime, Utc};

#[derive(Debug, Clone)]
pub struct Keyshare {
    pub id: Uuid,
    pub user_id: Uuid,
    pub mpc_node_id: i32,
    pub public_key: String,
    pub encrypted_key_share: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug)]
pub struct CreateKeyshareRequest {
    pub user_id: Uuid,
    pub mpc_node_id: i32,
    pub public_key: String,
    pub encrypted_key_share: String,
}

#[derive(Debug)]
pub enum KeyshareError {
    AlreadyExists,
    NotFound,
    InvalidInput(String),
    DatabaseError(String),
}

impl std::fmt::Display for KeyshareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyshareError::AlreadyExists => write!(f, "Keyshare already exists for this user and node"),
            KeyshareError::NotFound => write!(f, "Keyshare not found"),
            KeyshareError::InvalidInput(msg) => write!(f, "Invalid input: {}", msg),
            KeyshareError::DatabaseError(msg) => write!(f, "Database error: {}", msg),
        }
    }
}

impl std::error::Error for KeyshareError {}

impl Store {
    pub async fn create_keyshare(&self, request: CreateKeyshareRequest) -> Result<Keyshare, KeyshareError> {
        if !(1..=3).contains(&request.mpc_node_id) {
            return Err(KeyshareError::InvalidInput("MPC node ID must be 1, 2, or 3".to_string()));
        }

        let existing = sqlx::query!(
            "SELECT id FROM keyshares WHERE user_id = $1 AND mpc_node_id = $2",
            request.user_id,
            request.mpc_node_id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KeyshareError::DatabaseError(e.to_string()))?;

        if existing.is_some() {
            return Err(KeyshareError::AlreadyExists);
        }

        let keyshare_id = Uuid::new_v4();
        let now = Utc::now();

        sqlx::query!(
            r#"
            INSERT INTO keyshares (id, user_id, mpc_node_id, public_key, encrypted_key_share, created_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
            keyshare_id,
            request.user_id,
            request.mpc_node_id,
            request.public_key,
            request.encrypted_key_share,
            now
        )
        .execute(&self.pool)
        .await
        .map_err(|e| KeyshareError::DatabaseError(e.to_string()))?;

        Ok(Keyshare {
            id: keyshare_id,
            user_id: request.user_id,
            mpc_node_id: request.mpc_node_id,
            public_key: request.public_key,
            encrypted_key_share: request.encrypted_key_share,
            created_at: now,
        })
    }

    pub async fn get_user_keyshares(&self, user_id: Uuid) -> Result<Vec<Keyshare>, KeyshareError> {
        let keyshare_rows = sqlx::query!(
            "SELECT id, user_id, mpc_node_id, public_key, encrypted_key_share, created_at FROM keyshares WHERE user_id = $1 ORDER BY mpc_node_id",
            user_id
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| KeyshareError::DatabaseError(e.to_string()))?;

        let keyshares = keyshare_rows
            .into_iter()
            .map(|row| Keyshare {
                id: row.id,
                user_id: row.user_id,
                mpc_node_id: row.mpc_node_id,
                public_key: row.public_key,
                encrypted_key_share: row.encrypted_key_share,
                created_at: row.created_at.unwrap_or_else(|| Utc::now()),
            })
            .collect();

        Ok(keyshares)
    }

    pub async fn get_keyshare_by_node(&self, user_id: Uuid, mpc_node_id: i32) -> Result<Keyshare, KeyshareError> {
        let keyshare_row = sqlx::query!(
            "SELECT id, user_id, mpc_node_id, public_key, encrypted_key_share, created_at FROM keyshares WHERE user_id = $1 AND mpc_node_id = $2",
            user_id,
            mpc_node_id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KeyshareError::DatabaseError(e.to_string()))?;

        let keyshare_row = keyshare_row.ok_or(KeyshareError::NotFound)?;

        Ok(Keyshare {
            id: keyshare_row.id,
            user_id: keyshare_row.user_id,
            mpc_node_id: keyshare_row.mpc_node_id,
            public_key: keyshare_row.public_key,
            encrypted_key_share: keyshare_row.encrypted_key_share,
            created_at: keyshare_row.created_at.unwrap_or_else(|| Utc::now()),
        })
    }

    pub async fn get_user_public_key(&self, user_id: Uuid) -> Result<Option<String>, KeyshareError> {
        let keyshare = sqlx::query!(
            "SELECT public_key FROM keyshares WHERE user_id = $1 LIMIT 1",
            user_id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| KeyshareError::DatabaseError(e.to_string()))?;

        Ok(keyshare.map(|k| k.public_key))
    }
}