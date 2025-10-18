use crate::Store;
use uuid::Uuid;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MPCKeyShare {
    pub id: Uuid,
    pub user_id: Uuid,
    pub mpc_node_id: i32,
    pub public_key: String,
    pub encrypted_key_share: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateMPCKeyShareRequest {
    pub user_id: Uuid,
    pub mpc_node_id: i32,
    pub public_key: String,
    pub encrypted_key_share: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MPCSigningRequest {
    pub user_id: Uuid,
    pub transaction_data: Vec<u8>, 
    pub session_id: String,
}

#[derive(Debug)]
pub enum MPCError {
    KeyShareNotFound,
    InvalidNodeId,
    KeyShareExists,
    DatabaseError(String),
    InvalidInput(String),
}

impl std::fmt::Display for MPCError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MPCError::KeyShareNotFound => write!(f, "MPC key share not found"),
            MPCError::InvalidNodeId => write!(f, "Invalid MPC node ID"),
            MPCError::KeyShareExists => write!(f, "Key share already exists for this user and node"),
            MPCError::DatabaseError(msg) => write!(f, "Database error: {}", msg),
            MPCError::InvalidInput(msg) => write!(f, "Invalid input: {}", msg),
        }
    }
}

impl std::error::Error for MPCError {}

impl Store {
    pub async fn create_mpc_key_share(&self, request: CreateMPCKeyShareRequest) -> Result<MPCKeyShare, MPCError> {
        if !(1..=3).contains(&request.mpc_node_id) {
            return Err(MPCError::InvalidInput("MPC node ID must be 1, 2, or 3".to_string()));
        }

        let existing = sqlx::query!(
            "SELECT id FROM keyshares WHERE user_id = $1 AND mpc_node_id = $2",
            request.user_id,
            request.mpc_node_id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| MPCError::DatabaseError(e.to_string()))?;

        if existing.is_some() {
            return Err(MPCError::KeyShareExists);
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
        .map_err(|e| MPCError::DatabaseError(e.to_string()))?;

        Ok(MPCKeyShare {
            id: keyshare_id,
            user_id: request.user_id,
            mpc_node_id: request.mpc_node_id,
            public_key: request.public_key,
            encrypted_key_share: request.encrypted_key_share,
            created_at: now,
        })
    }

    pub async fn get_user_key_shares(&self, user_id: Uuid) -> Result<Vec<MPCKeyShare>, MPCError> {
        let keyshares = sqlx::query!(
            "SELECT id, user_id, mpc_node_id, public_key, encrypted_key_share, created_at 
             FROM keyshares WHERE user_id = $1 ORDER BY mpc_node_id",
            user_id
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| MPCError::DatabaseError(e.to_string()))?;

        Ok(keyshares
            .into_iter()
            .map(|row| MPCKeyShare {
                id: row.id,
                user_id: row.user_id,
                mpc_node_id: row.mpc_node_id,
                public_key: row.public_key,
                encrypted_key_share: row.encrypted_key_share,
                created_at: row.created_at.unwrap_or_else(|| Utc::now()),
            })
            .collect())
    }

    pub async fn get_key_share_by_node(&self, user_id: Uuid, node_id: i32) -> Result<MPCKeyShare, MPCError> {
        let keyshare = sqlx::query!(
            "SELECT id, user_id, mpc_node_id, public_key, encrypted_key_share, created_at 
             FROM keyshares WHERE user_id = $1 AND mpc_node_id = $2",
            user_id, node_id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| MPCError::DatabaseError(e.to_string()))?;

        match keyshare {
            Some(row) => Ok(MPCKeyShare {
                id: row.id,
                user_id: row.user_id,
                mpc_node_id: row.mpc_node_id,
                public_key: row.public_key,
                encrypted_key_share: row.encrypted_key_share,
                created_at: row.created_at.unwrap_or_else(|| Utc::now()),
            }),
            None => Err(MPCError::KeyShareNotFound),
        }
    }

    pub async fn update_user_aggregated_public_key(&self, user_id: Uuid, public_key: &str) -> Result<(), MPCError> {
        sqlx::query!(
            "UPDATE users SET public_key = $1, updated_at = NOW() WHERE id = $2",
            public_key,
            user_id
        )
        .execute(&self.pool)
        .await
        .map_err(|e| MPCError::DatabaseError(e.to_string()))?;

        Ok(())
    }

    pub async fn user_has_complete_key_shares(&self, user_id: Uuid) -> Result<bool, MPCError> {
        let count = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM keyshares WHERE user_id = $1",
            user_id
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| MPCError::DatabaseError(e.to_string()))?;

        Ok(count == Some(3)) 
    }

    pub async fn get_user_aggregated_public_key(&self, user_id: Uuid) -> Result<Option<String>, MPCError> {
        let result = sqlx::query!(
            "SELECT public_key FROM users WHERE id = $1",
            user_id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| MPCError::DatabaseError(e.to_string()))?;

        Ok(result.and_then(|r| r.public_key))
    }
}