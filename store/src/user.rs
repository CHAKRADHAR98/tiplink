use crate::Store;
use crate::auth::{hash_password, verify_password};
use uuid::Uuid;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub password_hash: String,
    pub public_key: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateUserRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct SignInRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct UserProfile {
    pub id: Uuid,
    pub email: String,
    pub public_key: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug)]
pub enum UserError {
    UserExists,
    UserNotFound,
    InvalidCredentials,
    InvalidInput(String),
    DatabaseError(String),
    PasswordHashError,
}

impl std::fmt::Display for UserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UserError::UserExists => write!(f, "User already exists"),
            UserError::UserNotFound => write!(f, "User not found"),
            UserError::InvalidCredentials => write!(f, "Invalid credentials"),
            UserError::InvalidInput(msg) => write!(f, "Invalid input: {}", msg),
            UserError::DatabaseError(msg) => write!(f, "Database error: {}", msg),
            UserError::PasswordHashError => write!(f, "Password hashing failed"),
        }
    }
}

impl std::error::Error for UserError {}

impl Store {
    pub async fn create_user(&self, request: CreateUserRequest) -> Result<UserProfile, UserError> {
        if !request.email.contains('@') {
            return Err(UserError::InvalidInput("Invalid email format".to_string()));
        }

        if request.password.len() < 6 {
            return Err(UserError::InvalidInput("Password must be at least 6 characters".to_string()));
        }

        let existing_user = sqlx::query!(
            "SELECT id FROM users WHERE email = $1",
            request.email
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| UserError::DatabaseError(e.to_string()))?;

        if existing_user.is_some() {
            return Err(UserError::UserExists);
        }

        let password_hash = hash_password(&request.password)
            .map_err(|_| UserError::PasswordHashError)?;

        let user_id = Uuid::new_v4();
        let created_at = Utc::now();

        sqlx::query!(
            "INSERT INTO users (id, email, password_hash, created_at, updated_at) VALUES ($1, $2, $3, $4, $5)",
            user_id,
            request.email,
            password_hash,
            created_at,
            created_at
        )
        .execute(&self.pool)
        .await
        .map_err(|e| UserError::DatabaseError(e.to_string()))?;

        Ok(UserProfile {
            id: user_id,
            email: request.email,
            public_key: None,
            created_at,
        })
    }

    pub async fn authenticate_user(&self, request: SignInRequest) -> Result<UserProfile, UserError> {
        let user_row = sqlx::query!(
            "SELECT id, email, password_hash, public_key, created_at, updated_at FROM users WHERE email = $1",
            request.email
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| UserError::DatabaseError(e.to_string()))?;

        let user_row = user_row.ok_or(UserError::InvalidCredentials)?;

        if !verify_password(&request.password, &user_row.password_hash) {
            return Err(UserError::InvalidCredentials);
        }

        Ok(UserProfile {
            id: user_row.id,
            email: user_row.email,
            public_key: user_row.public_key,
            created_at: user_row.created_at.unwrap_or_else(|| Utc::now()),
        })
    }

    pub async fn get_user_by_id(&self, user_id: Uuid) -> Result<UserProfile, UserError> {
        let user_row = sqlx::query!(
            "SELECT id, email, password_hash, public_key, created_at, updated_at FROM users WHERE id = $1",
            user_id
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| UserError::DatabaseError(e.to_string()))?;

        let user_row = user_row.ok_or(UserError::UserNotFound)?;

        Ok(UserProfile {
            id: user_row.id,
            email: user_row.email,
            public_key: user_row.public_key,
            created_at: user_row.created_at.unwrap_or_else(|| Utc::now()),
        })
    }

    pub async fn update_user_public_key(&self, user_id: Uuid, public_key: &str) -> Result<(), UserError> {
        sqlx::query!(
            "UPDATE users SET public_key = $1, updated_at = NOW() WHERE id = $2",
            public_key,
            user_id
        )
        .execute(&self.pool)
        .await
        .map_err(|e| UserError::DatabaseError(e.to_string()))?;

        Ok(())
    }

    pub async fn get_user_by_email(&self, email: &str) -> Result<Option<UserProfile>, UserError> {
        let user_row = sqlx::query!(
            "SELECT id, email, password_hash, public_key, created_at, updated_at FROM users WHERE email = $1",
            email
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| UserError::DatabaseError(e.to_string()))?;

        Ok(user_row.map(|u| UserProfile {
            id: u.id,
            email: u.email,
            public_key: u.public_key,
            created_at: u.created_at.unwrap_or_else(|| Utc::now()),
        }))
    }
}