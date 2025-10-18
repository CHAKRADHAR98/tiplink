use dashmap::DashMap;
use std::sync::Arc;
use uuid::Uuid;
use chrono::{DateTime, Utc, Duration};
use crate::jupiter_client::{JupiterQuoteResponse, StoredQuote};

#[derive(Clone)]
pub struct QuoteStorage {
    quotes: Arc<DashMap<Uuid, StoredQuote>>,
}

impl QuoteStorage {
    pub fn new() -> Self {
        Self {
            quotes: Arc::new(DashMap::new()),
        }
    }

    pub fn store_quote(&self, quote_response: JupiterQuoteResponse, user_id: Uuid) -> Uuid {
        let quote_id = Uuid::new_v4();
        let stored_quote = StoredQuote {
            id: quote_id,
            quote_response,
            user_id,
            created_at: Utc::now(),
        };

        self.quotes.insert(quote_id, stored_quote);
        quote_id
    }

    pub fn get_quote(&self, quote_id: Uuid, user_id: Uuid) -> Option<StoredQuote> {
        eprintln!("DEBUG: Looking for quote ID: {}, User: {}", quote_id, user_id);
        eprintln!("DEBUG: Total quotes in storage: {}", self.quotes.len());
    
        self.quotes.get(&quote_id).and_then(|entry| {
            let quote = entry.value();
            eprintln!("DEBUG: Found quote, checking ownership and expiration");
            eprintln!("DEBUG: Quote user: {}, Request user: {}", quote.user_id, user_id);
    
            if quote.user_id == user_id {
                let five_minutes_ago = Utc::now() - Duration::minutes(5);
                let is_expired = quote.created_at <= five_minutes_ago;
                eprintln!("DEBUG: Quote created: {}, Expires after: {}, Is expired: {}", 
                     quote.created_at, five_minutes_ago, is_expired);
    
                if quote.created_at > five_minutes_ago {
                    eprintln!("DEBUG: Quote is valid, returning");
                    Some(quote.clone())
                } else {
                    eprintln!("DEBUG: Quote expired, removing");
                    drop(entry);
                    self.quotes.remove(&quote_id);
                    None
                }
            } else {
                eprintln!("DEBUG: Quote belongs to different user");
                None
            }
        })
    }

    pub fn remove_quote(&self, quote_id: Uuid) {
        self.quotes.remove(&quote_id);
    }

    pub fn cleanup_expired_quotes(&self) {
        let five_minutes_ago = Utc::now() - Duration::minutes(5);
        
        self.quotes.retain(|_, quote| {
            quote.created_at > five_minutes_ago
        });
    }

    pub fn len(&self) -> usize {
        self.quotes.len()
    }
}

impl Default for QuoteStorage {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jupiter_client::JupiterQuoteResponse;

    fn create_test_quote() -> JupiterQuoteResponse {
        JupiterQuoteResponse {
            input_mint: "So11111111111111111111111111111111111111112".to_string(),
            in_amount: "1000000".to_string(),
            output_mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".to_string(),
            out_amount: "125630".to_string(),
            other_amount_threshold: "125002".to_string(),
            swap_mode: "ExactIn".to_string(),
            slippage_bps: 50,
            platform_fee: None,
            price_impact_pct: "0".to_string(),
            route_plan: vec![],
            context_slot: Some(12345),
            time_taken: Some(1.5),
        }
    }

    #[test]
    fn test_store_and_retrieve_quote() {
        let storage = QuoteStorage::new();
        let user_id = Uuid::new_v4();
        let quote = create_test_quote();

        let quote_id = storage.store_quote(quote.clone(), user_id);
        let retrieved = storage.get_quote(quote_id, user_id);

        assert!(retrieved.is_some());
        let retrieved_quote = retrieved.unwrap();
        assert_eq!(retrieved_quote.id, quote_id);
        assert_eq!(retrieved_quote.user_id, user_id);
        assert_eq!(retrieved_quote.quote_response.input_mint, quote.input_mint);
    }

    #[test]
    fn test_user_isolation() {
        let storage = QuoteStorage::new();
        let user1 = Uuid::new_v4();
        let user2 = Uuid::new_v4();
        let quote = create_test_quote();

        let quote_id = storage.store_quote(quote, user1);
        
        assert!(storage.get_quote(quote_id, user1).is_some());
        
        assert!(storage.get_quote(quote_id, user2).is_none());
    }

    #[test]
    fn test_cleanup() {
        let storage = QuoteStorage::new();
        let user_id = Uuid::new_v4();
        let quote = create_test_quote();

        storage.store_quote(quote, user_id);
        assert_eq!(storage.len(), 1);

        storage.cleanup_expired_quotes();
        assert_eq!(storage.len(), 1);
    }
}
