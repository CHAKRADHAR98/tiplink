#![allow(non_snake_case)]

use curv::elliptic::curves::{Ed25519, Point, Scalar};
use multi_party_eddsa::protocols::ExpandedKeyPair;
use multi_party_eddsa::protocols::musig2::{self, PrivatePartialNonces, PublicPartialNonces};
use solana_sdk::signature::{Keypair, Signature, Signer, SignerError};
use solana_sdk::{hash::Hash, pubkey::Pubkey, transaction::Transaction};

use crate::error::Error;
use crate::serialization::{AggMessage1, PartialSignature, SecretAggStepOne};

pub fn key_agg(keys: Vec<Pubkey>, key: Option<Pubkey>) -> Result<musig2::PublicKeyAgg, Error> {
    let convert_keys = |k: Pubkey| {
        Point::from_bytes(&k.to_bytes()).map_err(|e| Error::DeserializationFailed {
            error: Box::new(e),
            field_name: "keys",
        })
    };
    let keys: Vec<_> = keys
        .into_iter()
        .map(convert_keys)
        .collect::<Result<_, _>>()?;
    let key = key
        .map(convert_keys)
        .unwrap_or_else(|| Ok(keys[0].clone()))?;
    musig2::PublicKeyAgg::key_aggregation_n(keys, &key).ok_or(Error::KeyPairIsNotInKeys)
}

pub fn step_one(keypair: Keypair) -> (AggMessage1, SecretAggStepOne) {
    let extended_kepair = ExpandedKeyPair::create_from_private_key(*keypair.secret_bytes());
    let (private_nonces, public_nonces) = musig2::generate_partial_nonces(&extended_kepair, None);

    (
        AggMessage1 {
            sender: keypair.pubkey(),
            public_nonces: public_nonces.clone(),
        },
        SecretAggStepOne {
            private_nonces,
            public_nonces,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn step_two(
    keypair: Keypair,
    mut transaction: Transaction,
    recent_blockhash: Hash,
    keys: Vec<Pubkey>,
    first_messages: Vec<AggMessage1>,
    secret_state: SecretAggStepOne,
) -> Result<PartialSignature, Error> {
    let other_nonces: Vec<_> = first_messages
        .into_iter()
        .map(|msg1| msg1.public_nonces.R)
        .collect();

    let aggkey = key_agg(keys, Some(keypair.pubkey()))?;
    let aggpubkey_bytes = aggkey.agg_public_key.to_bytes(true);
    let aggpubkey_array: [u8; 32] = aggpubkey_bytes
        .as_ref()
        .try_into()
        .expect("agg_public_key bytes should be 32 bytes");
    let aggpubkey = Pubkey::new_from_array(aggpubkey_array);
    let extended_kepair = ExpandedKeyPair::create_from_private_key(*keypair.secret_bytes());

    if transaction.message.account_keys.is_empty()
        || transaction.message.account_keys[0] != aggpubkey
    {
        return Err(Error::InvalidTransaction);
    }
    
    let signer = PartialSigner {
        signer_private_nonce: secret_state.private_nonces,
        signer_public_nonce: secret_state.public_nonces,
        other_nonces,
        extended_kepair,
        aggregated_pubkey: aggkey,
    };
    
    transaction.sign(&[&signer], recent_blockhash);
    let sig = transaction.signatures[0];
    Ok(PartialSignature(sig))
}

pub fn sign_and_broadcast(
    mut transaction: Transaction,
    recent_block_hash: Hash,
    keys: Vec<Pubkey>,
    signatures: Vec<PartialSignature>,
) -> Result<Transaction, Error> {
    let aggkey = key_agg(keys, None)?;
    let aggpubkey_bytes = aggkey.agg_public_key.to_bytes(true);
    let aggpubkey_array: [u8; 32] = aggpubkey_bytes
        .as_ref()
        .try_into()
        .expect("agg_public_key bytes should be 32 bytes");
    
    if !signatures[1..]
        .iter()
        .map(|s| &s.0.as_ref()[..32])
        .all(|s| s == &signatures[0].0.as_ref()[..32])
    {
        return Err(Error::MismatchMessages);
    }
    
    let deserialize_R = |s| {
        Point::from_bytes(s).map_err(|e| Error::DeserializationFailed {
            error: Box::new(e),
            field_name: "signatures",
        })
    };
    
    let deserialize_s = |s| {
        Scalar::from_bytes(s).map_err(|e| Error::DeserializationFailed {
            error: Box::new(e),
            field_name: "signatures",
        })
    };

    let first_sig = musig2::PartialSignature {
        R: deserialize_R(&signatures[0].0.as_ref()[..32])?,
        my_partial_s: deserialize_s(&signatures[0].0.as_ref()[32..])?,
    };

    let partial_sigs: Vec<_> = signatures[1..]
        .iter()
        .map(|s| deserialize_s(&s.0.as_ref()[32..]))
        .collect::<Result<_, _>>()?;

    let full_sig = musig2::aggregate_partial_signatures(&first_sig, &partial_sigs);

    let mut sig_bytes = [0u8; 64];
    sig_bytes[..32].copy_from_slice(&*full_sig.R.to_bytes(true));
    sig_bytes[32..].copy_from_slice(&full_sig.s.to_bytes());
    let sig = Signature::from(sig_bytes);

    transaction.message.recent_blockhash = recent_block_hash;
    assert_eq!(transaction.signatures.len(), 1);
    transaction.signatures[0] = sig;

    if transaction.verify().is_err() {
        return Err(Error::InvalidSignature);
    }
    Ok(transaction)
}

struct PartialSigner {
    signer_private_nonce: PrivatePartialNonces,
    signer_public_nonce: PublicPartialNonces,
    other_nonces: Vec<[Point<Ed25519>; 2]>,
    extended_kepair: ExpandedKeyPair,
    aggregated_pubkey: musig2::PublicKeyAgg,
}

impl Signer for PartialSigner {
    fn try_pubkey(&self) -> Result<Pubkey, SignerError> {
        let pubkey_bytes = self.aggregated_pubkey.agg_public_key.to_bytes(true);
        let pubkey_array: [u8; 32] = pubkey_bytes
            .as_ref()
            .try_into()
            .map_err(|_| SignerError::Custom("Invalid public key length".to_string()))?;
        Ok(Pubkey::new_from_array(pubkey_array))
    }

    fn try_sign_message(&self, message: &[u8]) -> Result<Signature, SignerError> {
        let sig = musig2::partial_sign(
            &self.other_nonces,
            self.signer_private_nonce.clone(),
            self.signer_public_nonce.clone(),
            &self.aggregated_pubkey,
            &self.extended_kepair,
            message,
        );
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&*sig.R.to_bytes(true));
        sig_bytes[32..].copy_from_slice(&sig.my_partial_s.to_bytes());
        Ok(Signature::from(sig_bytes))
    }

    fn is_interactive(&self) -> bool {
        false
    }
}