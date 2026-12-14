use serde::{Serialize,Deserialize};
use ring::signature::{Ed25519KeyPair, Signature, UnparsedPublicKey, ED25519};
#[allow(unused_imports)]
use rand::Rng;
use crate::types::address::Address;

/// A simple account-based transaction: `sender` pays `value` to `receiver`.
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct Transaction {
    pub sender: Address,
    pub receiver: Address,
    pub value: u64,
}

/// A transaction together with its Ed25519 signature and the signer's public key.
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct SignedTransaction {
    pub transaction: Transaction,
    pub signature: Vec<u8>,
    pub public_key: Vec<u8>,
}

impl SignedTransaction {
    /// Sign `t` with `key` and package it with the signature and public key.
    pub fn from_transaction(t: Transaction, key: &Ed25519KeyPair) -> SignedTransaction {
        use ring::signature::KeyPair;
        let signature = sign(&t, key).as_ref().to_vec();
        let public_key = key.public_key().as_ref().to_vec();
        SignedTransaction { transaction: t, signature, public_key }
    }

    /// True if the stored signature is valid for the stored transaction and public key.
    pub fn verify(&self) -> bool {
        verify(&self.transaction, &self.public_key, &self.signature)
    }
}

/// Create digital signature of a transaction
pub fn sign(t: &Transaction, key: &Ed25519KeyPair) -> Signature {
    let message = bincode::serialize(t).expect("transaction serialization failed");
    key.sign(&message)
}

/// Verify digital signature of a transaction, using public key instead of secret key
pub fn verify(t: &Transaction, public_key: &[u8], signature: &[u8]) -> bool {
    let message = match bincode::serialize(t) {
        Ok(m) => m,
        Err(_) => return false,
    };
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&message, signature)
        .is_ok()
}

#[cfg(any(test, test_utilities))]
pub fn generate_random_transaction() -> Transaction {
    let mut rng = rand::thread_rng();
    let sender: [u8; 20] = rng.gen();
    let receiver: [u8; 20] = rng.gen();
    Transaction {
        sender: Address::from(sender),
        receiver: Address::from(receiver),
        value: rng.gen(),
    }
}

// DO NOT CHANGE THIS COMMENT, IT IS FOR AUTOGRADER. BEFORE TEST

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::key_pair;
    use ring::signature::KeyPair;


    #[test]
    fn sign_verify() {
        let t = generate_random_transaction();
        let key = key_pair::random();
        let signature = sign(&t, &key);
        assert!(verify(&t, key.public_key().as_ref(), signature.as_ref()));
    }
    #[test]
    fn sign_verify_two() {
        let t = generate_random_transaction();
        let key = key_pair::random();
        let signature = sign(&t, &key);
        let key_2 = key_pair::random();
        let t_2 = generate_random_transaction();
        assert!(!verify(&t_2, key.public_key().as_ref(), signature.as_ref()));
        assert!(!verify(&t, key_2.public_key().as_ref(), signature.as_ref()));
    }
    #[test]
    fn signed_transaction_roundtrip() {
        let key = key_pair::random();
        let st = SignedTransaction::from_transaction(generate_random_transaction(), &key);
        assert!(st.verify());
    }
    #[test]
    fn tampered_value_fails() {
        let key = key_pair::random();
        let mut st = SignedTransaction::from_transaction(generate_random_transaction(), &key);
        st.transaction.value = st.transaction.value.wrapping_add(1);
        assert!(!st.verify());
    }
    #[test]
    fn random_transactions_differ() {
        let a = bincode::serialize(&generate_random_transaction()).unwrap();
        let b = bincode::serialize(&generate_random_transaction()).unwrap();
        assert_ne!(a, b);
    }
}

// DO NOT CHANGE THIS COMMENT, IT IS FOR AUTOGRADER. AFTER TEST