//! Live demo of Part 1: two wallets, a signed payment, and tamper detection.
//!
//! Run with:  cargo run --bin demo

#![allow(warnings)]
#[macro_use]
extern crate hex_literal;

// Reuse the project's own code from src/types (address, key pair, transaction).
#[path = "../types/mod.rs"]
mod types;

use ring::signature::KeyPair;
use types::address::Address;
use types::key_pair;
use types::transaction::{SignedTransaction, Transaction};

fn line() {
    println!("{}", "-".repeat(64));
}

/// What a network node does with an incoming transaction:
///   1. the signature must be valid for the attached public key, and
///   2. the attached public key must belong to the sender address.
fn check(label: &str, st: &SignedTransaction) {
    let sig_ok = st.verify();
    let owner_ok = Address::from_public_key_bytes(&st.public_key) == st.transaction.sender;
    let verdict = if sig_ok && owner_ok { "ACCEPTED" } else { "REJECTED" };
    println!(
        "  {:<38} signature {:<5} | sender owns key {:<5} => {}",
        label,
        if sig_ok { "OK" } else { "BAD" },
        if owner_ok { "YES" } else { "NO" },
        verdict
    );
}

fn main() {
    line();
    println!(" STEP 1  Create two wallets (Ed25519 key pairs)");
    line();
    let alice_key = key_pair::random();
    let bob_key = key_pair::random();
    let alice = Address::from_public_key_bytes(alice_key.public_key().as_ref());
    let bob = Address::from_public_key_bytes(bob_key.public_key().as_ref());
    println!("  Alice public key : {}", hex::encode(alice_key.public_key().as_ref()));
    println!("  Alice address    : {}", alice);
    println!("  Bob   public key : {}", hex::encode(bob_key.public_key().as_ref()));
    println!("  Bob   address    : {}", bob);
    println!("  (address = last 20 bytes of SHA-256(public key))");

    line();
    println!(" STEP 2  Alice pays Bob 10 coins and signs it with her private key");
    line();
    let tx = Transaction { sender: alice, receiver: bob, value: 10 };
    let signed = SignedTransaction::from_transaction(tx, &alice_key);
    println!("  Transaction : {} -> {}  value = {}", signed.transaction.sender, signed.transaction.receiver, signed.transaction.value);
    println!("  Bytes signed: {}", hex::encode(bincode::serialize(&signed.transaction).unwrap()));
    println!("  Signature   : {}", hex::encode(&signed.signature));

    line();
    println!(" STEP 3  The network verifies each transaction it receives");
    line();
    check("Original payment (10 coins)", &signed);

    // Attack 1: change the amount after signing
    let mut changed_amount = signed.clone();
    changed_amount.transaction.value = 1000;
    check("Attack: amount changed to 1000", &changed_amount);

    // Attack 2: redirect the payment to a different receiver
    let mallory_key = key_pair::random();
    let mallory = Address::from_public_key_bytes(mallory_key.public_key().as_ref());
    let mut redirected = signed.clone();
    redirected.transaction.receiver = mallory;
    check("Attack: receiver changed to Mallory", &redirected);

    // Attack 3: Mallory forges a payment from Alice using her own key
    let forged = SignedTransaction::from_transaction(
        Transaction { sender: alice, receiver: mallory, value: 500 },
        &mallory_key,
    );
    check("Attack: Mallory signs as Alice", &forged);

    // Attack 4: flip one bit of the signature
    let mut bad_sig = signed.clone();
    bad_sig.signature[0] ^= 0x01;
    check("Attack: one bit of signature flipped", &bad_sig);

    line();
    println!(" Result: only the genuine, unmodified payment from Alice is accepted.");
    line();
}
