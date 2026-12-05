use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::sha256::Digest;
use nunchi_coins::{CoinId, CoinOperation, Transaction};
use nunchi_common::Address;
use nunchi_crypto::PrivateKey;

fn build_transfer_fixture() -> (PrivateKey, Address, Address, CoinId, u128, u64, Transaction) {
    let priv_key = PrivateKey::from_seed(42);
    let pub_key = priv_key.public_key();
    let from = Address::external(&pub_key);

    let mut coin_bytes = [0u8; 32];
    coin_bytes[31] = 1;
    let coin = CoinId::from(Digest::from(coin_bytes));

    let to_priv = PrivateKey::from_seed(99);
    let to = Address::external(&to_priv.public_key());
    let amount = 1000u128;
    let nonce = 0u64;

    let transaction = Transaction::sign(
        &priv_key,
        nonce,
        CoinOperation::Transfer {
            coin,
            from: from.clone(),
            to: to.clone(),
            amount,
        },
    );
    transaction
        .verify()
        .expect("generated fixture transaction must verify");
    (priv_key, from, to, coin, amount, nonce, transaction)
}

fn main() {
    println!("=== Nunchi Wallet Extension Test Fixtures ===\n");

    let (priv_key, from, to, coin, amount, nonce, transaction) = build_transfer_fixture();
    let pub_key = priv_key.public_key();

    println!("Test Key (seed=42):");
    println!("  Private Key: {}", hex::encode(priv_key.encode()));
    println!("  Public Key:  {}", hex::encode(pub_key.encode()));
    println!("  Address:     {}", from.to_bech32());
    println!();

    let transaction_bytes = transaction.encode();
    let digest = transaction.digest();

    println!("Test Transfer:");
    println!("  Nonce:       {}", nonce);
    println!("  Coin:        {}", hex::encode(coin.encode()));
    println!("  From:        {}", from.to_bech32());
    println!("  To:          {}", to.to_bech32());
    println!("  Amount:      {}", amount);
    println!();
    println!("  Signed Tx:   {}", hex::encode(&transaction_bytes));
    println!("  Digest:      {}", hex::encode(digest.as_ref()));
    println!();

    let reimported = PrivateKey::decode(priv_key.encode()).expect("reimport");
    let reimported_pub = reimported.public_key();
    let reimported_addr = Address::external(&reimported_pub);
    println!("Re-import Check:");
    println!(
        "  Address matches: {}",
        reimported_addr.to_bech32() == from.to_bech32()
    );
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_fixture_roundtrips_and_verifies() {
        let (_, _, _, _, _, _, tx) = build_transfer_fixture();
        let encoded = tx.encode();
        let decoded = Transaction::decode(encoded).expect("decode fixture");
        assert_eq!(decoded.verify(), Ok(()));
    }
}
