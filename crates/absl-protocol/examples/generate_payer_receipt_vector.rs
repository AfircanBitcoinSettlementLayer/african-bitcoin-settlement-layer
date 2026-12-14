//! Emit a deterministic test-only ABSL-PAYMENT/1 vector.

use absl_protocol::receipts::{PayerPaymentReceiptV1, SignedPayerPaymentReceiptV1};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() {
    let secret_key = SecretKey::from_slice(&[2; 32]).expect("fixed test key is valid");
    let keypair = Keypair::from_secret_key(&Secp256k1::new(), &secret_key);
    let (payer_key, _) = XOnlyPublicKey::from_keypair(&keypair);
    let record = PayerPaymentReceiptV1 {
        chain_genesis_hash: hex_decode::<32>(
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        ),
        payer_key: payer_key.serialize(),
        order_id: [1; 32],
        terms_digest: [2; 32],
        payment_hash: [3; 32],
        sats_amount: 25_000,
        report_id: [4; 32],
    };
    let signed =
        SignedPayerPaymentReceiptV1::sign(record, &secret_key).expect("test payer receipt signs");
    let bytes = signed.record.encode().expect("record encodes");
    let wire = signed.encode().expect("signed receipt encodes");
    println!(
        "{{\n  \"status\": \"self-generated-draft\",\n  \"warning\": \"Test-only private key; this receipt is a payer assertion, not independent Lightning settlement proof.\",\n  \"input\": {{\n    \"chain_genesis_hash\": \"{}\",\n    \"payer_key\": \"{}\",\n    \"order_id\": \"{}\",\n    \"terms_digest\": \"{}\",\n    \"payment_hash\": \"{}\",\n    \"sats_amount\": 25000,\n    \"report_id\": \"{}\",\n    \"test_secret_key\": \"{}\"\n  }},\n  \"expected\": {{\n    \"record_length\": 214,\n    \"signed_wire_length\": 278,\n    \"record_hex\": \"{}\",\n    \"signature\": \"{}\",\n    \"signed_wire_hex\": \"{}\",\n    \"signing_digest\": \"{}\"\n  }}\n}}",
        hex(&signed.record.chain_genesis_hash),
        hex(&signed.record.payer_key),
        hex(&signed.record.order_id),
        hex(&signed.record.terms_digest),
        hex(&signed.record.payment_hash),
        hex(&signed.record.report_id),
        hex(&[2; 32]),
        hex(&bytes),
        hex(&signed.signature),
        hex(&wire),
        hex(&signed.record.signing_digest().expect("digest succeeds")),
    );
}

fn hex_decode<const N: usize>(value: &str) -> [u8; N] {
    assert_eq!(value.len(), N * 2);
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .expect("embedded chain hash is valid hex");
    }
    bytes
}
