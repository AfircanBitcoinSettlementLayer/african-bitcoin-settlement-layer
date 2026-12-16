use absl_adapters::{
    bolt11::{Bolt11Decoder, InvoiceNetwork, decode_bolt11, preimage_matches, sign_invoice},
    lightning::{LightningInvoiceDecoder, validate_invoice_terms},
};
use absl_protocol::terms::TermsV2;
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

/// Two example invoices from the BOLT11 specification, both for 2,500
/// micro-bitcoin, signed by the specification's example node. They were not
/// made by this code.
const SPEC_WITH_SECRET: &str = "lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh";
const SPEC_OLDER: &str = "lnbc2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpuaztrnwngzn3kdzw5hydlzf03qdgm2hdq27cqv3agm2awhz5se903vruatfhq77w3ls4evs3ch9zw97j25emudupq63nyw24cg27h2rspfj9srp";
const SPEC_NODE: &str = "03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad";
const SPEC_PAYMENT_HASH: &str = "0001020304050607080900010203040506070809000102030405060708090102";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn node() -> SecretKey {
    SecretKey::from_slice(&[24; 32]).unwrap()
}

const PREIMAGE: [u8; 32] = [7; 32];

fn payment_hash() -> [u8; 32] {
    Sha256::digest(PREIMAGE).into()
}

fn invoice(network: InvoiceNetwork, sats: u64) -> String {
    sign_invoice(
        network,
        sats,
        1_797_400_000,
        60,
        payment_hash(),
        [3; 32],
        "ABSL test order",
        &node(),
    )
    .unwrap()
    .bolt11
}

#[test]
fn invoices_from_the_bolt11_specification_are_read_correctly() {
    for example in [SPEC_WITH_SECRET, SPEC_OLDER] {
        let read = decode_bolt11(example).unwrap();
        assert_eq!(read.network, InvoiceNetwork::Mainnet);
        // 2,500 micro-bitcoin.
        assert_eq!(read.invoice.amount_sats, 250_000);
        assert_eq!(hex(&read.invoice.payment_hash), SPEC_PAYMENT_HASH);
        assert_eq!(read.invoice.created_at, 1_496_314_658);
        // The examples expire after one minute.
        assert_eq!(read.invoice.expires_at, 1_496_314_658 + 60);
        // The node is not written in the invoice: it is recovered from the
        // signature, so a correct node means the signature was checked.
        assert_eq!(hex(&read.invoice.payee_node_id), SPEC_NODE);
    }
    // Upper case is the same invoice; mixed case is not an invoice.
    assert_eq!(
        decode_bolt11(&SPEC_OLDER.to_ascii_uppercase()).unwrap(),
        decode_bolt11(SPEC_OLDER).unwrap()
    );
    let mixed = format!("LNBC{}", &SPEC_OLDER[4..]);
    assert!(decode_bolt11(&mixed).is_err());
}

#[test]
fn an_invoice_this_code_signs_reads_back_exactly() {
    let created = sign_invoice(
        InvoiceNetwork::Signet,
        50_000,
        1_797_400_000,
        60,
        payment_hash(),
        [3; 32],
        "ABSL test order",
        &node(),
    )
    .unwrap();
    assert!(created.bolt11.starts_with("lntbs500000n1"));
    let read = decode_bolt11(&created.bolt11).unwrap();
    assert_eq!(read.network, InvoiceNetwork::Signet);
    assert_eq!(read.invoice.amount_sats, 50_000);
    assert_eq!(read.invoice.payment_hash, payment_hash());
    assert_eq!(read.invoice.created_at, 1_797_400_000);
    assert_eq!(read.invoice.expires_at, 1_797_400_060);
    assert_eq!(
        read.invoice.payee_node_id,
        PublicKey::from_secret_key(&Secp256k1::new(), &node()).serialize()
    );
    assert_eq!(read.invoice.payee_node_id, created.payee_node_id);
    for (network, prefix) in [
        (InvoiceNetwork::Mainnet, "lnbc"),
        (InvoiceNetwork::Testnet, "lntb"),
        (InvoiceNetwork::Regtest, "lnbcrt"),
    ] {
        let other = invoice(network, 1);
        assert!(other.starts_with(prefix));
        let read = decode_bolt11(&other).unwrap();
        assert_eq!((read.network, read.invoice.amount_sats), (network, 1));
    }
}

#[test]
fn any_changed_character_makes_the_invoice_invalid() {
    let good = invoice(InvoiceNetwork::Signet, 50_000);
    let characters: Vec<char> = good.chars().collect();
    // Every position after the "1" separator, changed to another character.
    let separator = good.rfind('1').unwrap();
    for position in (separator + 1..characters.len()).step_by(3) {
        let mut changed = characters.clone();
        changed[position] = if changed[position] == 'q' { 'p' } else { 'q' };
        let changed: String = changed.into_iter().collect();
        assert!(decode_bolt11(&changed).is_err(), "position {position}");
    }
    // A changed amount in the readable part breaks the checksum too.
    assert!(decode_bolt11(&good.replacen("500000n", "500001n", 1)).is_err());
    for junk in [
        "",
        "lntbs",
        "lntbs-absl-daemon-run",
        "not an invoice",
        "lntbs500000n1",
    ] {
        assert!(decode_bolt11(junk).is_err(), "{junk}");
    }
}

#[test]
fn the_decoder_only_accepts_its_own_network_and_the_terms_must_match() {
    let signet = Bolt11Decoder {
        network: InvoiceNetwork::Signet,
    };
    assert!(signet.decode_and_verify(SPEC_OLDER).is_err());
    let read = signet
        .decode_and_verify(&invoice(InvoiceNetwork::Signet, 50_000))
        .unwrap();
    let terms = TermsV2 {
        chain_genesis_hash: [1; 32],
        order_id: [2; 32],
        invoice_payment_hash: payment_hash(),
        sats_amount: 50_000,
        invoice_created_at: 1_797_400_000,
        invoice_expiry: 1_797_400_060,
        window_seconds: 900,
        refund_onchain_commit: [4; 32],
        collateral_set_hash: [5; 32],
        collateral_policy_hash: [6; 32],
        provider_key_epoch: 1,
        log_key_ref: PublicKey::from_secret_key(&Secp256k1::new(), &node())
            .x_only_public_key()
            .0
            .serialize(),
        ln_payee_node_id: PublicKey::from_secret_key(&Secp256k1::new(), &node()).serialize(),
        parameter_set_hash: [9; 32],
    };
    validate_invoice_terms(&read, &terms).unwrap();
    // Terms that name another amount, payment hash, expiry or node do not
    // match the invoice.
    let other_node = SecretKey::from_slice(&[25; 32]).unwrap();
    for changed in [
        TermsV2 {
            sats_amount: 50_001,
            ..terms.clone()
        },
        TermsV2 {
            invoice_payment_hash: [8; 32],
            ..terms.clone()
        },
        TermsV2 {
            invoice_expiry: 1_797_400_061,
            ..terms.clone()
        },
        TermsV2 {
            ln_payee_node_id: PublicKey::from_secret_key(&Secp256k1::new(), &other_node)
                .serialize(),
            ..terms.clone()
        },
    ] {
        assert!(validate_invoice_terms(&read, &changed).is_err());
    }
}

#[test]
fn only_the_preimage_proves_the_invoice_was_paid() {
    let read = decode_bolt11(&invoice(InvoiceNetwork::Signet, 50_000)).unwrap();
    assert!(preimage_matches(&PREIMAGE, &read.invoice.payment_hash));
    assert!(!preimage_matches(&[8; 32], &read.invoice.payment_hash));
    // The payment hash itself is public and proves nothing.
    assert!(!preimage_matches(
        &read.invoice.payment_hash,
        &read.invoice.payment_hash
    ));
}
