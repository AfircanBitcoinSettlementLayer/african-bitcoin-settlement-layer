use absl_protocol::{
    errors::ProtocolError,
    invoice_binding::InvoiceBindingV1,
    order_intent::{OrderIntentV1, SignedOrderIntentV1},
    pool_block::{PoolBlockDecision, PoolBlockEntryV1, PoolBlockV1},
    terms::TermsV2,
};
use secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};

fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn fixture() -> (InvoiceBindingV1, PoolBlockV1, SignedOrderIntentV1, TermsV2) {
    let provider_secret = secret(1);
    let provider_pair = Keypair::from_secret_key(&Secp256k1::new(), &provider_secret);
    let provider_key = XOnlyPublicKey::from_keypair(&provider_pair).0.serialize();
    let ln_secret = secret(2);
    let ln_payee_node_id = PublicKey::from_secret_key(&Secp256k1::new(), &ln_secret).serialize();

    let plain_intent = OrderIntentV1 {
        chain_genesis_hash: [1; 32],
        pool_id: [2; 32],
        order_id: [3; 32],
        sats_amount: 1_000,
        refund_commitment: [4; 32],
        wallet_nonce: [5; 32],
    };
    let intent = SignedOrderIntentV1::sign(plain_intent, 90, 200, &secret(4)).unwrap();
    let order_intent = &intent.intent;
    let request_commitment = intent.request_commitment().unwrap();
    let block = PoolBlockV1 {
        chain_genesis_hash: order_intent.chain_genesis_hash,
        pool_id: order_intent.pool_id,
        sequencer_key: XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
            &Secp256k1::new(),
            &secret(3),
        ))
        .0
        .serialize(),
        sequence: 1,
        previous_block_hash: [0; 32],
        window_start: 100,
        committed_at: 101,
        net_base_sats: 10_000,
        aggregate_cap_sats: 5_000,
        active_exposure_before: 0,
        active_exposure_after: order_intent.sats_amount,
        available_after_sats: 4_000,
        unencumbered_after_sats: 9_000,
        entries: vec![PoolBlockEntryV1 {
            queue_sequence: 1,
            order_id: order_intent.order_id,
            sats_amount: order_intent.sats_amount,
            request_commitment,
            decision: PoolBlockDecision::Accepted,
        }],
    };
    let terms = TermsV2 {
        chain_genesis_hash: order_intent.chain_genesis_hash,
        order_id: order_intent.order_id,
        invoice_payment_hash: [6; 32],
        sats_amount: order_intent.sats_amount,
        invoice_created_at: 100,
        invoice_expiry: 130,
        window_seconds: 7_200,
        refund_onchain_commit: order_intent.refund_commitment,
        collateral_set_hash: order_intent.pool_id,
        collateral_policy_hash: [7; 32],
        provider_key_epoch: 1,
        log_key_ref: provider_key,
        ln_payee_node_id,
        parameter_set_hash: [8; 32],
    };
    let binding = InvoiceBindingV1 {
        chain_genesis_hash: order_intent.chain_genesis_hash,
        pool_id: order_intent.pool_id,
        accepted_block_hash: block.block_hash().unwrap(),
        block_sequence: 1,
        queue_sequence: 1,
        order_id: order_intent.order_id,
        sats_amount: order_intent.sats_amount,
        request_commitment,
        terms_digest: terms.digest().unwrap(),
        provider_key,
    };
    (binding, block, intent, terms)
}

#[test]
fn accepted_invoice_binding_requires_the_refund_destination_from_the_intent() {
    let (mut binding, block, intent, terms) = fixture();
    binding
        .verify_accepted_intent(&block, &intent, &terms)
        .unwrap();

    let mut substituted_terms = terms;
    substituted_terms.refund_onchain_commit = [9; 32];
    // Simulate a provider that re-signs an otherwise internally consistent
    // invoice binding for substituted Terms. The accepted intent still binds
    // the original refund destination, so equality must be checked directly.
    binding.terms_digest = substituted_terms.digest().unwrap();
    assert_eq!(
        binding.verify_accepted_intent(&block, &intent, &substituted_terms),
        Err(ProtocolError::InvalidInvoiceBinding)
    );
}
