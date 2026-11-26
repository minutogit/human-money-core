use human_money_core::VoucherCoreError;
use human_money_core::error::ValidationError;
use human_money_core::services::voucher_validation::validate_voucher_against_standard;
use human_money_core::test_utils::setup_voucher_with_one_tx;

struct SignatureBypassGuard;

impl SignatureBypassGuard {
    fn run<T>(f: impl FnOnce() -> T) -> T {
        let _guard = Self;
        human_money_core::set_signature_bypass(true);
        f()
    }
}

impl Drop for SignatureBypassGuard {
    fn drop(&mut self) {
        human_money_core::set_signature_bypass(false);
    }
}

#[test]
fn test_signature_bypass_mechanism() {
    let (standard, _hash, _creator, _recipient, mut voucher, _secrets) =
        setup_voucher_with_one_tx();

    assert!(
        matches!(
            validate_voucher_against_standard(&voucher, standard),
            Ok(())
        ),
        "Baseline valid voucher must pass before signature corruption"
    );

    // Overwrite signature with syntactically invalid Base58 length (fails decode_bs58_fixed)
    let sig = voucher
        .signatures
        .first_mut()
        .expect("voucher must have creator signature");
    sig.signature = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz123456789".to_string();

    // STEP 1: Without bypass (Expected: SignatureDecodeError)
    human_money_core::set_signature_bypass(false);
    let result_fail = validate_voucher_against_standard(&voucher, standard);
    assert!(
        matches!(
            result_fail,
            Err(VoucherCoreError::Validation(
                ValidationError::SignatureDecodeError(_)
            ))
        ),
        "Expected SignatureDecodeError without bypass, got {:?}",
        result_fail
    );

    // STEP 2: With RAII-scoped bypass (Expected: Ok)
    let result_ok =
        SignatureBypassGuard::run(|| validate_voucher_against_standard(&voucher, standard));
    assert!(
        matches!(result_ok, Ok(())),
        "Validation should succeed while bypass is active, got {:?}",
        result_ok
    );

    // STEP 3: Bypass automatically restored to off by Drop (Expected: SignatureDecodeError again)
    let result_fail_again = validate_voucher_against_standard(&voucher, standard);
    assert!(
        matches!(
            result_fail_again,
            Err(VoucherCoreError::Validation(
                ValidationError::SignatureDecodeError(_)
            ))
        ),
        "Bypass must be inactive after guard drop, got {:?}",
        result_fail_again
    );
}

#[test]
fn test_logic_modification_with_bypass() {
    let (standard, _hash, _creator, _recipient, mut voucher, _secrets) =
        setup_voucher_with_one_tx();

    // Mutate init transaction amount without recomputing t_id or signatures:
    // without bypass this would fail at signature/t_id check; with bypass active
    // structural amount verification still rejects with InitAmountMismatch.
    voucher.transactions[0].amount = "999999.0".to_string();

    let result =
        SignatureBypassGuard::run(|| validate_voucher_against_standard(&voucher, standard));
    assert!(
        matches!(
            result,
            Err(VoucherCoreError::Validation(ValidationError::InitAmountMismatch { ref found, .. }))
                if found == "999999.0"
        ),
        "Expected non-signature InitAmountMismatch under bypass, got {:?}",
        result
    );
}
