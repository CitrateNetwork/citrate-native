//! Test vectors only: addresses from the book before the tok1b book.
//!
//! The calldata, address-prediction and hash vectors in the unit tests were
//! computed against these values, so the tests keep them as fixed inputs.
//! This module is compiled for tests only and nothing shipped reads it; the
//! shipped address source is `network_book`.

pub const ENTRY_POINT: &str = "0x97d5391a647429233e202f99231743c53a648f3c";
pub const FACTORY: &str = "0x6ee3b59099c9c812cdf1c9e7e6ff166b2558434c";
pub const WALLET_IMPL: &str = "0x2d742b98d867fc7363f530dd6d756622e4eb768d";
pub const PAYMASTER: &str = "0x5a1e2d73f8154a01a78b56e551c977cb8327ff56";
pub const ECDSA_VALIDATOR: &str = "0xd2d35421379ae5b461e216bfcdd1b7e6a64bbc40";
pub const WEBAUTHN_VALIDATOR: &str = "0x0f421a99a0b8f6138dea12f45a523cb896d09fc7";
pub const GUARDIAN_RECOVERY: &str = "0x0a909769160c1945401b8f37a9310d37dbb6a891";

/// `initialize(...)` calldata for `ECDSA_VALIDATOR` and the shared owner
/// vector (the validator address is part of the bytes).
pub const INITIALIZE_CALLDATA: &str = "3c3b752b01d2d35421379ae5b461e216bfcdd1b7e6a64bbc400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000e0000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000158ba1f109551bd432803012645ac136ddd64dba7202000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

/// The smart-wallet stack of the earlier book, for tests that drive the link
/// and sponsored-send flows against a local stand-in.
pub fn smart_wallet_stack() -> crate::services::citrate_aa::SmartWalletStack {
    crate::services::citrate_aa::SmartWalletStack {
        entry_point: ENTRY_POINT.to_string(),
        factory: FACTORY.to_string(),
        wallet_impl: WALLET_IMPL.to_string(),
        paymaster: PAYMASTER.to_string(),
        ecdsa_validator: ECDSA_VALIDATOR.to_string(),
    }
}

/// Every address this app once kept as a literal, by book name.
pub const ALL: &[(&str, &str)] = &[
    ("EntryPoint", ENTRY_POINT),
    ("CitrateWalletFactory", FACTORY),
    ("CitrateWallet", WALLET_IMPL),
    ("CitratePaymaster", PAYMASTER),
    ("CitrateECDSAValidator", ECDSA_VALIDATOR),
    ("WebAuthnP256Validator", WEBAUTHN_VALIDATOR),
    ("GuardianRecoveryModule", GUARDIAN_RECOVERY),
    (
        "BudgetAllocation",
        "0xcc98a91155e170bdc4d92b2d425dd13b44cdb4cf",
    ),
    (
        "CashoutRequest",
        "0x82775eadc5803861f99d90b43dc6ebc0390edaff",
    ),
    (
        "ClassroomClusterV1",
        "0x6015f82f95762e3a31205a4f6c391410652301f9",
    ),
    (
        "ComputeMarketplace",
        "0x2fec2ac1dde3a1a749c84d487738904cd2ed50c2",
    ),
    (
        "ContributionAccounting",
        "0x621395beb46a6f59c0e3a94ba5248db94af1896f",
    ),
    ("EduForwarder", "0x9fb93ee5607accb7ac3cff7987f2ed9528caacce"),
    (
        "InstitutionalVault",
        "0x9fea5d6bcfa82fa5879a7061381b40647aa67938",
    ),
    ("LearningPool", "0xba5c9c886d65a969d02e40d7fbbade316ad81e66"),
];
