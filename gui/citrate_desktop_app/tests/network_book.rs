//! The vendored address book names the network this build talks to, and no
//! shipped source carries an address from the book it replaced.
//!
//! The book (`gui/citrate_native/src/generated/addresses.json`) is written by
//! `scripts/sync-addresses.sh` and never edited by hand. A contract this app
//! knows by name and the book does not list is reported as not on this network
//! by `services::network_book`; these tests pin the two facts that make that
//! report trustworthy: the book is the live network's, and there is no second,
//! hand-kept copy of an address anywhere in `src/`.

use std::path::{Path, PathBuf};

const BOOK_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../citrate_native/src/generated/addresses.json"
));

/// Block 0 of the live chain-40204 network (the tok1b book).
const LIVE_BLOCK_0: &str = "0xe369690404ecbcaeeeca7e9706ee0398e25c8d35e49c9752ff3fa94fdcdff82e";

/// Every address this app once kept as a literal, from the book before this
/// one. Test vectors only: none of them may appear in shipped source.
const RETIRED_LITERALS: &[(&str, &str)] = &[
    (
        "BudgetAllocation",
        "cc98a91155e170bdc4d92b2d425dd13b44cdb4cf",
    ),
    ("CashoutRequest", "82775eadc5803861f99d90b43dc6ebc0390edaff"),
    (
        "ClassroomClusterV1",
        "6015f82f95762e3a31205a4f6c391410652301f9",
    ),
    (
        "ComputeMarketplace",
        "2fec2ac1dde3a1a749c84d487738904cd2ed50c2",
    ),
    (
        "ContributionAccounting",
        "621395beb46a6f59c0e3a94ba5248db94af1896f",
    ),
    ("EduForwarder", "9fb93ee5607accb7ac3cff7987f2ed9528caacce"),
    (
        "InstitutionalVault",
        "9fea5d6bcfa82fa5879a7061381b40647aa67938",
    ),
    ("LearningPool", "ba5c9c886d65a969d02e40d7fbbade316ad81e66"),
    (
        "CitrateECDSAValidator",
        "d2d35421379ae5b461e216bfcdd1b7e6a64bbc40",
    ),
    (
        "CitratePaymaster",
        "5a1e2d73f8154a01a78b56e551c977cb8327ff56",
    ),
    ("CitrateWallet", "2d742b98d867fc7363f530dd6d756622e4eb768d"),
    (
        "CitrateWalletFactory",
        "6ee3b59099c9c812cdf1c9e7e6ff166b2558434c",
    ),
    ("EntryPoint", "97d5391a647429233e202f99231743c53a648f3c"),
    (
        "GuardianRecoveryModule",
        "0a909769160c1945401b8f37a9310d37dbb6a891",
    ),
    (
        "WebAuthnP256Validator",
        "0f421a99a0b8f6138dea12f45a523cb896d09fc7",
    ),
];

/// The one file allowed to hold retired literals: the test-only vector module.
const VECTOR_FILE: &str = "retired_book_vectors.rs";

fn book() -> serde_json::Value {
    serde_json::from_str(BOOK_JSON).expect("vendored book parses")
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {dir:?}: {e}"));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_vendored_book_is_the_live_network() {
    let book = book();
    assert_eq!(book["chainId"].as_u64(), Some(40204));
    assert_eq!(
        book["genesisHash"].as_str().map(str::to_lowercase),
        Some(LIVE_BLOCK_0.to_string()),
        "the vendored book is not the live network's: run scripts/sync-addresses.sh"
    );
    assert_eq!(book["bookKind"].as_str(), Some("tok1b"));
}

#[test]
fn the_vendored_book_lists_no_address_of_the_book_before_it() {
    let text = BOOK_JSON.to_lowercase();
    let stale: Vec<&str> = RETIRED_LITERALS
        .iter()
        .filter(|(_, addr)| text.contains(addr))
        .map(|(name, _)| *name)
        .collect();
    assert!(
        stale.is_empty(),
        "the vendored book still carries the earlier address of: {stale:?}"
    );
}

#[test]
fn no_shipped_source_carries_an_address_of_the_book_before_it() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_sources(&manifest.join("src"), &mut files);
    rust_sources(&manifest.join("../citrate_native/src"), &mut files);
    assert!(files.len() > 20, "source scan found only {}", files.len());

    let mut hits = Vec::new();
    for file in files {
        if file.file_name().is_some_and(|n| n == VECTOR_FILE) {
            continue;
        }
        let text = std::fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("read {file:?}: {e}"))
            .to_lowercase();
        for (name, addr) in RETIRED_LITERALS {
            if text.contains(addr) {
                hits.push(format!("{name} in {}", file.display()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "an address literal from the earlier book is still in shipped source \
         (addresses come from the vendored book only): {hits:#?}"
    );
}
