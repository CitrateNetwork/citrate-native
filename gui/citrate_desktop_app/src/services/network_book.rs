//! The address book of the network this build talks to.
//!
//! One source: the vendored copy of citrate-chain's
//! `contracts/addresses/40204.json`
//! (`gui/citrate_native/src/generated/addresses.json`, written by
//! `scripts/sync-addresses.sh`). No service keeps its own address literal.
//!
//! A contract the book does not list is **not on this network**. The lookup
//! says so by name ([`AppError::NotOnThisNetwork`]); it never substitutes an
//! address from another book, never returns the zero address, and never
//! panics: a book that does not parse makes every lookup fail with a
//! configuration error instead of stopping the app at startup.

use std::collections::HashMap;
use std::sync::LazyLock;

use crate::error::AppError;

const BOOK_JSON: &str = include_str!("../../../citrate_native/src/generated/addresses.json");

/// A parsed address book.
#[derive(Debug)]
pub struct Book {
    chain_id: u64,
    genesis_hash: String,
    kind: String,
    addresses: HashMap<String, String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBook {
    chain_id: u64,
    #[serde(default)]
    genesis_hash: String,
    #[serde(default)]
    book_kind: String,
    contracts: HashMap<String, String>,
    /// Present in books before tok1b; the tok1b book lists its account
    /// contracts under `contracts`.
    #[serde(default)]
    aa_stack: HashMap<String, String>,
}

fn is_address(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("0x") else {
        return false;
    };
    hex.len() == 40 && hex.chars().all(|c| c.is_ascii_hexdigit()) && hex.chars().any(|c| c != '0')
}

impl Book {
    /// Parse a book. Entries that are not a non-zero 20-byte address are
    /// dropped (so they read as absent), never passed on.
    pub fn parse(json: &str) -> Result<Self, String> {
        let raw: RawBook =
            serde_json::from_str(json).map_err(|e| format!("address book does not parse: {e}"))?;
        let addresses = raw
            .contracts
            .into_iter()
            .chain(raw.aa_stack)
            .filter(|(_, addr)| is_address(addr))
            .map(|(name, addr)| (name, addr.to_lowercase()))
            .collect();
        Ok(Self {
            chain_id: raw.chain_id,
            genesis_hash: raw.genesis_hash.to_lowercase(),
            kind: raw.book_kind,
            addresses,
        })
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Block-0 hash of the network the book was deployed on.
    pub fn genesis_hash(&self) -> &str {
        &self.genesis_hash
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// The address of `name`, or `None` when the book does not list it.
    pub fn lookup(&self, name: &str) -> Option<&str> {
        self.addresses.get(name).map(String::as_str)
    }

    /// The address of `name`, or the named not-on-this-network error.
    pub fn require(&self, name: &str) -> Result<&str, AppError> {
        self.lookup(name).ok_or_else(|| AppError::NotOnThisNetwork {
            contract: name.to_string(),
            chain_id: self.chain_id,
        })
    }

    /// Every name in `names` the book does not list, in the given order.
    pub fn missing<'a>(&self, names: &[&'a str]) -> Vec<&'a str> {
        names
            .iter()
            .copied()
            .filter(|n| self.lookup(n).is_none())
            .collect()
    }
}

static VENDORED: LazyLock<Result<Book, String>> = LazyLock::new(|| Book::parse(BOOK_JSON));

/// The vendored book, or a configuration error when it does not parse.
pub fn vendored() -> Result<&'static Book, AppError> {
    VENDORED
        .as_ref()
        .map_err(|e| AppError::Config(format!("vendored address book: {e}")))
}

/// The vendored address of `name`, or `None` when it is not on this network.
pub fn lookup(name: &str) -> Option<&'static str> {
    vendored().ok().and_then(|b| b.lookup(name))
}

/// The vendored address of `name`, or the named not-on-this-network error.
pub fn require(name: &str) -> Result<&'static str, AppError> {
    vendored()?.require(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::retired_book_vectors as retired;

    #[test]
    fn the_vendored_book_parses_and_names_its_network() {
        let book = vendored().expect("vendored book parses");
        assert_eq!(book.chain_id(), 40204);
        assert_eq!(book.kind(), "tok1b");
        assert_eq!(
            book.genesis_hash(),
            "0xe369690404ecbcaeeeca7e9706ee0398e25c8d35e49c9752ff3fa94fdcdff82e"
        );
    }

    #[test]
    fn a_listed_contract_resolves_to_its_book_address() {
        let raw: serde_json::Value = serde_json::from_str(BOOK_JSON).expect("book json");
        for name in ["EntryPoint", "ModelRegistry", "PQAccountFactory"] {
            let want = raw["contracts"][name]
                .as_str()
                .unwrap_or_else(|| panic!("{name} is in the vendored book"))
                .to_lowercase();
            assert_eq!(require(name).expect(name), want);
            assert_eq!(lookup(name), Some(want.as_str()));
        }
    }

    #[test]
    fn an_absent_contract_is_a_named_not_on_this_network_error() {
        for name in [
            "CitrateWalletFactory",
            "CitratePaymaster",
            "ComputeMarketplace",
            "LearningPool",
            "EduForwarder",
        ] {
            assert_eq!(lookup(name), None, "{name}");
            match require(name) {
                Err(AppError::NotOnThisNetwork { contract, chain_id }) => {
                    assert_eq!(contract, name);
                    assert_eq!(chain_id, 40204);
                }
                other => panic!("{name}: expected NotOnThisNetwork, got {other:?}"),
            }
        }
        let msg = require("LearningPool").expect_err("absent").to_string();
        assert_eq!(msg, "LearningPool is not on this network (chain 40204)");
    }

    #[test]
    fn no_lookup_returns_an_address_of_the_book_before_this_one() {
        let book = vendored().expect("vendored book parses");
        for (name, old) in retired::ALL {
            assert_ne!(
                book.lookup(name),
                Some(*old),
                "{name} still resolves to its earlier address"
            );
        }
        // EntryPoint and GuardianRecoveryModule exist in both books, at
        // different addresses.
        assert!(book.lookup("EntryPoint").is_some());
        assert!(book.lookup("GuardianRecoveryModule").is_some());
    }

    #[test]
    fn a_book_with_no_aa_stack_key_parses() {
        let book = Book::parse(
            r#"{"chainId":40204,"genesisHash":"0xAB","bookKind":"tok1b",
                "contracts":{"A":"0x00000000000000000000000000000000000000A1"}}"#,
        )
        .expect("parses");
        assert_eq!(
            book.lookup("A"),
            Some("0x00000000000000000000000000000000000000a1")
        );
        assert_eq!(book.genesis_hash(), "0xab");
    }

    #[test]
    fn an_earlier_book_with_an_aa_stack_still_parses() {
        let book = Book::parse(
            r#"{"chainId":40204,"contracts":{},
                "aaStack":{"EntryPoint":"0x00000000000000000000000000000000000000E1"}}"#,
        )
        .expect("parses");
        assert!(book.lookup("EntryPoint").is_some());
    }

    #[test]
    fn a_zero_or_malformed_entry_reads_as_absent() {
        let book = Book::parse(
            r#"{"chainId":40204,"contracts":{
                "Zero":"0x0000000000000000000000000000000000000000",
                "Short":"0x1234",
                "NoPrefix":"00000000000000000000000000000000000000a1aa",
                "NotHex":"0xzz000000000000000000000000000000000000a1"}}"#,
        )
        .expect("parses");
        for name in ["Zero", "Short", "NoPrefix", "NotHex"] {
            assert_eq!(book.lookup(name), None, "{name}");
            assert!(matches!(
                book.require(name),
                Err(AppError::NotOnThisNetwork { .. })
            ));
        }
    }

    #[test]
    fn a_book_that_does_not_parse_is_an_error_not_a_panic() {
        assert!(Book::parse("{").is_err());
        assert!(Book::parse(r#"{"contracts":{}}"#).is_err());
    }

    #[test]
    fn missing_lists_the_absent_names_in_order() {
        let book = vendored().expect("vendored book parses");
        assert_eq!(
            book.missing(&["EntryPoint", "CitrateWalletFactory", "CitratePaymaster"]),
            vec!["CitrateWalletFactory", "CitratePaymaster"]
        );
    }
}
