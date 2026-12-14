//! Wallet operations service.
//!
//! Data source: wallet/ crate (ed25519 keypair management, transaction signing)
//! This service wraps the wallet manager and exposes typed operations
//! that the UI layer consumes directly.

use crate::error::AppError;
use crate::event_bus::{AppEvent, EventBus};
use citrate_wallet_core::{PersistedFailure, SessionManager};
use std::path::PathBuf;
use std::sync::{Arc, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;
use tokio::sync::RwLock;

/// Session timeout: 1 hour. After this many seconds without activity
/// the wallet auto-locks and `is_session_active` returns false.
/// RM-B1 / WP-E2.1 (audit GUI-C-01).
///
/// NATIVE-R1-S2 WP-A5: THE single source of truth for session expiry.
/// This backend value is the ENFORCING one (it parameterizes the
/// `SessionManager` that actually locks the wallet); the GUI countdown
/// in `citrate_native/src/main.rs` derives its constant from this one.
/// Do not introduce a second timeout literal anywhere.
pub const SESSION_TIMEOUT_SECS: u64 = 3600;

/// Lockout policy: 5 wrong-password attempts triggers a 5-minute
/// lockout. Matches the planset's "5 attempts / 5-min cooldown."
/// RM-B1 / WP-E2.2 (audit GUI-C-02, WAL-09).
const MAX_FAILED_ATTEMPTS: u32 = 5;
const LOCKOUT_DURATION_SECS: u64 = 300;

/// Re-auth value threshold: any send of `>=` this many wei requires
/// the user to have entered their password within `RE_AUTH_FRESHNESS_SECS`.
/// 10 SALT (10 * 10^18 wei) per the audit recommendation.
/// RM-B1 / WP-E2.5 (audit WAL-07).
pub const RE_AUTH_THRESHOLD_WEI: u128 = 10_000_000_000_000_000_000u128;

/// How recent the password entry must be for high-value sends.
/// 60 seconds is short enough to defeat session-cookie capture from
/// a malicious tab while not being so short it kills usability.
pub const RE_AUTH_FRESHNESS_SECS: u64 = 60;

/// What the user entered on a confirm screen, held only long enough to be
/// checked against the keystore.
///
/// Never empty (see [`SignAuth::confirmed`]), never printed (`Debug` is
/// redacted, there is no `Display`), not `Clone`, and wiped when dropped.
pub struct ConfirmSecret(zeroize::Zeroizing<String>);

impl ConfirmSecret {
    /// The entered text, for the keystore check only.
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for ConfirmSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConfirmSecret(<redacted>)")
    }
}

/// How a signing call is authorized. Every signing entry point takes one;
/// none takes a string.
///
/// * [`SignAuth::Confirmed`]: the user entered the wallet secret on the
///   confirm screen. It is checked against the keystore before anything is
///   signed, a wrong entry signs nothing, and a right one refreshes the
///   high-value confirmation window.
/// * [`SignAuth::Session`]: the unlocked session authorizes the call and no
///   secret is supplied (the calldata, link and relay paths). The
///   session-active check and the high-value confirmation window still
///   apply, and a session send never refreshes that window.
#[derive(Debug)]
pub enum SignAuth {
    Confirmed(ConfirmSecret),
    Session,
}

impl SignAuth {
    /// A confirm-screen entry. An empty entry is refused here, so it can
    /// never stand in for [`SignAuth::Session`].
    pub fn confirmed(entered: &str) -> Result<Self, AppError> {
        if entered.is_empty() {
            return Err(AppError::Wallet("Password required".to_string()));
        }
        Ok(Self::Confirmed(ConfirmSecret(zeroize::Zeroizing::new(
            entered.to_string(),
        ))))
    }
}

/// Trait for real wallet backend implementations.
#[async_trait::async_trait]
pub trait WalletBackend: Send + Sync {
    /// Load existing accounts from disk
    async fn load_accounts(&self) -> Result<Vec<Account>, AppError>;
    /// Create a new wallet with password, return address + mnemonic
    async fn create_wallet(
        &self,
        password: &str,
        label: &str,
    ) -> Result<CreateAccountResult, AppError>;
    /// Recover an account from a BIP39 mnemonic phrase.
    /// Default returns an error — overridden by production backend.
    async fn recover_from_mnemonic(
        &self,
        _mnemonic: &str,
        _password: &str,
        _label: &str,
    ) -> Result<CreateAccountResult, AppError> {
        Err(AppError::Wallet(
            "Mnemonic recovery not supported by this backend".to_string(),
        ))
    }
    /// Verify password and unlock session
    async fn unlock(&self, address: &str, password: &str) -> Result<bool, AppError>;
    /// Verify a keystore password WITHOUT changing session/view state.
    ///
    /// NAT-B-002: signing entry points pass the confirm-screen entry of a
    /// [`SignAuth::Confirmed`] to here so a *wrong* entry fails closed
    /// instead of being discarded at the signer. A [`SignAuth::Session`]
    /// call carries no secret and never reaches this function. The default
    /// impl accepts everything; only the production backend (which owns a
    /// keystore) can actually check an entry.
    async fn verify_password(&self, _password: &str) -> Result<(), AppError> {
        Ok(())
    }
    /// Lock the session
    async fn lock(&self) -> Result<(), AppError>;
    /// Sign and send a transaction, return tx hash
    async fn send_transaction(
        &self,
        from: &str,
        to: &str,
        value_wei: &str,
        auth: &SignAuth,
    ) -> Result<String, AppError>;
    /// Sign and send a transaction with calldata (for contract/precompile calls)
    async fn send_transaction_with_data(
        &self,
        from: &str,
        to: &str,
        value_wei: &str,
        _data: Vec<u8>,
        auth: &SignAuth,
    ) -> Result<String, AppError> {
        // Default: ignore data, fall back to value-only send
        self.send_transaction(from, to, value_wei, auth).await
    }
    /// Update signing chain ID for environment switching
    fn set_chain_id(&self, _chain_id: u64) {}
    /// The chain id the wallet currently signs for. Default is 40204;
    /// the production backend tracks the runtime-switchable value.
    /// NAT-B-020: the sponsored (AA) path reads this to refuse signing
    /// UserOps for a chain its hardcoded address book does not cover.
    fn get_chain_id(&self) -> u64 {
        40204
    }
    /// Update RPC URL target for environment switching
    fn set_rpc_url(&self, _url: &str) {}
    /// The key algorithm behind an unlocked account ("ed25519" |
    /// "secp256k1"). EW-S1 WP-8 gates the Citrate-identity link on
    /// secp256k1 — an Ed25519 account cannot own the wallet's
    /// CitrateECDSAValidator. Default errs (test backends override).
    async fn key_kind(&self, _address: &str) -> Result<String, AppError> {
        Err(AppError::Wallet(
            "key_kind not supported by this backend".to_string(),
        ))
    }
    /// Recoverable secp256k1 ECDSA over a PRE-HASHED 32-byte digest,
    /// returned as `r(32) ++ s(32) ++ v(27|28)` — the shape
    /// `CitrateECDSAValidator.validateUserOp` recovers (EW-S1 WP-8
    /// sponsored sends sign the v0.7 userOpHash this way). Default errs.
    async fn sign_digest_recoverable(
        &self,
        _address: &str,
        _digest: [u8; 32],
    ) -> Result<[u8; 65], AppError> {
        Err(AppError::Wallet(
            "sign_digest_recoverable not supported by this backend".to_string(),
        ))
    }
    /// Re-decrypt and export a private key as hex, verifying `password`
    /// against the on-disk keystore. NAT-B-017: exposed on the backend so
    /// `WalletService` can wrap it in the shared `SessionManager` lockout —
    /// pre-fix the GUI built a fresh `KeyManager` per attempt, bypassing the
    /// brute-force lockout entirely (an unthrottled password oracle).
    async fn export_private_key(
        &self,
        _address: &str,
        _password: &str,
    ) -> Result<String, AppError> {
        Err(AppError::Wallet(
            "export_private_key not supported by this backend".to_string(),
        ))
    }
}

/// Production wallet backend — delegates to citrate-wallet-core for real
/// Argon2+AES-GCM key management, BIP39 mnemonics, and transaction signing.
pub struct WalletCoreBackend {
    key_manager: Arc<citrate_wallet_core::KeyManager>,
    rpc_client: std::sync::RwLock<Arc<citrate_wallet_core::RpcClient>>,
    /// Chain ID for transaction signing — derived from AppConfig, not hardcoded.
    chain_id: std::sync::atomic::AtomicU64,
}

impl WalletCoreBackend {
    pub fn new() -> Self {
        let config = citrate_wallet_core::WalletConfig::default();
        let keystore_path = std::path::PathBuf::from(&config.keystore_path);
        Self {
            key_manager: Arc::new(citrate_wallet_core::KeyManager::new(&keystore_path)),
            rpc_client: std::sync::RwLock::new(Arc::new(citrate_wallet_core::RpcClient::new(
                &config.rpc_url,
            ))),
            chain_id: std::sync::atomic::AtomicU64::new(40204), // default testnet
        }
    }

    /// Update the signing chain ID (called when environment switches).
    pub fn set_chain_id(&self, id: u64) {
        self.chain_id
            .store(id, std::sync::atomic::Ordering::Relaxed);
    }

    /// Update the RPC URL target (called when environment switches).
    pub fn set_rpc_url(&self, url: &str) {
        let new_client = Arc::new(citrate_wallet_core::RpcClient::new(url));
        *self.rpc_client_write() = new_client;
        tracing::info!("WalletCoreBackend: RPC target updated to {}", url);
    }

    fn get_chain_id(&self) -> u64 {
        self.chain_id.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Build and sign a transaction for the current chain id. Both send
    /// paths go through here. Ed25519 keys sign the chain-bound V2 native
    /// digest (wallet-core signs V2 whenever a chain id is set); secp256k1
    /// keys sign EIP-155.
    fn sign_tx(
        &self,
        unified_key: &citrate_wallet_core::keys::UnifiedKey,
        to: &str,
        value: u128,
        data: Option<Vec<u8>>,
        nonce: u64,
    ) -> Result<citrate_wallet_core::SignedTransaction, AppError> {
        let mut builder = citrate_wallet_core::TransactionBuilder::new()
            .to(to)
            .value(value)
            .chain_id(self.get_chain_id());
        if let Some(data) = data {
            builder = builder.data(data);
        }
        match unified_key {
            citrate_wallet_core::keys::UnifiedKey::Ed25519(ed_key) => builder
                .sign(ed_key, nonce)
                .map_err(|e| AppError::Wallet(format!("Ed25519 sign failed: {}", e))),
            citrate_wallet_core::keys::UnifiedKey::Secp256k1(secp_key) => builder
                .sign_secp256k1(secp_key, nonce)
                .map_err(|e| AppError::Wallet(format!("secp256k1 sign failed: {}", e))),
        }
    }

    fn rpc_client_read(&self) -> RwLockReadGuard<'_, Arc<citrate_wallet_core::RpcClient>> {
        match self.rpc_client.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn rpc_client_write(&self) -> RwLockWriteGuard<'_, Arc<citrate_wallet_core::RpcClient>> {
        match self.rpc_client.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl Default for WalletCoreBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl WalletCoreBackend {
    /// Build a backend against an explicit keystore path so NAT-B-002's
    /// password-verification tripwire can drive the production signer with
    /// a real (temp) keystore instead of the user's default keystore.
    pub fn with_keystore_path(keystore_path: &std::path::Path) -> Self {
        Self {
            key_manager: Arc::new(citrate_wallet_core::KeyManager::new(keystore_path)),
            rpc_client: std::sync::RwLock::new(Arc::new(citrate_wallet_core::RpcClient::new(
                "http://127.0.0.1:1", // unreachable — the password gate must fire first
            ))),
            chain_id: std::sync::atomic::AtomicU64::new(40204),
        }
    }
}

#[async_trait::async_trait]
impl WalletBackend for WalletCoreBackend {
    async fn load_accounts(&self) -> Result<Vec<Account>, AppError> {
        self.key_manager
            .load()
            .map_err(|e| AppError::Wallet(format!("Failed to load keystore: {}", e)))?;

        let wallet_accounts = self.key_manager.list_accounts();
        Ok(wallet_accounts
            .iter()
            .map(|a| Account {
                address: a.address.clone(),
                label: a.label.clone(),
                balance: a.balance.clone(),
                nonce: a.nonce,
                is_default: a.is_default,
            })
            .collect())
    }

    async fn create_wallet(
        &self,
        password: &str,
        label: &str,
    ) -> Result<CreateAccountResult, AppError> {
        let result = self
            .key_manager
            .create_account(password, label)
            .map_err(|e| AppError::Wallet(format!("{}", e)))?;

        Ok(CreateAccountResult {
            address: result.address,
            mnemonic: result.mnemonic,
            public_key: result.public_key_hex,
        })
    }

    async fn recover_from_mnemonic(
        &self,
        mnemonic: &str,
        password: &str,
        label: &str,
    ) -> Result<CreateAccountResult, AppError> {
        // Data source: citrate_wallet_core::KeyManager::recover_from_mnemonic
        // Derives Ed25519 key from BIP39 mnemonic via SLIP-0010, encrypts with Argon2+AES-GCM
        let result = self
            .key_manager
            .recover_from_mnemonic(mnemonic, password, label)
            .map_err(|e| AppError::Wallet(format!("Recovery failed: {}", e)))?;
        Ok(CreateAccountResult {
            address: result.address,
            mnemonic: result.mnemonic,
            public_key: result.public_key_hex,
        })
    }

    async fn unlock(&self, _address: &str, password: &str) -> Result<bool, AppError> {
        match self.key_manager.unlock(password) {
            Ok(count) => Ok(count > 0),
            Err(citrate_wallet_core::WalletError::InvalidPassword) => Ok(false),
            Err(e) => Err(AppError::Wallet(format!("{}", e))),
        }
    }

    async fn lock(&self) -> Result<(), AppError> {
        self.key_manager.lock();
        Ok(())
    }

    async fn verify_password(&self, password: &str) -> Result<(), AppError> {
        // The user typed this on the confirm screen. It
        // MUST be correct. `unlock` re-derives keys under `password` and
        // returns `InvalidPassword` when none decrypt — a pure check that
        // never *clears* already-unlocked keys (it only inserts on
        // success), so a wrong guess here cannot lock the wallet.
        match self.key_manager.unlock(password) {
            Ok(_) => Ok(()),
            Err(citrate_wallet_core::WalletError::InvalidPassword) => {
                Err(AppError::Wallet("Incorrect password".to_string()))
            }
            Err(e) => Err(AppError::Wallet(format!(
                "Password verification failed: {}",
                e
            ))),
        }
    }

    async fn send_transaction(
        &self,
        from: &str,
        to: &str,
        value_wei: &str,
        auth: &SignAuth,
    ) -> Result<String, AppError> {
        // NAT-B-002: verify the confirm-screen entry BEFORE signing. A wrong
        // entry must not produce a signature. A session-authorized call
        // carries no secret; the session-active and confirmation-window
        // gates in `WalletService` govern it.
        if let SignAuth::Confirmed(entered) = auth {
            self.verify_password(entered.expose()).await?;
        }

        // Get the signing key (must be unlocked)
        let unified_key = self
            .key_manager
            .get_signing_key(from)
            .map_err(|e| AppError::Wallet(format!("Cannot sign: {}", e)))?;

        // Clone the RPC client Arc so we don't hold the lock across await points
        let rpc = self.rpc_client_read().clone();

        // Get the nonce from the chain — MUST succeed, no fallback to 0
        let nonce = rpc.get_nonce(from).await.map_err(|e| {
            AppError::Network(format!("Cannot fetch nonce: {}. Is the node running?", e))
        })?;

        // Parse value — invalid amounts are errors, not silent zeros
        let value: u128 = value_wei
            .parse()
            .map_err(|_| AppError::Wallet(format!("Invalid amount: '{}'", value_wei)))?;

        // Build and sign the transaction — supports both Ed25519 and secp256k1
        let signed = self.sign_tx(&unified_key, to, value, None, nonce)?;

        // Submit to RPC — MUST succeed, no local hash fallback
        // F-03 fix: failed submission is a real error, not a fake success
        let tx_hash = rpc.send_raw_transaction(&signed.raw).await
            .map_err(|e| AppError::Network(format!("Transaction submission failed: {}. The transaction was signed but not accepted by the network.", e)))?;

        Ok(tx_hash)
    }

    async fn send_transaction_with_data(
        &self,
        from: &str,
        to: &str,
        value_wei: &str,
        data: Vec<u8>,
        auth: &SignAuth,
    ) -> Result<String, AppError> {
        // NAT-B-002: same confirm-screen gate as send_transaction.
        if let SignAuth::Confirmed(entered) = auth {
            self.verify_password(entered.expose()).await?;
        }

        let unified_key = self
            .key_manager
            .get_signing_key(from)
            .map_err(|e| AppError::Wallet(format!("Cannot sign: {}", e)))?;

        let rpc = self.rpc_client_read().clone();
        let nonce = rpc
            .get_nonce(from)
            .await
            .map_err(|e| AppError::Network(format!("Cannot fetch nonce: {}", e)))?;

        let value: u128 = value_wei
            .parse()
            .map_err(|_| AppError::Wallet(format!("Invalid amount: '{}'", value_wei)))?;

        let signed = self.sign_tx(&unified_key, to, value, Some(data), nonce)?;

        let tx_hash = rpc
            .send_raw_transaction(&signed.raw)
            .await
            .map_err(|e| AppError::Network(format!("Transaction failed: {}", e)))?;

        Ok(tx_hash)
    }

    fn set_chain_id(&self, chain_id: u64) {
        self.chain_id
            .store(chain_id, std::sync::atomic::Ordering::Relaxed);
        tracing::info!("WalletCoreBackend: chain_id updated to {}", chain_id);
    }

    fn get_chain_id(&self) -> u64 {
        self.chain_id.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn set_rpc_url(&self, url: &str) {
        let new_client = Arc::new(citrate_wallet_core::RpcClient::new(url));
        *self.rpc_client_write() = new_client;
        tracing::info!("WalletCoreBackend: RPC target updated to {}", url);
    }

    // Data source: citrate_wallet_core::KeyManager::get_signing_key
    // (the unlocked in-memory key) — no key material leaves this method.
    async fn key_kind(&self, address: &str) -> Result<String, AppError> {
        let key = self
            .key_manager
            .get_signing_key(address)
            .map_err(|e| AppError::Wallet(format!("Cannot read key: {}", e)))?;
        Ok(match key.key_type() {
            citrate_wallet_core::types::KeyType::Ed25519 => "ed25519".to_string(),
            citrate_wallet_core::types::KeyType::Secp256k1 => "secp256k1".to_string(),
        })
    }

    async fn sign_digest_recoverable(
        &self,
        address: &str,
        digest: [u8; 32],
    ) -> Result<[u8; 65], AppError> {
        let key = self
            .key_manager
            .get_signing_key(address)
            .map_err(|e| AppError::Wallet(format!("Cannot sign: {}", e)))?;
        match &key {
            citrate_wallet_core::keys::UnifiedKey::Secp256k1(secp) => {
                let (sig, recid) = secp
                    .sign_prehash_recoverable(&digest)
                    .map_err(|e| AppError::Wallet(format!("secp256k1 digest sign failed: {}", e)))?;
                let mut out = [0u8; 65];
                out[..64].copy_from_slice(&sig.to_bytes());
                out[64] = 27 + recid.to_byte();
                Ok(out)
            }
            citrate_wallet_core::keys::UnifiedKey::Ed25519(_) => Err(AppError::Wallet(
                "This account uses an Ed25519 key; smart-wallet operations need a secp256k1 account".to_string(),
            )),
        }
    }

    async fn export_private_key(&self, address: &str, password: &str) -> Result<String, AppError> {
        // Ensure the keystore entries are loaded (idempotent), then
        // re-decrypt under `password`. A wrong password surfaces as
        // `InvalidPassword` so `WalletService` records a lockout failure.
        self.key_manager
            .load()
            .map_err(|e| AppError::Wallet(format!("Failed to load keystore: {}", e)))?;
        self.key_manager
            .export_private_key(address, password)
            .map_err(|e| AppError::Wallet(format!("{}", e)))
    }
}

/// Test-only backend with in-memory state. Not compiled in release builds.
#[cfg(test)]
pub struct TestWalletBackend;

#[cfg(test)]
#[async_trait::async_trait]
impl WalletBackend for TestWalletBackend {
    async fn load_accounts(&self) -> Result<Vec<Account>, AppError> {
        Ok(Vec::new())
    }
    async fn create_wallet(
        &self,
        _password: &str,
        _label: &str,
    ) -> Result<CreateAccountResult, AppError> {
        Ok(CreateAccountResult {
            address: "0x0000000000000000000000000000000000000000".to_string(),
            mnemonic: "test mnemonic words for development only not real".to_string(),
            public_key: "0000000000000000000000000000000000000000000000000000000000000000"
                .to_string(),
        })
    }
    async fn unlock(&self, _address: &str, password: &str) -> Result<bool, AppError> {
        Ok(password.len() >= 8)
    }
    /// NAT-B-002: mirror the keystore rule (`>= 8` = "correct") so the
    /// service-level verify/refresh path can be exercised.
    async fn verify_password(&self, password: &str) -> Result<(), AppError> {
        if password.len() >= 8 {
            Ok(())
        } else {
            Err(AppError::Wallet("Incorrect password".to_string()))
        }
    }
    async fn lock(&self) -> Result<(), AppError> {
        Ok(())
    }
    async fn send_transaction(
        &self,
        _from: &str,
        _to: &str,
        _value: &str,
        _auth: &SignAuth,
    ) -> Result<String, AppError> {
        Ok("0x0000000000000000000000000000000000000000000000000000000000000000".to_string())
    }
    /// NAT-B-003: reachable signer so the value-reauth chokepoint in
    /// `WalletService::sign_digest_recoverable` is what stops a stale-
    /// session high-value sponsored send — not the default "unsupported"
    /// error. Returns a dummy 65-byte signature when the gate lets it
    /// through.
    async fn sign_digest_recoverable(
        &self,
        _address: &str,
        _digest: [u8; 32],
    ) -> Result<[u8; 65], AppError> {
        Ok([0u8; 65])
    }
}

/// Account information for display
#[derive(Debug, Clone)]
pub struct Account {
    pub address: String,
    pub label: String,
    pub balance: String,
    pub nonce: u64,
    pub is_default: bool,
}

/// Result of creating a new account
#[derive(Debug, Clone)]
pub struct CreateAccountResult {
    pub address: String,
    pub mnemonic: String,
    pub public_key: String,
}

/// Session status for the wallet lock/unlock lifecycle.
///
/// RM-B1 / WP-E2.1 (audit GUI-C-01): pre-fix `remaining_seconds`
/// was a static `Some(3600)` not tied to time at all. Post-fix the
/// value is computed from `SessionManager::get_status` against the
/// real Instant of last activity.
#[derive(Debug, Clone)]
pub struct SessionStatus {
    pub is_active: bool,
    pub remaining_seconds: Option<u64>,
    pub is_locked_out: bool,
    /// Seconds remaining on a brute-force lockout, if any.
    /// RM-B1 / WP-E2.2 (audit GUI-C-02, WAL-09).
    pub lockout_remaining_seconds: Option<u64>,
}

/// Wallet operations service.
pub struct WalletService {
    events: Arc<EventBus>,
    accounts: Arc<RwLock<Vec<Account>>>,
    /// RM-B1 / WP-E2.2 (audit GUI-C-02, WAL-09): authoritative
    /// session + lockout state. The previous `Arc<RwLock<SessionStatus>>`
    /// was a cosmetic snapshot — `is_active` flipped to true on unlock
    /// and stayed true until manual lock(), with no time-based
    /// expiration.
    session_mgr: Arc<RwLock<SessionManager>>,
    /// Address whose unlock currently owns the session, if any.
    /// Used so `is_session_active` can resolve without an explicit
    /// argument from callers and so per-account semantics are
    /// possible.
    active_address: Arc<RwLock<Option<String>>>,
    /// When the user most recently proved possession of the password.
    /// `Some(Instant)` after a successful unlock, `None` after lock or
    /// before first unlock. Used by the re-auth threshold check.
    /// RM-B1 / WP-E2.5 (audit WAL-07).
    last_unlock_at: Arc<RwLock<Option<Instant>>>,
    /// On-disk path for lockout-state persistence. `None` keeps the
    /// state in memory only (used by tests and headless contexts).
    /// RM-B1 / WP-E2.3 (audit WAL-05).
    lockout_file: Arc<std::sync::RwLock<Option<PathBuf>>>,
    backend: Arc<dyn WalletBackend>,
    /// Current RPC URL, kept in sync with the backend so callers that
    /// need to talk to the SAME node the wallet submits to (e.g. receipt
    /// polling after `send_transaction_with_data`) have a canonical
    /// source. Updated by `set_rpc_url`.
    rpc_url: Arc<std::sync::RwLock<String>>,
}

fn new_session_manager() -> SessionManager {
    SessionManager::new(
        MAX_FAILED_ATTEMPTS,
        LOCKOUT_DURATION_SECS,
        SESSION_TIMEOUT_SECS,
    )
}

impl WalletService {
    /// Create with the embedded wallet backend (production).
    pub fn new(events: Arc<EventBus>) -> Self {
        let initial_url = citrate_wallet_core::WalletConfig::default().rpc_url;
        Self {
            events,
            accounts: Arc::new(RwLock::new(Vec::new())),
            session_mgr: Arc::new(RwLock::new(new_session_manager())),
            active_address: Arc::new(RwLock::new(None)),
            last_unlock_at: Arc::new(RwLock::new(None)),
            lockout_file: Arc::new(std::sync::RwLock::new(None)),
            backend: Arc::new(WalletCoreBackend::new()),
            rpc_url: Arc::new(std::sync::RwLock::new(initial_url)),
        }
    }

    /// Create with an injected backend (for testing or alternative wallet).
    pub fn with_backend(events: Arc<EventBus>, backend: Arc<dyn WalletBackend>) -> Self {
        let initial_url = citrate_wallet_core::WalletConfig::default().rpc_url;
        Self {
            events,
            accounts: Arc::new(RwLock::new(Vec::new())),
            session_mgr: Arc::new(RwLock::new(new_session_manager())),
            active_address: Arc::new(RwLock::new(None)),
            last_unlock_at: Arc::new(RwLock::new(None)),
            lockout_file: Arc::new(std::sync::RwLock::new(None)),
            backend,
            rpc_url: Arc::new(std::sync::RwLock::new(initial_url)),
        }
    }

    /// Configure on-disk persistence of the brute-force lockout state.
    /// Existing state is loaded synchronously; subsequent `unlock`
    /// failures persist back to the same path with mode 0600 on Unix.
    /// RM-B1 / WP-E2.3 (audit WAL-05).
    pub async fn enable_lockout_persistence(&self, path: PathBuf) {
        // Load any prior state.
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(items) = serde_json::from_slice::<Vec<PersistedFailure>>(&bytes) {
                self.session_mgr.write().await.import_failures(items);
            } else {
                tracing::warn!(
                    "WalletService: lockout file at {} corrupt, ignoring",
                    path.display()
                );
            }
        }
        if let Ok(mut guard) = self.lockout_file.write() {
            *guard = Some(path);
        }
    }

    /// Persist lockout state to disk if `enable_lockout_persistence`
    /// has set a path. No-op otherwise.
    async fn persist_lockout_state(&self) {
        let path_opt = self.lockout_file.read().ok().and_then(|g| g.clone());
        let Some(path) = path_opt else {
            return;
        };
        let snapshot = self.session_mgr.read().await.export_failures();
        let bytes = match serde_json::to_vec_pretty(&snapshot) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("WalletService: failed to serialize lockout state: {}", e);
                return;
            }
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = std::fs::write(&path, &bytes) {
            tracing::warn!(
                "WalletService: failed to persist lockout state to {}: {}",
                path.display(),
                e
            );
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }

    /// True iff the given address currently has an active (non-expired,
    /// non-locked-out) session. Per-account: locking 0xA does not
    /// affect 0xB's session state.
    /// RM-B1 / WP-E2.6 (audit WAL-08).
    pub async fn is_account_unlocked(&self, address: &str) -> bool {
        let mgr = self.session_mgr.read().await;
        mgr.is_session_active(address)
    }

    /// Resolve a SessionStatus snapshot from the session manager.
    async fn current_status(&self) -> SessionStatus {
        let active_addr = self.active_address.read().await.clone();
        match active_addr {
            Some(addr) => {
                let mgr = self.session_mgr.read().await;
                let core_status = mgr.get_status(&addr);
                SessionStatus {
                    is_active: core_status.is_active,
                    remaining_seconds: core_status.remaining_secs,
                    is_locked_out: core_status.is_locked_out,
                    lockout_remaining_seconds: core_status.lockout_remaining_secs,
                }
            }
            None => SessionStatus {
                is_active: false,
                remaining_seconds: None,
                is_locked_out: false,
                lockout_remaining_seconds: None,
            },
        }
    }

    /// Load accounts from disk (called at startup)
    pub async fn load_from_disk(&self) -> Result<(), AppError> {
        tracing::info!("Loading wallet from disk");
        let accounts = self.backend.load_accounts().await?;
        *self.accounts.write().await = accounts;
        Ok(())
    }

    /// Check if this is the first run (no wallet exists)
    pub async fn is_first_run(&self) -> bool {
        self.accounts.read().await.is_empty()
    }

    /// List all accounts
    pub async fn list_accounts(&self) -> Vec<Account> {
        self.accounts.read().await.clone()
    }

    /// Create a new wallet with password (first-time setup)
    pub async fn create_wallet(&self, password: &str) -> Result<CreateAccountResult, AppError> {
        if password.len() < 8 {
            return Err(AppError::Wallet(
                "Password must be at least 8 characters".to_string(),
            ));
        }

        let result = self
            .backend
            .create_wallet(password, "Primary Account")
            .await?;

        let account = Account {
            address: result.address.clone(),
            label: "Primary Account".to_string(),
            balance: "0".to_string(),
            nonce: 0,
            is_default: true,
        };

        self.accounts.write().await.push(account);

        // Activate the session immediately. The user just typed this
        // password to encrypt the keystore — making them re-type it to
        // sign the first tx is the source of "Send failed: Session
        // expired" right after onboarding. Same convention as a fresh
        // browser-wallet install: create → unlocked.
        *self.active_address.write().await = Some(result.address.clone());
        *self.last_unlock_at.write().await = Some(Instant::now());
        self.session_mgr
            .write()
            .await
            .record_success(&result.address);

        Ok(result)
    }

    /// Import a wallet from a BIP39 mnemonic phrase
    pub async fn import_from_mnemonic(
        &self,
        mnemonic: &str,
        password: &str,
    ) -> Result<CreateAccountResult, AppError> {
        if password.len() < 8 {
            return Err(AppError::Wallet(
                "Password must be at least 8 characters".to_string(),
            ));
        }
        if mnemonic.split_whitespace().count() < 12 {
            return Err(AppError::Wallet(
                "Mnemonic must be at least 12 words".to_string(),
            ));
        }

        let result = self
            .backend
            .recover_from_mnemonic(mnemonic, password, "Imported Account")
            .await?;

        let account = Account {
            address: result.address.clone(),
            label: "Imported Account".to_string(),
            balance: "0".to_string(),
            nonce: 0,
            is_default: self.accounts.read().await.is_empty(),
        };

        self.accounts.write().await.push(account);

        // Activate the session for the same reason create_wallet does:
        // the password we just validated by decrypting the keystore is
        // sufficient — don't make the user re-type it for the next op.
        *self.active_address.write().await = Some(result.address.clone());
        *self.last_unlock_at.write().await = Some(Instant::now());
        self.session_mgr
            .write()
            .await
            .record_success(&result.address);

        Ok(result)
    }

    /// Unlock the wallet with password.
    ///
    /// RM-B1 / WP-E2.2 (audit GUI-C-02, WAL-09): the lockout counter
    /// is incremented for the address that was *attempted*, not for
    /// some always-primary handle. Pre-fix the GUI tracked failed
    /// attempts on whatever was active rather than the password's
    /// claimed identity, so an attacker could brute-force account A
    /// while the GUI logged failures against account B (or none).
    pub async fn unlock(&self, address: &str, password: &str) -> Result<SessionStatus, AppError> {
        if password.is_empty() {
            return Err(AppError::Wallet("Password required".to_string()));
        }

        // RM-B1 / WP-E2.2 (audit GUI-C-02): refuse to even attempt
        // an unlock on a locked-out address.
        {
            let mgr = self.session_mgr.read().await;
            if mgr.is_locked_out(address) {
                return Err(AppError::Wallet(format!(
                    "Account {} is locked out due to too many failed attempts. Try again later.",
                    address
                )));
            }
        }

        let valid = match self.backend.unlock(address, password).await {
            Ok(v) => v,
            Err(e) => {
                // The backend itself errored (not a wrong-password
                // signal). Don't treat this as a brute-force attempt
                // — surface the underlying failure verbatim.
                return Err(e);
            }
        };

        if !valid {
            // Wrong password → record against the *attempted* address.
            {
                let mut mgr = self.session_mgr.write().await;
                let _ = mgr.record_failure(address);
            }
            // Persist updated counter so a process restart cannot
            // launder away the failure.
            // RM-B1 / WP-E2.3 (audit WAL-05).
            self.persist_lockout_state().await;
            return Err(AppError::Wallet("Invalid password".to_string()));
        }

        // Success — reset failure counter, mint a fresh session.
        *self.active_address.write().await = Some(address.to_string());
        *self.last_unlock_at.write().await = Some(Instant::now());
        self.session_mgr.write().await.record_success(address);
        // Failure counter cleared on success; persist that too.
        self.persist_lockout_state().await;
        Ok(self.current_status().await)
    }

    /// Lock the wallet
    pub async fn lock(&self) -> Result<(), AppError> {
        self.backend.lock().await?;
        // End all sessions in the manager. Failure counters survive
        // (a deliberate lock should NOT reset brute-force attempts).
        self.session_mgr.write().await.end_all_sessions();
        *self.active_address.write().await = None;
        *self.last_unlock_at.write().await = None;
        Ok(())
    }

    /// Send SALT between accounts
    /// RM-B1 / WP-E2.5 (audit WAL-07): re-auth above the
    /// `RE_AUTH_THRESHOLD_WEI` (10 SALT). A long-lived session is fine for
    /// low-value sends, but high-value transfers must require the user to
    /// have proved password possession recently.
    ///
    /// RM-B / GUI_NATIVE-001: hoisted into a single helper so EVERY signing
    /// entry point (plain + calldata-bearing) enforces the threshold. A new
    /// signing method that forgets to call this is the exact regression the
    /// `test_wal07_*` tripwires guard against — keep the call at the top of
    /// each signing path.
    ///
    /// FUA-GUI-03 (WP 6.4b): a `value_wei` that does not parse FAILS CLOSED.
    /// Pre-fix it silently skipped the threshold check (the signing backend
    /// would still reject it later, but a security chokepoint must not rely
    /// on a downstream layer to catch what it let through).
    /// NAT-B-002: verify a confirm-screen entry against the keystore and, on
    /// success, refresh `last_unlock_at` so the freshly proved entry
    /// satisfies the high-value re-auth window. A wrong entry fails closed
    /// (no signature, no refresh). A session-authorized call has no secret
    /// to check and does NOT refresh the clock (only a correct entry does).
    async fn verify_and_refresh_reauth(&self, auth: &SignAuth) -> Result<(), AppError> {
        match auth {
            SignAuth::Confirmed(entered) => {
                self.backend.verify_password(entered.expose()).await?;
                *self.last_unlock_at.write().await = Some(Instant::now());
            }
            SignAuth::Session => {}
        }
        Ok(())
    }

    /// Test seam: age the re-auth clock past `RE_AUTH_FRESHNESS_SECS` so a
    /// caller outside this module can drive the stale-session path.
    #[cfg(test)]
    pub(crate) async fn expire_reauth_window_for_test(&self) {
        *self.last_unlock_at.write().await =
            Some(Instant::now() - std::time::Duration::from_secs(RE_AUTH_FRESHNESS_SECS + 5));
    }

    async fn enforce_value_reauth(&self, value_wei: &str) -> Result<(), AppError> {
        let value = value_wei.parse::<u128>().map_err(|_| {
            AppError::Wallet(format!(
                "invalid transaction value: {value_wei:?} is not a decimal wei amount"
            ))
        })?;
        if value >= RE_AUTH_THRESHOLD_WEI {
            let last_unlock = *self.last_unlock_at.read().await;
            let stale = match last_unlock {
                Some(when) => when.elapsed().as_secs() >= RE_AUTH_FRESHNESS_SECS,
                None => true,
            };
            if stale {
                return Err(AppError::Wallet(format!(
                    "Re-authentication required: transfers above {} wei require password entry within the last {} seconds",
                    RE_AUTH_THRESHOLD_WEI, RE_AUTH_FRESHNESS_SECS
                )));
            }
        }
        Ok(())
    }

    pub async fn send_transaction(
        &self,
        from: &str,
        to: &str,
        value_wei: &str,
        auth: &SignAuth,
    ) -> Result<String, AppError> {
        // RM-B1 / WP-E2.4 (audit WAL-06): pre-sign session check.
        // The session manager's `is_session_active` is real (Instant-
        // backed), so a session that has timed out since the last
        // user action is correctly refused here.
        let status = self.current_status().await;
        if !status.is_active {
            return Err(AppError::SessionExpired);
        }

        // NAT-B-002: the confirm-screen password is verified here (fails
        // closed on a wrong password) and, on success, REFRESHES the
        // re-auth clock — so typing the correct password is what lets a
        // high-value send clear `enforce_value_reauth` below. A
        // `SignAuth::Session` call is the session-authorized programmatic
        // path (no refresh; the value threshold still governs).
        self.verify_and_refresh_reauth(auth).await?;

        // RM-B1 / WP-E2.5 (audit WAL-07): high-value re-auth threshold.
        self.enforce_value_reauth(value_wei).await?;

        // Touch the session so this signing op resets the inactivity
        // timer.
        if let Some(addr) = self.active_address.read().await.clone() {
            self.session_mgr.write().await.touch_session(&addr);
        }

        let tx_hash = self
            .backend
            .send_transaction(from, to, value_wei, auth)
            .await?;

        self.events.publish(AppEvent::TransactionConfirmed {
            tx_hash: tx_hash.clone(),
            block_height: 0, // Will be updated when included in block
            success: true,
        });

        Ok(tx_hash)
    }

    /// Get current session status
    pub async fn get_session_status(&self) -> SessionStatus {
        self.current_status().await
    }

    /// Send a transaction with calldata (for contract/precompile interaction).
    /// Data source: transaction sent to specified address with ABI-encoded calldata.
    pub async fn send_transaction_with_data(
        &self,
        from: &str,
        to: &str,
        value_wei: &str,
        data: Vec<u8>,
        auth: &SignAuth,
    ) -> Result<String, AppError> {
        // RM-B1 / WP-E2.4 (audit WAL-06): pre-sign session check.
        let status = self.current_status().await;
        if !status.is_active {
            return Err(AppError::SessionExpired);
        }

        // NAT-B-002: verify the confirm-screen password (fail closed) and
        // refresh the re-auth clock on success.
        self.verify_and_refresh_reauth(auth).await?;

        // RM-B / GUI_NATIVE-001 (audit WAL-07 bypass fix): the calldata
        // path honors `value_wei` (staking joinPool/registerProvider send
        // 1000 SALT), so it must enforce the SAME high-value re-auth
        // threshold as `send_transaction`. Previously absent — a stale
        // session could authorize a 100x-threshold value-bearing call.
        self.enforce_value_reauth(value_wei).await?;

        if let Some(addr) = self.active_address.read().await.clone() {
            self.session_mgr.write().await.touch_session(&addr);
        }

        let tx_hash = self
            .backend
            .send_transaction_with_data(from, to, value_wei, data, auth)
            .await?;

        self.events.publish(AppEvent::TransactionConfirmed {
            tx_hash: tx_hash.clone(),
            block_height: 0,
            success: true,
        });

        Ok(tx_hash)
    }

    /// The key algorithm behind an account (EW-S1 WP-8 link gate).
    pub async fn key_kind(&self, address: &str) -> Result<String, AppError> {
        self.backend.key_kind(address).await
    }

    /// Recoverable secp256k1 over a pre-hashed digest (EW-S1 WP-8:
    /// the sponsored-UserOp signature). Session must be active.
    ///
    /// NAT-B-003: this is a full signing entry point, so it enforces the
    /// SAME high-value re-auth threshold as `send_transaction`. The
    /// sponsored (ERC-4337) send path moves `value_wei` out of the smart
    /// wallet; before this fix it reached the signer on a session-active
    /// check alone, letting an unlimited-value sponsored send succeed on a
    /// session whose password was entered up to an hour ago. `value_wei`
    /// is now REQUIRED so the re-auth chokepoint cannot be skipped — the
    /// invariant documented at `enforce_value_reauth` holds for every
    /// signer.
    pub async fn sign_digest_recoverable(
        &self,
        address: &str,
        digest: [u8; 32],
        value_wei: &str,
    ) -> Result<[u8; 65], AppError> {
        let status = self.current_status().await;
        if !status.is_active {
            return Err(AppError::SessionExpired);
        }
        self.enforce_value_reauth(value_wei).await?;
        if let Some(addr) = self.active_address.read().await.clone() {
            self.session_mgr.write().await.touch_session(&addr);
        }
        self.backend.sign_digest_recoverable(address, digest).await
    }

    /// Export a private key as hex, sharing the brute-force lockout that
    /// guards `unlock`.
    ///
    /// NAT-B-017: pre-fix the GUI built a fresh `KeyManager` per attempt and
    /// called `export_private_key` directly, so the 5-attempt / 5-minute
    /// `SessionManager` lockout never applied — the dialog was an unthrottled
    /// password oracle against the keystore. Routing it here means a
    /// locked-out address is refused, wrong passwords are counted (and
    /// persisted so a restart cannot launder the counter), and a success
    /// clears the counter — exactly as `unlock` does.
    pub async fn export_private_key(
        &self,
        address: &str,
        password: &str,
    ) -> Result<String, AppError> {
        if password.is_empty() {
            return Err(AppError::Wallet("Password required".to_string()));
        }
        // Refuse to even attempt an export on a locked-out address.
        {
            let mgr = self.session_mgr.read().await;
            if mgr.is_locked_out(address) {
                return Err(AppError::Wallet(format!(
                    "Account {} is locked out due to too many failed attempts. Try again later.",
                    address
                )));
            }
        }
        match self.backend.export_private_key(address, password).await {
            Ok(hex_key) => {
                self.session_mgr.write().await.record_success(address);
                self.persist_lockout_state().await;
                Ok(hex_key)
            }
            Err(e) => {
                // A wrong password (or any decrypt failure) counts as a
                // brute-force attempt against the attempted address.
                {
                    let mut mgr = self.session_mgr.write().await;
                    let _ = mgr.record_failure(address);
                }
                self.persist_lockout_state().await;
                Err(e)
            }
        }
    }

    /// Update the signing chain ID — called on environment switch.
    pub fn set_chain_id(&self, chain_id: u64) {
        self.backend.set_chain_id(chain_id);
    }

    /// The chain id the wallet currently signs for (runtime-switchable).
    /// NAT-B-020: the sponsored AA path guards on this.
    pub fn chain_id(&self) -> u64 {
        self.backend.get_chain_id()
    }

    /// Update the RPC URL target — called on environment switch.
    pub fn set_rpc_url(&self, url: &str) {
        self.backend.set_rpc_url(url);
        if let Ok(mut guard) = self.rpc_url.write() {
            *guard = url.to_string();
        }
    }

    /// Current RPC URL the wallet is submitting transactions to. Use this
    /// for receipt polling so the poll targets the SAME node as the
    /// submission — mismatched URLs cause "rpc transport: error sending
    /// request" because the receipt lives on the submission node, not
    /// whatever arbitrary port the caller assumed.
    pub fn get_rpc_url(&self) -> String {
        self.rpc_url
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    /// Get the primary account address (for reward configuration)
    pub async fn get_primary_address(&self) -> Option<String> {
        self.accounts
            .read()
            .await
            .first()
            .map(|a| a.address.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_service() -> WalletService {
        let events = Arc::new(EventBus::new());
        WalletService::with_backend(events, Arc::new(TestWalletBackend))
    }

    #[tokio::test]
    async fn test_first_run_when_empty() {
        let svc = test_service();
        assert!(svc.is_first_run().await);
    }

    #[tokio::test]
    async fn test_create_wallet() {
        let svc = test_service();
        let result = svc
            .create_wallet("strongpassword123")
            .await
            .expect("async operation succeeded");
        assert!(!result.address.is_empty());
        assert!(!result.mnemonic.is_empty());
        assert!(!svc.is_first_run().await);
    }

    #[tokio::test]
    async fn test_create_wallet_short_password_rejected() {
        let svc = test_service();
        let result = svc.create_wallet("short").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_unlock_empty_password_rejected() {
        let svc = test_service();
        let result = svc.unlock("0xabc", "").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_unlock_sets_session_active() {
        let svc = test_service();
        let status = svc
            .unlock("0xabc", "password123")
            .await
            .expect("async operation succeeded");
        assert!(status.is_active);
        assert!(status.remaining_seconds.is_some());
    }

    #[tokio::test]
    async fn test_lock_clears_session() {
        let svc = test_service();
        svc.unlock("0xabc", "password123")
            .await
            .expect("async operation succeeded");
        svc.lock().await.expect("lock succeeded");
        let status = svc.get_session_status().await;
        assert!(!status.is_active);
    }

    #[tokio::test]
    async fn test_primary_address_after_create() {
        let svc = test_service();
        assert!(svc.get_primary_address().await.is_none());
        svc.create_wallet("strongpassword123")
            .await
            .expect("async operation succeeded");
        assert!(svc.get_primary_address().await.is_some());
    }

    #[tokio::test]
    async fn test_send_requires_active_session() {
        let svc = test_service();
        let result = svc
            .send_transaction(
                "0xfrom",
                "0xto",
                "1000",
                &SignAuth::confirmed("password").expect("a non-empty test entry"),
            )
            .await;
        match result {
            Err(AppError::SessionExpired) => {}
            other => panic!("Expected SessionExpired, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_send_works_when_unlocked() {
        let svc = test_service();
        svc.unlock("0xabc", "password123")
            .await
            .expect("async operation succeeded");
        let hash = svc
            .send_transaction(
                "0xfrom",
                "0xto",
                "1000",
                &SignAuth::confirmed("password").expect("a non-empty test entry"),
            )
            .await
            .expect("async operation succeeded");
        assert!(!hash.is_empty());
    }

    /// FUA-GUI-03 (WP 6.4b): a non-numeric `value_wei` must FAIL CLOSED at the
    /// re-auth chokepoint, not silently skip the threshold check (WP-001 DoD).
    #[tokio::test]
    async fn test_fua_gui_03_non_numeric_value_fails_closed() {
        let svc = test_service();
        svc.unlock("0xabc", "password123")
            .await
            .expect("unlock succeeded");
        let result = svc
            .send_transaction(
                "0xfrom",
                "0xto",
                "not-a-number",
                &SignAuth::confirmed("password").expect("a non-empty test entry"),
            )
            .await;
        assert!(
            matches!(result, Err(AppError::Wallet(_))),
            "non-numeric value must be refused at the re-auth gate, got {:?}",
            result
        );
        // The calldata-bearing path enforces the same gate.
        let result2 = svc
            .send_transaction_with_data(
                "0xfrom",
                "0xto",
                "0x10",
                vec![0u8; 4],
                &SignAuth::confirmed("password").expect("a non-empty test entry"),
            )
            .await;
        assert!(
            matches!(result2, Err(AppError::Wallet(_))),
            "hex/non-decimal value must be refused on the calldata path, got {:?}",
            result2
        );
    }

    #[tokio::test]
    async fn test_send_publishes_event() {
        let events = Arc::new(EventBus::new());
        let mut rx = events.subscribe();
        let svc = WalletService::with_backend(events, Arc::new(TestWalletBackend));

        svc.unlock("0xabc", "password123")
            .await
            .expect("async operation succeeded");
        svc.send_transaction(
            "0xfrom",
            "0xto",
            "1000",
            &SignAuth::confirmed("password123").expect("a non-empty test entry"),
        )
        .await
        .expect("async operation succeeded");

        let event = rx.recv().await.expect("event received");
        match event {
            AppEvent::TransactionConfirmed { success, .. } => assert!(success),
            _ => panic!("Expected TransactionConfirmed"),
        }
    }

    #[tokio::test]
    async fn test_load_from_disk_populates_accounts() {
        let svc = test_service();
        assert!(svc.is_first_run().await);
        svc.load_from_disk().await.expect("load succeeded");
        // Stub returns empty — still first run
        assert!(svc.is_first_run().await);
    }

    #[tokio::test]
    async fn test_create_wallet_returns_mnemonic() {
        let svc = test_service();
        let result = svc
            .create_wallet("strongpassword123")
            .await
            .expect("async operation succeeded");
        assert!(
            result.mnemonic.split_whitespace().count() >= 5,
            "Mnemonic should have multiple words"
        );
    }

    #[tokio::test]
    async fn test_with_backend_constructor() {
        let events = Arc::new(EventBus::new());
        let backend = Arc::new(TestWalletBackend);
        let svc = WalletService::with_backend(events, backend);
        assert!(svc.is_first_run().await);
    }

    #[tokio::test]
    async fn test_list_accounts_empty() {
        let svc = test_service();
        let accounts = svc.list_accounts().await;
        assert!(accounts.is_empty());
    }

    #[tokio::test]
    async fn test_list_accounts_after_create() {
        let svc = test_service();
        svc.create_wallet("strongpassword123")
            .await
            .expect("async operation succeeded");
        let accounts = svc.list_accounts().await;
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].label, "Primary Account");
        assert!(accounts[0].is_default);
    }

    #[tokio::test]
    async fn test_session_status_initial() {
        let svc = test_service();
        let status = svc.get_session_status().await;
        assert!(!status.is_active);
        assert!(status.remaining_seconds.is_none());
        assert!(!status.is_locked_out);
    }

    /// RM-B1 / WP-E2.1 (audit GUI-C-01): real session decrement.
    /// Pre-fix `remaining_seconds` was a static `Some(3600)` value
    /// not tied to time. Post-fix it's computed from a real Instant
    /// and decreases as wall-clock time passes.
    #[tokio::test]
    async fn test_session_decrements_then_locks() {
        let svc = test_service();
        let status = svc.unlock("0xabc", "password123").await.expect("unlock");
        let initial = status.remaining_seconds.expect("initial seconds");
        assert!(initial <= SESSION_TIMEOUT_SECS && initial > 0);

        // Force the session timer to expire by reaching into the
        // SessionManager and ending the session — the visible API
        // we have for "fast-forward" without sleeping for an hour.
        svc.session_mgr.write().await.end_all_sessions();

        let after = svc.get_session_status().await;
        assert!(!after.is_active, "session must be inactive after end");
        assert!(
            after.remaining_seconds.is_none(),
            "remaining_seconds is None when locked"
        );
    }

    /// NATIVE-R1-S2 WP-A5: session-timeout unification. The enforcing
    /// backend expiry (SessionManager, constructed from the now-public
    /// `SESSION_TIMEOUT_SECS`) must be driven by the SAME constant the
    /// GUI countdown consumes — a fresh unlock's remaining time sits at
    /// the constant, not at some second hardcoded value (the pre-fix
    /// state was backend 1h vs UI 8h).
    /// Data source: `WalletService` session state (the enforcing side).
    #[tokio::test]
    async fn test_wp_a5_backend_expiry_reads_shared_constant() {
        assert_eq!(
            SESSION_TIMEOUT_SECS, 3600,
            "owner-ratified value: the enforcing 1h wins the unification"
        );
        let svc = test_service();
        let status = svc.unlock("0xabc", "password123").await.expect("unlock");
        let remaining = status.remaining_seconds.expect("active session");
        assert!(
            remaining <= SESSION_TIMEOUT_SECS && remaining + 5 >= SESSION_TIMEOUT_SECS,
            "fresh-unlock expiry must equal SESSION_TIMEOUT_SECS (±5s slack), got {remaining}"
        );
    }

    /// RM-B1 / WP-E2.2 (audit GUI-C-02, WAL-09): lockout fires at
    /// MAX_FAILED_ATTEMPTS attempts, recorded against the address
    /// that was tried.
    #[tokio::test]
    async fn test_lockout_after_repeated_wrong_passwords() {
        let svc = test_service();
        let target = "0xvictim";

        // The TestWalletBackend rejects any password except "password123".
        for _ in 0..(MAX_FAILED_ATTEMPTS - 1) {
            // The TestWalletBackend rejects passwords <8 chars.
            let _ = svc.unlock(target, "bad").await;
        }
        let final_attempt = svc.unlock(target, "bad").await;
        assert!(final_attempt.is_err(), "attempt 5 must fail");

        // After lockout, even the correct password is rejected with
        // a lockout message.
        let after = svc.unlock(target, "password123").await;
        match after {
            Err(AppError::Wallet(msg)) => {
                assert!(
                    msg.contains("locked out"),
                    "expected lockout message, got: {}",
                    msg
                );
            }
            other => panic!("expected lockout error, got: {:?}", other),
        }
    }

    /// RM-B1 / WP-E2.2: failures recorded against the *attempted*
    /// address don't lock out a different account.
    #[tokio::test]
    async fn test_lockout_is_per_address() {
        let svc = test_service();
        for _ in 0..MAX_FAILED_ATTEMPTS {
            let _ = svc.unlock("0xvictim", "bad").await;
        }
        // 0xother is unaffected.
        let ok = svc.unlock("0xother", "password123").await;
        assert!(ok.is_ok(), "other address must remain unlockable");
    }

    /// RM-B1 / WP-E2.3 (audit WAL-05): persisted lockout state
    /// survives a "process restart" (constructing a fresh
    /// WalletService pointing at the same file).
    #[tokio::test]
    async fn test_wal05_lockout_persists_across_restart() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("lockout.json");

        let events = Arc::new(EventBus::new());
        let svc1 = WalletService::with_backend(events, Arc::new(TestWalletBackend));
        svc1.enable_lockout_persistence(path.clone()).await;

        // 4 failed attempts (one short of lockout).
        for _ in 0..(MAX_FAILED_ATTEMPTS - 1) {
            let _ = svc1.unlock("0xvictim", "bad").await;
        }

        // Fresh service pointing at the same file.
        let events2 = Arc::new(EventBus::new());
        let svc2 = WalletService::with_backend(events2, Arc::new(TestWalletBackend));
        svc2.enable_lockout_persistence(path.clone()).await;

        // One more attempt → lockout should fire even though this
        // is the first attempt the new service sees.
        let res = svc2.unlock("0xvictim", "bad").await;
        assert!(res.is_err());

        let after = svc2.unlock("0xvictim", "password123").await;
        match after {
            Err(AppError::Wallet(msg)) => {
                assert!(msg.contains("locked out"), "msg = {}", msg);
            }
            other => panic!("expected lockout error, got: {:?}", other),
        }
    }

    /// RM-B1 / WP-E2.5 (audit WAL-07): high-value send requires
    /// recent password entry.
    #[tokio::test]
    async fn test_wal07_high_value_send_requires_fresh_unlock() {
        let svc = test_service();
        svc.unlock("0xabc", "password123").await.expect("unlock");

        // Sub-threshold send works.
        let small_value = (RE_AUTH_THRESHOLD_WEI / 2).to_string();
        let r = svc
            .send_transaction(
                "0xabc",
                "0xto",
                &small_value,
                &SignAuth::confirmed("password123").expect("a non-empty test entry"),
            )
            .await;
        assert!(r.is_ok(), "sub-threshold send must work");

        // Force the unlock timestamp into the past, beyond freshness.
        {
            let mut last = svc.last_unlock_at.write().await;
            *last =
                Some(Instant::now() - std::time::Duration::from_secs(RE_AUTH_FRESHNESS_SECS + 5));
        }

        // NAT-B-002 (RC-8 inversion): pre-fix this asserted that a stale
        // session with the CORRECT password still failed re-auth — because
        // the confirm-screen password was discarded and could not refresh
        // the clock. That pinned the very bug NAT-B-002 fixes. The
        // stale-session-must-fail case is now the `SignAuth::Session`
        // (programmatic, no secret) path: no fresh entry means no re-auth.
        let big_value = RE_AUTH_THRESHOLD_WEI.to_string();
        let r = svc
            .send_transaction("0xabc", "0xto", &big_value, &SignAuth::Session)
            .await;
        match r {
            Err(AppError::Wallet(msg)) => {
                assert!(msg.contains("Re-authentication"), "msg = {}", msg);
            }
            other => panic!(
                "expected re-auth error on a stale session send, got {:?}",
                other
            ),
        }

        // Typing the CORRECT password IS the re-auth: it refreshes the
        // clock and the high-value send goes through on the same session.
        let r = svc
            .send_transaction(
                "0xabc",
                "0xto",
                &big_value,
                &SignAuth::confirmed("password123").expect("a non-empty test entry"),
            )
            .await;
        assert!(
            r.is_ok(),
            "correct confirm-screen password authorizes the high-value send"
        );
    }

    /// RM-B / GUI_NATIVE-001 (audit WAL-07 bypass): the calldata-bearing
    /// signing path MUST enforce the same high-value re-auth threshold as
    /// the plain `send_transaction`. Pre-fix this returned Ok for a
    /// 100x-threshold staking call on a stale session (the bypass).
    #[tokio::test]
    async fn test_wal07_with_data_enforces_reauth() {
        let svc = test_service();
        svc.unlock("0xabc", "password123").await.expect("unlock");

        // Sub-threshold calldata send works.
        let small_value = (RE_AUTH_THRESHOLD_WEI / 2).to_string();
        let r = svc
            .send_transaction_with_data(
                "0xabc",
                "0xpool",
                &small_value,
                vec![0u8; 36],
                &SignAuth::confirmed("password123").expect("a non-empty test entry"),
            )
            .await;
        assert!(r.is_ok(), "sub-threshold calldata send must work");

        // Age the unlock beyond the freshness window.
        {
            let mut last = svc.last_unlock_at.write().await;
            *last =
                Some(Instant::now() - std::time::Duration::from_secs(RE_AUTH_FRESHNESS_SECS + 5));
        }

        // 1000-SALT (100x threshold) staking call via the calldata path
        // on a stale session with NO fresh password (the programmatic
        // "" path) must require re-auth. NAT-B-002 RC-8 inversion: the
        // stale-fail case is the empty-password path, not a discarded
        // valid password.
        let big_value = (RE_AUTH_THRESHOLD_WEI * 100).to_string();
        let r = svc
            .send_transaction_with_data(
                "0xabc",
                "0xpool",
                &big_value,
                vec![0u8; 36],
                &SignAuth::Session,
            )
            .await;
        match r {
            Err(AppError::Wallet(msg)) => {
                assert!(msg.contains("Re-authentication"), "msg = {}", msg);
            }
            other => panic!("expected re-auth error on calldata path, got {:?}", other),
        }

        // Typing the correct password refreshes the clock and re-enables
        // the high-value calldata send on the same session.
        let r = svc
            .send_transaction_with_data(
                "0xabc",
                "0xpool",
                &big_value,
                vec![0u8; 36],
                &SignAuth::confirmed("password123").expect("a non-empty test entry"),
            )
            .await;
        assert!(
            r.is_ok(),
            "correct password authorizes the high-value calldata send"
        );
    }

    /// NAT-B-002: the production signer must VERIFY the confirm-screen
    /// password. A wrong password fails closed BEFORE any signing or
    /// network call — pre-fix `_password` was discarded and any string
    /// (wrong or empty) signed and broadcast. RED at parent.

    /// Activation hardening: an Ed25519 send from the desktop wallet on 40204
    /// carries the chain-bound V2 native signature, and that signature is
    /// what a node accepts in a block at or after the activation height.
    #[tokio::test]
    async fn test_native_send_signs_chain_bound_v2_for_40204() {
        use citrate_consensus::native_sig::{signed_version, NativeSigVersion};
        use citrate_consensus::tx_auth::{native_tx_id, verify_for_block};

        let dir = tempfile::tempdir().expect("tempdir");
        let keystore = dir.path().join("keystore.json");
        let backend = WalletCoreBackend::with_keystore_path(&keystore);
        assert_eq!(WalletBackend::get_chain_id(&backend), 40204);
        let created = backend
            .create_wallet("correct-horse-battery", "Primary")
            .await
            .expect("create wallet");
        assert!(backend
            .unlock(&created.address, "correct-horse-battery")
            .await
            .expect("unlock"));
        let key = backend
            .key_manager
            .get_signing_key(&created.address)
            .expect("unlocked key");
        assert!(
            matches!(key, citrate_wallet_core::keys::UnifiedKey::Ed25519(_)),
            "desktop wallet accounts are Ed25519 (native)"
        );

        let to = format!("0x{}", "22".repeat(20));
        for data in [None, Some(vec![0xab, 0xcd])] {
            let signed = backend.sign_tx(&key, &to, 1_000, data, 0).expect("signs");
            let mut tx: citrate_consensus::types::Transaction =
                bincode::deserialize(&signed.raw).expect("native raw tx is bincode");
            assert_eq!(tx.chain_id, Some(40204));
            assert_eq!(signed_version(&tx), Some(NativeSigVersion::V2));
            tx.hash = native_tx_id(&tx);
            assert_eq!(verify_for_block(&tx, 40204), Ok(tx.hash));
            // Chain-bound: the same signature is not valid for another chain.
            assert!(verify_for_block(&tx, 1337).is_err());
        }
    }
    #[tokio::test]
    async fn test_natb002_wrong_password_does_not_sign() {
        let dir = tempfile::tempdir().expect("tempdir");
        let keystore = dir.path().join("keystore.json");
        let backend = WalletCoreBackend::with_keystore_path(&keystore);
        let created = backend
            .create_wallet("correct-horse-battery", "Primary")
            .await
            .expect("create wallet");
        let from = created.address;

        // Wrong password: rejected as an Incorrect-password error, and
        // NOT a network error — proving the check fires before signing.
        let err = backend
            .send_transaction(
                &from,
                "0xdead",
                "1000",
                &SignAuth::confirmed("definitely-wrong-password").expect("a non-empty test entry"),
            )
            .await
            .expect_err("wrong password must not sign");
        match err {
            AppError::Wallet(msg) => {
                assert!(msg.contains("Incorrect password"), "got: {msg}")
            }
            other => panic!("wrong password must be an Incorrect-password error, got {other:?}"),
        }

        // Correct password passes the gate → it unlocks and reaches the
        // (unreachable) network, i.e. a Network error, not a password one.
        let err = backend
            .send_transaction(
                &from,
                "0xdead",
                "1000",
                &SignAuth::confirmed("correct-horse-battery").expect("a non-empty test entry"),
            )
            .await
            .expect_err("network is unreachable in test");
        assert!(
            matches!(err, AppError::Network(_)),
            "correct password must pass the password gate and fail at the network, got {err:?}"
        );

        // A session send is the session-authorized programmatic path: the
        // key is now unlocked (from the correct send above), so it reaches
        // the signer/network — NOT rejected as a wrong password.
        let err = backend
            .send_transaction(&from, "0xdead", "1000", &SignAuth::Session)
            .await
            .expect_err("network is unreachable in test");
        assert!(
            matches!(err, AppError::Network(_)),
            "a session send (programmatic) must reach the signer, got {err:?}"
        );
    }

    /// NAT-B-002: at the service layer, the correct confirm-screen
    /// password REFRESHES the re-auth clock (so it can authorize a
    /// high-value send on an otherwise-stale session), and a wrong
    /// password is refused. Complements the backend tripwire above.
    #[tokio::test]
    async fn test_natb002_service_verifies_and_refreshes_reauth() {
        let svc = test_service();
        svc.unlock("0xabc", "password123").await.expect("unlock");

        // Age the unlock beyond freshness.
        {
            let mut last = svc.last_unlock_at.write().await;
            *last =
                Some(Instant::now() - std::time::Duration::from_secs(RE_AUTH_FRESHNESS_SECS + 5));
        }

        // Wrong password: refused, no refresh, no send.
        let big = RE_AUTH_THRESHOLD_WEI.to_string();
        match svc
            .send_transaction(
                "0xabc",
                "0xto",
                &big,
                &SignAuth::confirmed("short").expect("a non-empty test entry"),
            )
            .await
        {
            Err(AppError::Wallet(msg)) => assert!(msg.contains("Incorrect password"), "got {msg}"),
            other => panic!("wrong password must be refused, got {other:?}"),
        }

        // Correct password: refreshes the clock, high-value send succeeds.
        assert!(
            svc.send_transaction(
                "0xabc",
                "0xto",
                &big,
                &SignAuth::confirmed("password123").expect("a non-empty test entry")
            )
            .await
            .is_ok(),
            "correct password must refresh re-auth and authorize the send"
        );
    }

    /// NAT-B-003: `sign_digest_recoverable` (the ERC-4337 sponsored-send
    /// signer) enforces the SAME high-value re-auth threshold as the plain
    /// send. Pre-fix it signed an arbitrary digest on a session-active
    /// check alone, so an unlimited-value sponsored send succeeded on a
    /// stale session. RED at parent (the method took no value and had no
    /// re-auth call). RC-8: `test_wal07_*` did not cover this path.
    #[tokio::test]
    async fn test_natb003_sign_digest_enforces_value_reauth() {
        let svc = test_service();
        svc.unlock("0xabc", "password123").await.expect("unlock");

        // Sub-threshold sponsored signature works.
        let small = (RE_AUTH_THRESHOLD_WEI / 2).to_string();
        assert!(
            svc.sign_digest_recoverable("0xabc", [7u8; 32], &small)
                .await
                .is_ok(),
            "sub-threshold sponsored signature must work"
        );

        // Age the unlock beyond freshness.
        {
            let mut last = svc.last_unlock_at.write().await;
            *last =
                Some(Instant::now() - std::time::Duration::from_secs(RE_AUTH_FRESHNESS_SECS + 5));
        }

        // Unlimited-value (1000x threshold) sponsored send on a stale
        // session must now require re-auth — the bug being closed.
        let huge = (RE_AUTH_THRESHOLD_WEI * 1000).to_string();
        match svc.sign_digest_recoverable("0xabc", [7u8; 32], &huge).await {
            Err(AppError::Wallet(msg)) => assert!(msg.contains("Re-authentication"), "msg = {msg}"),
            other => {
                panic!("expected re-auth error on stale high-value sponsored send, got {other:?}")
            }
        }

        // Fresh unlock re-enables it.
        svc.unlock("0xabc", "password123").await.expect("re-unlock");
        assert!(
            svc.sign_digest_recoverable("0xabc", [7u8; 32], &huge)
                .await
                .is_ok(),
            "high-value sponsored send works after fresh unlock"
        );
    }

    /// RM-B1 / WP-E2.6 (audit WAL-08): per-account session view.
    /// `is_account_unlocked` reflects per-address state independently
    /// of which account is "primary."
    #[tokio::test]
    async fn test_wal08_per_account_unlock_status() {
        let svc = test_service();
        svc.unlock("0xalice", "password123")
            .await
            .expect("unlock alice");

        assert!(svc.is_account_unlocked("0xalice").await);
        assert!(!svc.is_account_unlocked("0xbob").await);

        // Unlock bob too.
        svc.unlock("0xbob", "password123")
            .await
            .expect("unlock bob");
        assert!(svc.is_account_unlocked("0xalice").await);
        assert!(svc.is_account_unlocked("0xbob").await);

        // Lock everything; both go inactive.
        svc.lock().await.expect("lock");
        assert!(!svc.is_account_unlocked("0xalice").await);
        assert!(!svc.is_account_unlocked("0xbob").await);
    }

    #[tokio::test]
    async fn test_lock_then_send_fails() {
        let svc = test_service();
        svc.unlock("0xabc", "password123")
            .await
            .expect("async operation succeeded");
        svc.lock().await.expect("lock succeeded");
        let result = svc
            .send_transaction(
                "0xfrom",
                "0xto",
                "1000",
                &SignAuth::confirmed("pwd").expect("a non-empty test entry"),
            )
            .await;
        match result {
            Err(AppError::SessionExpired) => {}
            other => panic!("Expected SessionExpired, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_create_wallet_returns_address() {
        let svc = test_service();
        let result = svc
            .create_wallet("strongpassword123")
            .await
            .expect("async operation succeeded");
        assert!(result.address.starts_with("0x"));
        assert_eq!(result.address.len(), 42); // 0x + 40 hex chars
    }

    #[tokio::test]
    async fn test_create_wallet_returns_public_key() {
        let svc = test_service();
        let result = svc
            .create_wallet("strongpassword123")
            .await
            .expect("async operation succeeded");
        assert!(!result.public_key.is_empty());
        assert_eq!(result.public_key.len(), 64); // 32 bytes hex
    }

    #[tokio::test]
    async fn test_password_exactly_8_chars() {
        let svc = test_service();
        let result = svc.create_wallet("12345678").await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_password_7_chars_rejected() {
        let svc = test_service();
        let result = svc.create_wallet("1234567").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_password_1_char_rejected() {
        let svc = test_service();
        let result = svc.create_wallet("x").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_password_empty_rejected() {
        let svc = test_service();
        let result = svc.create_wallet("").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_multiple_unlock_lock_cycles() {
        let svc = test_service();
        for _ in 0..5 {
            svc.unlock("0xabc", "password123")
                .await
                .expect("async operation succeeded");
            assert!(svc.get_session_status().await.is_active);
            svc.lock().await.expect("lock succeeded");
            assert!(!svc.get_session_status().await.is_active);
        }
    }

    #[tokio::test]
    async fn test_send_with_various_amounts() {
        let svc = test_service();
        svc.unlock("0xabc", "password123")
            .await
            .expect("async operation succeeded");

        for amount in ["0", "1", "1000000000000000000", "999999999999999999999"] {
            // NAT-B-002: filler password must now be a *valid* one — the
            // signer verifies it. (Was "pwd"; behaviour under test is the
            // amount handling, not the password.)
            let result = svc
                .send_transaction(
                    "0xfrom",
                    "0xto",
                    amount,
                    &SignAuth::confirmed("password123").expect("a non-empty test entry"),
                )
                .await;
            assert!(result.is_ok(), "Send should succeed for amount {}", amount);
        }
    }

    #[tokio::test]
    async fn test_account_struct_fields() {
        let account = Account {
            address: "0xabc".to_string(),
            label: "Test".to_string(),
            balance: "100".to_string(),
            nonce: 5,
            is_default: true,
        };
        assert_eq!(account.address, "0xabc");
        assert_eq!(account.nonce, 5);
        assert!(account.is_default);
    }

    #[tokio::test]
    async fn test_account_clone() {
        let account = Account {
            address: "0xabc".to_string(),
            label: "Test".to_string(),
            balance: "100".to_string(),
            nonce: 5,
            is_default: true,
        };
        let cloned = account.clone();
        assert_eq!(cloned.address, account.address);
        assert_eq!(cloned.nonce, account.nonce);
    }

    #[tokio::test]
    async fn test_create_account_result_debug() {
        let result = CreateAccountResult {
            address: "0xabc".to_string(),
            mnemonic: "test words".to_string(),
            public_key: "deadbeef".to_string(),
        };
        let debug = format!("{:?}", result);
        assert!(debug.contains("0xabc"));
    }

    #[tokio::test]
    async fn test_session_status_clone() {
        let status = SessionStatus {
            is_active: true,
            remaining_seconds: Some(3600),
            is_locked_out: false,
            lockout_remaining_seconds: None,
        };
        let cloned = status.clone();
        assert!(cloned.is_active);
        assert_eq!(cloned.remaining_seconds, Some(3600));
    }

    #[tokio::test]
    async fn test_primary_address_returns_first_account() {
        let svc = test_service();
        svc.create_wallet("strongpassword123")
            .await
            .expect("async operation succeeded");
        let addr = svc.get_primary_address().await;
        assert!(addr.is_some());
        assert!(addr.expect("test assertion").starts_with("0x"));
    }

    #[tokio::test]
    async fn test_not_first_run_after_create() {
        let svc = test_service();
        assert!(svc.is_first_run().await);
        svc.create_wallet("strongpassword123")
            .await
            .expect("async operation succeeded");
        assert!(!svc.is_first_run().await);
    }

    #[tokio::test]
    async fn test_custom_backend_create() {
        struct CustomBackend;

        #[async_trait::async_trait]
        impl WalletBackend for CustomBackend {
            async fn load_accounts(&self) -> Result<Vec<Account>, AppError> {
                Ok(vec![Account {
                    address: "0x1234".to_string(),
                    label: "Custom".to_string(),
                    balance: "500".to_string(),
                    nonce: 10,
                    is_default: true,
                }])
            }
            async fn create_wallet(
                &self,
                _: &str,
                _: &str,
            ) -> Result<CreateAccountResult, AppError> {
                Ok(CreateAccountResult {
                    address: "0xcustom".to_string(),
                    mnemonic: "custom words here".to_string(),
                    public_key: "aabbccdd".to_string(),
                })
            }
            async fn unlock(&self, _: &str, _: &str) -> Result<bool, AppError> {
                Ok(true)
            }
            async fn lock(&self) -> Result<(), AppError> {
                Ok(())
            }
            async fn send_transaction(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: &SignAuth,
            ) -> Result<String, AppError> {
                Ok("0xcustomhash".to_string())
            }
        }

        let events = Arc::new(EventBus::new());
        let svc = WalletService::with_backend(events, Arc::new(CustomBackend));
        svc.load_from_disk().await.expect("load succeeded");
        assert!(!svc.is_first_run().await);
        let accounts = svc.list_accounts().await;
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].label, "Custom");
    }

    #[tokio::test]
    async fn test_failing_backend_create() {
        struct FailingBackend;

        #[async_trait::async_trait]
        impl WalletBackend for FailingBackend {
            async fn load_accounts(&self) -> Result<Vec<Account>, AppError> {
                Ok(vec![])
            }
            async fn create_wallet(
                &self,
                _: &str,
                _: &str,
            ) -> Result<CreateAccountResult, AppError> {
                Err(AppError::Wallet("disk write failed".into()))
            }
            async fn unlock(&self, _: &str, _: &str) -> Result<bool, AppError> {
                Ok(false)
            }
            async fn lock(&self) -> Result<(), AppError> {
                Ok(())
            }
            async fn send_transaction(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: &SignAuth,
            ) -> Result<String, AppError> {
                Err(AppError::Network("offline".into()))
            }
        }

        let events = Arc::new(EventBus::new());
        let svc = WalletService::with_backend(events, Arc::new(FailingBackend));
        let result = svc.create_wallet("strongpassword123").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_failing_backend_send() {
        struct FailSendBackend;

        #[async_trait::async_trait]
        impl WalletBackend for FailSendBackend {
            async fn load_accounts(&self) -> Result<Vec<Account>, AppError> {
                Ok(vec![])
            }
            async fn create_wallet(
                &self,
                _: &str,
                _: &str,
            ) -> Result<CreateAccountResult, AppError> {
                Ok(CreateAccountResult {
                    address: "0xabc".into(),
                    mnemonic: "words".into(),
                    public_key: "pk".into(),
                })
            }
            async fn unlock(&self, _: &str, _: &str) -> Result<bool, AppError> {
                Ok(true)
            }
            async fn lock(&self) -> Result<(), AppError> {
                Ok(())
            }
            async fn send_transaction(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: &SignAuth,
            ) -> Result<String, AppError> {
                Err(AppError::InsufficientFunds {
                    have: "1 SALT".into(),
                    need: "100 SALT".into(),
                })
            }
        }

        let events = Arc::new(EventBus::new());
        let svc = WalletService::with_backend(events, Arc::new(FailSendBackend));
        svc.unlock("0xabc", "password123")
            .await
            .expect("async operation succeeded");
        let result = svc
            .send_transaction(
                "0xfrom",
                "0xto",
                "100",
                &SignAuth::confirmed("pwd").expect("a non-empty test entry"),
            )
            .await;
        assert!(result.is_err());
        match result.expect_err("expected error") {
            AppError::InsufficientFunds { .. } => {}
            other => panic!("Expected InsufficientFunds, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_unlock_wrong_password() {
        struct StrictBackend;

        #[async_trait::async_trait]
        impl WalletBackend for StrictBackend {
            async fn load_accounts(&self) -> Result<Vec<Account>, AppError> {
                Ok(vec![])
            }
            async fn create_wallet(
                &self,
                _: &str,
                _: &str,
            ) -> Result<CreateAccountResult, AppError> {
                Ok(CreateAccountResult {
                    address: "0x".into(),
                    mnemonic: "w".into(),
                    public_key: "k".into(),
                })
            }
            async fn unlock(&self, _: &str, password: &str) -> Result<bool, AppError> {
                Ok(password == "correct_password")
            }
            async fn lock(&self) -> Result<(), AppError> {
                Ok(())
            }
            async fn send_transaction(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: &SignAuth,
            ) -> Result<String, AppError> {
                Ok("0x".into())
            }
        }

        let events = Arc::new(EventBus::new());
        let svc = WalletService::with_backend(events, Arc::new(StrictBackend));
        let result = svc.unlock("0xabc", "wrong_password").await;
        assert!(result.is_err());
    }

    /// NAT-B-017: the export dialog must share the `unlock` lockout — a
    /// brute-forcer hammering wrong export passwords is locked out after
    /// `MAX_FAILED_ATTEMPTS`, and the (correct-password) 6th attempt is
    /// refused with a lockout error rather than exporting the key.
    #[tokio::test]
    async fn test_natb017_export_shares_bruteforce_lockout() {
        struct ExportBackend;

        #[async_trait::async_trait]
        impl WalletBackend for ExportBackend {
            async fn load_accounts(&self) -> Result<Vec<Account>, AppError> {
                Ok(vec![])
            }
            async fn create_wallet(
                &self,
                _: &str,
                _: &str,
            ) -> Result<CreateAccountResult, AppError> {
                Ok(CreateAccountResult {
                    address: "0x".into(),
                    mnemonic: "w".into(),
                    public_key: "k".into(),
                })
            }
            async fn unlock(&self, _: &str, _: &str) -> Result<bool, AppError> {
                Ok(true)
            }
            async fn lock(&self) -> Result<(), AppError> {
                Ok(())
            }
            async fn send_transaction(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: &SignAuth,
            ) -> Result<String, AppError> {
                Ok("0x".into())
            }
            async fn export_private_key(
                &self,
                _: &str,
                password: &str,
            ) -> Result<String, AppError> {
                if password == "correct" {
                    Ok("00".repeat(32))
                } else {
                    Err(AppError::Wallet("Invalid password".into()))
                }
            }
        }

        let events = Arc::new(EventBus::new());
        let svc = WalletService::with_backend(events, Arc::new(ExportBackend));
        let addr = "0xexportme";

        // Five wrong attempts against the export dialog.
        for _ in 0..MAX_FAILED_ATTEMPTS {
            assert!(svc.export_private_key(addr, "wrong").await.is_err());
        }

        // Now locked out: even the CORRECT password must be refused, and
        // the message must be the lockout message (not a decrypt error).
        let locked = svc
            .export_private_key(addr, "correct")
            .await
            .expect_err("locked-out export must fail");
        match locked {
            AppError::Wallet(msg) => assert!(
                msg.contains("locked out"),
                "expected lockout error, got: {msg}"
            ),
            other => panic!("expected Wallet lockout error, got {other:?}"),
        }
    }

    /// NAT-B-017 companion: a single wrong export attempt does NOT lock a
    /// fresh address, and the correct password exports (counter reset).
    #[tokio::test]
    async fn test_natb017_export_succeeds_and_resets_counter() {
        struct ExportBackend;

        #[async_trait::async_trait]
        impl WalletBackend for ExportBackend {
            async fn load_accounts(&self) -> Result<Vec<Account>, AppError> {
                Ok(vec![])
            }
            async fn create_wallet(
                &self,
                _: &str,
                _: &str,
            ) -> Result<CreateAccountResult, AppError> {
                Ok(CreateAccountResult {
                    address: "0x".into(),
                    mnemonic: "w".into(),
                    public_key: "k".into(),
                })
            }
            async fn unlock(&self, _: &str, _: &str) -> Result<bool, AppError> {
                Ok(true)
            }
            async fn lock(&self) -> Result<(), AppError> {
                Ok(())
            }
            async fn send_transaction(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: &SignAuth,
            ) -> Result<String, AppError> {
                Ok("0x".into())
            }
            async fn export_private_key(
                &self,
                _: &str,
                password: &str,
            ) -> Result<String, AppError> {
                if password == "correct" {
                    Ok("ab".repeat(32))
                } else {
                    Err(AppError::Wallet("Invalid password".into()))
                }
            }
        }

        let events = Arc::new(EventBus::new());
        let svc = WalletService::with_backend(events, Arc::new(ExportBackend));
        let addr = "0xexportme";
        assert!(svc.export_private_key(addr, "wrong").await.is_err());
        // Correct password exports and clears the failure counter.
        assert!(svc.export_private_key(addr, "correct").await.is_ok());
        // Empty password is refused outright.
        assert!(svc.export_private_key(addr, "").await.is_err());
    }
}
