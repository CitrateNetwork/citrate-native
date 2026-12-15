//! EW-S1 WP-8 — "Link this device": bind this wallet's EOA to the
//! user's Citrate identity smart wallet, and send paymaster-sponsored
//! UserOperations from it.
//!
//! Flow (mirrors the wallet-extension's WP-9 implementation):
//!   1. RFC-8252 loopback OIDC (Authorization Code + PKCE S256) against
//!      `auth.citrate.ai` as client `citrate-gui-native`.
//!   2. `sub` → 32-byte AA userId (see `citrate_aa`) → CREATE2 wallet
//!      prediction, cross-checked against the authority's
//!      `wallet_address` claim.
//!   3. Wallet not deployed → `POST /aa/enroll-validator` (Bearer) for a
//!      deploy permit, then `factory.deployFor` sent from this EOA via
//!      the wallet service, installing the EOA as the wallet's
//!      `CitrateECDSAValidator` root (source = gui-native).
//!      Already deployed (passkey root) → surface the dashboard
//!      approval path instead of failing silently.
//!   4. Sponsored sends: root-key nonce from the EntryPoint, ERC-7579
//!      `execute(single)` calldata, recoverable secp256k1 over the v0.7
//!      userOpHash, submitted to `bundler.citrate.ai`.
//!
//! Data sources: auth.citrate.ai (`/auth`, `/token`,
//! `/aa/enroll-validator`); the chain RPC (`eth_getCode`, `eth_call`
//! EntryPoint.getNonce, `eth_gasPrice`); bundler.citrate.ai
//! (`eth_sendUserOperation`). Canonical addresses: `citrate_aa::addresses`.

use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::error::AppError;

use super::citrate_aa::{self, addresses, SmartWalletStack};
use super::wallet_service::{SignAuth, WalletService};

const DEFAULT_AUTH_URL: &str = "https://auth.citrate.ai";
const DEFAULT_BUNDLER_URL: &str = "https://bundler.citrate.ai/rpc";

/// NAT-B-026: an OIDC `id_token` here is decoded WITHOUT verifying its
/// signature — the stated justification is that it arrives over TLS
/// directly from the authority. A `CITRATE_AUTH_URL=http://…` override
/// evaporates that justification (`sub`, `wallet_address`, `kyc_status`
/// come from an unauthenticated plaintext response, and `sub` selects the
/// smart wallet), and on Windows the URL is later handed to `cmd /C start`.
/// Accept only `https://`, or `http://` on an explicit loopback host.
fn is_acceptable_authority_url(url: &str) -> bool {
    let u = url.trim();
    if let Some(rest) = u.strip_prefix("https://") {
        return !rest.is_empty();
    }
    if let Some(rest) = u.strip_prefix("http://") {
        // Only loopback may use plaintext http.
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        if authority.contains('@') {
            return false; // userinfo confused-deputy
        }
        let host = if let Some(after) = authority.strip_prefix('[') {
            after.split_once(']').map(|(h, _)| h).unwrap_or(after)
        } else {
            authority
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(authority)
        };
        return host == "127.0.0.1"
            || host == "localhost"
            || host == "::1"
            || host
                .parse::<std::net::IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false);
    }
    false
}

/// Resolve an authority URL from an env override, falling back to the
/// trusted `default` (secure by construction) when the override is absent
/// or fails the scheme check — an attacker-supplied `http://evil` must
/// never be honored.
fn sanitize_authority_url(env_key: &str, default: &str) -> String {
    match std::env::var(env_key) {
        Ok(v) if is_acceptable_authority_url(&v) => v,
        Ok(v) => {
            tracing::warn!(
                "ignoring insecure {} override {:?}: only https:// (or http://loopback) is honored",
                env_key,
                v
            );
            default.to_string()
        }
        Err(_) => default.to_string(),
    }
}
const OIDC_CLIENT_ID: &str = "citrate-gui-native";

/// Persisted link state (JSON next to the app config — holds NO secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitrateLink {
    pub sub: String,
    pub user_id_hex: String,
    pub smart_wallet: String,
    pub eoa: String,
    pub deployed: bool,
    /// Wallet already existed with another root signer (passkey) — this
    /// EOA still needs root-signer approval from the dashboard.
    pub pending_root_enroll: bool,
    pub linked_at: String,
    /// AUTHSPINE S3-WP3: a snapshot of the entitlement/KYC claims from the
    /// id_token at link time — display only. `#[serde(default)]` so link
    /// files written before this field still deserialize.
    #[serde(default)]
    pub kyc_status: String,
    /// Effective access tier ("public" when no entitlement claim was present).
    #[serde(default = "default_tier")]
    pub tier: String,
    /// Citrate role from the entitlement claim, if any.
    #[serde(default)]
    pub citrate_role: Option<String>,
}

fn default_tier() -> String {
    "public".to_string()
}

/// The shared access-entitlement claim every Citrate RP reads — the same
/// `https://citrate.ai/entitlement` contract as `@citrate/oidc-client` and the
/// other native apps (studio). Carried on the `openid` scope; absent ⇒ Public.
const ENTITLEMENT_CLAIM: &str = "https://citrate.ai/entitlement";

/// Centralized RBAC entitlement (tier + optional role) parsed from the claim.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Entitlement {
    pub tier: String,
    pub citrate_role: Option<String>,
    pub expires_at: Option<i64>,
}

/// Tier ladder rank, matching the TS `TIER_ORDER`. Unknown/absent ⇒ public (0).
fn tier_rank(tier: &str) -> u8 {
    match tier {
        "commercial" => 1,
        "commercial.kyc" => 2,
        "academic" => 3,
        "confidential" => 4,
        _ => 0,
    }
}

/// Parse the entitlement claim object; unknown/absent tier ⇒ None (Public,
/// fail-safe) — identical to the TS `parseEntitlement` contract.
fn parse_entitlement(v: &serde_json::Value) -> Option<Entitlement> {
    let o = v.as_object()?;
    let tier = o.get("tier").and_then(|x| x.as_str())?;
    if tier_rank(tier) == 0 && tier != "public" {
        return None;
    }
    Some(Entitlement {
        tier: tier.to_string(),
        citrate_role: o
            .get("citrateRole")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
        expires_at: o.get("expiresAt").and_then(|x| x.as_i64()),
    })
}

impl Entitlement {
    /// Effective tier honoring expiry (expired ⇒ public). `now_unix` in seconds.
    pub fn effective_tier(&self, now_unix: i64) -> &str {
        match self.expires_at {
            Some(exp) if now_unix > exp => "public",
            _ => &self.tier,
        }
    }
}

/// The hosted Account Hub URL on the issuer ("Manage account / Upgrade") — the
/// ecosystem-wide entry point to complete or upgrade KYC. Mirrors the TS
/// `accountHubUrl`.
pub fn account_hub_url(auth_url: &str, return_to: Option<&str>) -> String {
    let base = format!("{}/account", auth_url.trim_end_matches('/'));
    match return_to {
        Some(r) => format!("{}?return_to={}", base, urlencode(r)),
        None => base,
    }
}

pub struct CitrateLinkService {
    wallet: Arc<WalletService>,
    http: reqwest::Client,
    auth_url: String,
    bundler_url: String,
    link_path: PathBuf,
    /// The smart-wallet contracts of this network, from the vendored address
    /// book. `None` when the book does not list them: `link` and
    /// `send_sponsored` then stop with the named not-on-this-network error.
    aa_stack: Option<SmartWalletStack>,
}

impl CitrateLinkService {
    pub fn new(wallet: Arc<WalletService>, link_path: PathBuf) -> Self {
        Self {
            wallet,
            http: reqwest::Client::new(),
            auth_url: sanitize_authority_url("CITRATE_AUTH_URL", DEFAULT_AUTH_URL),
            bundler_url: sanitize_authority_url("CITRATE_BUNDLER_URL", DEFAULT_BUNDLER_URL),
            link_path,
            aa_stack: SmartWalletStack::resolve().ok(),
        }
    }

    /// The smart-wallet contracts, or why this network has none.
    fn aa(&self) -> Result<&SmartWalletStack, AppError> {
        match &self.aa_stack {
            Some(stack) => Ok(stack),
            None => Err(match SmartWalletStack::resolve() {
                Err(why) => why,
                Ok(_) => AppError::Config("smart-wallet contracts are not configured".to_string()),
            }),
        }
    }

    /// `Ok` when the identity link and sponsored sends can work on this
    /// network; otherwise the named reason, for the UI to show.
    pub fn smart_wallet_availability(&self) -> Result<(), AppError> {
        self.aa().map(|_| ())
    }

    /// The persisted link, if this device has one.
    pub fn load_link(&self) -> Option<CitrateLink> {
        let raw = std::fs::read_to_string(&self.link_path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn save_link(&self, link: &CitrateLink) -> Result<(), AppError> {
        if let Some(parent) = self.link_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| AppError::Wallet(format!("cannot create config dir: {}", e)))?;
        }
        let json = serde_json::to_string_pretty(link)
            .map_err(|e| AppError::Wallet(format!("link serialize failed: {}", e)))?;
        std::fs::write(&self.link_path, json)
            .map_err(|e| AppError::Wallet(format!("link persist failed: {}", e)))?;
        Ok(())
    }

    /// Run the full link flow. `eoa` is this device's selected account.
    pub async fn link(&self, eoa: &str) -> Result<CitrateLink, AppError> {
        // Before any key lookup or sign-in: no smart-wallet contracts on this
        // network means there is nothing to link to.
        let aa = self.aa()?;

        // Gate: the EOA must be secp256k1 — an Ed25519 key can never own
        // the wallet's CitrateECDSAValidator.
        let kind = self.wallet.key_kind(eoa).await?;
        if kind != "secp256k1" {
            return Err(AppError::Wallet(format!(
                "This account uses an {} key; linking needs a secp256k1 account (import one from a mnemonic or key)",
                kind
            )));
        }

        let login = self.oidc_login().await?;
        let sub = login.sub.clone();
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let tier = login
            .entitlement
            .as_ref()
            .map(|e| e.effective_tier(now_unix).to_string())
            .unwrap_or_else(default_tier);
        let citrate_role = login
            .entitlement
            .as_ref()
            .and_then(|e| e.citrate_role.clone());
        let kyc_status = login.kyc_status.clone().unwrap_or_default();

        let user_id = citrate_aa::account_id_to_user_id(&sub).map_err(|e| {
            AppError::Wallet(format!(
                "cannot derive AA userId from subject {}: {}",
                sub, e
            ))
        })?;
        let smart_wallet =
            citrate_aa::predict_wallet_address(&aa.factory, &aa.wallet_impl, &user_id)
                .map_err(|e| AppError::Wallet(format!("address prediction failed: {}", e)))?;

        // Cross-check the authority's own view of the address.
        if let Some(claimed) = &login.wallet_address {
            if claimed.to_lowercase() != smart_wallet {
                return Err(AppError::Wallet(format!(
                    "address mismatch: authority says {}, local prediction {}",
                    claimed, smart_wallet
                )));
            }
        }

        let deployed_code = self
            .rpc_call(
                &self.wallet.get_rpc_url(),
                "eth_getCode",
                serde_json::json!([smart_wallet, "latest"]),
            )
            .await?;
        let already_deployed = deployed_code
            .as_str()
            .is_some_and(|c| c != "0x" && c != "0x0");

        let mut pending_root_enroll = false;
        let mut deployed = already_deployed;
        if !already_deployed {
            self.deploy_via_permit(&login.access_token, &user_id, eoa, &smart_wallet)
                .await?;
            deployed = true;
        } else {
            pending_root_enroll = true;
        }

        let link = CitrateLink {
            sub,
            user_id_hex: format!("0x{}", hex::encode(user_id)),
            smart_wallet,
            eoa: eoa.to_lowercase(),
            deployed,
            pending_root_enroll,
            linked_at: chrono_like_now(),
            kyc_status,
            tier,
            citrate_role,
        };
        self.save_link(&link)?;
        Ok(link)
    }

    /// Fetch a deploy permit and send `deployFor` from the EOA.
    async fn deploy_via_permit(
        &self,
        access_token: &str,
        user_id: &[u8; 32],
        eoa: &str,
        expected_wallet: &str,
    ) -> Result<String, AppError> {
        let aa = self.aa()?;
        let install = citrate_aa::ecdsa_install_data(eoa, citrate_aa::ECDSA_SOURCE_GUI_NATIVE)
            .map_err(|e| AppError::Wallet(format!("install data: {}", e)))?;
        let init_data = citrate_aa::encode_initialize(&aa.ecdsa_validator, &install)
            .map_err(|e| AppError::Wallet(format!("initialize calldata: {}", e)))?;
        let expires_at = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| AppError::Wallet(format!("clock error: {}", e)))?
            .as_secs())
            + 3600;

        #[derive(Deserialize)]
        struct EnrollResponse {
            signature: Option<String>,
            #[serde(rename = "predictedAddress")]
            predicted_address: Option<String>,
            reason: Option<String>,
            error: Option<String>,
        }
        let resp = self
            .http
            .post(format!("{}/aa/enroll-validator", self.auth_url))
            .bearer_auth(access_token)
            .json(&serde_json::json!({
                "userId": format!("0x{}", hex::encode(user_id)),
                "initData": format!("0x{}", hex::encode(&init_data)),
                "expiresAt": expires_at,
            }))
            .send()
            .await
            .map_err(|e| AppError::Network(format!("enroll-validator unreachable: {}", e)))?;
        let status = resp.status();
        let enroll: EnrollResponse = resp
            .json()
            .await
            .map_err(|e| AppError::Network(format!("enroll-validator bad response: {}", e)))?;
        let signature_hex = match enroll.signature {
            Some(s) if status.is_success() => s,
            _ => {
                return Err(AppError::Wallet(format!(
                    "enroll-validator failed: {}",
                    enroll
                        .reason
                        .or(enroll.error)
                        .unwrap_or_else(|| status.to_string())
                )))
            }
        };
        // The permit's own prediction must agree with what we computed —
        // a divergence means the authority would deploy a different wallet.
        if let Some(predicted) = &enroll.predicted_address {
            if predicted.to_lowercase() != expected_wallet {
                return Err(AppError::Wallet(
                    "authority permit predicts a different wallet address — aborting".to_string(),
                ));
            }
        }
        let signature = hex::decode(signature_hex.trim_start_matches("0x"))
            .map_err(|e| AppError::Wallet(format!("permit signature not hex: {}", e)))?;

        let calldata = citrate_aa::encode_deploy_for(
            user_id,
            &aa.ecdsa_validator,
            &init_data,
            expires_at,
            &signature,
        )
        .map_err(|e| AppError::Wallet(format!("deployFor calldata: {}", e)))?;

        // Session-gated legacy tx from the EOA (it pays its own gas here;
        // the SPONSORED path begins once the wallet exists).
        self.wallet
            .send_transaction_with_data(eoa, &aa.factory, "0", calldata, &SignAuth::Session)
            .await
    }

    /// Send a paymaster-sponsored UserOperation from the linked smart
    /// wallet. Returns the userOpHash the bundler accepted.
    pub async fn send_sponsored(
        &self,
        to: &str,
        value_wei: u128,
        data: Vec<u8>,
    ) -> Result<String, AppError> {
        // First: without the smart-wallet contracts on this network nothing
        // below can be valid, so nothing is read, signed or sent.
        let aa = self.aa()?;
        let link = self
            .load_link()
            .ok_or_else(|| AppError::Wallet("No Citrate smart wallet linked yet".to_string()))?;
        if link.pending_root_enroll {
            return Err(AppError::Wallet(
                "This device's key is not yet a validator on the smart wallet — finish linking from the auth.citrate.ai dashboard".to_string(),
            ));
        }

        // NAT-B-020: the UserOp signature is bound to a hardcoded
        // `addresses::CHAIN_ID` (40204) and a hardcoded EntryPoint, but the
        // wallet's signing chain-id and RPC target are switchable at runtime.
        // If the user has switched environments, signing a 40204-domain
        // operation and submitting it against a different chain is the
        // replay-across-domain class. Refuse the sponsored path whenever the
        // active chain-id is not the one the AA address book covers.
        let active_chain = self.wallet.chain_id();
        if !sponsored_chain_supported(active_chain) {
            return Err(AppError::Wallet(format!(
                "sponsored (gasless) sends are only available on chain {} — the wallet is currently set to chain {}. Switch back to the Citrate network to use a sponsored send.",
                addresses::CHAIN_ID, active_chain
            )));
        }

        let rpc_url = self.wallet.get_rpc_url();

        // Root-validator nonce (key 0) straight from the EntryPoint.
        let nonce_calldata = citrate_aa::get_nonce_calldata(&link.smart_wallet)
            .map_err(|e| AppError::Wallet(format!("getNonce calldata: {}", e)))?;
        let nonce_hex = self
            .rpc_call(
                &rpc_url,
                "eth_call",
                serde_json::json!([{ "to": aa.entry_point, "data": format!("0x{}", hex::encode(nonce_calldata)) }, "latest"]),
            )
            .await?;
        let nonce = parse_quantity(&nonce_hex)?;

        let gas_price_hex = self
            .rpc_call(&rpc_url, "eth_gasPrice", serde_json::json!([]))
            .await?;
        let gas_price = parse_quantity(&gas_price_hex)?;

        let call_data = citrate_aa::encode_execute_single(to, value_wei, &data)
            .map_err(|e| AppError::Wallet(format!("execute calldata: {}", e)))?;
        let paymaster_and_data =
            citrate_aa::pack_paymaster_and_data(&aa.paymaster, 80_000, 60_000, 0)
                .map_err(|e| AppError::Wallet(format!("paymaster data: {}", e)))?;

        let op = citrate_aa::PackedUserOp {
            sender: &link.smart_wallet,
            nonce,
            init_code: &[],
            call_data: &call_data,
            account_gas_limits: citrate_aa::pack_pair128(300_000, 200_000),
            pre_verification_gas: 60_000,
            gas_fees: citrate_aa::pack_pair128(gas_price, gas_price.saturating_mul(2)),
            paymaster_and_data: &paymaster_and_data,
        };
        let digest = citrate_aa::get_user_op_hash(&op, &aa.entry_point, addresses::CHAIN_ID)
            .map_err(|e| AppError::Wallet(format!("userOpHash: {}", e)))?;

        // NAT-B-003: the sponsored send moves `value_wei` out of the smart
        // wallet, so the signer must clear the high-value re-auth
        // threshold just like a plain send. Pass the value through.
        let signature = self
            .wallet
            .sign_digest_recoverable(&link.eoa, digest, &value_wei.to_string())
            .await?;

        // Unpacked v0.7 wire shape for eth-infinitism's bundler.
        let wire = serde_json::json!({
            "sender": link.smart_wallet,
            "nonce": format!("0x{:x}", nonce),
            "callData": format!("0x{}", hex::encode(&call_data)),
            "callGasLimit": "0x30d40",            // 200000
            "verificationGasLimit": "0x493e0",    // 300000
            "preVerificationGas": "0xea60",       // 60000
            "maxPriorityFeePerGas": format!("0x{:x}", gas_price),
            "maxFeePerGas": format!("0x{:x}", gas_price.saturating_mul(2)),
            "paymaster": aa.paymaster,
            "paymasterVerificationGasLimit": "0x13880", // 80000
            "paymasterPostOpGasLimit": "0xea60",        // 60000
            "paymasterData": "0x00",                    // standard category
            "signature": format!("0x{}", hex::encode(signature)),
        });
        let body: serde_json::Value = self
            .http
            .post(&self.bundler_url)
            .json(&serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "eth_sendUserOperation",
                "params": [wire, aa.entry_point],
            }))
            .send()
            .await
            .map_err(|e| AppError::Network(format!("bundler unreachable: {}", e)))?
            .json()
            .await
            .map_err(|e| AppError::Network(format!("bundler bad response: {}", e)))?;
        if let Some(err) = body.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown error");
            return Err(AppError::Network(format!(
                "bundler rejected the UserOperation: {}",
                msg
            )));
        }
        body.get("result")
            .and_then(|r| r.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| AppError::Network("bundler returned no userOpHash".to_string()))
    }

    // ── OIDC loopback (RFC 8252) ────────────────────────────────────

    async fn oidc_login(&self) -> Result<OidcLogin, AppError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| AppError::Network(format!("cannot bind loopback listener: {}", e)))?;
        let port = listener
            .local_addr()
            .map_err(|e| AppError::Network(format!("loopback addr: {}", e)))?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{}/auth/callback", port);

        let verifier = random_b64url(32);
        let challenge = b64url_encode(&Sha256::digest(verifier.as_bytes()));
        let state = random_b64url(16);

        let auth_url = format!(
            "{}/auth?client_id={}&redirect_uri={}&response_type=code&scope=openid%20wallet&state={}&code_challenge={}&code_challenge_method=S256",
            self.auth_url,
            OIDC_CLIENT_ID,
            urlencode(&redirect_uri),
            state,
            challenge,
        );
        open_in_browser(&auth_url)?;

        let (code, returned_state) = accept_oidc_callback(listener).await?;
        if returned_state != state {
            return Err(AppError::Wallet(
                "OIDC state mismatch — aborting (possible CSRF)".to_string(),
            ));
        }

        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: Option<String>,
            id_token: Option<String>,
            error: Option<String>,
            error_description: Option<String>,
        }
        let tokens: TokenResponse = self
            .http
            .post(format!("{}/token", self.auth_url))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", redirect_uri.as_str()),
                ("client_id", OIDC_CLIENT_ID),
                ("code_verifier", verifier.as_str()),
            ])
            .send()
            .await
            .map_err(|e| AppError::Network(format!("token endpoint unreachable: {}", e)))?
            .json()
            .await
            .map_err(|e| AppError::Network(format!("token endpoint bad response: {}", e)))?;

        let (access_token, id_token) = match (tokens.access_token, tokens.id_token) {
            (Some(a), Some(i)) => (a, i),
            _ => {
                return Err(AppError::Wallet(format!(
                    "token exchange failed: {}",
                    tokens
                        .error_description
                        .or(tokens.error)
                        .unwrap_or_else(|| "unknown".to_string())
                )))
            }
        };

        // Payload decode WITHOUT signature verification — acceptable only
        // because the token arrives directly from the authority's /token
        // endpoint over TLS in the code+PKCE exchange (we are the client).
        let claims = decode_jwt_payload(&id_token)?;
        let sub = claims
            .get("sub")
            .and_then(|s| s.as_str())
            .ok_or_else(|| AppError::Wallet("id_token carries no sub".to_string()))?
            .to_string();
        let wallet_address = claims
            .get("wallet_address")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string());
        let kyc_status = claims
            .get("kyc_status")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string());
        let entitlement = claims.get(ENTITLEMENT_CLAIM).and_then(parse_entitlement);

        Ok(OidcLogin {
            access_token,
            sub,
            wallet_address,
            kyc_status,
            entitlement,
        })
    }

    /// Open the hosted Account Hub (KYC / tier upgrade) in the system browser —
    /// the ecosystem-wide entry point to complete or raise the account tier.
    pub fn open_account_hub(&self) -> Result<(), AppError> {
        open_in_browser(&account_hub_url(&self.auth_url, Some("https://citrate.ai")))
    }

    async fn rpc_call(
        &self,
        url: &str,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, AppError> {
        let body: serde_json::Value = self
            .http
            .post(url)
            .json(&serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
            .send()
            .await
            .map_err(|e| AppError::Network(format!("{} unreachable: {}", method, e)))?
            .json()
            .await
            .map_err(|e| AppError::Network(format!("{} bad response: {}", method, e)))?;
        if let Some(err) = body.get("error") {
            return Err(AppError::Network(format!("{} failed: {}", method, err)));
        }
        body.get("result")
            .cloned()
            .ok_or_else(|| AppError::Network(format!("{} returned no result", method)))
    }
}

struct OidcLogin {
    access_token: String,
    sub: String,
    wallet_address: Option<String>,
    kyc_status: Option<String>,
    entitlement: Option<Entitlement>,
}

/// Wait for the single authorization-code redirect on the loopback
/// listener; parse `code` + `state` and answer with a tiny HTML page.
async fn accept_oidc_callback(listener: TcpListener) -> Result<(String, String), AppError> {
    // The browser may probe with favicon requests etc. — accept until we
    // see the /auth/callback GET, bounded to a handful of connections.
    for _ in 0..8 {
        let (mut stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(300), listener.accept())
                .await
                .map_err(|_| AppError::Network("sign-in timed out (5 minutes)".to_string()))?
                .map_err(|e| AppError::Network(format!("loopback accept: {}", e)))?;
        let mut buf = vec![0u8; 8192];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| AppError::Network(format!("loopback read: {}", e)))?;
        let request = String::from_utf8_lossy(&buf[..n]);
        let first_line = request.lines().next().unwrap_or_default();

        if let Some(query) = first_line
            .strip_prefix("GET /auth/callback?")
            .and_then(|rest| rest.split(' ').next())
        {
            let mut code = None;
            let mut state = None;
            for pair in query.split('&') {
                let mut kv = pair.splitn(2, '=');
                match (kv.next(), kv.next()) {
                    (Some("code"), Some(v)) => code = Some(urldecode(v)),
                    (Some("state"), Some(v)) => state = Some(urldecode(v)),
                    _ => {}
                }
            }
            let page = "<html><body style=\"font-family:sans-serif;text-align:center;padding-top:4rem\">\
                        <h2>Linked to Citrate</h2><p>You can close this tab and return to Citrate Native.</p>\
                        </body></html>";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                page.len(),
                page
            );
            let _ = stream.write_all(response.as_bytes()).await;
            match (code, state) {
                (Some(c), Some(s)) => return Ok((c, s)),
                _ => {
                    return Err(AppError::Wallet(
                        "authority redirected without a code".to_string(),
                    ))
                }
            }
        }
        // Not the callback (favicon, probe) — 404 it and keep listening.
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .await;
    }
    Err(AppError::Network("no OIDC callback received".to_string()))
}

// ── small pure helpers (unit-tested below) ──────────────────────────

fn b64url_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) as usize & 0x3f] as char);
        out.push(TABLE[(triple >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(triple >> 6) as usize & 0x3f] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[triple as usize & 0x3f] as char);
        }
    }
    out
}

fn b64url_decode(s: &str) -> Result<Vec<u8>, AppError> {
    let mut vals = Vec::with_capacity(s.len());
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => continue,
            _ => return Err(AppError::Wallet(format!("invalid base64url byte {}", c))),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return Err(AppError::Wallet("truncated base64url".to_string()));
        }
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if chunk.len() > 2 {
            out.push((chunk[1] << 4) | (chunk[2] >> 2));
        }
        if chunk.len() > 3 {
            out.push((chunk[2] << 6) | chunk[3]);
        }
    }
    Ok(out)
}

fn decode_jwt_payload(jwt: &str) -> Result<serde_json::Value, AppError> {
    let payload = jwt
        .split('.')
        .nth(1)
        .ok_or_else(|| AppError::Wallet("malformed JWT".to_string()))?;
    let bytes = b64url_decode(payload)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| AppError::Wallet(format!("JWT payload not JSON: {}", e)))
}

fn random_b64url(len: usize) -> String {
    use rand::RngCore;
    let mut bytes = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut bytes);
    b64url_encode(&bytes)
}

fn parse_quantity(v: &serde_json::Value) -> Result<u128, AppError> {
    let s = v
        .as_str()
        .ok_or_else(|| AppError::Network(format!("expected hex quantity, got {}", v)))?;
    u128::from_str_radix(s.trim_start_matches("0x"), 16)
        .map_err(|e| AppError::Network(format!("bad hex quantity {}: {}", s, e)))
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            // PBA-L7b-019: decode the pair from BYTES. `&s[i + 1..i + 3]` panicked when a
            // multi-byte char followed the '%' (not a char boundary), killing the link task.
            b'%' if i + 2 < bytes.len() => {
                let pair = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                if let Some(v) = pair.and_then(|p| u8::from_str_radix(p, 16).ok()) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// ISO-8601 UTC timestamp without pulling in chrono.
fn chrono_like_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Days-from-civil inverse (Howard Hinnant's algorithm).
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days as i64 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mth = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mth <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, mth, d, h, m, s)
}

/// NAT-B-020: sponsored (AA) UserOps are signed against the hardcoded
/// `addresses::CHAIN_ID` and EntryPoint, so only that chain is supported.
fn sponsored_chain_supported(active_chain_id: u64) -> bool {
    active_chain_id == addresses::CHAIN_ID
}

/// PBA-L7b-018: only a plain http(s) URL with no whitespace, control characters or shell
/// metacharacters is ever handed to the OS opener.
fn validate_browser_url(url: &str) -> Result<(), AppError> {
    // Same scheme policy as the authority override: https, or http only to loopback.
    let ok_scheme = is_acceptable_authority_url(url);
    let clean = !url.chars().any(|c| {
        c.is_control() || c.is_whitespace() || matches!(c, '"' | '^' | '|' | '<' | '>' | '`')
    });
    if ok_scheme && clean {
        Ok(())
    } else {
        Err(AppError::Wallet(
            "refusing to open a malformed sign-in URL in the browser".to_string(),
        ))
    }
}

/// PBA-L7b-018: the Windows opener. `cmd /C start "" <url>` re-parses the URL through cmd.exe,
/// so `&` split it (the link flow was always broken — every OIDC URL has `&`) and an
/// env-controlled auth URL could inject a second command. `rundll32 url.dll,FileProtocolHandler`
/// takes the URL as ONE argv element with no shell in between.
fn windows_open_command(url: &str) -> (&'static str, [String; 2]) {
    (
        "rundll32",
        ["url.dll,FileProtocolHandler".to_string(), url.to_string()],
    )
}

fn open_in_browser(url: &str) -> Result<(), AppError> {
    validate_browser_url(url)?;
    #[cfg(target_os = "macos")]
    let cmd = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let cmd = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let cmd = {
        let (prog, args) = windows_open_command(url);
        std::process::Command::new(prog).args(args).spawn()
    };
    #[cfg(not(target_os = "windows"))]
    let _ = windows_open_command;
    cmd.map(|_| ())
        .map_err(|e| AppError::Wallet(format!("cannot open the browser for sign-in: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // NAT-B-026: only https:// (or http://loopback) authority URLs honored.
    #[test]
    fn natb026_authority_url_scheme_check() {
        assert!(is_acceptable_authority_url("https://auth.citrate.ai"));
        assert!(is_acceptable_authority_url(
            "https://bundler.citrate.ai/rpc"
        ));
        assert!(is_acceptable_authority_url("http://127.0.0.1:8080"));
        assert!(is_acceptable_authority_url("http://localhost:3000/auth"));
        assert!(is_acceptable_authority_url("http://[::1]:9000"));
        // Rejected: plaintext to a routable host (id_token would be
        // unauthenticated), userinfo confused-deputy, and non-http schemes.
        assert!(!is_acceptable_authority_url("http://evil.example"));
        assert!(!is_acceptable_authority_url("http://auth.citrate.ai"));
        assert!(!is_acceptable_authority_url(
            "http://127.0.0.1@evil.example"
        ));
        assert!(!is_acceptable_authority_url("ftp://127.0.0.1"));
        assert!(!is_acceptable_authority_url("javascript:alert(1)"));
        assert!(!is_acceptable_authority_url("https://"));
    }

    // NAT-B-020: sponsored sends only on the hardcoded AA chain (40204).
    #[test]
    fn natb020_sponsored_chain_guard() {
        assert!(sponsored_chain_supported(addresses::CHAIN_ID));
        assert!(sponsored_chain_supported(40204));
        assert!(!sponsored_chain_supported(1)); // mainnet
        assert!(!sponsored_chain_supported(11155111)); // sepolia
        assert!(!sponsored_chain_supported(0));
    }

    #[test]
    fn b64url_round_trips_and_matches_known_vectors() {
        // RFC 4648 test vector ("foobar" family), URL-safe alphabet.
        assert_eq!(b64url_encode(b"foob"), "Zm9vYg");
        assert_eq!(b64url_encode(b"foobar"), "Zm9vYmFy");
        let bytes: Vec<u8> = (0u8..=255).collect();
        let enc = b64url_encode(&bytes);
        assert_eq!(b64url_decode(&enc).expect("round trip"), bytes);
        assert!(enc.bytes().all(|c| c != b'+' && c != b'/' && c != b'='));
    }

    #[test]
    fn jwt_payload_decodes() {
        let payload = serde_json::json!({
            "sub": "0d1f02f1-1f5a-4f5e-9c2e-7b8d1a2b3c4d",
            "wallet_address": "0x05d25D894E88B288f3F7508ce6523D79DEE5DE28"
        });
        let body = b64url_encode(payload.to_string().as_bytes());
        let jwt = format!("eyJhbGciOiJSUzI1NiJ9.{}.sig", body);
        let claims = decode_jwt_payload(&jwt).expect("payload decodes");
        assert_eq!(
            claims.get("sub").and_then(|s| s.as_str()),
            Some("0d1f02f1-1f5a-4f5e-9c2e-7b8d1a2b3c4d")
        );
    }

    #[test]
    fn pkce_challenge_matches_rfc7636_appendix_b() {
        // RFC 7636 Appendix B: verifier → S256 challenge.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = b64url_encode(&Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn url_helpers_round_trip() {
        let uri = "http://127.0.0.1:7777/auth/callback";
        assert_eq!(
            urlencode(uri),
            "http%3A%2F%2F127.0.0.1%3A7777%2Fauth%2Fcallback"
        );
        assert_eq!(urldecode(&urlencode(uri)), uri);
        assert_eq!(urldecode("a%2Bb+c"), "a+b c");
    }

    /// PBA-L7b-019: a malformed callback query must not panic the link task.
    #[test]
    fn pba_l7b_019_urldecode_never_panics_on_non_ascii_after_percent() {
        for evil in [
            "%a\u{e9}",
            "%\u{e9}a",
            "a%\u{1F600}x",
            "%%%",
            "%",
            "%4",
            "%zz",
        ] {
            let r = std::panic::catch_unwind(|| urldecode(evil));
            assert!(r.is_ok(), "urldecode panicked on {evil:?}");
        }
        assert_eq!(urldecode("%41%42"), "AB");
        assert_eq!(urldecode("%zz"), "%zz");
        assert_eq!(urldecode("a%2"), "a%2");
    }

    /// PBA-L7b-018: the Windows opener never goes through cmd.exe, and the URL is one argv
    /// element; hostile URLs are refused before any opener runs.
    #[test]
    fn pba_l7b_018_windows_open_is_shell_free_and_urls_are_validated() {
        let url = "https://auth.citrate.ai/auth?client_id=x&redirect_uri=y&state=z";
        let (prog, args) = windows_open_command(url);
        assert_ne!(prog.to_ascii_lowercase(), "cmd");
        assert_eq!(
            args[1], url,
            "the whole URL (with its '&') is a single argument"
        );
        assert!(validate_browser_url(url).is_ok());
        assert!(validate_browser_url("http://127.0.0.1:8975/auth/callback").is_ok());
        for bad in [
            "https://x&calc",
            "https://x\" & calc",
            "https://x\ncalc",
            "file:///etc/passwd",
            "https://x|calc",
            "https://x\u{7}y",
            "javascript:alert(1)",
            "http://evil.example/",
        ] {
            if bad == "https://x&calc" {
                // '&' is legitimate in a URL; it is harmless now because no shell parses it.
                assert!(validate_browser_url(bad).is_ok());
                continue;
            }
            assert!(validate_browser_url(bad).is_err(), "must refuse {bad:?}");
        }
    }

    #[test]
    fn link_persistence_round_trips() {
        let dir = std::env::temp_dir().join(format!("citrate-link-test-{}", std::process::id()));
        let path = dir.join("citrate_link.json");
        let link = CitrateLink {
            sub: "0d1f02f1-1f5a-4f5e-9c2e-7b8d1a2b3c4d".to_string(),
            user_id_hex: "0x23691dc9a1d9d7ffa4787edf129321063826c584f406598e645141dba9db32d8"
                .to_string(),
            smart_wallet: "0x05d25d894e88b288f3f7508ce6523d79dee5de28".to_string(),
            eoa: "0x8ba1f109551bd432803012645ac136ddd64dba72".to_string(),
            deployed: true,
            pending_root_enroll: false,
            linked_at: chrono_like_now(),
            kyc_status: "verified".to_string(),
            tier: "commercial.kyc".to_string(),
            citrate_role: Some("operator".to_string()),
        };
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(&path, serde_json::to_string(&link).expect("serialize")).expect("write");
        let raw = std::fs::read_to_string(&path).expect("read");
        let loaded: CitrateLink = serde_json::from_str(&raw).expect("deserialize");
        assert_eq!(loaded.smart_wallet, link.smart_wallet);
        assert_eq!(loaded.tier, "commercial.kyc");
        assert_eq!(loaded.kyc_status, "verified");
        assert!(loaded.linked_at.ends_with('Z'));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn old_link_json_without_entitlement_fields_still_loads() {
        // AUTHSPINE S3-WP3: link files written before the entitlement fields must
        // still deserialize (serde defaults: tier→public, kyc→"", role→None).
        let raw = r#"{"sub":"s","user_id_hex":"0x00","smart_wallet":"0xabc","eoa":"0xdef","deployed":true,"pending_root_enroll":false,"linked_at":"2026-01-01T00:00:00Z"}"#;
        let loaded: CitrateLink = serde_json::from_str(raw).expect("legacy link loads");
        assert_eq!(loaded.tier, "public");
        assert_eq!(loaded.kyc_status, "");
        assert_eq!(loaded.citrate_role, None);
    }

    #[test]
    fn entitlement_parse_tier_rank_and_expiry() {
        // unknown tier ⇒ None (public, fail-safe); known tier parses with role.
        assert!(parse_entitlement(&serde_json::json!({"tier":"superadmin"})).is_none());
        let e = parse_entitlement(&serde_json::json!({
            "tier":"confidential","orgId":"citrate","citrateRole":"auditor"
        }))
        .expect("parses");
        assert_eq!(e.tier, "confidential");
        assert_eq!(e.citrate_role.as_deref(), Some("auditor"));
        // ladder + expiry collapse.
        assert!(tier_rank("commercial.kyc") > tier_rank("commercial"));
        assert_eq!(tier_rank("public"), 0);
        let expired = Entitlement {
            tier: "academic".into(),
            expires_at: Some(50),
            citrate_role: None,
        };
        assert_eq!(expired.effective_tier(100), "public");
        assert_eq!(expired.effective_tier(10), "academic");
    }

    #[test]
    fn account_hub_url_builds() {
        assert_eq!(
            account_hub_url("https://auth.citrate.ai", None),
            "https://auth.citrate.ai/account"
        );
        assert_eq!(
            account_hub_url("https://auth.citrate.ai/", Some("https://citrate.ai")),
            "https://auth.citrate.ai/account?return_to=https%3A%2F%2Fcitrate.ai"
        );
    }

    #[tokio::test]
    async fn loopback_callback_parses_code_and_state() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let client = tokio::spawn(async move {
            // A favicon probe first (must be ignored), then the real callback.
            let mut s1 = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("connect");
            s1.write_all(b"GET /favicon.ico HTTP/1.1\r\n\r\n")
                .await
                .expect("write");
            let mut sink = Vec::new();
            let _ = s1.read_to_end(&mut sink).await;

            let mut s2 = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("connect");
            s2.write_all(b"GET /auth/callback?code=abc%2B123&state=st_42 HTTP/1.1\r\n\r\n")
                .await
                .expect("write");
            let mut page = Vec::new();
            let _ = s2.read_to_end(&mut page).await;
            String::from_utf8_lossy(&page).into_owned()
        });

        let (code, state) = accept_oidc_callback(listener)
            .await
            .expect("callback parsed");
        assert_eq!(code, "abc+123");
        assert_eq!(state, "st_42");
        let page = client.await.expect("client task");
        assert!(page.contains("return to Citrate Native"));
    }

    // ── send_sponsored entry-point pins ─────────────────────────────────
    //
    // The helpers (`sponsored_chain_supported`, the re-auth gate inside
    // `WalletService::sign_digest_recoverable`) have their own unit tests.
    // These drive `send_sponsored` itself, against a loopback JSON-RPC stub
    // standing in for both the chain RPC and the bundler, so a regression at
    // the call site (dropping the chain guard, or passing a dummy value to the
    // signer) is caught. No external network: every URL is 127.0.0.1.

    use crate::services::wallet_service::{TestWalletBackend, RE_AUTH_THRESHOLD_WEI};
    use std::sync::Mutex as StdMutex;

    /// A minimal HTTP/1.1 JSON-RPC stub: answers every POST with
    /// `{"result":"0x0"}` and records the `method` of each request.
    async fn spawn_rpc_stub() -> (String, Arc<StdMutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stub");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let seen: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let seen_task = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let seen = seen_task.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    // Read headers, then exactly Content-Length body bytes.
                    let body = loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&buf[..hdr_end]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= hdr_end + 4 + len {
                            break buf[hdr_end + 4..hdr_end + 4 + len].to_vec();
                        }
                    };
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                        if let Some(m) = v.get("method").and_then(|m| m.as_str()) {
                            seen.lock().expect("stub log").push(m.to_string());
                        }
                    }
                    let reply = br#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        reply.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(reply).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (url, seen)
    }

    /// A test backend that signs like `TestWalletBackend` but reports a
    /// configurable active chain id (an environment switch).
    struct ChainBackend(u64);

    #[async_trait::async_trait]
    impl crate::services::wallet_service::WalletBackend for ChainBackend {
        async fn load_accounts(
            &self,
        ) -> Result<Vec<crate::services::wallet_service::Account>, AppError> {
            TestWalletBackend.load_accounts().await
        }
        async fn create_wallet(
            &self,
            password: &str,
            label: &str,
        ) -> Result<crate::services::wallet_service::CreateAccountResult, AppError> {
            TestWalletBackend.create_wallet(password, label).await
        }
        async fn unlock(&self, address: &str, password: &str) -> Result<bool, AppError> {
            TestWalletBackend.unlock(address, password).await
        }
        async fn lock(&self) -> Result<(), AppError> {
            Ok(())
        }
        async fn send_transaction(
            &self,
            from: &str,
            to: &str,
            value: &str,
            auth: &SignAuth,
        ) -> Result<String, AppError> {
            TestWalletBackend
                .send_transaction(from, to, value, auth)
                .await
        }
        fn get_chain_id(&self) -> u64 {
            self.0
        }
        async fn sign_digest_recoverable(
            &self,
            address: &str,
            digest: [u8; 32],
        ) -> Result<[u8; 65], AppError> {
            TestWalletBackend
                .sign_digest_recoverable(address, digest)
                .await
        }
    }

    const LINKED_EOA: &str = "0xabc";

    /// A linked, enrolled smart wallet whose RPC + bundler are the stub.
    async fn sponsored_fixture(
        chain_id: u64,
    ) -> (
        CitrateLinkService,
        Arc<WalletService>,
        Arc<StdMutex<Vec<String>>>,
        tempfile::TempDir,
    ) {
        let (stub, seen) = spawn_rpc_stub().await;
        let events = Arc::new(crate::event_bus::EventBus::new());
        let wallet = Arc::new(WalletService::with_backend(
            events,
            Arc::new(ChainBackend(chain_id)),
        ));
        wallet.set_rpc_url(&stub);
        wallet
            .unlock(LINKED_EOA, "password123")
            .await
            .expect("unlock");
        let dir = tempfile::tempdir().expect("tempdir");
        let link_path = dir.path().join("citrate_link.json");
        let link = CitrateLink {
            sub: "sub-1".to_string(),
            user_id_hex: format!("0x{}", "11".repeat(32)),
            smart_wallet: format!("0x{}", "22".repeat(20)),
            eoa: LINKED_EOA.to_string(),
            deployed: true,
            pending_root_enroll: false,
            linked_at: "2026-10-22T00:00:00Z".to_string(),
            kyc_status: String::new(),
            tier: default_tier(),
            citrate_role: None,
        };
        let svc = CitrateLinkService {
            wallet: wallet.clone(),
            http: reqwest::Client::new(),
            auth_url: stub.clone(),
            bundler_url: stub,
            link_path,
            // The flow under test is driven against a local stand-in with the
            // earlier book's contracts as fixed inputs.
            aa_stack: Some(crate::services::retired_book_vectors::smart_wallet_stack()),
        };
        svc.save_link(&link).expect("save link");
        (svc, wallet, seen, dir)
    }

    fn recipient() -> String {
        format!("0x{}", "33".repeat(20))
    }

    /// `send_sponsored` must hand the REAL transfer value to the signer, so
    /// the signer's high-value re-auth gate sees it. A stale session sending
    /// 1000x the threshold is refused before anything reaches the bundler.
    #[tokio::test]
    async fn send_sponsored_passes_the_real_value_to_the_reauth_gate() {
        let (svc, wallet, seen, _dir) = sponsored_fixture(addresses::CHAIN_ID).await;
        let huge = RE_AUTH_THRESHOLD_WEI * 1000;

        // Control: with a fresh unlock the same send reaches the bundler, so
        // the refusal below is the re-auth gate and not a broken fixture.
        let ok = svc.send_sponsored(&recipient(), huge, Vec::new()).await;
        assert!(
            ok.is_ok(),
            "fresh-session sponsored send should go through: {ok:?}"
        );
        assert!(
            seen.lock()
                .expect("stub log")
                .iter()
                .any(|m| m == "eth_sendUserOperation"),
            "the control send must reach the bundler"
        );
        seen.lock().expect("stub log").clear();

        wallet.expire_reauth_window_for_test().await;
        match svc.send_sponsored(&recipient(), huge, Vec::new()).await {
            Err(AppError::Wallet(msg)) => {
                assert!(msg.contains("Re-authentication"), "msg = {msg}")
            }
            other => panic!("stale high-value sponsored send must need re-auth, got {other:?}"),
        }
        assert!(
            !seen
                .lock()
                .expect("stub log")
                .iter()
                .any(|m| m == "eth_sendUserOperation"),
            "a refused send must not reach the bundler"
        );
    }

    /// After an environment switch to another chain id, `send_sponsored`
    /// refuses before touching the RPC or the signer.
    #[tokio::test]
    async fn send_sponsored_refuses_off_the_aa_chain() {
        let (svc, _wallet, seen, _dir) = sponsored_fixture(1).await;
        match svc.send_sponsored(&recipient(), 1, Vec::new()).await {
            Err(AppError::Wallet(msg)) => {
                assert!(msg.contains("only available on chain"), "msg = {msg}")
            }
            other => panic!("sponsored send on chain 1 must be refused, got {other:?}"),
        }
        assert!(
            seen.lock().expect("stub log").is_empty(),
            "nothing may be sent to the RPC/bundler off the AA chain: {:?}",
            seen.lock().expect("stub log")
        );

        // Control: the same fixture on the AA chain goes through.
        let (svc, _wallet, _seen, _dir2) = sponsored_fixture(addresses::CHAIN_ID).await;
        assert!(svc
            .send_sponsored(&recipient(), 1, Vec::new())
            .await
            .is_ok());
    }

    /// On this network (the vendored book lists no Kernel wallet contracts)
    /// a sponsored send stops with the named error before anything is read
    /// from the RPC, signed, or sent to the bundler.
    #[tokio::test]
    async fn send_sponsored_says_not_on_this_network_and_sends_nothing() {
        let (mut svc, _wallet, seen, _dir) = sponsored_fixture(addresses::CHAIN_ID).await;
        svc.aa_stack = SmartWalletStack::resolve().ok();
        assert!(
            svc.aa_stack.is_none(),
            "the vendored book lists no Kernel wallet contracts"
        );
        match svc.send_sponsored(&recipient(), 1, Vec::new()).await {
            Err(AppError::NotOnThisNetwork { contract, chain_id }) => {
                assert_eq!(chain_id, addresses::CHAIN_ID);
                assert!(contract.contains("CitratePaymaster"), "{contract}");
            }
            other => panic!("expected NotOnThisNetwork, got {other:?}"),
        }
        assert!(
            seen.lock().expect("stub log").is_empty(),
            "nothing may reach the RPC or the bundler: {:?}",
            seen.lock().expect("stub log")
        );
    }

    /// Linking stops with the same named error before the key lookup and the
    /// sign-in, and writes no link file.
    #[tokio::test]
    async fn link_says_not_on_this_network_before_sign_in() {
        let (mut svc, _wallet, seen, dir) = sponsored_fixture(addresses::CHAIN_ID).await;
        svc.aa_stack = None;
        svc.link_path = dir.path().join("fresh_link.json");
        match svc.link(LINKED_EOA).await {
            Err(AppError::NotOnThisNetwork { contract, .. }) => {
                assert!(contract.contains("CitrateWalletFactory"), "{contract}")
            }
            other => panic!("expected NotOnThisNetwork, got {other:?}"),
        }
        assert!(svc.load_link().is_none(), "no link may be persisted");
        assert!(seen.lock().expect("stub log").is_empty());
        assert!(matches!(
            svc.smart_wallet_availability(),
            Err(AppError::NotOnThisNetwork { .. })
        ));
    }

    /// `CitrateLinkService::new` is where the `CITRATE_AUTH_URL` /
    /// `CITRATE_BUNDLER_URL` overrides enter. A plaintext non-loopback
    /// override must fall back to the default; an https or loopback one is
    /// honored (control). `is_acceptable_authority_url` has its own test;
    /// this pins that the constructor applies it.
    ///
    /// Only the env values the constructor reads are touched, and they are
    /// restored before returning. Rejected values fall back to the default,
    /// so a concurrent `new()` elsewhere in this binary sees the default too.
    #[test]
    fn new_applies_the_authority_url_policy_to_env_overrides() {
        let events = Arc::new(crate::event_bus::EventBus::new());
        let wallet = Arc::new(WalletService::with_backend(
            events,
            Arc::new(crate::services::wallet_service::TestWalletBackend),
        ));
        let dir = tempfile::tempdir().expect("tempdir");
        let build = || CitrateLinkService::new(wallet.clone(), dir.path().join("link.json"));

        let saved_auth = std::env::var("CITRATE_AUTH_URL").ok();
        let saved_bundler = std::env::var("CITRATE_BUNDLER_URL").ok();

        std::env::set_var("CITRATE_AUTH_URL", "http://auth.example");
        std::env::set_var(
            "CITRATE_BUNDLER_URL",
            "http://127.0.0.1@bundler.example/rpc",
        );
        let svc = build();
        let refused = (svc.auth_url.clone(), svc.bundler_url.clone());

        std::env::set_var("CITRATE_AUTH_URL", "http://127.0.0.1:8080");
        std::env::set_var("CITRATE_BUNDLER_URL", "https://bundler.example/rpc");
        let svc = build();
        let honored = (svc.auth_url.clone(), svc.bundler_url.clone());

        match saved_auth {
            Some(v) => std::env::set_var("CITRATE_AUTH_URL", v),
            None => std::env::remove_var("CITRATE_AUTH_URL"),
        }
        match saved_bundler {
            Some(v) => std::env::set_var("CITRATE_BUNDLER_URL", v),
            None => std::env::remove_var("CITRATE_BUNDLER_URL"),
        }

        assert_eq!(
            refused.0, DEFAULT_AUTH_URL,
            "plaintext remote auth URL must not be honored"
        );
        assert_eq!(
            refused.1, DEFAULT_BUNDLER_URL,
            "userinfo bundler URL must not be honored"
        );
        assert_eq!(honored.0, "http://127.0.0.1:8080");
        assert_eq!(honored.1, "https://bundler.example/rpc");
    }
}
