//! Institutional vault + cashout service.
//!
//! Data source: InstitutionalVault and CashoutRequest (addresses from the vendored book)
//! via eth_call on chain 40204.

use super::abi;
use crate::error::AppError;
use crate::services::network_book;

/// InstitutionalVault from the vendored address book, or the named
/// not-on-this-network error when the book does not list it.
pub(super) fn vault_address() -> Result<&'static str, AppError> {
    network_book::require("InstitutionalVault")
}

/// CashoutRequest, on the same terms.
pub(super) fn cashout_address() -> Result<&'static str, AppError> {
    network_book::require("CashoutRequest")
}

/// Vault status summary.
#[derive(Debug, Clone)]
pub struct VaultStatus {
    pub address: String,
    pub threshold: u64,
    pub signer_count: u64,
    pub is_paused: bool,
    pub balance_wei: String,
}

/// Cashout request info.
#[derive(Debug, Clone)]
pub struct CashoutInfo {
    pub id: u64,
    pub teacher: String,
    pub amount: String,
    pub status: CashoutStatus,
    pub classroom_id: u64,
}

/// Cashout lifecycle states.
#[derive(Debug, Clone, PartialEq)]
pub enum CashoutStatus {
    Pending,
    Approved,
    Rejected,
    Unknown(u8),
}

impl From<u8> for CashoutStatus {
    fn from(v: u8) -> Self {
        match v {
            0 => CashoutStatus::Pending,
            1 => CashoutStatus::Approved,
            2 => CashoutStatus::Rejected,
            other => CashoutStatus::Unknown(other),
        }
    }
}

/// Backend trait for institutional queries.
#[async_trait::async_trait]
pub trait InstitutionalBackend: Send + Sync {
    /// Get vault status (threshold, signers, pause state, balance).
    async fn get_vault_status(&self) -> Result<VaultStatus, AppError>;

    /// Check if an address is a vault signer.
    async fn is_signer(&self, address: &str) -> Result<bool, AppError>;

    /// Check if the vault is paused.
    async fn is_paused(&self) -> Result<bool, AppError>;

    /// Get cashout request status by ID.
    async fn get_cashout_status(&self, cashout_id: u64) -> Result<CashoutInfo, AppError>;

    /// Get the SALT/USD rate (basis points).
    async fn get_salt_usd_rate(&self) -> Result<u64, AppError>;
}

/// RPC-backed implementation querying real on-chain state.
pub struct RpcInstitutionalBackend {
    rpc_url: String,
    client: reqwest::Client,
}

impl RpcInstitutionalBackend {
    pub fn new(rpc_url: &str) -> Self {
        Self {
            rpc_url: rpc_url.to_string(),
            client: reqwest::Client::new(),
        }
    }

    /// Execute an eth_call against a contract and return the hex result.
    async fn eth_call(&self, to: &str, data: &str) -> Result<String, AppError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "eth_call",
            "params": [{"to": to, "data": data}, "latest"],
            "id": 1,
        });

        let resp = self
            .client
            .post(&self.rpc_url)
            .json(&body)
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| AppError::Network(format!("Vault RPC call failed: {}", e)))?;

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AppError::Network(format!("Vault response parse failed: {}", e)))?;

        json.get("result")
            .and_then(|r| r.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| {
                let err_msg = json
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown error");
                AppError::ContractCall {
                    contract: to.to_string(),
                    method: data[..10.min(data.len())].to_string(),
                    reason: err_msg.to_string(),
                }
            })
    }
}

#[async_trait::async_trait]
impl InstitutionalBackend for RpcInstitutionalBackend {
    /// Data source: InstitutionalVault.threshold() + signerCount() + isPaused() + eth_getBalance
    async fn get_vault_status(&self) -> Result<VaultStatus, AppError> {
        // threshold() — selector: cast sig "threshold()"
        let threshold_data = abi::encode_call("threshold()");
        let threshold_hex = self.eth_call(vault_address()?, &threshold_data).await?;
        let threshold = abi::decode_uint64(&threshold_hex).unwrap_or(0);

        // signerCount() — selector
        let count_data = abi::encode_call("signerCount()");
        let count_hex = self.eth_call(vault_address()?, &count_data).await?;
        let signer_count = abi::decode_uint64(&count_hex).unwrap_or(0);

        // isPaused()
        let paused_data = abi::encode_call("isPaused()");
        let paused_hex = self.eth_call(vault_address()?, &paused_data).await?;
        let is_paused = abi::decode_bool(&paused_hex);

        // eth_getBalance for vault
        let balance_body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "eth_getBalance",
            "params": [vault_address()?, "latest"],
            "id": 2,
        });
        let balance_resp = self
            .client
            .post(&self.rpc_url)
            .json(&balance_body)
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| AppError::Network(format!("Balance RPC failed: {}", e)))?;
        let balance_json: serde_json::Value = balance_resp
            .json()
            .await
            .map_err(|e| AppError::Network(format!("Balance parse failed: {}", e)))?;
        let balance_wei = balance_json
            .get("result")
            .and_then(|r| r.as_str())
            .unwrap_or("0x0")
            .to_string();

        Ok(VaultStatus {
            address: vault_address()?.to_string(),
            threshold,
            signer_count,
            is_paused,
            balance_wei,
        })
    }

    /// Data source: InstitutionalVault.isSigner(address) via eth_call
    async fn is_signer(&self, address: &str) -> Result<bool, AppError> {
        let data =
            abi::encode_call_address("isSigner(address)", address).map_err(AppError::ChainQuery)?;
        let result = self.eth_call(vault_address()?, &data).await?;
        Ok(abi::decode_bool(&result))
    }

    /// Data source: InstitutionalVault.isPaused() via eth_call
    async fn is_paused(&self) -> Result<bool, AppError> {
        let data = abi::encode_call("isPaused()");
        let result = self.eth_call(vault_address()?, &data).await?;
        Ok(abi::decode_bool(&result))
    }

    /// Data source: CashoutRequest.getRequestStatus/Teacher/Amount(uint256) via eth_call
    async fn get_cashout_status(&self, cashout_id: u64) -> Result<CashoutInfo, AppError> {
        // getRequestStatus(uint256)
        let status_data = abi::encode_call_uint256("getRequestStatus(uint256)", cashout_id);
        let status_hex = self.eth_call(cashout_address()?, &status_data).await?;
        let status_code = abi::decode_uint8(&status_hex).unwrap_or(255);

        // getRequestTeacher(uint256)
        let teacher_data = abi::encode_call_uint256("getRequestTeacher(uint256)", cashout_id);
        let teacher_hex = self.eth_call(cashout_address()?, &teacher_data).await?;
        let teacher = abi::decode_address(&teacher_hex);

        // getRequestAmount(uint256)
        let amount_data = abi::encode_call_uint256("getRequestAmount(uint256)", cashout_id);
        let amount_hex = self.eth_call(cashout_address()?, &amount_data).await?;
        let amount = abi::decode_uint256(&amount_hex).unwrap_or(0);

        Ok(CashoutInfo {
            id: cashout_id,
            teacher,
            amount: amount.to_string(),
            status: CashoutStatus::from(status_code),
            classroom_id: 0, // Not stored in CashoutRequest struct getter
        })
    }

    /// Data source: CashoutRequest.getSaltUsdRate() via eth_call
    async fn get_salt_usd_rate(&self) -> Result<u64, AppError> {
        let data = abi::encode_call("getSaltUsdRate()");
        let result = self.eth_call(cashout_address()?, &data).await?;
        abi::decode_uint64(&result)
            .ok_or_else(|| AppError::ChainQuery("Failed to decode SALT/USD rate".to_string()))
    }
}
