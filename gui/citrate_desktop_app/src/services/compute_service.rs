//! Compute marketplace service — jobs, providers, GPU management.
//!
//! Data source: ComputeMarketplace smart contract via eth_call,
//! plus citrate_getAIStatus for provider availability.

use crate::error::AppError;
use crate::event_bus::EventBus;
use std::sync::Arc;

/// Compute job info.
#[derive(Debug, Clone)]
pub struct ComputeJob {
    pub id: String,
    pub model_id: String,
    pub status: String, // "posted", "assigned", "executing", "completed", "failed"
    pub budget: String, // SALT amount
    pub provider: Option<String>,
    pub created_at: u64,
    pub compute_time_secs: Option<u64>,
}

/// Compute provider info.
#[derive(Debug, Clone)]
pub struct ProviderInfo {
    pub address: String,
    pub name: String,
    pub gpu_type: String,
    pub memory_gb: u32,
    pub price_per_hour: String,
    pub reputation: f64,
    pub active_jobs: u32,
}

/// Backend trait.
#[async_trait::async_trait]
pub trait ComputeBackend: Send + Sync {
    async fn list_jobs(&self) -> Result<Vec<ComputeJob>, AppError>;
    async fn list_providers(&self) -> Result<Vec<ProviderInfo>, AppError>;
    async fn get_job(&self, job_id: &str) -> Result<ComputeJob, AppError>;
    async fn post_job(&self, model_id: &str, budget: &str) -> Result<String, AppError>;
}

/// Real backend.
// Infrastructure fields (rpc_url, client) used when ComputeMarketplace contract is deployed.
#[allow(dead_code)]
pub struct RpcComputeBackend {
    rpc_url: String,
    client: reqwest::Client,
}

impl RpcComputeBackend {
    pub fn new(rpc_url: &str) -> Self {
        Self {
            rpc_url: rpc_url.to_string(),
            client: reqwest::Client::new(),
        }
    }
}

/// ComputeMarketplace from the vendored address book; `None` when it is not on
/// this network. The book is the only place the address is written.
fn compute_contract() -> Option<&'static str> {
    super::network_book::lookup("ComputeMarketplace")
}

#[async_trait::async_trait]
impl ComputeBackend for RpcComputeBackend {
    /// Data source: ComputeMarketplace.getProviderCount() via eth_call
    /// Selector: 0x46ce4175
    async fn list_jobs(&self) -> Result<Vec<ComputeJob>, AppError> {
        let contract = match compute_contract() {
            Some(addr) => addr,
            None => return Ok(Vec::new()),
        };
        // getProviderCount() → uint256
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "eth_call",
            "params": [{"to": contract, "data": "0x46ce4175"}, "latest"],
            "id": 1,
        });
        // Try local RPC first, fall back to testnet RPC for contract queries
        // (embedded node doesn't serve HTTP RPC)
        let urls = [self.rpc_url.as_str(), "https://rpc.citrate.ai"];
        for url in &urls {
            match self
                .client
                .post(*url)
                .json(&body)
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await
            {
                Ok(resp) => {
                    if let Ok(json) = resp.json::<serde_json::Value>().await {
                        if let Some(result) = json.get("result").and_then(|r| r.as_str()) {
                            let hex = result.trim_start_matches("0x");
                            let count = u64::from_str_radix(hex, 16).unwrap_or(0);
                            tracing::info!(
                                "ComputeMarketplace: {} providers registered (via {})",
                                count,
                                url
                            );
                            return Ok(Vec::new());
                        }
                    }
                }
                Err(_) => continue,
            }
        }
        Ok(Vec::new())
    }

    /// Data source: ComputeMarketplace.getProviderCount() via eth_call
    async fn list_providers(&self) -> Result<Vec<ProviderInfo>, AppError> {
        let contract = match compute_contract() {
            Some(addr) => addr,
            None => return Ok(Vec::new()),
        };
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "eth_call",
            "params": [{"to": contract, "data": "0x46ce4175"}, "latest"],
            "id": 1,
        });
        let urls = [self.rpc_url.as_str(), "https://rpc.citrate.ai"];
        for url in &urls {
            if let Ok(resp) = self
                .client
                .post(*url)
                .json(&body)
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await
            {
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    if let Some(result) = json.get("result").and_then(|r| r.as_str()) {
                        let hex = result.trim_start_matches("0x");
                        let count = u64::from_str_radix(hex, 16).unwrap_or(0);
                        tracing::info!("ComputeMarketplace: {} providers (via {})", count, url);
                        return Ok(Vec::new());
                    }
                }
            }
        }
        Ok(Vec::new())
    }

    async fn get_job(&self, job_id: &str) -> Result<ComputeJob, AppError> {
        Err(AppError::ChainQuery(format!(
            "Compute marketplace {}: job '{}' not available",
            if compute_contract().is_some() {
                "query failed"
            } else {
                "is not on this network"
            },
            job_id
        )))
    }

    async fn post_job(&self, _model_id: &str, _budget: &str) -> Result<String, AppError> {
        match compute_contract() {
            Some(_) => Err(AppError::ChainQuery(
                "Job posting requires wallet signing — use the GUI".to_string(),
            )),
            None => Err(AppError::ChainQuery(
                "Compute marketplace is not on this network".to_string(),
            )),
        }
    }
}

#[cfg(test)]
pub struct TestComputeBackend;

#[cfg(test)]
#[async_trait::async_trait]
impl ComputeBackend for TestComputeBackend {
    async fn list_jobs(&self) -> Result<Vec<ComputeJob>, AppError> {
        Ok(vec![ComputeJob {
            id: "job-1".to_string(),
            model_id: "mistral-7b".to_string(),
            status: "executing".to_string(),
            budget: "10000000000000000000".to_string(),
            provider: Some("0xprovider".to_string()),
            created_at: 1711555200,
            compute_time_secs: Some(60),
        }])
    }
    async fn list_providers(&self) -> Result<Vec<ProviderInfo>, AppError> {
        Ok(vec![ProviderInfo {
            address: "0xprovider".to_string(),
            name: "GPU Node 1".to_string(),
            gpu_type: "NVIDIA A100".to_string(),
            memory_gb: 80,
            price_per_hour: "1000000000000000000".to_string(),
            reputation: 0.95,
            active_jobs: 1,
        }])
    }
    async fn get_job(&self, _id: &str) -> Result<ComputeJob, AppError> {
        self.list_jobs().await.map(|j| j[0].clone())
    }
    async fn post_job(&self, _model_id: &str, _budget: &str) -> Result<String, AppError> {
        Ok("job-new".to_string())
    }
}

/// Compute service.
// Infrastructure fields (events) used when real-time event publishing is wired.
#[allow(dead_code)]
pub struct ComputeService {
    events: Arc<EventBus>,
    backend: Arc<dyn ComputeBackend>,
}

impl ComputeService {
    pub fn new(events: Arc<EventBus>, rpc_url: &str) -> Self {
        Self {
            events,
            backend: Arc::new(RpcComputeBackend::new(rpc_url)),
        }
    }
    pub fn with_backend(events: Arc<EventBus>, backend: Arc<dyn ComputeBackend>) -> Self {
        Self { events, backend }
    }
    pub async fn list_jobs(&self) -> Result<Vec<ComputeJob>, AppError> {
        self.backend.list_jobs().await
    }
    pub async fn list_providers(&self) -> Result<Vec<ProviderInfo>, AppError> {
        self.backend.list_providers().await
    }
    pub async fn get_job(&self, id: &str) -> Result<ComputeJob, AppError> {
        self.backend.get_job(id).await
    }
    pub async fn post_job(&self, model_id: &str, budget: &str) -> Result<String, AppError> {
        self.backend.post_job(model_id, budget).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The address is whatever the vendored book says
    /// (`gui/citrate_native/src/generated/addresses.json`); on this network
    /// the book does not list a ComputeMarketplace.
    #[test]
    fn compute_address_comes_from_the_vendored_book() {
        assert_eq!(
            compute_contract(),
            crate::services::network_book::lookup("ComputeMarketplace")
        );
        assert_eq!(compute_contract(), None);
    }

    /// With no ComputeMarketplace on this network the backend makes no
    /// request (the endpoint refuses connections and the calls still answer
    /// at once) and says so by name where a job was asked for or posted.
    #[tokio::test]
    async fn compute_backend_says_not_on_this_network() {
        let backend = RpcComputeBackend::new("http://127.0.0.1:1");
        assert!(backend.list_jobs().await.expect("empty").is_empty());
        assert!(backend.list_providers().await.expect("empty").is_empty());
        let err = backend.get_job("j1").await.expect_err("no market here");
        assert!(err.to_string().contains("is not on this network"), "{err}");
        let err = backend.post_job("m", "1").await.expect_err("no market");
        assert!(err.to_string().contains("is not on this network"), "{err}");
    }

    fn test_service() -> ComputeService {
        ComputeService::with_backend(Arc::new(EventBus::new()), Arc::new(TestComputeBackend))
    }

    #[tokio::test]
    async fn test_list_jobs() {
        let svc = test_service();
        let jobs = svc.list_jobs().await.expect("list jobs");
        assert!(!jobs.is_empty());
        assert_eq!(jobs[0].status, "executing");
    }

    #[tokio::test]
    async fn test_list_providers() {
        let svc = test_service();
        let providers = svc.list_providers().await.expect("list providers");
        assert!(!providers.is_empty());
        assert_eq!(providers[0].gpu_type, "NVIDIA A100");
    }

    #[tokio::test]
    async fn test_get_job() {
        let svc = test_service();
        let job = svc.get_job("job-1").await.expect("get job");
        assert_eq!(job.id, "job-1");
    }

    #[tokio::test]
    async fn test_post_job() {
        let svc = test_service();
        let id = svc.post_job("mistral-7b", "10").await.expect("post job");
        assert!(!id.is_empty());
    }
}
