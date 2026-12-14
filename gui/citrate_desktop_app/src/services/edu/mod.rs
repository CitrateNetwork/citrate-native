//! Education stack backend services.
//!
//! Provides typed Rust services for querying the 5 institutional education
//! contracts deployed on chain 40204:
//!
//! - InstitutionalVault (multi-sig treasury)
//! - ClassroomClusterV1 (RBAC + classroom management)
//! - BudgetAllocation + CashoutRequest (financial lifecycle)
//! - Forwarder (EIP-2771 meta-tx relay)
//!
//! Each service follows the crate's trait-backend pattern:
//!   trait XxxBackend → struct RpcXxxBackend (real on-chain queries)

mod abi;
pub mod budget_service;
pub mod classroom_service;
pub mod forwarder_service;
pub mod institutional_service;

#[cfg(test)]
mod tests {
    use crate::error::AppError;
    use crate::services::network_book;

    /// Each education contract address is whatever the vendored book says
    /// (`gui/citrate_native/src/generated/addresses.json`, written by
    /// `scripts/sync-addresses.sh`); a contract the book does not list is the
    /// named not-on-this-network error. No service keeps its own literal.
    #[test]
    fn edu_addresses_come_from_the_vendored_book() {
        for (name, ours) in [
            (
                "InstitutionalVault",
                super::institutional_service::vault_address(),
            ),
            (
                "CashoutRequest",
                super::institutional_service::cashout_address(),
            ),
            (
                "ClassroomClusterV1",
                super::classroom_service::cluster_address(),
            ),
            ("BudgetAllocation", super::budget_service::budget_address()),
            (
                "EduForwarder",
                super::forwarder_service::forwarder_address(),
            ),
        ] {
            match (network_book::lookup(name), ours) {
                (Some(book), Ok(ours)) => assert_eq!(book, ours, "{name}"),
                (None, Err(AppError::NotOnThisNetwork { contract, chain_id })) => {
                    assert_eq!(contract, name);
                    assert_eq!(chain_id, 40204);
                }
                other => panic!("{name}: book and helper disagree: {other:?}"),
            }
        }
    }

    /// On this network none of the five is listed: every read stops with the
    /// named error and makes no request. The endpoint below refuses
    /// connections, so a request would surface as a network error instead.
    #[tokio::test]
    async fn edu_reads_say_not_on_this_network_without_a_request() {
        use super::budget_service::{BudgetBackend, RpcBudgetBackend};
        use super::classroom_service::{ClassroomBackend, RpcClassroomBackend};
        use super::forwarder_service::{ForwarderBackend, RpcForwarderBackend};
        use super::institutional_service::{InstitutionalBackend, RpcInstitutionalBackend};

        const DEAD: &str = "http://127.0.0.1:1";
        let named = |r: Result<(), AppError>, want: &str| match r {
            Err(AppError::NotOnThisNetwork { contract, .. }) => assert_eq!(contract, want),
            other => panic!("{want}: expected NotOnThisNetwork, got {other:?}"),
        };
        named(
            RpcBudgetBackend::new(DEAD).get_budget(1).await.map(|_| ()),
            "BudgetAllocation",
        );
        named(
            RpcClassroomBackend::new(DEAD)
                .get_student_count(1)
                .await
                .map(|_| ()),
            "ClassroomClusterV1",
        );
        named(
            RpcForwarderBackend::new(DEAD)
                .is_relayer("0x1234567890123456789012345678901234567890")
                .await
                .map(|_| ()),
            "EduForwarder",
        );
        let inst = RpcInstitutionalBackend::new(DEAD);
        named(
            inst.get_vault_status().await.map(|_| ()),
            "InstitutionalVault",
        );
        named(inst.is_paused().await.map(|_| ()), "InstitutionalVault");
        named(
            inst.get_cashout_status(1).await.map(|_| ()),
            "CashoutRequest",
        );
    }
}
