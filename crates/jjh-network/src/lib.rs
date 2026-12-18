//! Internal module boundary reserved for M2 proxy/network isolation.
//! M1 intentionally contains no proxy gateway implementation.

use jjh_domain::{DomainError, ErrorCode};

/// Planned network binding shape reserved for M2 (not implemented in M1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkProfilePlan {
    pub profile_id: String,
    pub mode: NetworkModeBoundary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkModeBoundary {
    DirectLocalM1,
    ManagedLocalBridgeM2,
    M2ProxyGatewayDeferred,
}

pub trait NetworkBoundary {
    fn validate_m1_boundary(&self, plan: &NetworkProfilePlan) -> Result<(), DomainError>;
}

#[derive(Debug, Default)]
pub struct M1DirectNetworkStub;

impl NetworkBoundary for M1DirectNetworkStub {
    fn validate_m1_boundary(&self, plan: &NetworkProfilePlan) -> Result<(), DomainError> {
        match plan.mode {
            NetworkModeBoundary::DirectLocalM1 | NetworkModeBoundary::ManagedLocalBridgeM2 => {
                Ok(())
            }
            NetworkModeBoundary::M2ProxyGatewayDeferred => Err(DomainError::new(
                ErrorCode::InvalidTransition,
                "legacy deferred mode is invalid",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_boundary_defers_m2_proxy() {
        let stub = M1DirectNetworkStub;
        let ok = NetworkProfilePlan {
            profile_id: "p1".into(),
            mode: NetworkModeBoundary::DirectLocalM1,
        };
        assert!(stub.validate_m1_boundary(&ok).is_ok());

        let m2 = NetworkProfilePlan {
            profile_id: "p1".into(),
            mode: NetworkModeBoundary::M2ProxyGatewayDeferred,
        };
        assert!(stub.validate_m1_boundary(&m2).is_err());
    }
}
