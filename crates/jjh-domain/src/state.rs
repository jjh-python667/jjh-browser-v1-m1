use crate::errors::{DomainError, ErrorCode};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileState {
    Created,
    Starting,
    Running,
    Stopping,
    Stopped,
    Crashed,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessState {
    Suspended,
    Running,
    Exited,
    Terminated,
    Unknown,
}

impl ProfileState {
    pub fn can_transition_to(self, next: ProfileState) -> bool {
        if self == next {
            return true;
        }
        matches!(
            (self, next),
            (
                ProfileState::Created,
                ProfileState::Starting | ProfileState::Blocked
            ) | (
                ProfileState::Starting,
                ProfileState::Running
                    | ProfileState::Stopped
                    | ProfileState::Crashed
                    | ProfileState::Blocked
            ) | (
                ProfileState::Running,
                ProfileState::Stopping | ProfileState::Stopped | ProfileState::Crashed
            ) | (
                ProfileState::Stopping,
                ProfileState::Stopped | ProfileState::Crashed
            ) | (
                ProfileState::Stopped | ProfileState::Crashed,
                ProfileState::Starting | ProfileState::Blocked
            )
        )
    }

    pub fn transition(self, next: ProfileState) -> Result<ProfileState, DomainError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("invalid profile state transition: {self:?} -> {next:?}"),
            ))
        }
    }
}
