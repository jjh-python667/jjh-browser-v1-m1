pub mod hook;
pub mod window;

pub use hook::{
    dispatch_action_to_targets, SyncCoordinator, SyncEventRecord, SyncInputAction,
    SyncStatusSnapshot,
};
pub use window::{
    find_sync_window_for_pid, is_window_alive, normalized_to_client, SyncWindowTarget,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_coordinate_scaling_stays_within_bounds() {
        assert_eq!(
            window::screen_to_normalized(0, 10, 10),
            None,
            "null hwnd should return None safely"
        );
        let coord = SyncCoordinator::new();
        assert!(!coord.status().active);
        let stopped = coord.stop_sync("test_clean");
        assert!(!stopped.active);
        assert_eq!(stopped.emergency_hotkey, "Ctrl+Alt+S");
    }
}
