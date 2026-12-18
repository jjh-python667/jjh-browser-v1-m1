# Chromium Adapter & Normal Lifecycle Tests (`tests/chromium`)
Covers binary discovery, Authenticode signature verification, SHA-256 hashing, unsafe argument rejection (`--no-sandbox`, CDP), 10/10 launch, and 10/10 `EnumWindows` + `SendMessageTimeoutW(WM_CLOSE)` normal shutdown.
Implemented in `crates/jjh-kernel/src/lib.rs` and `jjh-m1-runner.exe --suite launch | normal-close`.
