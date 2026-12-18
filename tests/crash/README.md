# Daemon Forced-Kill Crash Cleanup Tests (`tests/crash`)
Covers independent Test Runner holding ZERO Job handles calling `TerminateProcess` on `jjh-daemon.exe` across 20 iterations (`4x5` batches) after >=2s tree stabilization, verifying zero survivors via sync handles and `CreateToolhelp32Snapshot` within 5 seconds.
Implemented in `jjh-m1-runner.exe --suite forced-kill`.
