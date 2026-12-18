# Native Chromium Sandbox Token Tests (`tests/sandbox`)
Covers real Win32 `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `OpenProcessToken(TOKEN_QUERY)` + `GetTokenInformation(TokenIntegrityLevel, TokenIsAppContainer)` verification across 10/10 iterations on live Renderer/Utility processes.
Implemented in `jjh-m1-runner.exe --suite sandbox-token`.
