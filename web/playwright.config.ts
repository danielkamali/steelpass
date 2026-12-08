import { defineConfig } from "@playwright/test";

// Browser tests run the real server (Go, real go-webauthn) from
// internal/app/e2e_server_test.go with Chromium's virtual authenticator.
export default defineConfig({
  testDir: "e2e",
  timeout: 120_000,
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: "http://localhost:8791", trace: "retain-on-failure", screenshot: "only-on-failure" },
  webServer: {
    command: "cd .. && SP_E2E=browser SP_E2E_PORTS=8791,8792,8793 go test -count=1 -timeout 0 -run '^TestE2EServer$' -v ./internal/app",
    url: "http://localhost:8793/ready",
    reuseExistingServer: false,
    timeout: 120_000,
    ignoreHTTPSErrors: true,
  },
});
