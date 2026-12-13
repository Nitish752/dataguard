import fs from 'node:fs';
import { defineConfig, devices } from '@playwright/test';

const useExternalUrl = Boolean(process.env.E2E_BASE_URL);
const e2ePort = Number(process.env.E2E_PORT || 3105);
const baseURL = process.env.E2E_BASE_URL || `http://127.0.0.1:${e2ePort}`;

const fallbackChromiumPaths = [
  process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
  '/ms-playwright/chrome-headless-shell-linux64/chrome-headless-shell',
].filter((p): p is string => Boolean(p && fs.existsSync(p)));

const executablePath = fallbackChromiumPaths[0];

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 30_000,
  expect: {
    timeout: 10_000,
  },
  reporter: [['list']],
  ...(useExternalUrl
    ? {}
    : {
        webServer: {
          command: `PORT=${e2ePort} NODE_ENV=development ENABLE_DEV_PERSONAS=true ALLOW_SANDBOX_SQLITE=true npx tsx server.ts`,
          url: `${baseURL}/health`,
          reuseExistingServer: false,
          timeout: 30_000,
        },
      }),
  use: {
    baseURL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    headless: true,
    ...(executablePath ? { launchOptions: { executablePath } } : {}),
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
});
