import { defineConfig } from '@playwright/test';

/* The forms in a real browser: layout, contrast, focus and CSS isolation are things jsdom cannot
   see. Headless, against the demo page, which signs in to an in-memory service: no AWS. */
export default defineConfig({
  testDir: './tests',
  fullyParallel: true,
  reporter: 'list',
  use: { baseURL: 'http://localhost:5245', headless: true },
  projects: [{ name: 'chromium', use: { browserName: 'chromium' } }],
  webServer: { command: 'npm run dev', url: 'http://localhost:5245', reuseExistingServer: false },
});
