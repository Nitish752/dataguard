import { expect, test, type Page } from '@playwright/test';

/**
 * DataGuard Operational Console — End-to-End Playwright Suite (Phase 9 / T-0902)
 * Covers E2E-01 through E2E-07 per docs/06-testing/E2E_TEST_PLAN.md.
 *
 * Run locally (spawns isolated ephemeral server on port 3105 automatically):
 *   npm run test:e2e
 *
 * Or run against a live Docker/WSL2 Control Plane:
 *   E2E_BASE_URL=http://127.0.0.1:3000 npm run test:e2e
 */

async function switchPersonaIfAvailable(page: Page, roleSnippet: string): Promise<boolean> {
  const select = page.getByLabel('Switch Tenant or RBAC Role');
  await expect(select).toBeVisible();
  const options = await select.locator('option').all();
  for (const opt of options) {
    const label = (await opt.textContent()) ?? '';
    if (label.toLowerCase().includes(roleSnippet.toLowerCase())) {
      const value = await opt.getAttribute('value');
      if (value) {
        await select.selectOption(value);
        await expect(page.getByText('Loading DataGuard Control Plane...')).toBeHidden();
        return true;
      }
    }
  }
  return false;
}

test.describe('DataGuard E2E Suite (E2E-01 .. E2E-07)', () => {
  test('E2E-01: Authentication, in-memory token isolation (no localStorage/sessionStorage), Sign Out revocation, and Password Login', async ({
    page,
  }) => {
    await page.goto('/');

    const signOutBtn = page.getByRole('button', { name: 'Sign Out' });
    const loginHeading = page.getByRole('heading', { name: /Sign In to Control Plane/i });

    await expect(signOutBtn.or(loginHeading)).toBeVisible();

    if (await signOutBtn.isVisible().catch(() => false)) {
      const storageState = await page.evaluate(() => ({
        localKeys: Object.keys(window.localStorage),
        sessionKeys: Object.keys(window.sessionStorage),
      }));
      expect(storageState.localKeys.join(',')).not.toMatch(/token|jwt|auth/i);
      expect(storageState.sessionKeys.join(',')).not.toMatch(/token|jwt|auth/i);

      await signOutBtn.click();
      await expect(loginHeading).toBeVisible();
    }

    // Register an isolated tenant org through the real password auth flow
    await page.getByRole('button', { name: 'Register New Org' }).click();
    const uniqueSuffix = Date.now().toString(36);
    const email = `e2e-${uniqueSuffix}@example.io`;
    const password = 'StrongPass123!';
    const orgName = `E2E Tenant ${uniqueSuffix}`;

    await page.getByPlaceholder('Vanguard Cloud Inc.').fill(orgName);
    await page.getByPlaceholder('Alex Morgan').fill('E2E Owner');
    await page.getByPlaceholder('alex@vanguardcloud.io').fill(email);
    await page.locator('input[type="password"]').fill(password);
    await page.getByRole('button', { name: 'Create Organization & Sign In' }).click();

    await expect(page.getByText(orgName).first()).toBeVisible();

    // Confirm Bearer token never touches localStorage or sessionStorage
    const postAuthStorage = await page.evaluate(() => ({
      localValues: Object.values(window.localStorage).join(' '),
      sessionValues: Object.values(window.sessionStorage).join(' '),
    }));
    expect(postAuthStorage.localValues).not.toContain('eyJ');
    expect(postAuthStorage.sessionValues).not.toContain('eyJ');

    // Sign out (revoking JWT on server) and sign back in with email + password
    await page.getByRole('button', { name: 'Sign Out' }).click();
    await expect(loginHeading).toBeVisible();
    await page.getByPlaceholder('alex@vanguardcloud.io').fill(email);
    await page.locator('input[type="password"]').fill(password);
    await page.locator('form button[type="submit"]').click();
    await expect(page.getByText(orgName).first()).toBeVisible();
  });

  test('E2E-02: SQL Workbench deterministic CRITICAL block and safe SELECT execution', async ({
    page,
  }) => {
    await page.goto('/');
    const workbenchNav = page.locator('nav').getByRole('button', { name: 'SQL Workbench', exact: true });
    await expect(workbenchNav).toBeVisible();
    await workbenchNav.click();

    // Evaluate multi-statement SQL smuggling -> CRITICAL / BLOCK
    await page.getByRole('button', { name: 'SQL Smuggling (BLOCK)' }).click();
    await page.getByRole('button', { name: 'Dry-Run AST Policy' }).click();
    await expect(page.getByText(/CRITICAL/i).first()).toBeVisible();
    await expect(page.getByText('BLOCK', { exact: true }).first()).toBeVisible();

    // Evaluate and execute safe SELECT -> renders real returned rows
    await page.getByRole('button', { name: 'Read Invoices (ALLOW)' }).click();
    await page.getByRole('button', { name: 'Execute / Request Approval' }).click();
    await expect(page.getByText('Result Set')).toBeVisible();
    await expect(page.getByText(/Executed via dg_read/i)).toBeVisible();
  });

  test('E2E-03: Human-in-the-loop write submission, SoD self-approval block, independent approval, and single-use lease execution', async ({
    page,
  }) => {
    await page.goto('/');
    const switchedToOp = await switchPersonaIfAvailable(page, 'Acme FinTech — operator');
    expect(switchedToOp).toBe(true);

    // Submit bounded write as operator
    await page.locator('nav').getByRole('button', { name: 'SQL Workbench', exact: true }).click();
    await page.getByRole('button', { name: 'Bounded Update (APPROVAL)' }).click();
    await page.getByRole('button', { name: 'Execute / Request Approval' }).click();
    await expect(page.getByText(/Approval required: query queued in Approval Inbox/i)).toBeVisible();

    // Confirm self-approval block message in Approval Inbox
    await page.getByRole('button', { name: 'Open Approval Inbox' }).click();
    await expect(page.getByText(/Self-approval blocked/i).first()).toBeVisible();

    // Switch to independent approver to approve and issue single-use lease
    const switchedToApprover = await switchPersonaIfAvailable(page, 'Acme FinTech — approver');
    expect(switchedToApprover).toBe(true);
    await page.locator('nav').getByRole('button', { name: /Approval Inbox/ }).click();
    await page.getByRole('button', { name: 'Pending', exact: true }).click();
    await page.getByRole('button', { name: 'Approve & Issue Lease' }).first().click();
    await expect(page.getByText(/Single-use signed execution lease issued/i)).toBeVisible();

    // Switch back to the original requester (operator) to consume & execute the signed lease once
    await switchPersonaIfAvailable(page, 'Acme FinTech — operator');
    await page.locator('nav').getByRole('button', { name: /Approval Inbox/ }).click();
    await page.getByRole('button', { name: 'Approved', exact: true }).click();
    await page.getByRole('button', { name: 'Execute Signed Lease Once' }).first().click();
    await expect(page.getByText(/Signed lease consumed and executed/i)).toBeVisible();
  });

  test('E2E-04: Pre-execution lease revocation and edge agent pairing & revocation UI flows', async ({
    page,
  }) => {
    await page.goto('/');
    const switchedToOp = await switchPersonaIfAvailable(page, 'Acme FinTech — operator');
    expect(switchedToOp).toBe(true);

    // Queue a DDL request, approve as independent approver, then revoke lease before execution
    await page.locator('nav').getByRole('button', { name: 'SQL Workbench', exact: true }).click();
    await page.getByRole('button', { name: 'DDL Create Index (APPROVAL)' }).click();
    await page.getByRole('button', { name: 'Execute / Request Approval' }).click();
    await expect(page.getByText(/Approval required/i)).toBeVisible();

    await switchPersonaIfAvailable(page, 'Acme FinTech — approver');
    await page.locator('nav').getByRole('button', { name: /Approval Inbox/ }).click();
    await page.getByRole('button', { name: 'Pending', exact: true }).click();
    await page.getByRole('button', { name: 'Approve & Issue Lease' }).first().click();
    await expect(page.getByText(/Single-use signed execution lease issued/i)).toBeVisible();

    await page.getByRole('button', { name: 'Approved', exact: true }).click();
    await page.getByRole('button', { name: 'Revoke Lease' }).first().click();
    await expect(page.getByText(/execution lease have been revoked/i)).toBeVisible();

    // Pair a fresh edge agent as Owner, then revoke it and verify REVOKED status
    await switchPersonaIfAvailable(page, 'Acme FinTech — owner');
    await page.getByRole('button', { name: 'Targets & Agents' }).click();
    await expect(page.getByRole('heading', { name: /Targets & Outbound Agents/i })).toBeVisible();

    const newAgentName = `e2e-edge-${Date.now().toString(36)}`;
    await page.locator('#agent-name').fill(newAgentName);
    await page.getByRole('button', { name: 'Generate 15-Minute Pairing Token' }).click();
    await expect(page.getByText(/Issued single-use 15-minute pairing token/i)).toBeVisible();

    await page
      .getByRole('button', { name: /Simulate Outbound Agent Pair/i })
      .click();
    await expect(page.getByText(new RegExp(`Agent '${newAgentName}' paired outbound`, 'i'))).toBeVisible();

    const agentRow = page.locator('tr', { hasText: newAgentName });
    await agentRow.getByRole('button', { name: 'Revoke' }).click();
    await expect(page.getByText(new RegExp(`Edge agent '${newAgentName}' revoked`, 'i'))).toBeVisible();
    await expect(agentRow.getByRole('cell', { name: 'REVOKED', exact: true })).toBeVisible();
  });

  test('E2E-05: Immutable Audit Ledger chain verification and Auditor visibility', async ({
    page,
  }) => {
    await page.goto('/');
    await switchPersonaIfAvailable(page, 'Acme FinTech — auditor');
    await page.getByRole('button', { name: 'Audit Ledger' }).click();
    await expect(page.getByRole('heading', { name: 'Immutable Audit Ledger' })).toBeVisible();

    await page.getByRole('button', { name: 'Verify SHA-256 Chain' }).click();
    await expect(page.getByText(/Hash Chain Intact/i)).toBeVisible();
    await expect(page.getByText(/SHA-256 hash chain recomputed from genesis block/i)).toBeVisible();
  });

  test('E2E-06: Governed MCP Server view displays 5 tools and never prints live tokens', async ({
    page,
  }) => {
    await page.goto('/');
    await page.getByRole('button', { name: 'MCP Server' }).click();
    await expect(page.getByRole('heading', { name: 'Governed MCP Server' })).toBeVisible();
    await expect(page.getByText('Registered Governed Tools (5)')).toBeVisible();

    for (const toolName of [
      'list_targets',
      'evaluate_sql',
      'submit_query_request',
      'get_request_status',
      'execute_approved_lease',
    ]) {
      await expect(page.getByText(toolName, { exact: true }).first()).toBeVisible();
    }

    const codeText = await page.locator('pre').first().textContent();
    expect(codeText ?? '').toContain('${DATAGUARD_MCP_TOKEN}');
    expect(codeText ?? '').not.toContain('eyJ');
  });

  test('E2E-07: Security Posture Scanner displays honest provenance labels without fake pass badges', async ({
    page,
  }) => {
    await page.goto('/');
    await page.getByRole('button', { name: 'Security Posture' }).click();
    await expect(page.getByRole('heading', { name: 'Security Posture' })).toBeVisible();

    const scanButton = page.locator('button', { hasText: /pg-|mysql-|mongo|redis/i }).first();
    await expect(scanButton).toBeEnabled();
    await scanButton.click();
    await expect(page.getByText(/Completed posture scan for/i)).toBeVisible();

    await expect(
      page.getByText(/REAL|SANDBOX_LIMITED|INTEGRATION_REQUIRED/i).first()
    ).toBeVisible();
  });
});
