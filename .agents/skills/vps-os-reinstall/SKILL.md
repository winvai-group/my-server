---
name: vps-os-reinstall
description: >-
  Use this skill to orchestrate automated OS reinstallation of the remote VPS via AdminVPS
  control panel without scraping or copying masked passwords.
---

# VPS OS Reinstallation Procedure (AdminVPS)

This skill documents the deterministic, minimal-action procedure for reinstalling the operating system on the remote VPS host via the AdminVPS web management panel.

## Key Principles & Guardrails
1. **Deterministic Single-Script Execution**: Execute the entire reinstallation sequence in a single Playwright script block using direct DOM IDs. Zero trial-and-error, zero extra clicks or DOM explorations.
2. **Zero Password Scraping**: Never attempt to inspect `#rootpassword-hidden`, click copy icons for extraction, or read masked clipboard strings. Passwords are securely masked (`[REDACTED]`) in the browser environment.
3. **Operator Handoff**: Once the server is online and the configured SSH port (`${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}}`) responds, immediately notify the operator to provide the newly generated root password.

## Target OS Dropdown Mappings
| Target OS | AdminVPS Template Label |
| :--- | :--- |
| Ubuntu 24.04 | `Ubuntu 24.04` |
| Ubuntu 26.04 | `Ubuntu 26.04` |

## Exact Atomic Reinstallation Script (Playwright)

When reinstallation is requested for `<TARGET_OS>`, execute ONLY this deterministic script in `webview_browser`:

```javascript
// Step 1: Switch to "Тариф" tab
const tariffTab = page.locator('a[href*="#tariff"]');
await tariffTab.click();
await page.waitForTimeout(500);

// Step 2: Select the target OS from the dropdown
const osSelect = page.locator('select[name="template"]');
await osSelect.selectOption({ label: '<TARGET_OS>' });
await page.waitForTimeout(500);

// Step 3: Open confirmation modal
const rebuildPromptBtn = page.locator('button.rebuild-prompt');
await rebuildPromptBtn.click();
await page.waitForSelector('#confirm-rebuild.in, #confirm-rebuild[style*="block"]', { timeout: 5000 });

// Step 4: Require operator-provided expected hostname and verify STRICT equality before rebuilding
const expectedDomain = (process.env.VPS_CONFIRM_DOMAIN || '').trim();
if (!expectedDomain) {
  throw new Error('Operator must explicitly set VPS_CONFIRM_DOMAIN to the expected target hostname before rebuilding.');
}
const extractedDomain = (await page.locator('#confirm-rebuild strong').nth(1).textContent()).trim();
if (extractedDomain !== expectedDomain) {
  throw new Error(`ABORT: confirmation dialog hostname '${extractedDomain}' does not match expected VPS_CONFIRM_DOMAIN '${expectedDomain}'.`);
}
const confirmInput = page.locator('#cloudServer');
await confirmInput.fill(expectedDomain);
await confirmInput.dispatchEvent('input');
await page.waitForTimeout(500);

// Step 5: Click confirm button
const confirmBtn = page.locator('#rebuild-confirm');
await confirmBtn.click();
```

## Monitoring & Completion
1. After clicking `#rebuild-confirm`, wait 60 seconds before the first check.
2. Poll strictly every 60 seconds (never more frequently, as reinstallation takes up to 5 minutes):
   ```javascript
   await page.waitForTimeout(60000);
   await page.reload({ waitUntil: 'domcontentloaded' });
   ```
3. Check for the completion indicator: server status badge `В сети` and banner `Установка системы и ПО завершена`.
4. Confirm the configured initial SSH port is responding via local terminal:
   ```bash
   source lib/constants.sh
   timeout 6s nc -zv "${SERVER_IP}" "${INITIAL_SSH_PORT:-${PORT_SSH_DEFAULT}}"
   ```
5. Report completion to coordinator and await user password input.
