import { type Page, expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';

import { SshKeyTenantFixture } from './ssh-key-tenant-fixture';
import { SecretsPage } from '../../../../libs/locators/secrets';
import {
  type SshKeyIdentity,
  createSshKey,
  deleteSshKey,
  enterSshPublicKey,
  expectSshKeyNameMatches,
  getOwnedSshKey,
  openSshKeyWizard,
  submitSshKey,
} from '../../../../libs/test-utils/src/secrets.page';
import { withGeneratedSshKeyPair } from '../../../../libs/test-utils/src/ssh_key_pair';

let fixture: SshKeyTenantFixture | undefined;

test.afterEach(async () => {
  test.setTimeout(420_000);
  await fixture?.cleanup();
  fixture = undefined;
});

const openSecretRow = async (page: Page, key: SshKeyIdentity) => {
  await page.goto('/secrets');
  await page.getByRole('button', { name: 'List view', exact: true }).click();
  const row = page.getByRole('row').filter({
    has: page.getByRole('link', { name: key.name, exact: true }),
  });
  await expect(row).toHaveCount(1);
  await expect(row.getByRole('gridcell', { name: 'Default', exact: true })).toBeVisible();
  await expect(row.getByRole('gridcell', { name: 'SSH public key', exact: true })).toBeVisible();
  return row;
};

const inspectSecret = async (page: Page, key: SshKeyIdentity, publicKey: string): Promise<void> => {
  const row = await openSecretRow(page, key);
  await row.getByRole('link', { name: key.name, exact: true }).click();
  await expect(page).toHaveURL((url) => url.pathname === `/secrets/${key.id}`);
  await expect(page.getByRole('heading', { name: key.name, exact: true })).toBeVisible();
  await expect(page.getByText('Default', { exact: true })).toBeVisible();
  await expect(page.getByText('SSH public key', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Reveal values', exact: true }).click();
  const value = page.getByLabel('Secret value for public_key', { exact: true });
  await expect(value).toBeVisible();
  // Compare in the browser so neither value appears in assertion output.
  const matches = await value.evaluate(
    (element, expected) =>
      element instanceof HTMLTextAreaElement &&
      element.value.replace(/\r?\n$/, '') === expected.replace(/\r?\n$/, ''),
    publicKey,
  );
  if (!matches) {
    throw new Error('The displayed SSH public key does not match the generated file.');
  }
  await page.getByRole('button', { name: 'Hide values', exact: true }).click();
};

test('tenant registers, inspects and deletes SSH public keys', async ({ browser, page }) => {
  test.setTimeout(600_000);
  const owned = new SshKeyTenantFixture(browser, page);
  fixture = owned;
  await owned.setup();

  await withGeneratedSshKeyPair(async ({ publicKeyFile }) => {
    const publicKey = await readFile(publicKeyFile, 'utf8');
    let entered: SshKeyIdentity | undefined;
    await createSshKey(
      page,
      owned.name,
      `${owned.name}-entered`,
      publicKey.replace(/\r?\n$/, ''),
      async (key) => {
        await owned.recordSecret(key);
        entered = key;
      },
      { onSubmitting: () => owned.markSecretSubmitting(`${owned.name}-entered`) },
    );
    if (!entered) {
      throw new Error('Entered SSH-key identity was not captured.');
    }
    await inspectSecret(page, entered, publicKey);

    let uploaded: SshKeyIdentity | undefined;
    await createSshKey(
      page,
      owned.name,
      `${owned.name}-uploaded`,
      publicKey,
      async (key) => {
        await owned.recordSecret(key);
        uploaded = key;
      },
      { publicKeyFile, onSubmitting: () => owned.markSecretSubmitting(`${owned.name}-uploaded`) },
    );
    if (!uploaded) {
      throw new Error('Uploaded SSH-key identity was not captured.');
    }
    await inspectSecret(page, uploaded, publicKey);

    if (!(await getOwnedSshKey(page, uploaded))) {
      throw new Error('Uploaded SSH key is unavailable.');
    }
    await page.getByRole('button', { name: 'Delete', exact: true }).click();
    const dialog = page.getByRole('dialog', {
      name: `Warning alert: Delete ${uploaded.name}?`,
      exact: true,
    });
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(dialog).toBeHidden();
    await openSecretRow(page, uploaded);
    await deleteSshKey(page, uploaded);
    await openSecretRow(page, entered);
    await expect(page.getByRole('link', { name: uploaded.name, exact: true })).toHaveCount(0);
  });
});

test('tenant rejects invalid SSH keys and duplicate names', async ({ browser, page }) => {
  test.setTimeout(600_000);
  const owned = new SshKeyTenantFixture(browser, page);
  fixture = owned;
  await owned.setup();

  await withGeneratedSshKeyPair(async ({ publicKey }) => {
    const name = `${owned.name}-validation`;
    await expectSshKeyNameMatches(page, name);
    const projectName = await openSshKeyWizard(page, name);
    await page.getByRole(...SecretsPage.next).click();
    await expect(page.getByText('Secret value is required', { exact: true })).toBeVisible();
    await expect(page.getByLabel(...SecretsPage.publicKey)).toBeVisible();
    await expectSshKeyNameMatches(page, name);

    await enterSshPublicKey(page, 'not-an-openssh-public-key');
    await page.getByRole(...SecretsPage.next).click();
    const invalid = page.getByText(
      'Enter a valid OpenSSH public key (ssh-rsa, ssh-ed25519, or ecdsa-sha2-nistp*).',
      { exact: true },
    );
    await expect(invalid).toBeVisible();
    await expect(page.getByLabel(...SecretsPage.publicKey)).toBeVisible();
    await expectSshKeyNameMatches(page, name);

    await enterSshPublicKey(page, publicKey);
    let original: SshKeyIdentity | undefined;
    await submitSshKey(
      page,
      owned.name,
      name,
      projectName,
      async (key) => {
        await owned.recordSecret(key);
        original = key;
      },
      () => owned.markSecretSubmitting(name),
    );
    if (!original) {
      throw new Error('The original SSH-key identity was not captured.');
    }
    await expectSshKeyNameMatches(page, name, original.id);

    await openSshKeyWizard(page, name);
    await enterSshPublicKey(page, publicKey);
    await page.getByRole(...SecretsPage.next).click();
    await expect(
      page.getByLabel(...SecretsPage.review).getByText(name, { exact: true }),
    ).toBeVisible();
    await owned.markSecretSubmitting(name);
    const [response] = await Promise.all([
      page.waitForResponse(
        (result) =>
          new URL(result.url()).pathname === '/api/fulfillment/osac.public.v1.Secrets/Create' &&
          result.request().method() === 'POST',
      ),
      page.getByRole(...SecretsPage.submit).click(),
    ]);
    await owned.resolveDuplicateSecret(response, original);
    const alert = page.locator('.pf-v6-c-alert').filter({
      has: page.getByRole('heading', { name: /^Danger alert:/ }),
    });
    await expect(alert).toBeVisible();
    await expect(alert).toHaveClass(/\bpf-m-danger\b/);
    await expect
      .soft(
        alert.getByRole('heading', { name: 'Danger alert: Failed to create secret', exact: true }),
      )
      .toBeVisible();
    await expect(alert.getByText(/already exists/i)).toBeVisible();

    await page.goto('/secrets');
    await page.reload();
    await expectSshKeyNameMatches(page, name, original.id);
    await inspectSecret(page, original, publicKey);
  });
});
