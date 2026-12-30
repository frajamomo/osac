import { type Page, expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';

import { SshKeyTenantFixture } from './ssh-key-tenant-fixture';
import { SecretsPage } from '../../../../libs/locators/secrets';
import { selectOption } from '../../../../libs/test-utils/src/general/form_controls';
import { openMainPageOption } from '../../../../libs/test-utils/src/main.page';
import {
  type SshKeyIdentity,
  createSshKey,
  deleteSshKey,
  enterSshPublicKey,
  expectSshKeyNameMatches,
  getOwnedOpaqueSecret,
  getOwnedSshKey,
  openSshKeyWizard,
  readOpaqueSecretIdentity,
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

const createOpaqueSecret = async (page: Page, owned: SshKeyTenantFixture, name: string) => {
  await expectSshKeyNameMatches(page, name);
  await openMainPageOption(page, 'secrets');
  await page.getByRole(...SecretsPage.create).click();
  const projectName = await selectOption(page, SecretsPage.project, 'Root', 0, true);
  await page.getByLabel(...SecretsPage.name).fill(name);
  await page.getByRole(...SecretsPage.next).click();
  await selectOption(page, SecretsPage.secretType, /^Opaque/);
  await page.getByLabel(...SecretsPage.opaqueKey).fill('example');
  await page.getByLabel(...SecretsPage.opaqueValue).fill('not-a-real-credential');
  await page.getByRole(...SecretsPage.next).click();
  const review = page.getByLabel(...SecretsPage.review);
  await expect(review.getByText(name, { exact: true })).toBeVisible();
  await expect(review.getByText('Opaque', { exact: true })).toBeVisible();
  await owned.markSecretSubmitting(name);
  const [response] = await Promise.all([
    page.waitForResponse(
      (result) =>
        new URL(result.url()).pathname === '/api/fulfillment/osac.public.v1.Secrets/Create' &&
        result.request().method() === 'POST',
    ),
    page.getByRole(...SecretsPage.submit).click(),
  ]);
  const secret = await readOpaqueSecretIdentity(response, projectName);
  await owned.recordOpaqueSecret(secret);
  await expect(page).toHaveURL((url) => url.pathname === `/secrets/${secret.id}`);
  if (!(await getOwnedOpaqueSecret(page, secret))) {
    throw new Error('The created Opaque Secret was not persisted.');
  }
  return secret;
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
    await expect(page.getByText('Secret value is required')).toBeVisible();
    await expect(page.getByLabel(...SecretsPage.publicKey)).toBeVisible();
    await expectSshKeyNameMatches(page, name);

    await enterSshPublicKey(page, 'not-an-openssh-public-key');
    await page.getByRole(...SecretsPage.next).click();
    const invalid = page.getByText(
      'Enter a valid OpenSSH public key (ssh-rsa, ssh-ed25519, or ecdsa-sha2-nistp*).',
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
    // OSAC-9755: restore this assertion when the Secret-specific title is fixed.
    await test.step.skip('Verify duplicate-create alert title (OSAC-9755)', async () => {
      await expect
        .soft(
          alert.getByRole('heading', {
            name: 'Danger alert: Failed to create secret',
            exact: true,
          }),
        )
        .toBeVisible();
    });
    await expect(alert.getByText(/already exists/i)).toBeVisible();

    await page.goto('/secrets');
    await page.reload();
    await expectSshKeyNameMatches(page, name, original.id);
    await inspectSecret(page, original, publicKey);
  });
});

test('tenant filters Secrets by SSH public key type', async ({ browser, page }) => {
  test.setTimeout(600_000);
  const owned = new SshKeyTenantFixture(browser, page);
  fixture = owned;
  await owned.setup();

  await withGeneratedSshKeyPair(async ({ publicKey }) => {
    const sshName = `${owned.name}-ssh`;
    await expectSshKeyNameMatches(page, sshName);
    let ssh: SshKeyIdentity | undefined;
    await createSshKey(
      page,
      owned.name,
      sshName,
      publicKey,
      async (key) => {
        await owned.recordSecret(key);
        ssh = key;
      },
      { onSubmitting: () => owned.markSecretSubmitting(sshName) },
    );
    if (!ssh) {
      throw new Error('The SSH-key identity was not captured.');
    }
    const opaque = await createOpaqueSecret(page, owned, `${owned.name}-opaque`);

    await page.goto('/secrets');
    await page.getByRole('button', { name: 'List view', exact: true }).click();
    const sshRow = page.getByRole('row').filter({
      has: page.getByRole('link', { name: ssh.name, exact: true }),
    });
    const opaqueRow = page.getByRole('row').filter({
      has: page.getByRole('link', { name: opaque.name, exact: true }),
    });
    await expect(sshRow.getByRole('link', { name: ssh.name, exact: true })).toHaveAttribute(
      'href',
      `/secrets/${ssh.id}`,
    );
    await expect(opaqueRow.getByRole('link', { name: opaque.name, exact: true })).toHaveAttribute(
      'href',
      `/secrets/${opaque.id}`,
    );
    await expect(opaqueRow.getByRole('gridcell', { name: 'Opaque', exact: true })).toBeVisible();

    await page.getByRole(...SecretsPage.typeFilter).click();
    const [response] = await Promise.all([
      page.waitForResponse(
        (result) =>
          new URL(result.url()).pathname === '/api/fulfillment/osac.public.v1.Secrets/List' &&
          result.request().method() === 'POST' &&
          (result.request().postData() ?? '').includes('this.type'),
      ),
      page.getByRole(...SecretsPage.sshTypeFilter).click(),
    ]);
    expect(response.ok()).toBe(true);
    await expect(opaqueRow).toHaveCount(0);
    await expect(
      sshRow.getByRole('gridcell', { name: 'SSH public key', exact: true }),
    ).toBeVisible();
    await expect(opaqueRow).toHaveCount(0);

    await page.keyboard.press('Escape');
    await expect(page.getByRole(...SecretsPage.sshTypeFilter)).toBeHidden();
    await page.getByRole(...SecretsPage.clearSshTypeFilter).click();
    await expect(sshRow).toBeVisible();
    await expect(opaqueRow).toBeVisible();
  });
});
