import { type Page, expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';

import { requireHttpsForBrowser } from './ssh-key-https-only';
import {
  inspectSecretListResponse,
  matchesSecretList,
  selectIsolationInstanceType,
  verifySecretApiIsolation,
} from './ssh-key-isolation';
import { SshKeyTenantFixture } from './ssh-key-tenant-fixture';
import { SecretsPage } from '../../../../libs/locators/secrets';
import { VmCreatePage } from '../../../../libs/locators/vms';
import {
  launchCatalogItem,
  openCatalogItemDetails,
} from '../../../../libs/test-utils/src/catalog.page';
import { selectOption } from '../../../../libs/test-utils/src/general/form_controls';
import { logout, openAndLogin } from '../../../../libs/test-utils/src/general/open_and_login';
import { openCatalogPage, openMainPageOption } from '../../../../libs/test-utils/src/main.page';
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
  readSshKeyIdentity,
  submitSshKey,
} from '../../../../libs/test-utils/src/secrets.page';
import { withGeneratedSshKeyPair } from '../../../../libs/test-utils/src/ssh_key_pair';

let fixture: SshKeyTenantFixture | undefined;
let isolationFixtures: SshKeyTenantFixture[] = [];

test.afterEach(async () => {
  test.setTimeout(420_000);
  try {
    const results = await Promise.allSettled([
      ...(fixture ? [fixture.cleanup()] : []),
      ...isolationFixtures.map((owned) => owned.cleanup()),
    ]);
    const failures = results.flatMap((result) =>
      result.status === 'rejected' ? [result.reason as unknown] : [],
    );
    if (failures.length) {
      throw new AggregateError(failures, 'SSH-key cleanup failed.');
    }
  } finally {
    fixture = undefined;
    isolationFixtures = [];
  }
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

test('tenant cannot see another tenant SSH key', async ({ browser, page }) => {
  test.setTimeout(1_200_000);
  const catalog = process.env.OSAC_SSH_KEY_E2E_CATALOG ?? '';
  const image = process.env.OSAC_SSH_KEY_E2E_IMAGE ?? '';
  const instanceType = process.env.OSAC_SSH_KEY_E2E_INSTANCE_TYPE ?? '';
  const tier = process.env.OSAC_SSH_KEY_E2E_STORAGE_TIER ?? '';
  if (!catalog || !image || !instanceType || !tier) {
    throw new Error(
      'Tenant isolation requires an existing VM catalog item and wizard prerequisites.',
    );
  }
  await requireHttpsForBrowser(page);
  const ownedA = new SshKeyTenantFixture(browser, page, true);
  const ownedB = new SshKeyTenantFixture(browser, page, true);
  isolationFixtures = [ownedA, ownedB];
  // The selector filters by project name. Match the names across tenants so
  // project filtering alone cannot hide the other tenant's key.
  const project = `${ownedA.name}-project`;

  const createKey = async (owned: SshKeyTenantFixture, project: string, publicKey: string) => {
    const name = `${owned.name}-ssh`;
    await expectSshKeyNameMatches(page, name);
    await openMainPageOption(page, 'secrets');
    await page.getByRole(...SecretsPage.create).click();
    const projectName = await selectOption(page, SecretsPage.project, project, 0, true);
    await page.getByLabel(...SecretsPage.name).fill(name);
    await page.getByRole(...SecretsPage.next).click();
    await selectOption(page, SecretsPage.secretType, /^SSH public key/);
    await enterSshPublicKey(page, publicKey);
    await page.getByRole(...SecretsPage.next).click();
    await owned.markSecretSubmitting(name, project);
    const [response] = await Promise.all([
      page.waitForResponse(
        (result) =>
          new URL(result.url()).pathname === '/api/fulfillment/osac.public.v1.Secrets/Create' &&
          result.request().method() === 'POST',
      ),
      page.getByRole(...SecretsPage.submit).click(),
    ]);
    const key = await readSshKeyIdentity(response, projectName);
    await owned.recordSecret(key);
    if (!(await getOwnedSshKey(page, key))) {
      throw new Error('Created SSH key is unavailable.');
    }
    return key;
  };

  const listResponse = (filter: string) =>
    page.waitForResponse((response) => matchesSecretList(response, filter), { timeout: 30_000 });

  await withGeneratedSshKeyPair(async ({ publicKey: keyA }) => {
    await withGeneratedSshKeyPair(async ({ publicKey: keyB }) => {
      const credentialsA = await ownedA.setup();
      await ownedA.setupProject(project);
      await logout(page);
      await openAndLogin(page, '/', credentialsA.username, credentialsA.password, 'tenant_user');
      const secretA = await createKey(ownedA, project, keyA);
      await page.goto('/secrets');
      await expect(page.getByRole('link', { name: secretA.name, exact: true })).toBeVisible();
      await logout(page);

      const credentialsB = await ownedB.setup();
      await ownedB.setupProject(project);
      await logout(page);
      await openAndLogin(page, '/', credentialsB.username, credentialsB.password, 'tenant_user');
      const secretB = await createKey(ownedB, project, keyB);
      const hidden = { ...secretA, publicKey: keyA };
      await verifySecretApiIsolation(page, hidden, secretB);

      await page.goto('/secrets');
      await expect(page.getByRole(...SecretsPage.title)).toBeVisible();
      const clear = page.getByRole('button', { name: 'Clear all filters', exact: true });
      if (await clear.isVisible()) {
        await clear.click();
      }
      await expect(page.getByRole('link', { name: secretB.name, exact: true })).toBeVisible();
      const [unfiltered] = await Promise.all([listResponse(''), page.reload()]);
      await inspectSecretListResponse(unfiltered, hidden, secretB);
      await expect
        .poll(() => page.getByRole('link', { name: secretB.name, exact: true }).isVisible(), {
          message: 'Wait for the tenant positive control',
        })
        .toBe(true);
      if ((await page.getByRole('link', { name: secretA.name, exact: true }).count()) !== 0) {
        throw new Error('Secret-list isolation check failed or is inconclusive.');
      }
      const searchFilter = `this.metadata.name.contains(${JSON.stringify(secretA.name)})`;
      const applySearch = async () => {
        await page.getByRole('textbox', { name: 'Search secrets' }).fill(secretA.name);
        await expect
          .poll(
            () =>
              page.evaluate(
                (name) => new URL(window.location.href).searchParams.get('search') === name,
                secretA.name,
              ),
            { message: 'The Secret search filter was not applied.', timeout: 10_000 },
          )
          .toBe(true);
      };
      const [searched] = await Promise.all([listResponse(searchFilter), applySearch()]);
      await inspectSecretListResponse(searched, hidden);
      await expect(
        page.getByRole('heading', { name: 'No secrets match your filters', exact: true }),
      ).toBeVisible();
      if ((await page.getByRole('link', { name: secretA.name, exact: true }).count()) !== 0) {
        throw new Error('Secret-list isolation check failed.');
      }

      await openCatalogPage(page);
      await openCatalogItemDetails(page, catalog);
      await launchCatalogItem(page, catalog);
      await selectOption(page, VmCreatePage.project, project, 0, true);
      await page.locator(...VmCreatePage.vmName).fill(`${ownedB.name}-cancelled`);
      await page.getByRole(...VmCreatePage.next).click();
      if (await page.locator(...VmCreatePage.diskImage).isEnabled()) {
        const linux = page
          .getByRole('radiogroup', { name: 'Select guest operating system' })
          .locator('.pf-v6-c-card')
          .filter({ hasText: 'Linux-based guest operating systems' });
        await linux.locator('label.pf-v6-c-radio__label').click();
        await selectOption(page, VmCreatePage.diskImage, image, 0, true);
      }
      await selectIsolationInstanceType(page, instanceType);
      await page.getByRole(...VmCreatePage.next).click();
      await page.locator(...VmCreatePage.bootDisk).fill('20');
      await selectOption(page, VmCreatePage.bootStorageTier, tier, 0, true);
      await page.getByRole(...VmCreatePage.next).click();
      await expect(page.locator(...VmCreatePage.useTenantDefaultNetwork)).toBeChecked();
      const selectorFilter = `this.metadata.project == ${JSON.stringify(project)} && this.type == 6`;
      const [selector] = await Promise.all([
        listResponse(selectorFilter),
        page.getByRole(...VmCreatePage.next).click(),
      ]);
      await inspectSecretListResponse(selector, hidden, secretB);
      await page.locator(...VmCreatePage.sshPublicKey).click();
      const ownOption = page.getByRole('option', { name: secretB.name, exact: true });
      await expect(ownOption).toBeVisible();
      await expect(ownOption).toBeEnabled();
      if ((await page.getByRole('option', { name: secretA.name, exact: true }).count()) !== 0) {
        throw new Error('Secret-selector isolation check failed or is inconclusive.');
      }
      await ownOption.click();
      await expect(page.locator(...VmCreatePage.sshPublicKey)).toContainText(secretB.name);
      await page.getByRole('button', { name: 'Cancel', exact: true }).click();
      const discard = page.getByRole('dialog', { name: 'Discard unsaved changes?' });
      await expect(discard).toBeVisible();
      await discard.getByRole('button', { name: 'Discard and close' }).click();
      await expect(page).not.toHaveURL(/\/launch$/);

      await logout(page);
      await openAndLogin(page, '/', credentialsA.username, credentialsA.password, 'tenant_user');
      if (!(await getOwnedSshKey(page, secretA))) {
        throw new Error('The original key is unavailable.');
      }
      await page.goto(`/secrets/${encodeURIComponent(secretA.id)}`);
      await expect(page.getByRole('heading', { name: secretA.name, exact: true })).toBeVisible();
      await page.getByRole('button', { name: 'Reveal values', exact: true }).click();
      const matches = await page
        .getByLabel('Secret value for public_key', { exact: true })
        .evaluate(
          (element, expected) =>
            element instanceof HTMLTextAreaElement &&
            element.value.replace(/\r?\n$/, '') === expected.replace(/\r?\n$/, ''),
          keyA,
        );
      if (!matches) {
        throw new Error('The original key changed or is unavailable.');
      }
      await page.getByRole('button', { name: 'Hide values', exact: true }).click();
    });
  });
});
