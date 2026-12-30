import { type APIResponse, type Page, type Response, expect } from '@playwright/test';

import { selectOption } from './general/form_controls';
import { openMainPageOption } from './main.page';
import { type ResourceIdentity, parseResourceIdentity } from './resource_identity';
import { SecretsPage } from '../../locators/secrets';

export interface SecretIdentity extends ResourceIdentity {
  projectName: string;
}

export type SshKeyIdentity = SecretIdentity;

type SecretType = 'SECRET_TYPE_SSH_PUBLIC_KEY' | 'SECRET_TYPE_OPAQUE';

const secretsApi = '/api/fulfillment/osac.public.v1.Secrets';

class RetryableSecretLookupError extends Error {}

const readSecretIdentity = async (
  response: APIResponse | Response,
  projectName: string,
  type: SecretType,
): Promise<SecretIdentity> => {
  if (!response.ok()) {
    throw new Error(`Secret lookup failed (HTTP ${response.status()}).`);
  }
  const invalidIdentityMessage = 'The Secrets API did not return the expected Secret identity.';
  const { object } = (await response.json().catch(() => {
    throw new Error(invalidIdentityMessage);
  })) as { object?: { type?: string } };
  if (object?.type !== type) {
    throw new Error(invalidIdentityMessage);
  }
  // Never retain the Secret's data in run state or diagnostics.
  return {
    ...parseResourceIdentity(object, invalidIdentityMessage),
    projectName,
  };
};

export const readSshKeyIdentity = (response: APIResponse | Response, projectName: string) =>
  readSecretIdentity(response, projectName, 'SECRET_TYPE_SSH_PUBLIC_KEY');

export const readOpaqueSecretIdentity = (response: APIResponse | Response, projectName: string) =>
  readSecretIdentity(response, projectName, 'SECRET_TYPE_OPAQUE');

const getOwnedSecret = async (
  page: Page,
  owned: SecretIdentity,
  type: SecretType,
): Promise<SecretIdentity | undefined> => {
  const response = await page.request
    .post(new URL(`${secretsApi}/Get`, page.url()).href, {
      data: { id: owned.id },
      headers: { 'Connect-Protocol-Version': '1' },
    })
    .catch((error: unknown) => {
      throw new RetryableSecretLookupError('Secret lookup failed due to a network error.', {
        cause: error,
      });
    });
  try {
    if (response.status() >= 500 && response.status() < 600) {
      throw new RetryableSecretLookupError(`Secret lookup failed (HTTP ${response.status()}).`);
    }
    if (response.status() === 404) {
      const body = (await response.json()) as { code?: string };
      if (body.code === 'not_found') {
        return undefined;
      }
    }
    const current = await readSecretIdentity(response, owned.projectName, type);
    if (
      current.id !== owned.id ||
      current.name !== owned.name ||
      current.tenant !== owned.tenant ||
      current.project !== owned.project ||
      current.creationTimestamp !== owned.creationTimestamp
    ) {
      throw new Error('The Secret does not match the one created by this run.');
    }
    return current;
  } finally {
    await response.dispose();
  }
};

export const getOwnedSshKey = (page: Page, owned: SshKeyIdentity) =>
  getOwnedSecret(page, owned, 'SECRET_TYPE_SSH_PUBLIC_KEY');

export const getOwnedOpaqueSecret = (page: Page, owned: SecretIdentity) =>
  getOwnedSecret(page, owned, 'SECRET_TYPE_OPAQUE');

/** Verify a name has either no visible Secrets or exactly the recorded Secret. */
export const expectSshKeyNameMatches = async (
  page: Page,
  name: string,
  expectedId?: string,
): Promise<void> => {
  const response = await page.request.post(new URL(`${secretsApi}/List`, page.url()).href, {
    data: { filter: `this.metadata.name == ${JSON.stringify(name)}`, limit: 2 },
    headers: { 'Connect-Protocol-Version': '1' },
  });
  try {
    if (!response.ok()) {
      throw new Error(`Secret list verification failed (HTTP ${response.status()}).`);
    }
    const body: unknown = await response.json().catch(() => {
      throw new Error('Secret list verification returned an invalid response.');
    });
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      throw new Error('Secret list verification returned an invalid response.');
    }
    const { items, total, size } = body as {
      items?: { id?: string }[];
      total?: number;
      size?: number;
    };
    if (
      (items !== undefined && !Array.isArray(items)) ||
      (total !== undefined && (!Number.isInteger(total) || total < 0)) ||
      (size !== undefined && (!Number.isInteger(size) || size < 0))
    ) {
      throw new Error('Secret list verification returned an invalid response.');
    }
    const matches = items ?? [];
    const expectedCount = expectedId ? 1 : 0;
    if (
      (total ?? 0) !== expectedCount ||
      (size ?? 0) !== expectedCount ||
      matches.length !== expectedCount ||
      (expectedId && matches[0]?.id !== expectedId)
    ) {
      throw new Error('The Secret name does not match the expected recorded identity.');
    }
  } finally {
    await response.dispose();
  }
};

/** Open the SSH-key wizard through its data step. */
export const openSshKeyWizard = async (page: Page, name: string): Promise<string> => {
  await openMainPageOption(page, 'secrets');
  await expect(page.getByRole(...SecretsPage.title)).toBeVisible();
  await page.getByRole(...SecretsPage.create).click();
  const projectName = await selectOption(page, SecretsPage.project, 'Root', 0, true);
  await page.getByLabel(...SecretsPage.name).fill(name);
  await page.getByRole(...SecretsPage.next).click();
  await selectOption(page, SecretsPage.secretType, /^SSH public key/);
  return projectName;
};

/** Enter a key without exposing it in Playwright step arguments. */
export const enterSshPublicKey = async (page: Page, publicKey: string): Promise<void> => {
  await page.getByRole(...SecretsPage.enterValue).check();
  const field = page.getByLabel(...SecretsPage.publicKey);
  await expect(field).toBeVisible();
  await expect(field).toBeEditable();
  await field.focus();
  // Unlike fill(), evaluate arguments are not included in Playwright steps.
  await field.evaluate((element, value) => {
    if (!(element instanceof HTMLTextAreaElement) || element.readOnly || element.disabled) {
      throw new Error('SSH public-key input is not editable.');
    }
    const descriptor = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value');
    if (!descriptor?.set) {
      throw new Error('SSH public-key input setter is unavailable.');
    }
    descriptor.set.call(element, value);
    element.dispatchEvent(new Event('input', { bubbles: true }));
    element.dispatchEvent(new Event('change', { bubbles: true }));
  }, publicKey);
};

/** Submit a prepared SSH-key wizard and immediately record its identity. */
export const submitSshKey = async (
  page: Page,
  tenant: string,
  name: string,
  projectName: string,
  onCreated: (key: SshKeyIdentity) => Promise<void>,
  onSubmitting?: () => Promise<void>,
): Promise<void> => {
  await page.getByRole(...SecretsPage.next).click();
  const review = page.getByLabel(...SecretsPage.review);
  await expect(review.getByText(name, { exact: true })).toBeVisible();
  await expect(review.getByText(...SecretsPage.sshType)).toBeVisible();
  await onSubmitting?.();
  const [response] = await Promise.all([
    page.waitForResponse(
      (result) =>
        new URL(result.url()).pathname === `${secretsApi}/Create` &&
        result.request().method() === 'POST',
    ),
    page.getByRole(...SecretsPage.submit).click(),
  ]);
  const key = await readSshKeyIdentity(response, projectName);
  if (key.name !== name || key.tenant !== tenant) {
    throw new Error('The created SSH key belongs to an unexpected name or tenant.');
  }
  await onCreated(key);
  // The VM wizard sends a name-only key reference, which resolves in Root (OSAC-6931).
  if (key.project !== '') {
    throw new Error('The SSH key must belong to the default project.');
  }
  await expect(page).toHaveURL((url) => url.pathname === `/secrets/${key.id}`);
  await page.reload();
  await expect(page.getByRole('heading', { name, exact: true })).toBeVisible();
  if (!(await getOwnedSshKey(page, key))) {
    throw new Error('The created SSH key was not persisted.');
  }
};

/** Register a generated public key through the same wizard used by a tenant admin. */
export const createSshKey = async (
  page: Page,
  tenant: string,
  name: string,
  publicKey: string,
  onCreated: (key: SshKeyIdentity) => Promise<void>,
  options: { publicKeyFile?: string; onSubmitting?: () => Promise<void> } = {},
): Promise<void> => {
  const projectName = await openSshKeyWizard(page, name);
  if (options.publicKeyFile) {
    await page.getByRole(...SecretsPage.uploadFile).check();
    const [chooser] = await Promise.all([
      page.waitForEvent('filechooser'),
      page.getByRole(...SecretsPage.chooseFile).click(),
    ]);
    await chooser.setFiles(options.publicKeyFile);
    await expect(page.getByLabel(...SecretsPage.selectedFile)).not.toHaveValue('');
  } else {
    await enterSshPublicKey(page, publicKey);
  }
  await submitSshKey(page, tenant, name, projectName, onCreated, options.onSubmitting);
};

/** Fail closed before deleting the key or its tenant if any VM still exists. */
export const expectTenantVmsDeleted = async (page: Page, tenant: string): Promise<void> => {
  const response = await page.request.post(
    new URL('/api/fulfillment/osac.public.v1.ComputeInstances/List', page.url()).href,
    {
      data: { filter: `this.metadata.tenant == ${JSON.stringify(tenant)}`, limit: 1 },
      headers: { 'Connect-Protocol-Version': '1' },
    },
  );
  try {
    if (!response.ok()) {
      throw new Error(`VM cleanup verification failed (HTTP ${response.status()}).`);
    }
    const body = (await response.json()) as { items?: unknown[]; total?: number; size?: number };
    // Protobuf JSON omits an empty repeated field. An empty reply is valid only
    // after a successful typed RPC, never after a UI loading/error state.
    if (
      !body ||
      typeof body !== 'object' ||
      Array.isArray(body) ||
      (body.items !== undefined && !Array.isArray(body.items)) ||
      (body.total !== undefined && (!Number.isInteger(body.total) || body.total < 0)) ||
      (body.size !== undefined && (!Number.isInteger(body.size) || body.size < 0))
    ) {
      throw new Error('VM cleanup returned an incomplete or invalid list.');
    }
    if (body.items?.length || body.total || body.size) {
      throw new Error('VM cleanup is incomplete; retaining the SSH key and tenant.');
    }
  } finally {
    await response.dispose();
  }
};

/** UI deletion by recorded ID and type, never by a potentially reused name. */
const deleteSecret = async (
  page: Page,
  owned: SecretIdentity,
  type: SecretType,
  timeout: number,
): Promise<void> => {
  await expectTenantVmsDeleted(page, owned.tenant);
  if (!(await getOwnedSecret(page, owned, type))) {
    return;
  }
  await page.goto(`/secrets/${encodeURIComponent(owned.id)}`);
  await expect(page.getByRole('heading', { name: owned.name, exact: true })).toBeVisible();
  await page.getByRole(...SecretsPage.delete).click();
  const dialog = page.getByRole('dialog', {
    name: `Warning alert: Delete ${owned.name}?`,
    exact: true,
  });
  await expect(dialog).toBeVisible();
  // Recheck immediately before the destructive UI action.
  if (!(await getOwnedSecret(page, owned, type))) {
    throw new Error('The Secret disappeared before UI deletion; retry cleanup.');
  }
  await expectTenantVmsDeleted(page, owned.tenant);
  const [response] = await Promise.all([
    page.waitForResponse(
      (result) =>
        new URL(result.url()).pathname === `${secretsApi}/Delete` &&
        result.request().method() === 'POST',
    ),
    dialog.getByRole(...SecretsPage.delete).click(),
  ]);
  if (!response.ok()) {
    throw new Error(`Secret deletion failed (HTTP ${response.status()}).`);
  }
  await expect(page).toHaveURL((url) => url.pathname === '/secrets');
  await expect
    .poll(
      async () => {
        try {
          return await getOwnedSecret(page, owned, type);
        } catch (error) {
          if (error instanceof RetryableSecretLookupError) {
            return error.message;
          }
          throw error;
        }
      },
      {
        message: 'Wait for the run-owned Secret to be deleted',
        timeout,
        intervals: [500, 1_000, 2_000],
      },
    )
    .toBeUndefined();
  await page.reload();
  await expect(page.getByRole(...SecretsPage.title)).toBeVisible();
  await expect(page.getByRole('link', { name: owned.name, exact: true })).toHaveCount(0);
};

export const deleteSshKey = (page: Page, owned: SshKeyIdentity, timeout = 60_000) =>
  deleteSecret(page, owned, 'SECRET_TYPE_SSH_PUBLIC_KEY', timeout);

export const deleteOpaqueSecret = (page: Page, owned: SecretIdentity, timeout = 60_000) =>
  deleteSecret(page, owned, 'SECRET_TYPE_OPAQUE', timeout);
