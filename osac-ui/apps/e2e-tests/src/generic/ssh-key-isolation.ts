import { type Page, type Response, expect } from '@playwright/test';

import { VmCreatePage } from '../../../../libs/locators/vms';
import { connectRequest } from '../../../../libs/test-utils/src/general/connect';
import { assertStorageAccessDenied } from '../vmaas/storage/storage_denial';

interface SecretReference {
  id: string;
  name: string;
  project: string;
}

interface HiddenSecret extends SecretReference {
  publicKey: string;
}

/** Select the exact instance-type label without matching its sizing description. */
export const selectIsolationInstanceType = async (page: Page, name: string): Promise<void> => {
  const field = page.locator(...VmCreatePage.instanceType);
  await expect(field).toBeVisible();
  await field.click();
  const option = page.getByRole('option').filter({ has: page.getByText(name, { exact: true }) });
  await expect(option).toBeVisible();
  await option.click();
};

const inconclusive = (reason?: string): never => {
  throw new Error(`Secret-list isolation check is inconclusive.${reason ? ` ${reason}` : ''}`);
};

const record = (value: unknown): Record<string, unknown> => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return inconclusive();
  }
  return value as Record<string, unknown>;
};

/** Match the browser request for the exact list filter being exercised. */
export const matchesSecretList = (response: Response, filter: string): boolean => {
  if (
    new URL(response.url()).pathname !== '/api/fulfillment/osac.public.v1.Secrets/List' ||
    response.request().method() !== 'POST'
  ) {
    return false;
  }
  try {
    const request: unknown = response.request().postDataJSON();
    if (!request || typeof request !== 'object' || Array.isArray(request)) {
      return false;
    }
    return ((request as { filter?: unknown }).filter ?? '') === filter;
  } catch {
    return false;
  }
};

const keyBytes = (value: unknown): string => {
  if (typeof value !== 'string') {
    return inconclusive();
  }
  if (value.startsWith('ssh-') || value.startsWith('ecdsa-')) {
    return value;
  }
  const encoded = value.replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) {
    return inconclusive();
  }
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.toString('base64').replace(/=+$/, '') !== encoded.replace(/=+$/, '')) {
    return inconclusive();
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return inconclusive();
  }
};

/** Inspect one actual list response without including its contents in diagnostics. */
export const inspectSecretList = (
  body: unknown,
  hidden: HiddenSecret,
  positive?: SecretReference,
): void => {
  const result = record(body);
  if (result.items !== undefined && !Array.isArray(result.items)) {
    return inconclusive('Invalid items.');
  }
  const items = (result.items ?? []) as unknown[];
  const size = result.size ?? 0;
  const total = result.total ?? 0;
  if (
    !Number.isInteger(size) ||
    !Number.isInteger(total) ||
    size !== items.length ||
    (total as number) < items.length
  ) {
    return inconclusive('Invalid page counts.');
  }
  const [keyType, keyValue] = hidden.publicKey.trim().split(/\s+/);
  if (!keyType || !keyValue) {
    return inconclusive();
  }
  let found = false;
  for (const item of items) {
    const secret = record(item);
    const metadata = record(secret.metadata);
    if (typeof secret.id !== 'string' || typeof metadata.name !== 'string') {
      return inconclusive();
    }
    if (secret.id === hidden.id || metadata.name === hidden.name) {
      throw new Error('Secret-list isolation check failed.');
    }
    if (secret.data !== undefined) {
      const data = record(secret.data);
      if (data.public_key !== undefined) {
        const [type, key] = keyBytes(data.public_key).trim().split(/\s+/);
        if (type === keyType && key === keyValue) {
          throw new Error('Secret-list isolation check failed.');
        }
      }
    }
    if (
      positive &&
      secret.id === positive.id &&
      metadata.name === positive.name &&
      metadata.project === positive.project &&
      secret.type === 'SECRET_TYPE_SSH_PUBLIC_KEY'
    ) {
      found = true;
    }
  }
  if (positive && !found) {
    return inconclusive('Positive control is missing.');
  }
};

export const inspectSecretListResponse = async (
  response: Response,
  hidden: HiddenSecret,
  positive?: SecretReference,
): Promise<void> => {
  if (!response.ok()) {
    return inconclusive('List request failed.');
  }
  const body: unknown = await response.json().catch(() => inconclusive('Invalid list response.'));
  inspectSecretList(body, hidden, positive);
};

/** Check the public Secret API using the current tenant's authenticated page. */
export const verifySecretApiIsolation = async (
  page: Page,
  hidden: HiddenSecret,
  positive: SecretReference,
): Promise<void> => {
  const api = '/api/fulfillment/osac.public.v1.Secrets';
  const timeout = 60_000;
  const deadline = Date.now() + timeout;
  const request = async (operation: string, data: unknown) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error('Secret API isolation check timed out.');
    }
    try {
      return await connectRequest(page, `${api}/${operation}`, data, remaining);
    } catch {
      throw new Error(`Secret API ${operation} request failed.`);
    }
  };

  const denial = await request('Get', { id: hidden.id });
  if (denial.status !== 404) {
    throw new Error('Cross-tenant Secret Get did not return NotFound.');
  }
  const [, encodedKey] = hidden.publicKey.trim().split(/\s+/);
  if (!encodedKey) {
    return inconclusive('Invalid key fixture.');
  }
  assertStorageAccessDenied(denial.status, denial.body, hidden.id, [
    hidden.id,
    hidden.name,
    hidden.publicKey.trim(),
    encodedKey,
    Buffer.from(hidden.publicKey).toString('base64'),
    Buffer.from(hidden.publicKey.trim()).toString('base64'),
    Buffer.from(hidden.publicKey).toString('base64url'),
    Buffer.from(hidden.publicKey.trim()).toString('base64url'),
  ]);

  const scan = async (): Promise<Set<string>> => {
    const items: unknown[] = [];
    const ids = new Set<string>();
    let total: number | undefined;
    do {
      const response = await request('List', { offset: items.length, limit: 100 });
      if (response.status !== 200) {
        throw new Error('Secret API List request failed.');
      }
      let body: unknown;
      try {
        body = JSON.parse(response.body) as unknown;
      } catch {
        throw new Error('Secret API List response is invalid.');
      }
      inspectSecretList(body, hidden);
      const list = record(body);
      const pageItems = (list.items ?? []) as unknown[];
      const pageTotal = (list.total ?? 0) as number;
      if (
        (total !== undefined && total !== pageTotal) ||
        (pageItems.length === 0 && items.length < pageTotal) ||
        items.length + pageItems.length > pageTotal
      ) {
        throw new Error('Secret API pagination is incomplete or inconsistent.');
      }
      total = pageTotal;
      for (const item of pageItems) {
        const id = record(item).id as string;
        if (ids.has(id)) {
          throw new Error('Secret API pagination contains duplicate items.');
        }
        ids.add(id);
      }
      items.push(...pageItems);
    } while (items.length < total);
    inspectSecretList({ items, size: items.length, total }, hidden, positive);
    return ids;
  };

  // The API does not promise list order or an atomic pagination snapshot.
  const first = await scan();
  const second = await scan();
  if (first.size !== second.size || [...first].some((id) => !second.has(id))) {
    throw new Error('Secret API pagination changed between scans.');
  }
};
