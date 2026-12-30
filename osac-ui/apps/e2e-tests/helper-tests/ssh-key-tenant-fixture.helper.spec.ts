import { type Browser, type Page, expect, test } from '@playwright/test';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { SshKeyTenantFixture } from '../src/generic/ssh-key-tenant-fixture';

const browser = {} as Browser;
const userPage = {} as Page;

test('uncertain creation retains resources and a private recovery journal', async () => {
  const directory = await mkdtemp(path.join(tmpdir(), 'ssh-ui-fixture-helper-'));
  const oldDirectory = process.env.OSAC_SSH_KEY_E2E_STATE_DIR;
  process.env.OSAC_SSH_KEY_E2E_STATE_DIR = directory;
  try {
    const fixture = new SshKeyTenantFixture(browser, userPage);
    await fixture.markSecretSubmitting('run-key');
    await expect(fixture.cleanup()).rejects.toThrow('creation outcome is uncertain');
    const journal: unknown = JSON.parse(await readFile(fixture.journal, 'utf8'));
    expect(journal).toMatchObject({
      secretPending: true,
      pendingSecretName: 'run-key',
      tenantRetained: true,
      keys: [],
    });
    expect((await stat(fixture.journal)).mode & 0o777).toBe(0o600);
  } finally {
    if (oldDirectory === undefined) {
      delete process.env.OSAC_SSH_KEY_E2E_STATE_DIR;
    } else {
      process.env.OSAC_SSH_KEY_E2E_STATE_DIR = oldDirectory;
    }
    await rm(directory, { recursive: true, force: true });
  }
});

test('a replaced tenant prevents cleanup of recorded keys', async () => {
  const directory = await mkdtemp(path.join(tmpdir(), 'ssh-ui-fixture-helper-'));
  const oldDirectory = process.env.OSAC_SSH_KEY_E2E_STATE_DIR;
  process.env.OSAC_SSH_KEY_E2E_STATE_DIR = directory;
  try {
    const fixture = new SshKeyTenantFixture(browser, userPage);
    const calls: string[] = [];
    const adminPage = {
      url: () => 'https://ui.example.test/',
      request: {
        post: (url: string) => {
          calls.push(url);
          return Promise.resolve({
            ok: () => true,
            json: () =>
              Promise.resolve({
                object: {
                  id: fixture.name,
                  metadata: { creationTimestamp: '2026-02-01T00:00:00Z' },
                },
              }),
            dispose: () => Promise.resolve(),
          });
        },
      },
    } as unknown as Page;
    Object.assign(fixture, {
      tenant: { id: fixture.name, creationTimestamp: '2026-01-01T00:00:00Z' },
      adminPage,
    });
    await fixture.markSecretSubmitting('run-key');
    await fixture.recordSecret({
      id: 'owned-key',
      name: 'run-key',
      tenant: fixture.name,
      project: '',
      projectName: 'Root',
      creationTimestamp: '2026-01-01T00:00:00Z',
    });
    await expect(fixture.cleanup()).rejects.toThrow('does not match');
    expect(calls.map((url) => new URL(url).pathname)).toEqual([
      '/api/fulfillment/osac.private.v1.Tenants/Get',
    ]);
  } finally {
    if (oldDirectory === undefined) {
      delete process.env.OSAC_SSH_KEY_E2E_STATE_DIR;
    } else {
      process.env.OSAC_SSH_KEY_E2E_STATE_DIR = oldDirectory;
    }
    await rm(directory, { recursive: true, force: true });
  }
});
