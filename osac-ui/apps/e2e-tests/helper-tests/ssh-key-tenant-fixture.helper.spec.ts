import { type Browser, type Page, type Response, expect, test } from '@playwright/test';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { SshKeyTenantFixture } from '../src/generic/ssh-key-tenant-fixture';

const browser = {} as Browser;
const userPage = {} as Page;

for (const loseMembershipResponse of [false, true]) {
  test(`named-project setup retains dependencies when membership ${loseMembershipResponse ? 'is uncertain' : 'succeeds'}`, async () => {
    const directory = await mkdtemp(path.join(tmpdir(), 'ssh-ui-project-helper-'));
    const oldDirectory = process.env.OSAC_SSH_KEY_E2E_STATE_DIR;
    process.env.OSAC_SSH_KEY_E2E_STATE_DIR = directory;
    try {
      const fixture = new SshKeyTenantFixture(browser, userPage, true);
      const calls: string[] = [];
      const objects = new Map<string, object>();
      const adminPage = {
        url: () => 'https://ui.example.test/',
        request: {
          post: () =>
            Promise.resolve({
              ok: () => true,
              json: () =>
                Promise.resolve({
                  object: {
                    id: fixture.name,
                    metadata: { creationTimestamp: '2026-01-01T00:00:00Z' },
                  },
                }),
              dispose: () => Promise.resolve(),
            }),
        },
        evaluate: (
          _fn: unknown,
          args: { url: string; request: { object?: object; id?: string } },
        ) => {
          calls.push(args.url);
          if (args.url.endsWith('ProjectMemberships/Create') && loseMembershipResponse) {
            throw new Error('Simulated lost response');
          }
          if (args.url.endsWith('/Create')) {
            const membership = args.url.includes('ProjectMemberships');
            const id = membership ? 'membership-id' : 'project-id';
            const input = args.request.object as { metadata: object; spec: object };
            const object = {
              ...input,
              id,
              metadata: { ...input.metadata, creationTimestamp: '2026-01-01T00:00:00Z' },
              status: {
                state: membership ? 'PROJECT_MEMBERSHIP_STATE_READY' : 'PROJECT_STATE_ACTIVE',
                ...(membership ? { users: [{ id: 'owned-user' }] } : {}),
              },
            };
            objects.set(id, object);
            return Promise.resolve({ status: 200, body: JSON.stringify({ object }) });
          }
          return Promise.resolve({
            status: 200,
            body: JSON.stringify({ object: objects.get(args.request.id ?? '') }),
          });
        },
      } as unknown as Page;
      Object.assign(fixture, {
        tenant: { id: fixture.name, creationTimestamp: '2026-01-01T00:00:00Z' },
        osacUser: { id: 'owned-user' },
        adminPage,
      });
      if (loseMembershipResponse) {
        await expect(fixture.setupProject('project-a')).rejects.toThrow('Simulated lost response');
      } else {
        await fixture.setupProject('project-a');
      }
      await fixture.markSecretSubmitting('key-a', 'project-a');
      await fixture.cleanup();
      const journal: unknown = JSON.parse(await readFile(fixture.journal, 'utf8'));
      expect(journal).toMatchObject({
        tenantRetained: true,
        retainDependencies: true,
        pendingSecretProject: 'project-a',
        projectOperations: [
          { service: 'Projects', state: 'created', id: 'project-id' },
          {
            service: 'ProjectMemberships',
            state: loseMembershipResponse ? 'create-pending' : 'created',
          },
        ],
      });
      expect(calls.every((call) => !call.endsWith('/Delete'))).toBe(true);
    } finally {
      if (oldDirectory === undefined) {
        delete process.env.OSAC_SSH_KEY_E2E_STATE_DIR;
      } else {
        process.env.OSAC_SSH_KEY_E2E_STATE_DIR = oldDirectory;
      }
      await rm(directory, { recursive: true, force: true });
    }
  });
}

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

test('opaque Secret identity is journaled before validating ownership', async () => {
  const directory = await mkdtemp(path.join(tmpdir(), 'ssh-ui-fixture-helper-'));
  const oldDirectory = process.env.OSAC_SSH_KEY_E2E_STATE_DIR;
  process.env.OSAC_SSH_KEY_E2E_STATE_DIR = directory;
  try {
    const fixture = new SshKeyTenantFixture(browser, userPage);
    Object.assign(fixture, {
      tenant: { id: fixture.name, creationTimestamp: '2026-01-01T00:00:00Z' },
    });
    const secret = {
      id: 'opaque-owned',
      name: 'run-opaque',
      tenant: fixture.name,
      project: '',
      projectName: 'Root',
      creationTimestamp: '2026-01-01T00:00:00Z',
    };
    await fixture.markSecretSubmitting(secret.name);
    await fixture.recordOpaqueSecret(secret);
    expect(JSON.parse(await readFile(fixture.journal, 'utf8'))).toMatchObject({
      secretPending: false,
      opaqueSecrets: [secret],
    });

    await fixture.markSecretSubmitting('second-opaque');
    await expect(
      fixture.recordOpaqueSecret({
        ...secret,
        id: 'wrong-tenant',
        name: 'second-opaque',
        tenant: 'other',
      }),
    ).rejects.toThrow('does not match');
    expect(JSON.parse(await readFile(fixture.journal, 'utf8'))).toMatchObject({
      secretPending: true,
      opaqueSecrets: [secret, { id: 'wrong-tenant' }],
    });
    await expect(fixture.cleanup()).rejects.toThrow('creation outcome is uncertain');
  } finally {
    if (oldDirectory === undefined) {
      delete process.env.OSAC_SSH_KEY_E2E_STATE_DIR;
    } else {
      process.env.OSAC_SSH_KEY_E2E_STATE_DIR = oldDirectory;
    }
    await rm(directory, { recursive: true, force: true });
  }
});

test('duplicate creation is resolved only with a typed rejection and verified identity', async () => {
  const directory = await mkdtemp(path.join(tmpdir(), 'ssh-ui-fixture-helper-'));
  const oldDirectory = process.env.OSAC_SSH_KEY_E2E_STATE_DIR;
  process.env.OSAC_SSH_KEY_E2E_STATE_DIR = directory;
  try {
    let listBody: unknown;
    let getBody: unknown;
    const page = {
      url: () => 'https://ui.example.test/',
      request: {
        post: (url: string) =>
          Promise.resolve({
            ok: () => true,
            status: () => 200,
            json: () => Promise.resolve(url.endsWith('/List') ? listBody : getBody),
            dispose: () => Promise.resolve(),
          }),
      },
    } as unknown as Page;
    const fixture = new SshKeyTenantFixture(browser, page);
    Object.assign(fixture, {
      tenant: { id: fixture.name, creationTimestamp: '2026-01-01T00:00:00Z' },
    });
    const original = {
      id: 'original',
      name: 'run-key',
      tenant: fixture.name,
      project: '',
      projectName: 'Root',
      creationTimestamp: '2026-01-01T00:00:00Z',
    };
    const object = {
      id: original.id,
      type: 'SECRET_TYPE_SSH_PUBLIC_KEY',
      metadata: {
        name: original.name,
        tenant: original.tenant,
        project: original.project,
        creationTimestamp: original.creationTimestamp,
      },
    };
    await fixture.markSecretSubmitting(original.name);
    await fixture.recordSecret(original);
    await fixture.markSecretSubmitting(original.name);
    const rejected = (status: number, body: unknown) =>
      ({ ok: () => false, status: () => status, json: () => Promise.resolve(body) }) as Response;

    listBody = { total: 1, size: 1, items: [{ id: original.id }] };
    getBody = { object };
    for (const response of [
      rejected(500, {}),
      rejected(409, {}),
      rejected(403, { code: 'already_exists' }),
    ]) {
      await expect(fixture.resolveDuplicateSecret(response, original)).rejects.toThrow('uncertain');
    }
    listBody = { total: 2, size: 2, items: [{ id: original.id }, { id: 'unexpected' }] };
    await expect(
      fixture.resolveDuplicateSecret(rejected(409, { code: 'already_exists' }), original),
    ).rejects.toThrow();
    listBody = { total: 1, size: 1, items: [{ id: original.id }] };
    getBody = {
      object: { ...object, metadata: { ...object.metadata, creationTimestamp: 'changed' } },
    };
    await expect(
      fixture.resolveDuplicateSecret(rejected(409, { code: 'already_exists' }), original),
    ).rejects.toThrow();
    expect(JSON.parse(await readFile(fixture.journal, 'utf8'))).toMatchObject({
      secretPending: true,
    });

    getBody = { object };
    await fixture.resolveDuplicateSecret(rejected(409, { code: 'already_exists' }), original);
    expect(JSON.parse(await readFile(fixture.journal, 'utf8'))).toMatchObject({
      secretPending: false,
    });

    await fixture.markSecretSubmitting(original.name);
    const created = { ...object, id: 'unexpected-created' };
    const success = {
      ok: () => true,
      json: () => Promise.resolve({ object: created }),
    } as Response;
    await expect(fixture.resolveDuplicateSecret(success, original)).rejects.toThrow(
      'unexpectedly succeeded',
    );
    expect(JSON.parse(await readFile(fixture.journal, 'utf8'))).toMatchObject({
      secretPending: false,
      keys: [{ id: original.id }, { id: created.id }],
    });
  } finally {
    if (oldDirectory === undefined) {
      delete process.env.OSAC_SSH_KEY_E2E_STATE_DIR;
    } else {
      process.env.OSAC_SSH_KEY_E2E_STATE_DIR = oldDirectory;
    }
    await rm(directory, { recursive: true, force: true });
  }
});
