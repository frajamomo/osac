import {
  type Browser,
  type BrowserContext,
  type Page,
  type Response,
  expect,
} from '@playwright/test';
import { randomUUID } from 'node:crypto';
import { rename, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { requireHttpsForBrowser } from './ssh-key-https-only';
import { connectPost } from '../../../../libs/test-utils/src/general/connect';
import { openAndLogin } from '../../../../libs/test-utils/src/general/open_and_login';
import { openTenantsPage } from '../../../../libs/test-utils/src/main.page';
import {
  type ResourceIdentity,
  parseResourceIdentity,
} from '../../../../libs/test-utils/src/resource_identity';
import {
  type SecretIdentity,
  type SshKeyIdentity,
  deleteOpaqueSecret,
  deleteSshKey,
  expectSshKeyNameMatches,
  getOwnedSshKey,
  readSshKeyIdentity,
} from '../../../../libs/test-utils/src/secrets.page';
import {
  type TenantIdentity,
  expectTenantNotToExist,
  expectTenantToBeSynced,
  openCreateTenantPage,
  submitTenantAndReadIdentity,
} from '../../../../libs/test-utils/src/tenants.page';
import { readOwnedTenant } from '../shared/vm_tenant_setup';
import {
  type OwnedStorageUser,
  StorageIdentityProvider,
  type StorageUserCredentials,
} from '../vmaas/storage/storage_identity';

const privateUsers = '/api/fulfillment/osac.private.v1.Users';
const cleanupTimeout = 300_000;

interface OsacUser {
  id: string;
  tenant: string;
  username: string;
  keycloakUserId: string;
  creationTimestamp: string;
}

interface OsacUserRecord {
  id?: string;
  metadata?: { tenant?: string; creationTimestamp?: string };
  spec?: { username?: string };
  status?: { keycloakUserId?: string };
}

interface ProjectOperation {
  service: 'Projects' | 'ProjectMemberships';
  name: string;
  state: 'create-pending' | 'created';
  id?: string;
  identity?: ResourceIdentity;
}

/** Owns the test identities and Secrets; the tenant is deliberately retained. */
export class SshKeyTenantFixture {
  readonly name = `ssh-ui-${randomUUID().replace(/-/g, '').slice(0, 16)}`;
  readonly journal = path.join(
    process.env.OSAC_SSH_KEY_E2E_STATE_DIR ?? tmpdir(),
    `${this.name}-ownership.json`,
  );
  private tenant?: TenantIdentity;
  private tenantPending = false;
  private user?: OwnedStorageUser;
  private userLoginStarted = false;
  private osacUser?: OsacUser;
  private keys: SshKeyIdentity[] = [];
  private opaqueSecrets: SecretIdentity[] = [];
  private secretPending = false;
  private pendingSecretName?: string;
  private pendingSecretProject = '';
  private projectOperations: ProjectOperation[] = [];
  private adminContext?: BrowserContext;
  private adminPage?: Page;
  private identityProvider?: StorageIdentityProvider;
  private journalCreated = false;

  constructor(
    private readonly browser: Browser,
    private readonly userPage: Page,
    private readonly retainDependencies = false,
  ) {}

  private async record(): Promise<void> {
    const contents = JSON.stringify({
      tenantName: this.name,
      tenant: this.tenant,
      tenantPending: this.tenantPending,
      user: this.user,
      userLoginStarted: this.userLoginStarted,
      osacUser: this.osacUser,
      keys: this.keys,
      opaqueSecrets: this.opaqueSecrets,
      secretPending: this.secretPending,
      pendingSecretName: this.pendingSecretName,
      pendingSecretProject: this.pendingSecretProject,
      projectOperations: this.projectOperations,
      tenantRetained: true,
      retainDependencies: this.retainDependencies,
    });
    if (!this.journalCreated) {
      await writeFile(this.journal, contents, { mode: 0o600, flag: 'wx' });
      this.journalCreated = true;
      return;
    }
    const pending = `${this.journal}.${randomUUID()}.pending`;
    await writeFile(pending, contents, { mode: 0o600, flag: 'wx' });
    await rename(pending, this.journal);
  }

  private async verifyTenant(): Promise<void> {
    if (!this.tenant || !this.adminPage) {
      throw new Error('Tenant ownership is unavailable; operation refused.');
    }
    await readOwnedTenant(this.adminPage, this.tenant);
  }

  private async captureOsacUser(): Promise<void> {
    if (!this.user?.id || !this.tenant || !this.adminPage) {
      throw new Error('User ownership is incomplete; OSAC user lookup refused.');
    }
    const { id: keycloakUserId, username } = this.user;
    const tenant = this.tenant.id;
    const page = this.adminPage;
    let found: OsacUser | undefined;
    await expect
      .poll(
        async () => {
          const result = await connectPost<{ items?: OsacUserRecord[]; total?: number }>(
            page,
            `${privateUsers}/List`,
            {
              filter: `this.spec.username == ${JSON.stringify(username)} && this.metadata.tenant == ${JSON.stringify(tenant)}`,
              limit: 2,
            },
          );
          const items = result.items ?? [];
          if (items.length > 1 || (result.total !== undefined && result.total > 1)) {
            throw new Error('More than one OSAC user matched; cleanup refused.');
          }
          const user = items[0];
          if (!user) {
            return false;
          }
          if (
            user.spec?.username !== username ||
            user.metadata?.tenant !== tenant ||
            (user.status?.keycloakUserId && user.status.keycloakUserId !== keycloakUserId)
          ) {
            throw new Error('OSAC user identity did not match; cleanup refused.');
          }
          if (!user.id || !user.metadata.creationTimestamp || !user.status?.keycloakUserId) {
            return false;
          }
          found = {
            id: user.id,
            creationTimestamp: user.metadata.creationTimestamp,
            tenant,
            username,
            keycloakUserId,
          };
          return true;
        },
        { timeout: 120_000, intervals: [1_000, 2_000, 5_000] },
      )
      .toBe(true);
    if (!found) {
      throw new Error('OSAC user identity was not captured.');
    }
    this.osacUser = found;
    await this.record();
  }

  async setup(): Promise<StorageUserCredentials> {
    const baseURL = process.env.OSAC_UI_BASE_URL ?? '';
    const adminUsername = process.env.OSAC_ADMIN_USERNAME ?? '';
    const adminPassword = process.env.OSAC_ADMIN_PASSWORD ?? '';
    const idpURL = process.env.OSAC_STORAGE_E2E_IDP_URL ?? '';
    const idpUsername = process.env.OSAC_STORAGE_E2E_IDP_ADMIN_USERNAME ?? '';
    const idpPassword = process.env.OSAC_STORAGE_E2E_IDP_ADMIN_PASSWORD ?? '';
    if (!baseURL || !adminUsername || !adminPassword || !idpURL || !idpUsername || !idpPassword) {
      throw new Error(
        'The SSH-key flow requires UI and identity-provider administrator configuration.',
      );
    }
    let url: URL;
    try {
      url = new URL(baseURL);
    } catch {
      throw new Error('The UI URL must be HTTPS without embedded credentials.');
    }
    if (
      url.protocol !== 'https:' ||
      url.username ||
      url.password ||
      process.env.IGNORE_HTTPS_ERRORS === 'true'
    ) {
      throw new Error('The SSH-key flow requires verified HTTPS.');
    }

    this.identityProvider = await StorageIdentityProvider.create(
      idpURL,
      idpUsername,
      idpPassword,
      false,
    );
    await this.record();
    this.adminContext = await this.browser.newContext({ baseURL, ignoreHTTPSErrors: false });
    this.adminPage = await this.adminContext.newPage();
    if (this.retainDependencies) {
      await requireHttpsForBrowser(this.adminPage);
    }
    await openAndLogin(this.adminPage, '/', adminUsername, adminPassword, 'admin');
    await openTenantsPage(this.adminPage);
    await expectTenantNotToExist(this.adminPage, this.name);
    await openCreateTenantPage(this.adminPage);
    this.tenantPending = true;
    await this.record();
    this.tenant = await submitTenantAndReadIdentity(this.adminPage, this.name);
    this.tenantPending = false;
    await this.record();
    await this.adminPage.goto('/admin/tenants');
    await expectTenantToBeSynced(this.adminPage, this.name, '', 120_000);

    const credentials = await this.identityProvider.createUser(
      this.tenant,
      `${this.name}-user`,
      () => this.verifyTenant(),
      async (user) => {
        this.user = { ...user };
        await this.record();
      },
    );
    this.userLoginStarted = true;
    await this.record();
    await openAndLogin(
      this.userPage,
      '/',
      credentials.username,
      credentials.password,
      'tenant_user',
    );
    await this.captureOsacUser();
    return credentials;
  }

  /** Create and retain a named project and membership for this run's user. */
  async setupProject(name: string): Promise<void> {
    await this.verifyTenant();
    if (!this.adminPage || !this.tenant || !this.osacUser || !this.retainDependencies) {
      throw new Error('Project setup requires a retained, owned tenant and user.');
    }
    const page = this.adminPage;
    const tenant = this.tenant.id;
    const user = this.osacUser.id;
    const api = '/api/fulfillment/osac.private.v1';
    const create = async (
      service: ProjectOperation['service'],
      operationName: string,
      project: string,
      spec: object,
    ): Promise<ResourceIdentity> => {
      await this.verifyTenant();
      const operation: ProjectOperation = { service, name: operationName, state: 'create-pending' };
      this.projectOperations.push(operation);
      await this.record();
      const result = await connectPost<{ object?: unknown }>(page, `${api}.${service}/Create`, {
        object: { metadata: { name: operationName, tenant, project }, spec },
      });
      const object = result.object as { id?: unknown } | undefined;
      if (typeof object?.id !== 'string' || !object.id) {
        throw new Error('Project setup returned no identifiable resource; retaining dependencies.');
      }
      operation.id = object.id;
      await this.record();
      const identity = parseResourceIdentity(
        result.object,
        'Project setup returned invalid identity.',
      );
      if (
        identity.name !== operationName ||
        identity.tenant !== tenant ||
        identity.project !== project
      ) {
        throw new Error('Project setup identity mismatch; retaining dependencies.');
      }
      operation.identity = identity;
      operation.state = 'created';
      await this.record();
      return identity;
    };
    const checkIdentity = (object: unknown, expected: ResourceIdentity): void => {
      const current = parseResourceIdentity(object, 'Project setup returned invalid identity.');
      if (
        current.id !== expected.id ||
        current.name !== expected.name ||
        current.tenant !== expected.tenant ||
        current.project !== expected.project ||
        current.creationTimestamp !== expected.creationTimestamp
      ) {
        throw new Error('Project setup identity changed; retaining dependencies.');
      }
    };
    const project = await create('Projects', name, '', {});
    await expect
      .poll(
        async () => {
          const result = await connectPost<{ object?: { status?: { state?: string } } }>(
            page,
            `${api}.Projects/Get`,
            { id: project.id },
          );
          checkIdentity(result.object, project);
          return result.object?.status?.state === 'PROJECT_STATE_ACTIVE';
        },
        { timeout: 120_000, intervals: [1_000, 2_000, 5_000] },
      )
      .toBe(true);
    const membership = await create('ProjectMemberships', `${name}-member`, name, {
      role: 'PROJECT_MEMBERSHIP_ROLE_MANAGER',
      users: [{ id: user }],
    });
    await expect
      .poll(
        async () => {
          const result = await connectPost<{
            object?: {
              status?: { state?: string; users?: { id?: string }[] };
              spec?: { users?: { id?: string }[] };
            };
          }>(page, `${api}.ProjectMemberships/Get`, { id: membership.id });
          checkIdentity(result.object, membership);
          return (
            result.object?.status?.state === 'PROJECT_MEMBERSHIP_STATE_READY' &&
            !!result.object.spec?.users?.some((member) => member.id === user) &&
            !!result.object.status.users?.some((member) => member.id === user)
          );
        },
        { timeout: 120_000, intervals: [1_000, 2_000, 5_000] },
      )
      .toBe(true);
  }

  async markSecretSubmitting(name: string, project = ''): Promise<void> {
    if (this.secretPending) {
      throw new Error('A previous SSH-key creation is still pending.');
    }
    if (project && !this.retainDependencies) {
      throw new Error('Named-project Secrets require dependency retention.');
    }
    this.secretPending = true;
    this.pendingSecretName = name;
    this.pendingSecretProject = project;
    await this.record();
  }

  private async recordOwnedSecret(
    key: SecretIdentity,
    collection: SecretIdentity[],
  ): Promise<void> {
    collection.push(key);
    await this.record();
    if (
      !this.secretPending ||
      key.name !== this.pendingSecretName ||
      key.tenant !== this.tenant?.id ||
      key.project !== this.pendingSecretProject
    ) {
      throw new Error('Secret identity does not match the run-owned tenant and project.');
    }
    this.secretPending = false;
    this.pendingSecretName = undefined;
    this.pendingSecretProject = '';
    await this.record();
  }

  async recordSecret(key: SshKeyIdentity): Promise<void> {
    await this.recordOwnedSecret(key, this.keys);
  }

  async recordOpaqueSecret(secret: SecretIdentity): Promise<void> {
    await this.recordOwnedSecret(secret, this.opaqueSecrets);
  }

  /** Resolve a duplicate create only after a typed rejection and ownership checks. */
  async resolveDuplicateSecret(response: Response, original: SshKeyIdentity): Promise<void> {
    if (
      !this.secretPending ||
      this.pendingSecretName !== original.name ||
      !this.keys.some((key) => key.id === original.id)
    ) {
      throw new Error('Duplicate SSH-key ownership is unavailable; retaining resources.');
    }
    if (response.ok()) {
      const created = await readSshKeyIdentity(response, original.projectName);
      await this.recordSecret(created);
      throw new Error('The duplicate SSH-key creation unexpectedly succeeded.');
    }
    const error: unknown = await response.json().catch(() => null);
    if (
      response.status() !== 409 ||
      !error ||
      typeof error !== 'object' ||
      !('code' in error) ||
      error.code !== 'already_exists'
    ) {
      throw new Error('Duplicate SSH-key creation outcome is uncertain; retaining resources.');
    }
    await expectSshKeyNameMatches(this.userPage, original.name, original.id);
    if (!(await getOwnedSshKey(this.userPage, original))) {
      throw new Error('The original SSH key is unavailable; retaining resources.');
    }
    this.secretPending = false;
    this.pendingSecretName = undefined;
    this.pendingSecretProject = '';
    await this.record();
  }

  private async cleanupOwned(): Promise<void> {
    if (this.retainDependencies) {
      return;
    }
    if (this.tenantPending || this.secretPending) {
      throw new Error('A creation outcome is uncertain; retaining user and tenant.');
    }
    if (!this.tenant) {
      return;
    }
    await this.verifyTenant();
    for (const secret of [...this.opaqueSecrets].reverse()) {
      await deleteOpaqueSecret(this.userPage, secret);
    }
    for (const key of [...this.keys].reverse()) {
      await deleteSshKey(this.userPage, key);
    }
    if (!this.user) {
      return;
    }
    if (!this.identityProvider) {
      throw new Error('Identity-provider access is unavailable.');
    }
    const recordUser = async (user: OwnedStorageUser) => {
      this.user = { ...user };
      await this.record();
    };
    if (!this.userLoginStarted) {
      await this.identityProvider.deleteUser(this.user, () => this.verifyTenant(), recordUser);
      return;
    }
    if (!this.osacUser) {
      await this.captureOsacUser();
    }
    const owned = this.osacUser;
    if (!owned || !this.adminPage) {
      throw new Error('OSAC user ownership is unavailable.');
    }
    await this.identityProvider.verifyUser(this.user, () => this.verifyTenant());
    const current = await connectPost<{ object?: OsacUserRecord }>(
      this.adminPage,
      `${privateUsers}/Get`,
      { id: owned.id },
    );
    if (
      current.object?.id !== owned.id ||
      current.object.metadata?.tenant !== owned.tenant ||
      current.object.metadata?.creationTimestamp !== owned.creationTimestamp ||
      current.object.spec?.username !== owned.username ||
      current.object.status?.keycloakUserId !== owned.keycloakUserId
    ) {
      throw new Error('OSAC user identity changed; cleanup refused.');
    }
    const adminPage = this.adminPage;
    await connectPost(adminPage, `${privateUsers}/Delete`, { id: owned.id });
    await expect
      .poll(
        async () => {
          const response = await adminPage.request.post(
            new URL(`${privateUsers}/Get`, adminPage.url()).href,
            {
              data: { id: owned.id },
              headers: { 'Connect-Protocol-Version': '1' },
            },
          );
          try {
            if (response.status() === 404) {
              const body: unknown = await response.json().catch(() => null);
              if (
                typeof body !== 'object' ||
                body === null ||
                !('code' in body) ||
                body.code !== 'not_found' ||
                'object' in body
              ) {
                throw new Error('OSAC user absence could not be verified.');
              }
            } else if (response.status() !== 200) {
              throw new Error(`OSAC user verification returned HTTP ${response.status()}.`);
            }
            return response.status();
          } finally {
            await response.dispose();
          }
        },
        { timeout: cleanupTimeout, intervals: [1_000, 2_000, 5_000] },
      )
      .toBe(404);
    await this.identityProvider.waitForUserDeletion(this.user, recordUser);
  }

  async cleanup(): Promise<void> {
    const failures: unknown[] = [];
    try {
      await this.cleanupOwned();
    } catch (error) {
      failures.push(error);
    }
    const results = await Promise.allSettled([
      this.identityProvider?.dispose(),
      this.adminContext?.close(),
    ]);
    if (this.journalCreated) {
      process.stderr.write(`Tenant retained; recovery record: ${this.journal}\n`);
    }
    for (const result of results) {
      if (result.status === 'rejected') {
        failures.push(result.reason as unknown);
      }
    }
    if (failures.length === 1) {
      throw failures[0];
    }
    if (failures.length > 1) {
      throw new AggregateError(failures, 'SSH-key cleanup failed.');
    }
  }
}
