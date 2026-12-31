import { type Page, type Response, expect, test } from '@playwright/test';

import {
  inspectSecretList,
  inspectSecretListResponse,
  matchesSecretList,
  selectIsolationInstanceType,
  verifySecretApiIsolation,
} from '../src/generic/ssh-key-isolation';

const hidden = {
  id: 'tenant-a-id',
  name: 'tenant-a-key',
  project: 'project-a',
  publicKey: 'ssh-ed25519 QUJDREVGRw== fixture-a',
};
const visible = {
  id: 'tenant-b-id',
  name: 'tenant-b-key',
  project: 'project-b',
};
const control = {
  id: visible.id,
  metadata: { name: visible.name, project: visible.project },
  type: 'SECRET_TYPE_SSH_PUBLIC_KEY',
};
const list = (items: unknown[]) => ({ items, size: items.length, total: items.length });

test('selects the exact instance-type label despite sizing descriptions', async ({ page }) => {
  await page.route('**/launch', (route) => route.fulfill({ contentType: 'text/html', body: '' }));
  await page.goto('/launch');
  await page.setContent(`
    <button id="vm-instance-type" onclick="document.getElementById('options').hidden = false">Instance type</button>
    <div id="options" role="listbox" hidden>
      <div role="option" onclick="document.body.dataset.selected = 'prefix'">
        <span>type.1-extra</span><span>2 vCPUs · 4 GiB</span>
      </div>
      <div role="option" onclick="document.body.dataset.selected = 'metacharacter'">
        <span>typeX1</span><span>2 vCPUs · 4 GiB</span>
      </div>
      <div role="option" onclick="document.body.dataset.selected = 'target'">
        <span>type.1</span><span>2 vCPUs · 4 GiB</span>
      </div>
    </div>
  `);

  await selectIsolationInstanceType(page, 'type.1');
  await expect(page.locator('body')).toHaveAttribute('data-selected', 'target');
});

test('refuses ambiguous instance-type labels', async ({ page }) => {
  await page.setContent(`
    <button id="vm-instance-type">Instance type</button>
    <div role="listbox">
      <div role="option"><span>type.1</span><span>2 vCPUs · 4 GiB</span></div>
      <div role="option"><span>type.1</span><span>4 vCPUs · 8 GiB</span></div>
    </div>
  `);

  await expect(selectIsolationInstanceType(page, 'type.1')).rejects.toThrow(
    'strict mode violation',
  );
});

test('accepts a valid positive control and an empty search response', () => {
  expect(() => inspectSecretList(list([control]), hidden, visible)).not.toThrow();
  expect(() => inspectSecretList({}, hidden)).not.toThrow();
});

test('rejects missing and mismatched positive controls', () => {
  for (const items of [
    [],
    [{ ...control, id: 'other' }],
    [{ ...control, metadata: { ...control.metadata, name: 'other' } }],
    [{ ...control, metadata: { ...control.metadata, project: 'other' } }],
    [{ ...control, type: 'SECRET_TYPE_OPAQUE' }],
  ]) {
    expect(() => inspectSecretList(list(items), hidden, visible)).toThrow('inconclusive');
  }
});

test('rejects leaked identity and public key in plain or protobuf JSON bytes', () => {
  const encoded = Buffer.from(hidden.publicKey).toString('base64');
  const sameKeyDifferentComment = 'ssh-ed25519 QUJDREVGRw== another-comment';
  const leaks = [
    { ...control, id: hidden.id },
    { ...control, metadata: { ...control.metadata, name: hidden.name } },
    { ...control, data: { public_key: hidden.publicKey } },
    { ...control, data: { public_key: encoded } },
    { ...control, data: { public_key: Buffer.from(sameKeyDifferentComment).toString('base64') } },
  ];
  for (const leaked of leaks) {
    expect(() => inspectSecretList(list([leaked]), hidden)).toThrow('isolation');
  }
});

test('rejects malformed replies rather than treating them as an empty list', () => {
  for (const body of [
    null,
    [],
    { items: 'invalid' },
    list([{}]),
    { ...list([control]), total: 0 },
    { ...list([control]), size: 'invalid' },
    list([{ ...control, data: { public_key: 12 } }]),
    list([{ ...control, data: { public_key: 'not base64!' } }]),
  ]) {
    expect(() => inspectSecretList(body, hidden)).toThrow('inconclusive');
  }
});

test('matches only the requested browser list operation and exact filter', () => {
  const response = (path: string, method: string, data: unknown) =>
    ({
      url: () => `https://ui.example.test${path}`,
      request: () => ({ method: () => method, postDataJSON: () => data }),
    }) as Response;
  const path = '/api/fulfillment/osac.public.v1.Secrets/List';
  expect(matchesSecretList(response(path, 'POST', {}), '')).toBe(true);
  expect(matchesSecretList(response(path, 'POST', { filter: 'wanted' }), 'wanted')).toBe(true);
  expect(matchesSecretList(response(path, 'POST', { filter: 'other' }), 'wanted')).toBe(false);
  expect(matchesSecretList(response(path, 'GET', {}), '')).toBe(false);
  expect(matchesSecretList(response('/other/List', 'POST', {}), '')).toBe(false);
  expect(matchesSecretList(response(path, 'POST', null), '')).toBe(false);
});

test('failed or unreadable responses produce only a generic inconclusive error', async () => {
  const failed = { ok: () => false } as Response;
  const malformed = {
    ok: () => true,
    json: () => Promise.reject(new Error('sensitive response data')),
  } as Response;
  for (const response of [failed, malformed]) {
    await expect(inspectSecretListResponse(response, hidden)).rejects.toThrow(
      'Secret-list isolation check is inconclusive.',
    );
  }
  await expect(inspectSecretListResponse(malformed, hidden)).rejects.not.toThrow(
    'sensitive response data',
  );
});

test('checks every tenant list page and requires the own-key control', async ({ page }) => {
  const offsets: number[] = [];
  await mockSecretApi(page, offsets, (offset) =>
    offset === 0 ? listPage([other], 2) : listPage([control], 2),
  );

  await verifySecretApiIsolation(page, hidden, visible);
  expect(offsets).toEqual([0, 1, 0, 1]);
});

test('uses the current browser session and probes the foreign Secret ID', async ({ page }) => {
  await mockSecretApi(page, [], () => listPage([control], 1));
  await page.context().addCookies([{ name: 'session', value: 'tenant-b', url: page.url() }]);
  const requests: { method: string; cookie: string | null; id?: string }[] = [];
  await page.route('**/osac.public.v1.Secrets/Get', async (route) => {
    const request = route.request();
    requests.push({
      method: request.method(),
      cookie: await request.headerValue('cookie'),
      id: (request.postDataJSON() as { id: string }).id,
    });
    await route.fulfill({ status: 404, json: { code: 'not_found' } });
  });

  await verifySecretApiIsolation(page, hidden, visible);
  expect(requests).toEqual([{ method: 'POST', cookie: 'session=tenant-b', id: hidden.id }]);
});

test('detects foreign keys on later pages', async ({ page }) => {
  await mockSecretApi(page, [], (offset) =>
    offset === 0
      ? listPage([control], 2)
      : listPage(
          [{ ...other, data: { public_key: Buffer.from(hidden.publicKey).toString('base64') } }],
          2,
        ),
  );
  await expect(verifySecretApiIsolation(page, hidden, visible)).rejects.toThrow('isolation');
});

test('rejects incomplete or inconsistent pagination', async ({ page }) => {
  await mockSecretApi(page, [], (offset) =>
    offset === 0 ? listPage([control], 2) : listPage([], 2),
  );
  await expect(verifySecretApiIsolation(page, hidden, visible)).rejects.toThrow('pagination');
});

test('rejects duplicate pages', async ({ page }) => {
  await mockSecretApi(page, [], () => listPage([other], 2));
  await expect(verifySecretApiIsolation(page, hidden, visible)).rejects.toThrow('pagination');
});

test('rejects a completed list without the own-key control', async ({ page }) => {
  await mockSecretApi(page, [], () => listPage([other], 1));
  await expect(verifySecretApiIsolation(page, hidden, visible)).rejects.toThrow(
    'Positive control is missing',
  );
});

test('rejects a changing total across pages', async ({ page }) => {
  await mockSecretApi(page, [], (offset) =>
    offset === 0 ? listPage([other], 2) : listPage([control], 3),
  );
  await expect(verifySecretApiIsolation(page, hidden, visible)).rejects.toThrow('pagination');
});

test('rejects lists that change between complete scans', async ({ page }) => {
  let calls = 0;
  await mockSecretApi(page, [], () => {
    calls += 1;
    return listPage([control, calls === 1 ? other : { ...other, id: 'changed-id' }], 2);
  });
  await expect(verifySecretApiIsolation(page, hidden, visible)).rejects.toThrow('pagination');
});

test('rejects a non-denial or a denial that discloses foreign data', async ({ page }) => {
  for (const result of [
    { status: 200, body: { object: control } },
    { status: 403, body: { code: 'permission_denied' } },
    { status: 404, body: { code: 'not_found', message: hidden.name } },
    { status: 404, body: { code: 'not_found', message: hidden.publicKey } },
    {
      status: 404,
      body: { code: 'not_found', message: Buffer.from(hidden.publicKey).toString('base64') },
    },
    {
      status: 404,
      body: { code: 'not_found', message: Buffer.from(hidden.publicKey).toString('base64url') },
    },
    { status: 404, body: { code: 'not_found', object: control } },
  ]) {
    await mockSecretApi(page, [], () => listPage([control], 1), result);
    await expect(verifySecretApiIsolation(page, hidden, visible)).rejects.toThrow();
    await page.unrouteAll();
  }
});

const other = { id: 'other-id', metadata: { name: 'other-key', project: 'project-b' } };
const listPage = (items: unknown[], total: number) => ({ items, size: items.length, total });

const mockSecretApi = async (
  page: Page,
  offsets: number[],
  listResult: (offset: number) => unknown,
  getResult: { status: number; body: unknown } = { status: 404, body: { code: 'not_found' } },
) => {
  await page.route('**/osac.public.v1.Secrets/Get', (route) =>
    route.fulfill({ status: getResult.status, json: getResult.body }),
  );
  await page.route('**/osac.public.v1.Secrets/List', (route) => {
    const request = route.request().postDataJSON() as { offset: number };
    offsets.push(request.offset);
    return route.fulfill({ json: listResult(request.offset) });
  });
  await page.route('**/', (route) => route.fulfill({ body: '<html></html>' }));
  await page.goto('/');
};
