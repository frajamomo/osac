import { type Page, expect, test } from '@playwright/test';
import { once } from 'node:events';
import { createServer } from 'node:http';

import { requireHttpsForBrowser } from '../src/generic/ssh-key-https-only';

test('fails closed when browser protection cannot be installed', async () => {
  const page = {
    context: () => ({ newCDPSession: () => Promise.reject(new Error('unsafe details')) }),
  } as unknown as Page;
  await expect(requireHttpsForBrowser(page)).rejects.toThrow(
    'HTTPS-only browser protection could not be established.',
  );
});

test('blocks direct HTTP and an HTTPS redirect to HTTP before reaching the server', async ({
  page,
}) => {
  let requests = 0;
  let method = '';
  const server = createServer((request, response) => {
    requests += 1;
    method = request.method ?? '';
    response.end('unexpected');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const address = server.address();
    if (!address || typeof address === 'string') {
      throw new Error('Local test server unavailable.');
    }
    const insecure = `http://127.0.0.1:${address.port}/`;
    let formSubmitted = false;
    await page.context().route('https://browser.example.test/**', async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === '/redirect' || path === '/submit') {
        if (path === '/submit') {
          formSubmitted = route.request().method() === 'POST';
        }
        await route.fulfill({ status: 307, headers: { location: insecure } });
      } else if (path === '/form') {
        await route.fulfill({
          status: 200,
          contentType: 'text/html',
          body: '<form method="post" action="/submit"><input name="password" value="synthetic"><button>Sign in</button></form>',
        });
      } else {
        await route.fulfill({ status: 200, body: 'secure page' });
      }
    });

    const control = await page.context().newPage();
    await control.goto('https://browser.example.test/form');
    await Promise.all([
      control.waitForURL(insecure),
      control.getByRole('button', { name: 'Sign in' }).click(),
    ]);
    expect(formSubmitted).toBe(true);
    expect(requests).toBe(1);
    expect(method).toBe('POST');
    await control.close();
    requests = 0;
    formSubmitted = false;

    await requireHttpsForBrowser(page);
    const formPage = await page.context().newPage();
    await requireHttpsForBrowser(formPage);
    await formPage.goto('https://browser.example.test/form');
    const failed = formPage.waitForEvent('requestfailed');
    await formPage.getByRole('button', { name: 'Sign in' }).click();
    await failed;
    expect(formSubmitted).toBe(true);
    await formPage.close();

    await page.goto('https://browser.example.test/');
    await expect(page.locator('body')).toHaveText('secure page');
    await expect(page.goto(insecure)).rejects.toThrow();
    await expect(page.goto('https://browser.example.test/redirect')).rejects.toThrow();
    expect(requests).toBe(0);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  }
});
