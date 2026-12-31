import type { Page } from '@playwright/test';

/** Block HTTP requests in the test page, including redirect destinations. */
export const requireHttpsForBrowser = async (page: Page): Promise<void> => {
  try {
    const session = await page.context().newCDPSession(page);
    await session.send('Network.enable');
    await session.send('Network.setBypassServiceWorker', { bypass: true });
    session.on('Fetch.requestPaused', ({ requestId }) => {
      // A failed command leaves the request paused rather than continuing it.
      void session
        .send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' })
        .catch(() => undefined);
    });
    await session.send('Fetch.enable', { patterns: [{ urlPattern: 'http://*' }] });
  } catch {
    throw new Error('HTTPS-only browser protection could not be established.');
  }
};
