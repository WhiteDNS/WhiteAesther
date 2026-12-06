import { test, expect, type Page } from '@playwright/test';
import { DEFAULT_PROFILE, IDLE_SNAPSHOT } from '../src/types';
import path from 'node:path';

type MockState = 'idle' | 'scanning' | 'connected';

async function boot(
  page: Page,
  options: { state: MockState; language: 'en' | 'fa'; viewport: { width: number; height: number } },
) {
  await page.route('https://api.github.com/**', route => route.fulfill({ status: 503, body: '' }));
  await page.addInitScript(({ profile, idle, mockState, language }) => {
    localStorage.setItem('whiteaesther.mode', 'simple');
    localStorage.setItem('whiteaesther.language', language);
    const state = window as any;
    state.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} };
    state.__TAURI_INTERNALS__ = {
      transformCallback: () => 1,
      invoke: async (command: string, args: any) => {
        if (command === 'load_profile') return profile;
        if (command === 'core_status') {
          if (mockState === 'scanning') {
            return {
              ...idle,
              state: 'scanning',
              transport: 'masque-h3',
              attempt: 1,
              maxAttempts: 8,
              statusMessage: 'Searching for a working connection',
            };
          }
          if (mockState === 'connected') {
            return {
              ...idle,
              state: 'connected',
              transport: 'masque-h3',
              postQuantum: true,
              endpoint: 'NL',
              latencyMs: 120,
              startedAt: Date.now() - 70_000,
            };
          }
          return idle;
        }
        if (command === 'core_logs') return [];
        if (command === 'runtime_info') return { os: 'windows', arch: 'x86_64' };
        if (command === 'probe_core') return { available: true, path: 'aether.exe', version: 'aether 2.4.0', message: 'Ready' };
        if (command === 'probe_latency') return 120;
        if (command === 'chain_status') return { running: false, address: null };
        if (command === 'exit_info') return { ip: '203.0.113.10', country: 'NL', warp: true, chained: false };
        if (command === 'save_profile') return args.profile;
        if (command === 'carriers_available') return ['aether', 'psiphon', 'tor'];
        if (command === 'psiphon_status') return { state: 'idle', availableRegions: [] };
        if (command === 'tor_status') return { state: 'idle', bootstrap: 0 };
        if (command === 'lan_share_status') return { running: false, address: null, open: false };
        if (command.startsWith('plugin:event|')) return 1;
        return false;
      },
    };
  }, { profile: DEFAULT_PROFILE, idle: IDLE_SNAPSHOT, mockState: options.state, language: options.language });

  await page.setViewportSize(options.viewport);
  await page.goto('/');
}

async function maybeCapture(page: Page, filename: string) {
  const dir = process.env.CAPTURE_SCREENSHOT_DIR;
  if (!dir) return;
  await page.screenshot({ path: path.join(dir, filename) });
}

for (const viewport of [{ width: 683, height: 640 }, { width: 640, height: 560 }]) {
  for (const language of ['en', 'fa'] as const) {
    test(`searching layout stacks cleanly without overflow at ${viewport.width}x${viewport.height} (${language})`, async ({ page }) => {
      await boot(page, { state: 'scanning', language, viewport });

      const progress = page.getByRole('progressbar');
      await expect(progress).toBeVisible();

      const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
      expect(scrollWidth).toBeLessThanOrEqual(viewport.width);

      // The Searching card sits inside the middle column and has comfortable width.
      const card = progress.locator('..');
      const cardBox = await card.boundingBox();
      expect(cardBox).not.toBeNull();
      expect(cardBox!.width).toBeGreaterThanOrEqual(500);
      expect(await card.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);

      // Green MASQUE hint box text must stay inside its bordered box.
      const hintBox = card.locator('div.border-primary\\/25');
      await expect(hintBox).toBeVisible();
      const bounds = await hintBox.evaluate((el) => {
        const box = el.getBoundingClientRect();
        const text = el.querySelector('span')?.getBoundingClientRect();
        return { box, text };
      });
      expect(bounds.text).toBeTruthy();
      expect(bounds.text!.right).toBeLessThanOrEqual(bounds.box.right + 1);
      expect(bounds.text!.left).toBeGreaterThanOrEqual(bounds.box.left - 1);

      // Connect aside stacks above the Searching card and fits within viewport width.
      const asideBox = await page.locator('aside').boundingBox();
      expect(asideBox).not.toBeNull();
      expect(asideBox!.x + asideBox!.width).toBeLessThanOrEqual(viewport.width + 1);
      expect(asideBox!.y + asideBox!.height).toBeLessThanOrEqual(cardBox!.y + 1);

      // Footer stays single-line at 34px and keeps AGPL-3.0 + repo visible.
      const footer = page.locator('footer');
      const footerBox = await footer.boundingBox();
      expect(footerBox).not.toBeNull();
      expect(footerBox!.height).toBeLessThanOrEqual(36);
      await expect(footer.getByText('AGPL-3.0', { exact: true })).toBeVisible();
      await expect(footer.getByText('github.com/WhiteDNS/WhiteAesther', { exact: true })).toBeVisible();
      const versionHeight = await footer.getByText(/^WhiteAesther\s/).evaluate(el => el.getBoundingClientRect().height);
      const agplHeight = await footer.getByText('AGPL-3.0', { exact: true }).evaluate(el => el.getBoundingClientRect().height);
      expect(versionHeight).toBeLessThanOrEqual(22);
      expect(agplHeight).toBeLessThanOrEqual(22);

      if (viewport.width === 683) {
        await maybeCapture(page, `searching-${language}-683x640.png`);
      }
    });
  }

  test(`connected layout keeps all controls reachable at ${viewport.width}x${viewport.height}`, async ({ page }) => {
    await boot(page, { state: 'connected', language: 'en', viewport });
    await expect(page.getByRole('img', { name: 'Round-trip through the tunnel over the last eighty seconds' })).toBeVisible();

    const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(scrollWidth).toBeLessThanOrEqual(viewport.width);

    const scroller = page.locator('main > div');
    const switches = page.getByRole('switch');
    const picker = page.getByRole('button', { name: /This app only/ });

    const controlsBottom = await switches.last().evaluate(el => el.getBoundingClientRect().bottom);
    const pickerTop = await picker.evaluate(el => el.getBoundingClientRect().top);
    expect(pickerTop).toBeGreaterThan(controlsBottom);

    await scroller.evaluate(el => { el.scrollTop = el.scrollHeight; });
    await expect(picker).toBeInViewport({ ratio: 1 });
    await expect(switches.last()).toBeInViewport({ ratio: 1 });

    if (viewport.width === 683) {
      await scroller.evaluate(el => { el.scrollTop = 0; });
      await maybeCapture(page, 'connected-en-683x640.png');
    }
  });
}

for (const viewport of [{ width: 640, height: 600 }, { width: 683, height: 640 }]) {
  test(`advanced settings open and close cleanly at ${viewport.width}x${viewport.height}`, async ({ page }) => {
    await boot(page, { state: 'idle', language: 'en', viewport });

    const toggle = page.locator('main button[aria-expanded]');
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');

    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');

    const nav = page.getByRole('navigation', { name: 'Settings sections' });
    const heading = page.getByRole('heading', { level: 2, name: 'Status' });
    await expect(nav).toBeVisible();
    await expect(heading).toBeVisible();

    const toggleBox = await toggle.boundingBox();
    const navBox = await nav.boundingBox();
    expect(navBox!.y).toBeGreaterThanOrEqual(toggleBox!.y + toggleBox!.height - 1);

    const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(scrollWidth).toBeLessThanOrEqual(viewport.width);

    if (viewport.width === 683) {
      await maybeCapture(page, 'advanced-en-683x640.png');
    }

    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await expect(page.locator('main [inert]')).toHaveCount(1);
  });
}

test('wide desktop 1340x860 keeps the 3-column horizontal layout', async ({ page }) => {
  const viewport = { width: 1340, height: 860 };
  await boot(page, { state: 'scanning', language: 'en', viewport });

  const progress = page.getByRole('progressbar');
  await expect(progress).toBeVisible();

  const tabBox = await page.locator('main button[aria-expanded]').boundingBox();
  const cardBox = await progress.locator('..').boundingBox();
  const asideBox = await page.locator('aside').boundingBox();

  expect(tabBox).not.toBeNull();
  expect(cardBox).not.toBeNull();
  expect(asideBox).not.toBeNull();

  expect(tabBox!.x + tabBox!.width).toBeLessThanOrEqual(cardBox!.x + 1);
  expect(cardBox!.x + cardBox!.width).toBeLessThanOrEqual(asideBox!.x + 1);

  await maybeCapture(page, 'searching-en-1340x860.png');
});

for (const viewport of [{ width: 640, height: 600 }, { width: 683, height: 640 }]) {
  test(`advanced routes section wraps cleanly with sticky header & scroll-driven animations at ${viewport.width}x${viewport.height}`, async ({ page }) => {
    await boot(page, { state: 'idle', language: 'en', viewport });

    await page.locator('main button[aria-expanded]').click();
    await page.getByRole('button', { name: 'Routes & transports', exact: true }).click();
    await expect(page.getByRole('heading', { level: 2, name: 'Routes & transports' })).toBeVisible();

    const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(scrollWidth).toBeLessThanOrEqual(viewport.width);

    const pane = page.locator('main nav + div');
    expect(await pane.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);

    // Check scroll-driven timelines are attached on progress bar, sticky header, and reveal cards.
    const timelines = await pane.evaluate((el) => {
      const styleOf = (sel: string) => {
        const node = el.querySelector(sel);
        return node ? (getComputedStyle(node) as unknown as Record<string, string>).animationTimeline : null;
      };
      return {
        progress: styleOf('.scroll-progress-bar'),
        header: styleOf('.scroll-header'),
        card: styleOf('.scroll-reveal-children > *'),
      };
    });
    expect(timelines.progress).not.toBeNull();
    expect(timelines.progress).not.toBe('auto');
    expect(timelines.header).not.toBeNull();
    expect(timelines.header).not.toBe('auto');
    expect(timelines.card).not.toBeNull();
    expect(timelines.card).not.toBe('auto');

    if (viewport.width === 683) {
      await maybeCapture(page, 'routes-en-683x640-top.png');
    }

    const header = pane.locator('.scroll-header');
    const headerTopBefore = await header.evaluate(el => el.getBoundingClientRect().top);

    await pane.evaluate(el => { el.scrollTop = 260; });
    await expect.poll(() => pane.evaluate(el => el.scrollTop)).toBeGreaterThanOrEqual(200);

    const headerTopAfter = await header.evaluate(el => el.getBoundingClientRect().top);
    expect(Math.abs(headerTopAfter - headerTopBefore)).toBeLessThanOrEqual(2);

    const saveBtn = header.getByRole('button', { name: 'Save profile', exact: true });
    await expect(saveBtn).toBeInViewport({ ratio: 1 });
    await saveBtn.click();
    await expect(page.getByText('Profile saved', { exact: true })).toBeVisible();

    if (viewport.width === 683) {
      await maybeCapture(page, 'routes-en-683x640-scrolled.png');
    }
  });
}

test('prefers-reduced-motion disables scroll-driven animations cleanly', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await boot(page, { state: 'idle', language: 'en', viewport: { width: 683, height: 640 } });

  await page.locator('main button[aria-expanded]').click();
  await page.getByRole('button', { name: 'Routes & transports', exact: true }).click();
  await expect(page.getByRole('heading', { level: 2, name: 'Routes & transports' })).toBeVisible();

  const pane = page.locator('main nav + div');
  const animations = await pane.evaluate((el) => {
    const animName = (sel: string) => {
      const node = el.querySelector(sel);
      return node ? getComputedStyle(node).animationName : null;
    };
    return {
      progress: animName('.scroll-progress-bar'),
      header: animName('.scroll-header'),
      card: animName('.scroll-reveal-children > *'),
    };
  });
  expect(animations.progress).toBe('none');
  expect(animations.header).toBe('none');
  expect(animations.card).toBe('none');
});
