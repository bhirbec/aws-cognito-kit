import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Locator, type Page } from '@playwright/test';

/* What only a browser can tell: how the forms are laid out, whether their colours can be read,
   where keyboard focus shows, and that the stylesheet and the page leave each other alone. The
   checks read computed styles and geometry rather than compare pictures; the screenshots saved
   along the way are for people. */

const THEMES = ['default', 'arcade'] as const;
const SCHEMES = ['light', 'dark'] as const;

const open = (page: Page, query: Record<string, string> = {}) =>
  page.goto(`/?${new URLSearchParams(query)}`).then(() => page.getByRole('form', { name: 'Sign in' }).waitFor());

const css = (locator: Locator, ...properties: string[]): Promise<Record<string, string>> =>
  locator.evaluate((element, properties) => {
    const style = getComputedStyle(element);
    return Object.fromEntries(properties.map((p) => [p, style.getPropertyValue(p)]));
  }, properties);

const signIn = (page: Page) => page.getByRole('form', { name: 'Sign in' });

for (const theme of THEMES) {
  for (const scheme of SCHEMES) {
    test(`${theme} theme, ${scheme}: every form passes axe, colour contrast included`, async ({ page }, testInfo) => {
      await open(page, { theme, scheme });
      // Put the forms in the states that add colours: errors, and a filled-in rule list.
      await signIn(page).getByRole('button', { name: 'Sign in' }).click();
      await page.getByRole('form', { name: 'Create your account' }).getByLabel('Password', { exact: true }).fill('Abcdefg1');
      await page.getByRole('form', { name: 'Reset your password' }).getByRole('button', { name: 'Send code' }).click();

      // The cast bridges two copies of Playwright's types: axe's own and the pinned runner's.
      const results = await new AxeBuilder({ page: page as never }).include('.ack-root').analyze();
      expect(results.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(' | ')}`)).toEqual([]);
      expect(results.passes.map((p) => p.id)).toContain('color-contrast');
      await page.screenshot({ path: testInfo.outputPath(`forms-${theme}-${scheme}.png`), fullPage: true });
    });
  }
}

test('the two themes are one component API: the same markup, different variables', async ({ page }) => {
  const markup = async (theme: string) => {
    await open(page, { theme });
    const html = await signIn(page).evaluate((form) => form.outerHTML);
    return html.replace(/ theme-arcade/g, '').replace(/:r[0-9a-z]+:/g, ':id:');
  };
  expect(await markup('arcade')).toBe(await markup('default'));

  await open(page, { theme: 'default', scheme: 'light' });
  const plain = await css(signIn(page).getByRole('button', { name: 'Sign in' }), 'background-color', 'border-radius', 'font-family');
  await open(page, { theme: 'arcade', scheme: 'light' });
  const arcade = await css(signIn(page).getByRole('button', { name: 'Sign in' }), 'background-color', 'border-radius', 'font-family');
  expect(plain).toEqual({ 'background-color': 'rgb(29, 91, 216)', 'border-radius': '8px', 'font-family': expect.stringContaining('system-ui') });
  expect(arcade).toEqual({ 'background-color': 'rgb(106, 27, 209)', 'border-radius': '0px', 'font-family': expect.stringContaining('Courier New') });
});

test('the palette follows the page, an ancestor, or the form itself, in that order of closeness', async ({ page }) => {
  await open(page, { scheme: 'light' });
  const background = (form: Locator) => css(form, 'background-color').then((s) => s['background-color']);
  expect(await background(signIn(page))).toBe('rgb(255, 255, 255)');
  // An island marked data-ack-theme="dark" on a light page.
  expect(await background(page.getByRole('form', { name: 'Always dark' }))).toBe('rgb(23, 25, 30)');

  await open(page, { scheme: 'dark' });
  expect(await background(signIn(page))).toBe('rgb(23, 25, 30)');

  // With nothing said, the form follows the device, because this page does.
  await page.emulateMedia({ colorScheme: 'dark' });
  await open(page);
  expect(await background(signIn(page))).toBe('rgb(23, 25, 30)');
  await page.emulateMedia({ colorScheme: 'light' });
  expect(await background(signIn(page))).toBe('rgb(255, 255, 255)');
});

test('a variable set on any ancestor themes the forms below it, and a slot class overrides one part', async ({ page }) => {
  await open(page, { scheme: 'light' });
  const tinted = page.getByRole('form', { name: 'Tinted by an ancestor' }).getByRole('button', { name: 'Sign in' });
  expect((await css(tinted, 'background-color'))['background-color']).toBe('rgb(180, 83, 9)');
  expect((await css(signIn(page).getByRole('button', { name: 'Sign in' }), 'background-color'))['background-color']).toBe('rgb(29, 91, 216)');

  const pill = page.getByRole('button', { name: 'Send code' });
  expect((await css(pill, 'border-radius'))['border-radius']).toBe('999px');
  await expect(pill).toHaveClass('ack-button pill-button');
});

test('fits a phone: no sideways scroll, comfortable targets, no zoom on focus', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 320, height: 700 });
  await open(page, { scheme: 'light' });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  for (const form of await page.locator('.ack-root').all()) {
    const box = (await form.boundingBox())!;
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(320);
  }
  const input = signIn(page).getByLabel('Email');
  expect((await input.boundingBox())!.height).toBeGreaterThanOrEqual(44);
  expect((await signIn(page).getByRole('button', { name: 'Sign in' }).boundingBox())!.height).toBeGreaterThanOrEqual(44);
  expect(parseFloat((await css(input, 'font-size'))['font-size'])).toBeGreaterThanOrEqual(16); // below 16px iOS zooms the page
  await page.screenshot({ path: testInfo.outputPath('forms-phone.png'), fullPage: true });

  await page.setViewportSize({ width: 1280, height: 800 });
  expect((await signIn(page).boundingBox())!.width).toBeLessThanOrEqual(384); // --ack-max-width, 24rem
});

test('keyboard focus is visible, and a mouse click does not draw the ring', async ({ page }) => {
  await open(page, { scheme: 'light' });
  const email = signIn(page).getByLabel('Email');
  const submit = signIn(page).getByRole('button', { name: 'Sign in' });
  const toggle = signIn(page).locator('.ack-toggle'); // its name flips between Show and Hide

  await email.focus();
  expect(await css(email, 'outline-style', 'outline-width')).toEqual({ 'outline-style': 'solid', 'outline-width': '2px' });
  await page.keyboard.press('Tab'); // password
  await page.keyboard.press('Tab'); // show/hide
  await expect(toggle).toBeFocused();
  expect((await css(toggle, 'outline-style'))['outline-style']).toBe('solid');
  await page.keyboard.press('Tab');
  await expect(submit).toBeFocused();
  expect(await css(submit, 'outline-style', 'outline-width')).toEqual({ 'outline-style': 'solid', 'outline-width': '2px' });

  // A mouse user gets no ring: it is a keyboard aid, not decoration.
  await page.getByRole('heading', { name: 'Create your account' }).click();
  await toggle.click();
  await expect(toggle).toBeFocused();
  expect((await css(toggle, 'outline-style'))['outline-style']).toBe('none');
});

test('forced colours keep the fields outlined', async ({ page }) => {
  await page.emulateMedia({ forcedColors: 'active' });
  await open(page);
  const border = await css(signIn(page).getByLabel('Email'), 'border-top-style', 'border-top-width');
  expect(border).toEqual({ 'border-top-style': 'solid', 'border-top-width': '1px' });
});

const SURFACE = [
  'margin-top', 'padding-top', 'padding-left', 'border-top-width', 'border-top-style', 'border-top-color', 'border-radius',
  'background-color', 'color', 'font-family', 'font-size', 'font-style', 'font-weight', 'letter-spacing',
  'text-transform', 'text-decoration-line', 'box-sizing', 'height', 'width', 'display', 'outline-style', 'cursor',
];

test('the stylesheet touches nothing outside the forms', async ({ page }) => {
  const native = async (query: Record<string, string>) => {
    await open(page, query);
    return {
      button: await css(page.locator('#native-button'), ...SURFACE),
      input: await css(page.locator('#native-input'), ...SURFACE),
      link: await css(page.locator('#native-link'), ...SURFACE),
      // The body grows with the styled forms inside it; everything else about it must hold.
      body: await css(page.locator('body'), ...SURFACE.filter((p) => p !== 'height' && p !== 'width')),
    };
  };
  const without = await native({ kit: '0', scheme: 'light' });
  const withKit = await native({ scheme: 'light' });
  expect(withKit).toEqual(without);
  // And with the stylesheet left out, the forms are plain but still there.
  await open(page, { kit: '0' });
  await expect(signIn(page).getByLabel('Email')).toBeVisible();
});

test('a page that styles bare elements does not get into the forms', async ({ page }, testInfo) => {
  const parts = async (query: Record<string, string>) => {
    await open(page, query);
    const form = signIn(page);
    await form.getByRole('button', { name: 'Sign in' }).click(); // show the errors too
    return {
      title: await css(form.getByRole('heading'), ...SURFACE),
      label: await css(form.locator('.ack-label').first(), ...SURFACE),
      input: await css(form.getByLabel('Email'), ...SURFACE),
      error: await css(form.locator('.ack-error').first(), ...SURFACE),
      toggle: await css(form.getByRole('button', { name: 'Show' }), ...SURFACE),
      button: await css(form.getByRole('button', { name: 'Sign in' }), ...SURFACE),
      rule: await css(page.locator('.ack-rule').first(), ...SURFACE),
    };
  };
  const clean = await parts({ scheme: 'light' });
  const hostile = await parts({ scheme: 'light', hostile: '1' });
  await page.screenshot({ path: testInfo.outputPath('forms-on-a-hostile-page.png'), fullPage: true });
  expect(hostile).toEqual(clean);
  // The page's own controls did take the page's styles: the rules were real.
  expect(await css(page.locator('#native-button'), 'text-transform', 'border-top-style')).toEqual({
    'text-transform': 'uppercase', 'border-top-style': 'dashed',
  });
});

test('the demo signs in to its in-memory service, start to finish', async ({ page }) => {
  await open(page);
  await expect(page.getByTestId('state')).toHaveText('anonymous');
  await signIn(page).getByLabel('Email').fill('demo@example.com');
  await signIn(page).getByLabel('Password').fill('Demo-pass-1');
  await signIn(page).getByLabel('Password').press('Enter');
  await expect(page.getByTestId('state')).toHaveText('authenticated (demo@example.com)');
});

test('Continue with Google keeps Google\'s colours in each scheme, a visible focus ring, and a busy state', async ({ page }) => {
  for (const [scheme, background, color] of [
    ['light', 'rgb(255, 255, 255)', 'rgb(31, 31, 31)'],
    ['dark', 'rgb(19, 19, 20)', 'rgb(227, 227, 227)'],
  ]) {
    await open(page, { scheme });
    const google = signIn(page).getByRole('button', { name: 'Continue with Google' });
    expect(await css(google, 'background-color', 'color')).toEqual({ 'background-color': background, color });
    await google.focus();
    expect(await css(google, 'outline-style', 'outline-width')).toEqual({ 'outline-style': 'solid', 'outline-width': '2px' });
  }
  const google = signIn(page).getByRole('button', { name: 'Continue with Google' });
  expect((await google.boundingBox())!.height).toBeGreaterThanOrEqual(44);
  await google.click();
  // The in-memory service stays on the page: the button says it is leaving.
  await expect(signIn(page).getByRole('button', { name: 'Opening Google…' })).toHaveAttribute('aria-disabled', 'true');
});
