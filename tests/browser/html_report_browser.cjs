// Optional visual/interaction QA: NODE_PATH must resolve Playwright.
const { chromium } = require('playwright');
const { pathToFileURL } = require('url');
const path = require('path');
const fs = require('fs');
const assert = require('assert');

(async () => {
  const target = path.resolve(process.argv[2]);
  const output = path.resolve(process.argv[3]);
  fs.mkdirSync(output, { recursive: true });
  const browser = await chromium.launch({ headless: true, channel: process.env.HTML_REPORT_BROWSER_CHANNEL || undefined });
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1050 }, offline: true });
    const page = await context.newPage();
    const errors = [], external = [];
    page.on('pageerror', err => errors.push(err.message));
    page.on('request', req => { if (/^https?:/.test(req.url())) external.push(req.url()); });
    await page.goto(pathToFileURL(target).href);
    await page.screenshot({ path: path.join(output, 'overview.png') });
    assert(await page.locator('h1').innerText());
    assert.equal(await page.locator('.finding:visible').count(), 0);
    assert((await page.locator('.timeline-canvas .graph-link').count()) > 0);
    const timelineLink = page.locator('.timeline-canvas .graph-link').first();
    const timelineReference = await timelineLink.getAttribute('href');
    await timelineLink.click();
    assert.equal(await page.locator(timelineReference).evaluate(el => el.open), true);
    await page.locator('#timeline details').evaluateAll(items => items.forEach(el => { el.open = false; }));
    await page.locator('#timeline-details > summary').click();
    assert((await page.locator('.finding:visible').count()) <= 8);
    await page.locator('#explorer > details > summary').click();
    assert.equal(await page.locator('.process-row:visible').count(), 25);
    await page.locator('#suspicious-only').check();
    const relevant = page.locator('.finding:visible');
    assert((await relevant.count()) > 0);
    for (const item of await relevant.all()) assert.equal(await item.getAttribute('data-status'), 'suspicious');
    await page.locator('#reset-findings').click();
    await page.locator('#finding-search').fill('9999');
    assert((await page.locator('.finding:visible').count()) > 0);
    for (const item of await page.locator('.finding:visible').all()) assert((await item.textContent()).includes('9999'));
    await page.locator('#reset-findings').click();
    await page.locator('#more-processes').click();
    assert.equal(await page.locator('.process-row:visible').count(), 50);
    await page.locator('#process-search').fill('whoami');
    assert((await page.locator('.process-row:visible').count()) > 0);
    await page.locator('#process-search').fill('no-such-value-zzz');
    assert(await page.locator('#process-empty').isVisible());
    await page.locator('#process-search').fill('');
    const graphLink = page.locator('.graph-link').first();
    const reference = await graphLink.getAttribute('href');
    await graphLink.click();
    assert.equal(await page.locator(reference).evaluate(el => el.open), true);
    await page.locator('#attack-path > details').evaluate(el => { el.open = false; });
    await page.locator('#fit-graph').click();
    assert.equal(await page.locator('.graph-container svg').evaluate(el => el.style.minWidth), '0px');
    await page.locator('#attack-path').screenshot({ path: path.join(output, 'attack-path.png') });
    await page.locator('.timeline-canvas').screenshot({ path: path.join(output, 'timeline.png') });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.locator('h1').scrollIntoViewIfNeeded();
    const fits = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
    assert(fits, 'Mobile page must not overflow horizontally outside scrollable graph/table');
    await page.screenshot({ path: path.join(output, 'mobile.png') });
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log(JSON.stringify({ status: 'passed', checks: ['offline', 'timeline filters', 'pagination', 'process search', 'graph source expansion', 'mobile layout', 'no script errors', 'no external requests'], screenshots: output }));
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
