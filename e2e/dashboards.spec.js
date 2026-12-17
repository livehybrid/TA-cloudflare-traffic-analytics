/*
 * Every dashboard loads in a browser and shows no error banners. Runs after
 * the pytest suite, so the mock's events are in index=cloudflare.
 *
 * Two independent checks: the search jobs the page dispatches (read from the
 * network, as splunkd answered them) carry no ERROR or FATAL message, and the
 * rendered page shows none of Dashboard Studio's error texts. A positive
 * control asserts the page really dispatched its searches.
 */
const fs = require('fs');
const path = require('path');
const { test, expect } = require('@playwright/test');
const ucc = require('./ucc/ucc-helpers');

const GC = ucc.loadGlobalConfig(path.join(__dirname, '..'));
const APP = GC.meta.name;
const VIEWS = path.join(__dirname, '..', 'package', 'default', 'data', 'ui', 'views');
const DASHBOARDS = fs.readdirSync(VIEWS).filter((f) => /^cloudflare_.*\.xml$/.test(f)).map((f) => f.slice(0, -4));
const ERROR_TEXT = /Error in '|Unknown search command|Search failed|could not be found|Invalid argument|Error while/;

test.beforeEach(async ({ page }) => {
    await ucc.login(page);
});

test('twelve dashboards are shipped', () => {
    expect(DASHBOARDS.length).toBe(12);
});

for (const name of DASHBOARDS) {
    test(`dashboard ${name} loads with no errors`, async ({ page }) => {
        const errs = ucc.watchAppErrors(page, APP);
        const jobMessages = [];
        let dispatched = 0;
        page.on('response', async (resp) => {
            const url = resp.url();
            if (!/\/search\/(v2\/)?jobs/.test(url)) return;
            if (resp.request().method() === 'POST' && /\/jobs\/?(\?|$)/.test(url)) dispatched += 1;
            let body;
            try { body = await resp.json(); } catch (e) { return; }
            const msgs = [].concat(body.messages || [],
                ...((body.entry || []).map((e) => (e.content && e.content.messages) || [])));
            for (const m of msgs) {
                if (['ERROR', 'FATAL'].includes(String(m.type).toUpperCase())) jobMessages.push(`${m.type}: ${m.text}`);
            }
        });
        await page.goto(`/en-US/app/${APP}/${name}`);
        const label = fs.readFileSync(path.join(VIEWS, `${name}.xml`), 'utf8').match(/<label>([^<]+)<\/label>/)[1];
        await expect(page.getByText(label, { exact: true }).first()).toBeVisible({ timeout: 60000 });
        // Let every search dispatch and finish.
        await expect.poll(() => dispatched, { timeout: 60000, message: 'the dashboard dispatched no searches' })
            .toBeGreaterThan(1);
        await page.waitForLoadState('networkidle', { timeout: 60000 }).catch(() => {});
        await page.waitForTimeout(5000);
        expect(jobMessages, `search errors on ${name}`).toEqual([]);
        const text = await page.locator('body').innerText();
        expect(text.match(ERROR_TEXT), `error text on ${name}`).toBeNull();
        errs.assertNone();
    });
}
