/*
 * Inputs page: the 1.1.0 tick-boxes and their help text, the 1.0.0 defaults on a
 * new input, and the save-time refusal of a data set no chosen zone can provide.
 * What was saved is read back from splunkd's raw configs/conf-inputs endpoint,
 * which the page never uses. Runs after pytest, so the mock and the account
 * cfmock exist (the build points the add-on at the compose mock).
 */
const path = require('path');
const { test, expect } = require('@playwright/test');
const ucc = require('./ucc/ucc-helpers');

const GC = ucc.loadGlobalConfig(path.join(__dirname, '..'));
const APP = GC.meta.name;
const SERVICE = GC.pages.inputs.services.find((s) => s.name === 'cloudflare_traffic');
const PAGE_TITLE = GC.pages.inputs.title;

// Visible labels, written out (not looked up by field), so a remapped field cannot move the lookup.
const BOXES = {
    'Zone hourly totals': true, 'Exact dimensions': true, 'Sampled device breakdown': true,
    'Request details': false, 'Per-path requests': false, 'Include hostname with paths': false,
    'Web Analytics page views': false, 'Include referrer path': false,
    'Performance and Web Vitals': false, 'Availability events': false,
};
// What the help text must tell a user about the path sets before they turn them on.
const HELP = {
    'Per-path requests': /Stores each request PATH/,
    'Web Analytics page views': /Account Analytics Read/,
};

let rest;
let account;

test.beforeAll(async () => {
    rest = await ucc.restClient();
    account = `e2e_in_${Date.now().toString(36)}`;
    const r = await rest.post(`/servicesNS/nobody/${APP}/${GC.meta.restRoot}_account`,
        { name: account, api_token: `cftok${Math.random().toString(36).slice(2)}e2einputs` });
    expect([200, 201], `account for the input tests: ${r.body.slice(0, 200)}`).toContain(r.status);
});

test.afterAll(async () => {
    await rest.del(`/servicesNS/nobody/${APP}/${GC.meta.restRoot}_account/${account}`);
    await rest.dispose();
});

test.beforeEach(async ({ page }) => {
    await ucc.login(page);
});

const isChecked = async (scope, label) => {
    const box = ucc.controlGroup(scope, label).locator('[role="checkbox"], [role="switch"], input[type="checkbox"]').first();
    const aria = await box.getAttribute('aria-checked');
    return aria !== null ? aria === 'true' : box.isChecked();
};

test('the input dialog shows every data set with its default and help text', async ({ page }) => {
    const errs = ucc.watchAppErrors(page, APP);
    await ucc.gotoUccPage(page, APP, 'inputs', PAGE_TITLE);
    const d = await ucc.openCreateInput(page, SERVICE.title);
    for (const [label, on] of Object.entries(BOXES)) {
        await expect(ucc.controlGroup(d, label), label).toBeVisible();
        expect(await isChecked(d, label), `${label} default`).toBe(on);
    }
    for (const [label, re] of Object.entries(HELP)) {
        await expect(ucc.controlGroup(d, label)).toContainText(re);
    }
    for (const label of ['Granularity', 'First-run lookback (days)', 'Top paths per period', 'Path include regex',
        'Path exclude regex']) {
        await expect(ucc.controlGroup(d, label), label).toBeVisible();
    }
    await d.getByRole('button', { name: 'Cancel', exact: true }).click();
    errs.assertNone();
});

test('a data set no chosen zone provides is refused and nothing is saved', async ({ page }) => {
    const name = `e2e_refused_${Date.now().toString(36)}`;
    await ucc.gotoUccPage(page, APP, 'inputs', PAGE_TITLE);
    const d = await ucc.openCreateInput(page, SERVICE.title);
    await ucc.fillText(d, 'Name', name);
    await ucc.selectOption(page, d, 'Account', account);
    await ucc.fillText(d, 'Zones', 'echo.example');
    await ucc.setCheckbox(d, 'Per-path requests', true);
    await d.getByRole('button', { name: 'Add', exact: true }).click();
    await expect(d.getByText(/Per-path requests: not available for echo\.example/).first()).toBeVisible({ timeout: 60000 });
    expect(await rest.inputStanza(APP, 'cloudflare_traffic', name)).toBeNull();
    await d.getByRole('button', { name: 'Cancel', exact: true }).click();
});

test('an input with a new set saves, and the ticks are what the conf file holds', async ({ page }) => {
    const name = `e2e_ok_${Date.now().toString(36)}`;
    try {
        await ucc.gotoUccPage(page, APP, 'inputs', PAGE_TITLE);
        const d = await ucc.openCreateInput(page, SERVICE.title);
        await ucc.fillText(d, 'Name', name);
        await ucc.selectOption(page, d, 'Account', account);
        await ucc.fillText(d, 'Zones', 'alpha.example');
        await ucc.setCheckbox(d, 'Request details', true);
        await ucc.setCheckbox(d, 'Sampled device breakdown', false);
        await ucc.submitDialog(page, 'Add');
        const c = await ucc.expectConf(() => rest.inputStanza(APP, 'cloudflare_traffic', name), (x) => x !== null,
            `[cloudflare_traffic://${name}] saved`);
        expect(ucc.isTrue(c.include_request_details), 'include_request_details').toBe(true);
        expect(ucc.isTrue(c.include_device), 'include_device').toBe(false);
        expect(ucc.isTrue(c.include_paths || '0'), 'include_paths').toBe(false);
    } finally {
        await rest.deleteInput(APP, 'cloudflare_traffic', name);
        await rest.del(`/servicesNS/nobody/${APP}/${GC.meta.restRoot}_cloudflare_traffic/${name}`);
    }
});
