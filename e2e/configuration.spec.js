/*
 * Configuration page, driven in a browser on a real Splunk. Each save is read
 * back from splunkd's raw configs/conf-* endpoint and the token from
 * storage/passwords, neither of which the page or the add-on's handlers read.
 * The build points the add-on at the compose mock (local/cloudflare_api_base),
 * which accepts tokens that start "cftok".
 */
const path = require('path');
const { test, expect } = require('@playwright/test');
const ucc = require('./ucc/ucc-helpers');

const GC = ucc.loadGlobalConfig(path.join(__dirname, '..'));
const APP = GC.meta.name;
const ROOT = GC.meta.restRoot.toLowerCase();
const ACCOUNT_CONF = `${ROOT}_account`;
const SETTINGS_CONF = `${ROOT}_settings`;
const PAGE_TITLE = GC.pages.configuration.title;
const tab = (name) => ucc.configTab(GC, name);

// Visible label -> conf key, written out rather than looked up in
// globalConfig.json, so a remapped field cannot move the lookup with it.
const ACCOUNT = { name: 'Name', api_token: 'API token' };
const LOGGING = { loglevel: 'Log level' };

let rest;
let savedLevel;

test.beforeAll(async () => {
    rest = await ucc.restClient();
    const s = await rest.confStanza(APP, SETTINGS_CONF, 'logging');
    savedLevel = (s && s.loglevel) || 'INFO';
});

test.afterAll(async () => {
    await rest.setConf(APP, SETTINGS_CONF, 'logging', { loglevel: savedLevel });
    await rest.dispose();
});

test.beforeEach(async ({ page }) => {
    await ucc.login(page);
});

test('Configuration page loads every tab without app errors', async ({ page }) => {
    const errs = ucc.watchAppErrors(page, APP);
    await ucc.gotoUccPage(page, APP, 'configuration', PAGE_TITLE);
    await ucc.openTab(page, ucc.tabTitle(tab('account')));
    await expect(page.getByRole('button', { name: 'Add', exact: true })).toBeVisible();
    await ucc.openTab(page, ucc.tabTitle(tab('logging')));
    await expect(ucc.controlGroup(page, LOGGING.loglevel)).toBeVisible();
    errs.assertNone();
});

test('Logging tab saves the chosen level and it survives a reload', async ({ page }) => {
    await ucc.gotoUccPage(page, APP, 'configuration', PAGE_TITLE);
    await ucc.openTab(page, ucc.tabTitle(tab('logging')));
    const target = savedLevel === 'DEBUG' ? 'WARNING' : 'DEBUG';
    await ucc.selectOption(page, page, LOGGING.loglevel, target);
    expect(await ucc.saveConfigTab(page)).toBe(200);
    await ucc.expectConf(() => rest.confStanza(APP, SETTINGS_CONF, 'logging'),
        (c) => c && c.loglevel === target, `[logging] loglevel=${target} after Save`);
    await page.reload();
    await ucc.openTab(page, ucc.tabTitle(tab('logging')));
    await expect(ucc.controlGroup(page, LOGGING.loglevel)).toContainText(target);
});

test('account saves, survives a reload, and the token is masked everywhere', async ({ page }) => {
    const errs = ucc.watchAppErrors(page, APP);
    const name = `e2e_${Date.now().toString(36)}`;
    const secret = `cftok${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`;
    const check = { app: APP, conf: ACCOUNT_CONF, stanza: name, field: 'api_token', secret,
        handlerPath: `/servicesNS/nobody/${APP}/${ROOT}_account/${encodeURIComponent(name)}` };
    try {
        await ucc.gotoUccPage(page, APP, 'configuration', PAGE_TITLE);
        await ucc.openTab(page, ucc.tabTitle(tab('account')));
        await page.getByRole('button', { name: 'Add', exact: true }).click();
        const d = ucc.dialog(page);
        await expect(d).toBeVisible();
        await ucc.fillText(d, ACCOUNT.name, name);
        await ucc.fillText(d, ACCOUNT.api_token, secret);
        await ucc.submitDialog(page, 'Add');
        await expect(ucc.inputRow(page, name)).toBeVisible();
        await ucc.expectConf(() => rest.confStanza(APP, ACCOUNT_CONF, name), (c) => c !== null, `[${name}] created`);
        await ucc.expectSecretNotEchoed(page, rest, check);

        await page.reload();
        await ucc.openTab(page, ucc.tabTitle(tab('account')));
        await expect(ucc.inputRow(page, name)).toBeVisible();
        expect(await rest.confStanza(APP, ACCOUNT_CONF, name), 'account after reload').not.toBeNull();
        expect.soft(await ucc.domHolds(page, secret), 'token in the DOM after reload').toBe(false);

        await ucc.rowAction(page, name, 'Edit');
        const e = ucc.dialog(page);
        await expect(e).toBeVisible();
        expect.soft(await ucc.domHolds(page, secret), 'token in the edit dialog').toBe(false);
        await e.getByRole('button', { name: 'Cancel', exact: true }).click();
        errs.assertNone();
    } finally {
        await rest.del(`/servicesNS/nobody/${APP}/${ROOT}_account/${encodeURIComponent(name)}`);
    }
});

test('account: a token Cloudflare refuses is not saved', async ({ page }) => {
    const name = `e2e_bad_${Date.now().toString(36)}`;
    await ucc.gotoUccPage(page, APP, 'configuration', PAGE_TITLE);
    await ucc.openTab(page, ucc.tabTitle(tab('account')));
    await page.getByRole('button', { name: 'Add', exact: true }).click();
    const d = ucc.dialog(page);
    await ucc.fillText(d, ACCOUNT.name, name);
    await ucc.fillText(d, ACCOUNT.api_token, 'refusedbythemock0123456789');
    await d.getByRole('button', { name: 'Add', exact: true }).click();
    await expect(d.getByText(/Invalid API Token/).first()).toBeVisible({ timeout: 30000 });
    expect(await rest.confStanza(APP, ACCOUNT_CONF, name)).toBeNull();
    await d.getByRole('button', { name: 'Cancel', exact: true }).click();
});
