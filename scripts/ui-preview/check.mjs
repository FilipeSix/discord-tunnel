import { chromium, webkit } from '/tmp/discord-ui-tools/node_modules/playwright/index.mjs';
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';

await fs.mkdir('ui-screenshots', { recursive: true });
const reports = [];
for (const [name, engine, platform] of [['chromium', chromium, 'windows'], ['webkit', webkit, 'linux']]) {
  const browser = await engine.launch();
  const context = await browser.newContext({ viewport: { width: 480, height: 820 }, deviceScaleFactor: 1 });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  async function open(state = 'disconnected') {
    await page.goto('http://127.0.0.1:5178/scripts/ui-preview/index.html?platform=' + platform + '&state=' + state);
    await page.getByRole('heading', { name: 'Discord Tunnel' }).waitFor();
    await page.waitForFunction(() => getComputedStyle(document.querySelector('.app-shell')).opacity === '1');
  }
  async function geometry(label) {
    const result = await page.evaluate(() => {
      const power = document.querySelector('.power-btn').getBoundingClientRect();
      return {
        width: innerWidth, height: innerHeight, scrollWidth: document.documentElement.scrollWidth,
        scrollHeight: document.documentElement.scrollHeight, powerWidth: power.width, powerHeight: power.height,
        infiniteAnimations: document.getAnimations().filter(a => a.effect.getTiming().iterations === Infinity).length,
      };
    });
    assert(result.scrollWidth <= result.width + 1, label + ': horizontal overflow');
    assert(Math.abs(result.powerWidth - result.powerHeight) < 1, label + ': connection button is not circular');
    reports.push({ browser: name, label, ...result });
    return result;
  }
  for (const state of ['disconnected', 'connected', 'connecting', 'error']) {
    await open(state);
    const result = await geometry(state);
    assert.equal(result.infiniteAnimations, state === 'connecting' ? 2 : 0, state + ': idle animation budget changed');
    await page.screenshot({ path: 'ui-screenshots/' + name + '-' + platform + '-' + state + '.png', fullPage: true, animations: 'disabled' });
  }
  await open();
  await page.getByRole('button', { name: /^Conectar$/ }).click();
  await page.getByRole('heading', { name: 'Conexão ativa' }).waitFor();
  await page.getByRole('button', { name: /^Desconectar$/ }).click();
  await page.getByRole('heading', { name: 'Pronto para conectar' }).waitFor();
  await page.getByRole('button', { name: 'Servidores', exact: true }).click();
  await page.getByRole('dialog', { name: 'Servidores gratuitos' }).waitFor();
  await page.screenshot({ path: 'ui-screenshots/' + name + '-servers.png', animations: 'disabled' });
  await page.getByRole('button', { name: 'Fechar', exact: true }).click();
  await page.getByText('Preferências', { exact: true }).click();
  await page.getByRole('button', { name: 'Perfis WireGuard: importar .conf' }).click();
  await page.getByRole('dialog', { name: 'Importar WireGuard' }).waitFor();
  const backdrop = await page.getByRole('dialog', { name: 'Importar WireGuard' }).boundingBox();
  assert(backdrop && Math.abs(backdrop.y) < 1 && Math.abs(backdrop.height - 820) < 1, 'Dialogs must cover the viewport even after scrolling preferences');
  await page.screenshot({ path: 'ui-screenshots/' + name + '-profiles.png', animations: 'disabled' });
  await page.keyboard.press('Escape');
  await page.getByRole('dialog', { name: 'Importar WireGuard' }).waitFor({ state: 'hidden' });
  await page.getByRole('button', { name: 'Logs de diagnóstico' }).click();
  await page.getByRole('dialog').waitFor();
  await page.screenshot({ path: 'ui-screenshots/' + name + '-logs.png', animations: 'disabled' });
  await page.keyboard.press('Escape');
  for (const viewport of [{ width: 440, height: 620 }, { width: 360, height: 740 }, { width: 900, height: 900 }]) {
    await page.setViewportSize(viewport);
    await open();
    await geometry('viewport-' + viewport.width);
  }
  await page.setViewportSize({ width: 480, height: 820 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await open('connecting');
  assert.equal((await geometry('reduced-motion')).infiniteAnimations, 0);
  await open('disconnected');
  await page.getByRole('button', { name: 'Logs de diagnóstico' }).focus();
  const focus = await page.getByRole('button', { name: 'Logs de diagnóstico' }).evaluate(e => getComputedStyle(e).outlineStyle);
  assert.equal(focus, 'solid', 'Keyboard focus must remain visible');
  assert.deepEqual(errors, [], name + ': browser errors');
  await browser.close();
}
await fs.writeFile('ui-screenshots/report.json', JSON.stringify(reports, null, 2));
console.log(JSON.stringify(reports, null, 2));
// This screenshot contains only this fixture's simulated data. It permits visual
// inspection through read-only CI log tools when local browser control is unavailable.
console.log('UI_PREVIEW_PNG_BASE64=' + (await fs.readFile('ui-screenshots/chromium-windows-disconnected.png')).toString('base64'));
console.log('UI_CONNECTED_PNG_BASE64=' + (await fs.readFile('ui-screenshots/webkit-linux-connected.png')).toString('base64'));

console.log('UI_SERVERS_PNG_BASE64=' + (await fs.readFile('ui-screenshots/chromium-servers.png')).toString('base64'));
console.log('UI_PROFILES_PNG_BASE64=' + (await fs.readFile('ui-screenshots/chromium-profiles.png')).toString('base64'));
