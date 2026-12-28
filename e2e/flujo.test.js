import { existsSync } from 'node:fs';
import { chromium } from 'playwright-core';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { PASSWORD, startApp } from '../api/test/helpers.js';

const PORT = 4173;
const ORIGIN = `http://localhost:${PORT}`;

let t, server, browser;
const errors = [];

beforeAll(async () => {
  if (!existsSync('web/dist/index.html')) throw new Error('Primero ejecuta npm run build');
  t = await startApp({ APP_ORIGIN: ORIGIN });
  server = t.app.listen(PORT);
  browser = await chromium.launch({ channel: 'chrome', args: process.env.CI ? ['--no-sandbox'] : [] });
});
afterAll(async () => {
  await browser?.close();
  server?.close();
  await t?.stop();
});

async function login(user, password = PASSWORD) {
  const context = await browser.newContext({ locale: 'es-CL' });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on('pageerror', (error) => errors.push(error.message));
  await page.goto(ORIGIN);
  await page.getByLabel('Correo').fill(user.email);
  await page.getByLabel('Contraseña').fill(password);
  await page.getByRole('button', { name: 'Iniciar sesión' }).click();
  await page.getByRole('heading', { name: 'Resumen' }).waitFor();
  return page;
}

async function transition(page, action, note) {
  await page.getByRole('button', { name: action }).click();
  const dialog = page.getByRole('dialog');
  if (note) await dialog.getByLabel('Justificación').fill(note);
  await dialog.getByRole('button', { name: action }).click();
  await dialog.waitFor({ state: 'detached' });
}

it('un hallazgo se registra, se corrige y lo cierra otra persona', async () => {
  const admin = await login(await t.addUser('admin'));
  const developer = await login(await t.addUser('developer', { name: 'Camila Torres' }));

  await admin.getByRole('link', { name: 'Activos' }).click();
  await admin.getByRole('button', { name: 'Registrar activo' }).click();
  await admin.getByRole('dialog').getByLabel('Nombre').fill('Tienda');
  await admin.getByRole('button', { name: 'Guardar activo' }).click();

  await admin.getByRole('link', { name: 'Hallazgos' }).click();
  await admin.getByRole('link', { name: 'Registrar hallazgo' }).click();
  // El título se debe mostrar como texto, nunca interpretarse como HTML.
  const title = '<img src=x onerror="throw Error(1)"> en el buscador';
  await admin.getByLabel('Título').fill(title);
  await admin.getByLabel('Activo').selectOption('Tienda (Producción)');
  await admin.getByLabel('Responsable').selectOption('Camila Torres (Desarrollo)');
  for (const metric of ['Confidencialidad', 'Integridad', 'Disponibilidad']) {
    await admin.getByRole('radiogroup', { name: metric }).getByLabel('Total').check();
  }
  expect(await admin.locator('.cvss-result').innerText()).toContain('9.8');
  await admin.getByLabel('Descripción').fill('Pasos para reproducirlo');
  await admin.getByRole('button', { name: 'Registrar hallazgo' }).click();
  await admin.getByRole('heading', { name: title }).waitFor();

  await developer.goto(admin.url());
  await transition(developer, 'Comenzar');
  await transition(developer, 'Marcar como corregido', 'Se escapa la salida');
  expect(await developer.getByRole('button', { name: 'Verificar y cerrar' }).count()).toBe(0);

  await admin.reload();
  await transition(admin, 'Verificar y cerrar');
  await admin.locator('.facts').getByText('Cerrado', { exact: true }).first().waitFor();

  await admin.getByRole('link', { name: 'Auditoría' }).click();
  await admin.getByRole('button', { name: 'Comprobar integridad' }).click();
  await admin.getByText('Registro íntegro').waitFor();

  await admin.getByRole('button', { name: 'Salir' }).click();
  await admin.getByRole('button', { name: 'Iniciar sesión' }).waitFor();
  expect(errors).toEqual([]);
}, 60_000);
