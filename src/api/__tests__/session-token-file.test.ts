/**
 * A server writes the token file once it has its port, and doesn't change one
 * that holds another server's token when it ends or fails to start. The Hermes
 * plugin picks up the server's current token by itself.
 *
 * Real servers in child processes under a scratch HOME, run as installed, and
 * the real plugin in python3. The token module's own steps are tested on the
 * module, in processes of their own. Tokens are compared, never printed.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { mkdirSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import WebSocket from 'ws';
import { freePort, send } from './support/raw-http.js';
import { end, JUDGED, requireBuiltServer, SharedHome, statusWith } from './support/shared-home.js';

const LIMIT = 120_000;
const BY_HAND = 'set-by-hand-0123456789-0123456789-abcdef';
const WORDS = 'some words  set by hand, "0123456789" \'abc\'';
const ANOTHER = 'another-server-0123456789-0123456789-abc';

let home: SharedHome;
beforeAll(requireBuiltServer);
beforeEach(() => {
  home = new SharedHome();
});
afterEach(() => home.remove(), LIMIT);

/** Signs in as the dashboard page does: asks the route, then uses the token for the API and the events. */
async function pageSignsIn(port: number): Promise<void> {
  const host = `localhost:${port}`;
  const answer = await send(port, { path: '/api/auth/session-token', host });
  const { token } = JSON.parse(answer.body) as { token: string };
  expect((await send(port, { path: '/api/stats', host, headers: ['Connection: close', `Authorization: Bearer ${token}`] })).status).toBe(200);
  const events = new WebSocket(`ws://${host}/ws/events?token=${token}`);
  const first = await new Promise((resolve) => {
    events.once('message', () => resolve('a message'));
    events.once('close', (code) => resolve(`closed with ${code}`));
    events.once('error', (error) => resolve(error.message));
  });
  events.terminate();
  expect(first).toBe('a message');
}

describe('the token file', () => {
  it('stays the first server\'s when a second start fails', async () => {
    const port = await freePort();
    await home.start(port);
    const token = home.token();
    expect(await statusWith(port, token)).toBe(200);
    if (process.platform !== 'win32') expect(statSync(home.tokenFile).mode & 0o777).toBe(0o600);

    const second = await home.startThatFails(port);
    expect(second.code).toBe(1);
    expect(second.output).toContain('already in use');
    expect(home.token() === token).toBe(true);
    expect(await statusWith(port, home.token())).toBe(200);
    expect(await home.judge(port)).toEqual(JUDGED);
    await pageSignsIn(port);

    const refused = await home.startThatFails(await freePort(), { SHIELDCORTEX_HOST: '0.0.0.0' });
    expect(refused.code).toBe(1);
    expect(refused.output).toContain('API bind blocked');
    expect(home.token() === token).toBe(true);
  }, LIMIT);

  it('holds the new token after a restart', async () => {
    const port = await freePort();
    const first = await home.start(port);
    const token = home.token();
    await end(first);
    await home.start(port);
    expect(home.token() === token).toBe(false);
    expect(await statusWith(port, home.token())).toBe(200);
    expect(await home.judge(port)).toEqual(JUDGED);
  }, LIMIT);

  it('is not changed by a server that ends while it holds another one\'s token', async () => {
    const port = await freePort();
    const first = await home.start(port);
    const other = await freePort();
    const second = await home.start(other);
    const seconds = home.token();
    expect(await statusWith(other, seconds)).toBe(200);
    expect(await home.judge(port)).toEqual(JUDGED);
    expect(await home.judge(other)).toEqual(JUDGED);

    await end(first);
    expect(home.token() === seconds).toBe(true);
    expect(await home.judge(other)).toEqual(JUDGED);
    await home.start(port);
    const firsts = home.token();
    expect(await statusWith(port, firsts)).toBe(200);
    expect(await home.judge(other)).toEqual(JUDGED);
    await end(second);
    expect(home.token() === firsts).toBe(true);
    expect(await home.judge(port)).toEqual(JUDGED);
  }, LIMIT);

  it('may be another server\'s, also after that one has ended, and the plugin goes on', async () => {
    const port = await freePort();
    await home.start(port);
    const other = await freePort();
    const second = await home.start(other);
    expect(await home.judge(port)).toEqual(JUDGED);
    await end(second);
    expect(await home.judge(port)).toEqual(JUDGED);
  }, LIMIT);

  it('may be missing or unreadable, and the plugin goes on', async () => {
    const port = await freePort();
    await home.start(port);
    unlinkSync(home.tokenFile);
    expect(await home.judge(port)).toEqual(JUDGED);
    writeFileSync(home.tokenFile, Buffer.from([0xff, 0xfe, 0x00, 0x80, 0xc3]));
    expect(await home.judge(port)).toEqual(JUDGED);
    writeFileSync(home.tokenFile, ANOTHER);
    expect(await home.judge(port)).toEqual(JUDGED);
    expect(home.token()).toBe(ANOTHER);
    expect(await home.judge(port, { SHIELDCORTEX_API_TOKEN: BY_HAND })).toEqual(JUDGED);
  }, LIMIT);

  it('ends the start when it can\'t be written', async () => {
    mkdirSync(home.tokenFile, { recursive: true });
    const { code, output } = await home.startThatFails(await freePort());
    expect(code).toBe(1);
    const lines = output.split('\n').filter((line) => line.includes('.api-token'));
    expect(lines).toEqual([expect.stringMatching(/^\[ShieldCortex\] Could not start: .*\.api-token \(E[A-Z]+\)\.$/)]);
    expect(output).not.toMatch(/^\s+at /m);
    expect(output).not.toMatch(/[0-9a-f]{64}/);
  }, LIMIT);

  it('isn\'t needed with a token set by hand', async () => {
    mkdirSync(home.tokenFile, { recursive: true });
    const port = await freePort();
    const server = await home.start(port, { SHIELDCORTEX_API_TOKEN: BY_HAND });
    expect(await statusWith(port, BY_HAND)).toBe(200);
    expect(server.log().split('\n').filter((line) => line.includes('.api-token'))).toEqual([
      expect.stringMatching(/^\[ShieldCortex\] Could not write .*\.api-token \(E[A-Z]+\)/),
    ]);
    expect(server.log().includes(BY_HAND)).toBe(false);
  }, LIMIT);

  it('may hold several words set by hand, and the plugin sends them as they are', async () => {
    const port = await freePort();
    await home.start(port, { SHIELDCORTEX_API_TOKEN: WORDS });
    expect(home.token()).toBe(WORDS);
    expect(await statusWith(port, WORDS)).toBe(200);
    expect(await home.judge(port)).toEqual(JUDGED);
    expect(await home.judge(port, { SHIELDCORTEX_API_TOKEN: WORDS })).toEqual(JUDGED);
    unlinkSync(home.tokenFile);
    expect(await home.judge(port)).toEqual(JUDGED);
  }, LIMIT);

  it('is shared by two servers with the same token set by hand', async () => {
    mkdirSync(dirname(home.tokenFile), { recursive: true });
    const port = await freePort();
    await home.start(port, { SHIELDCORTEX_API_TOKEN: BY_HAND });
    const other = await freePort();
    const second = await home.start(other, { SHIELDCORTEX_API_TOKEN: BY_HAND });
    expect(home.token()).toBe(BY_HAND);
    const refused = await home.startThatFails(await freePort(), { SHIELDCORTEX_API_TOKEN: BY_HAND, SHIELDCORTEX_HOST: '0.0.0.0' });
    expect(refused.code).toBe(1);
    expect(home.token()).toBe(BY_HAND);
    await end(second);
    expect(await home.judge(port)).toEqual(JUDGED);
  }, LIMIT);
});

describe('the token module', () => {
  const START = 'token.generateSessionToken(); token.writeSessionTokenFile?.();';
  const PUT_ANOTHER = `fs.mkdirSync(file.slice(0, -'.api-token'.length), { recursive: true }); fs.writeFileSync(file, '${ANOTHER}');`;

  it('removes the file with its own token', async () => {
    expect(await home.withModule(`${START}
      const before = fs.readFileSync(file, 'utf-8') === token.getSessionToken();
      token.cleanupSessionToken();
      return [before, fs.existsSync(file)];`)).toEqual([true, false]);
  }, LIMIT);

  it('leaves a file with another token', async () => {
    expect(await home.withModule(`${START} ${PUT_ANOTHER}
      token.cleanupSessionToken();
      return fs.existsSync(file) && fs.readFileSync(file, 'utf-8') === '${ANOTHER}';`)).toBe(true);
  }, LIMIT);

  it('leaves a file it can\'t read', async () => {
    expect(await home.withModule(`${START}
      fs.writeFileSync(file, Buffer.from([0xff, 0xfe, 0x00, 0x80]));
      token.cleanupSessionToken();
      return fs.existsSync(file) && fs.readFileSync(file).toString('hex');`)).toBe('fffe0080');
    if (process.platform === 'win32' || process.getuid?.() === 0) return; // every file can be read there
    expect(await home.withModule(`${START}
      const { length } = token.getSessionToken();
      fs.writeFileSync(file, 'x'.repeat(length));
      fs.chmodSync(file, 0o000);
      token.cleanupSessionToken();
      return [length, fs.statSync(file).size];`)).toEqual([64, 64]);
  }, LIMIT);

  it('leaves a folder of that name', async () => {
    mkdirSync(home.tokenFile, { recursive: true });
    expect(await home.withModule(`
      try { ${START} } catch { /* the folder is in the way */ }
      token.cleanupSessionToken();
      return fs.statSync(file).isDirectory() && token.getSessionToken() === null;`)).toBe(true);
  }, LIMIT);

  (process.platform === 'win32' ? it.skip : it)('leaves a named pipe in that place, and doesn\'t wait for it', async () => {
    expect(await home.withModule(`${START}
      fs.unlinkSync(file);
      (await import('node:child_process')).execFileSync('mkfifo', [file]);
      token.cleanupSessionToken();
      return fs.statSync(file).isFIFO();`)).toBe(true);
  }, LIMIT);

  it('removes nothing when it has written no file', async () => {
    expect(await home.withModule(`${PUT_ANOTHER}
      token.generateSessionToken();
      const before = fs.readFileSync(file, 'utf-8') === '${ANOTHER}';
      token.cleanupSessionToken();
      return [before, fs.existsSync(file)];`)).toEqual([true, true]);
  }, LIMIT);

  it('writes nothing after its cleanup', async () => {
    expect(await home.withModule(`token.generateSessionToken(); token.cleanupSessionToken();
      token.writeSessionTokenFile?.();
      return [typeof token.writeSessionTokenFile, fs.existsSync(file)];`)).toEqual(['function', false]);
  }, LIMIT);

  it('has no token after its cleanup, whatever the file holds', async () => {
    expect(await home.withModule(`${START} token.cleanupSessionToken(); ${PUT_ANOTHER}
      return [token.validateSessionToken('${ANOTHER}'), token.getSessionToken() === null];`)).toEqual([false, true]);
  }, LIMIT);

  it('has only the token set by hand after its cleanup', async () => {
    expect(await home.withModule(`${START} token.cleanupSessionToken(); ${PUT_ANOTHER}
      return [token.validateSessionToken('${ANOTHER}'), token.getSessionToken() === '${BY_HAND}', token.validateSessionToken('${BY_HAND}')];`,
    { SHIELDCORTEX_API_TOKEN: BY_HAND })).toEqual([false, true, true]);
  }, LIMIT);
});
