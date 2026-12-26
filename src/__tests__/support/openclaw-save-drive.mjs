/**
 * Runs the real OpenClaw hook or the built plugin in a process of its own, one
 * step after the other. The steps come from `steps.json` in the test home, the
 * answers go to `out.json`. See openclaw-save-harness.ts.
 */
import childProcess from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire, register, syncBuiltinESMExports } from 'node:module';
import { pathToFileURL } from 'node:url';

const root = process.env.SC_SAVE_TEST_ROOT;
const home = process.env.HOME;
// The hook and the plugin take their folders from os.homedir() when they load.
if (os.homedir() !== home) throw new Error('the home folder of this process is not the test home');

// One call may take 15 seconds, and each call here starts a real server. A busy
// test machine can need longer, so the limit is 8 times as long, except in the
// test of the limit itself. The limit that was asked for is kept in `limits.jsonl`.
if (process.env.SC_SAVE_TEST_REAL_LIMIT !== '1') {
  const { execFile } = childProcess;
  childProcess.execFile = (program, args, options, done) => {
    fs.appendFileSync(path.join(home, 'limits.jsonl'), `${JSON.stringify(options.timeout)}\n`);
    return execFile(program, args, { ...options, timeout: options.timeout * 8 }, done);
  };
  syncBuiltinESMExports();
}

// The plugin looks up its candidate screen as "shieldcortex/defence". An
// installed plugin finds that package; the one in the repository does not, so a
// test of the screen has the name resolved to the built package.
if (process.env.SC_SAVE_TEST_SCREEN === '1') {
  const parentURL = JSON.stringify(pathToFileURL(path.join(root, 'package.json')).href);
  register(`data:text/javascript,${encodeURIComponent(`
    export const resolve = (id, context, next) => next(
      id, id === 'shieldcortex/defence' ? { ...context, parentURL: ${parentURL} } : context,
    );
  `)}`);
}

// A plugin that finds no runtime: every runtime file it tries fails to load,
// also one of a package that is installed on the test machine.
if (process.env.SC_SAVE_TEST_NO_RUNTIME === '1') {
  register(`data:text/javascript,${encodeURIComponent(`
    export const resolve = (id, context, next) => {
      if (id.endsWith('/cortex-memory/runtime.mjs')) throw new Error('this runtime does not load');
      return next(id, context);
    };
  `)}`);
}

const file = (...parts) => path.join(home, ...parts);
const dist = (rel) => import(pathToFileURL(path.join(root, 'dist', rel)).href);
const steps = JSON.parse(fs.readFileSync(file('steps.json'), 'utf8'));
const Database = createRequire(path.join(root, 'package.json'))('better-sqlite3');
const DB = file('.shieldcortex', 'memories.db');

function sql(run) {
  const db = new Database(DB, { timeout: 5000 });
  try { return run(db); } finally { db.close(); }
}

let handler;
let plugin;
const out = [];
for (const step of steps) {
  if (step.init) {
    const { initDatabase, closeDatabase } = await dist('database/init.js');
    initDatabase(DB);
    closeDatabase();
  } else if (step.stub) {
    fs.writeFileSync(file('stub.json'), JSON.stringify({ exit: 0, ...step.stub }));
  } else if (step.mode) {
    sql((db) => db.prepare(
      `INSERT INTO control_state (id, mode, meta_json, updated_at) VALUES (1, ?, NULL, ?)
       ON CONFLICT(id) DO UPDATE SET mode = excluded.mode`,
    ).run(step.mode, new Date().toISOString()));
  } else if (step.sql) {
    sql((db) => db.exec(step.sql));
  } else if (step.load) {
    if (step.load === 'hook') handler ??= (await import(pathToFileURL(file('hook', 'handler.mjs')).href)).default;
    else plugin ??= await import(pathToFileURL(path.join(root, 'plugins/openclaw/dist/index.js')).href);
  } else if (step.pluginConfig) {
    // The plugin's own entry in openclaw.json, given as the gateway gives it.
    plugin ??= await import(pathToFileURL(path.join(root, 'plugins/openclaw/dist/index.js')).href);
    plugin.default.register({
      config: { plugins: { entries: { [plugin.default.id]: { config: step.pluginConfig } } } },
      logger: { info() {}, warn() {} },
      registerCommand() {},
      on() {},
    });
  } else if (step.event) {
    handler ??= (await import(pathToFileURL(file('hook', 'handler.mjs')).href)).default;
    const event = { messages: [], ...step.event };
    await handler(event);
    out.push(event.messages);
  } else if (step.capture) {
    plugin ??= await import(pathToFileURL(path.join(root, 'plugins/openclaw/dist/index.js')).href);
    await plugin.captureLlmOutput(
      { runId: 'r', sessionId: 'session-1', provider: 'p', model: 'm', assistantTexts: step.capture },
      { agentId: 'openclaw' },
    );
    // Older code does not wait for its audit row.
    await new Promise((resolve) => setTimeout(resolve, 100));
    out.push([]);
  } else {
    throw new Error(`unknown step ${JSON.stringify(step)}`);
  }
}
fs.writeFileSync(file('out.json'), JSON.stringify(out));
process.exit(0);
