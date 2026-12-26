/**
 * Stands in for `npx mcporter call --stdio <server> <tool> --args <json>` in the
 * OpenClaw save suites. It starts the real built server, makes the one call with
 * the MCP SDK client and prints the text. It does not check or repair arguments.
 *
 * `stub.json` in the test home says how it behaves:
 *   exit       0: a refused call prints its text and exits 0 (older mcporter)
 *              1: a refused call writes its text to stderr and exits 1
 *   override   arguments to replace, so that the server itself refuses the call
 *   behave     "hang": never answers; "die": exits 1 and prints its own
 *              command line; "print": prints `text` without calling the server
 *   requestsDone  true: the server stays up until its Cloud requests are over
 *   serverImport  a module the server process loads first
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { requestsDone } from './openclaw-save-requests.mjs';

const root = process.env.SC_SAVE_TEST_ROOT;
const home = process.env.HOME;
const stub = JSON.parse(fs.readFileSync(path.join(home, 'stub.json'), 'utf8'));
const argv = process.argv.slice(2);
const at = argv.indexOf('--stdio');
const [server, tool] = argv.slice(at + 1, at + 3);
const args = JSON.parse(argv[argv.indexOf('--args') + 1]);
fs.appendFileSync(path.join(home, 'calls.jsonl'), `${JSON.stringify({ tool, args })}\n`);

function finish(text, refused) {
  if (refused && stub.exit === 1) {
    process.stderr.write(`${text}\n`, () => process.exit(1));
  } else {
    process.stdout.write(`${text}\n`, () => process.exit(0));
  }
}

if (stub.behave === 'hang') {
  setInterval(() => {}, 1000);
} else if (stub.behave === 'die') {
  process.stderr.write(`Command failed: npx ${argv.join(' ')}\n`, () => process.exit(1));
} else if (stub.behave === 'print') {
  finish(stub.text, false);
} else {
  const req = createRequire(path.join(root, 'package.json'));
  const load = (id) => import(pathToFileURL(req.resolve(id)).href);
  const { Client } = await load('@modelcontextprotocol/sdk/client/index.js');
  const { StdioClientTransport } = await load('@modelcontextprotocol/sdk/client/stdio.js');
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [...(stub.serverImport ? ['--import', pathToFileURL(stub.serverImport).href] : []), server],
    env: { ...process.env },
    stderr: 'ignore',
  });
  const client = new Client({ name: 'openclaw-save-test', version: '0' });
  let text;
  let refused;
  try {
    await client.connect(transport);
    const result = await client.callTool({ name: tool, arguments: { ...args, ...stub.override } });
    text = result.content.filter((c) => c.type === 'text').map((c) => c.text).join('\n');
    refused = result.isError === true;
  } catch (err) {
    text = err.message;
    refused = true;
  }
  if (stub.requestsDone) await requestsDone(home);
  // What the server stored was committed before it answered: no need to wait for its exit.
  if (transport.pid) process.kill(transport.pid);
  await client.close();
  finish(text, refused);
}
