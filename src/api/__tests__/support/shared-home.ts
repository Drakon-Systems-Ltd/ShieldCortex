/**
 * Several real API servers under one scratch HOME, and the Hermes plugin's
 * client under the same one. The servers start from the built output, which is
 * much quicker than through a loader when a test needs several of them.
 */
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { requireFreshBuiltArtefacts } from '../../../__tests__/built-artefact-freshness.js';
import { send, startServer, type RawAnswer, type RunningServer } from './raw-http.js';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..');
const API = join(REPO_ROOT, 'src', 'api');
const BUILT = join(REPO_ROOT, 'dist', 'api');
const START = `(await import(${JSON.stringify(pathToFileURL(join(BUILT, 'visualization-server.js')).href)})).startVisualizationServer(process.argv[1])`;
const PLUGIN = join(REPO_ROOT, 'plugins', 'hermes', 'shieldcortex');

/** Loads the plugin as Hermes does, judges two calls, and prints what came out. Prints no token. */
const JUDGE = `
import importlib.util, json, logging, sys
sys.dont_write_bytecode = True
logging.disable(logging.CRITICAL)
folder = sys.argv[1]
spec = importlib.util.spec_from_file_location("hermes_plugin", folder + "/__init__.py", submodule_search_locations=[folder])
plugin = importlib.util.module_from_spec(spec)
sys.modules["hermes_plugin"] = plugin
spec.loader.exec_module(plugin)
hooks = {}
class Context:
    def register_hook(self, name, hook):
        hooks[name] = hook
plugin.register(Context())
client = sys.modules["hermes_plugin.sc_client"]
client.evaluate_tool_call.__kwdefaults__["timeout"] = 30.0  # a server that has just started on a busy machine
seen = [client.evaluate_tool_call("terminal", {"command": c}) for c in ("git status", "git push --force origin main")]
stop = hooks["pre_tool_call"]("terminal", {"command": "git push --force origin main"}, task_id="t")
print(json.dumps({"answers": [[v.available, v.decision] for v in seen], "stopped": stop is not None}))
`;

export const JUDGED = { answers: [[true, 'allow'], [true, 'require_approval']], stopped: true };

/** Call before the first start. */
export function requireBuiltServer(): void {
  requireFreshBuiltArtefacts({
    repoRoot: REPO_ROOT,
    sources: ['session-token', 'visualization-server'].map((name) => join(API, `${name}.ts`)),
    artefacts: ['session-token', 'visualization-server'].map((name) => join(BUILT, `${name}.js`)),
  });
}

export interface Ended {
  code: number | null;
  output: string;
}

export class SharedHome {
  readonly path = realpathSync(mkdtempSync(join(tmpdir(), 'sc-shared-home-')));
  readonly tokenFile = join(this.path, '.shieldcortex', '.api-token');
  private readonly servers: RunningServer[] = [];
  private databases = 0;
  private removed = false;

  private env(settings: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
    // Without the test runner's own two variables: the servers run as installed.
    const kept = Object.entries(process.env)
      .filter(([name]) => !/^(SHIELDCORTEX|HERMES)_|_proxy$|^(JEST_WORKER_ID|NODE_ENV)$/i.test(name));
    return {
      ...Object.fromEntries(kept),
      HOME: this.path,
      USERPROFILE: this.path,
      SHIELDCORTEX_CONFIG_DIR: join(this.path, 'config'),
      SHIELDCORTEX_AUDIT_DIR: join(this.path, 'audit'),
      SHIELDCORTEX_SKIP_EMBEDDINGS: '1',
      NODE_OPTIONS: '',
      ...settings,
    };
  }

  private bootArgs(): string[] {
    this.databases += 1;
    return ['--input-type=module', '-e', START, join(this.path, `test-${this.databases}.db`)];
  }

  /** The content of the token file, or null when there is none. */
  token(): string | null {
    try {
      return readFileSync(this.tokenFile, 'utf-8');
    } catch {
      return null;
    }
  }

  /** Starts a server and waits until it judges calls. */
  async start(port: number, settings: NodeJS.ProcessEnv = {}): Promise<RunningServer> {
    const server = await startServer(port, process.execPath, this.bootArgs(), {
      cwd: REPO_ROOT,
      env: this.env({ PORT: String(port), ...settings }),
    });
    this.servers.push(server);
    if (this.removed) await server.stop(); // the test ended while this one was starting
    else await workerAnswers(server, port, settings.SHIELDCORTEX_API_TOKEN ?? this.token());
    return server;
  }

  /** A start that is expected to end by itself. */
  startThatFails(port: number, settings: NodeJS.ProcessEnv = {}): Promise<Ended> {
    return this.run(process.execPath, this.bootArgs(), { PORT: String(port), ...settings });
  }

  /** What the plugin says about two calls when its server is the one on `port`. */
  async judge(port: number, settings: NodeJS.ProcessEnv = {}): Promise<unknown> {
    const { code, output } = await this.run('python3', ['-c', JUDGE, PLUGIN], {
      SHIELDCORTEX_API_URL: `http://127.0.0.1:${port}`,
      ...settings,
    });
    return code === 0 ? JSON.parse(output) : output;
  }

  /**
   * Runs `steps` on the built token module in a process of its own and gives
   * the value they return. `token` is the module, `file` the token file's path.
   */
  async withModule(steps: string, settings: NodeJS.ProcessEnv = {}): Promise<unknown> {
    const script = `
      import * as fs from 'node:fs';
      const token = await import(${JSON.stringify(pathToFileURL(join(BUILT, 'session-token.js')).href)});
      const file = process.argv[1];
      console.log(JSON.stringify(await (async () => {${steps}})()));`;
    const { code, output } = await this.run(process.execPath, ['--input-type=module', '-e', script, this.tokenFile], settings);
    return code === 0 ? JSON.parse(output) : output;
  }

  private run(command: string, args: string[], settings: NodeJS.ProcessEnv): Promise<Ended> {
    return new Promise((resolve, reject) => {
      const child = spawn(command, args, { cwd: REPO_ROOT, env: this.env(settings), stdio: ['ignore', 'pipe', 'pipe'] });
      const limit = setTimeout(() => child.kill('SIGKILL'), 45_000);
      let output = '';
      for (const stream of [child.stdout, child.stderr]) stream.on('data', (chunk) => (output += String(chunk)));
      child.once('error', reject);
      child.once('close', (code) => {
        clearTimeout(limit);
        resolve({ code, output });
      });
    });
  }

  async remove(): Promise<void> {
    this.removed = true;
    await Promise.all(this.servers.map((server) => server.stop()));
    rmSync(this.path, { recursive: true, force: true });
  }
}

/** Asks a server to end (SIGTERM) and waits for it. */
export async function end({ child }: RunningServer): Promise<void> {
  const ended = new Promise((resolve) => child.once('exit', resolve));
  child.kill('SIGTERM');
  await ended;
}

function judgeWith(port: number, token: string | null): Promise<RawAnswer> {
  return send(port, {
    method: 'POST',
    path: '/api/v1/action-guard',
    host: `127.0.0.1:${port}`,
    headers: ['Connection: close', ...(token === null ? [] : [`Authorization: Bearer ${token}`])],
    body: '{"tool":"terminal","args":{"command":"git status"}}',
  });
}

/** The status of one judged call with `token`. */
export async function statusWith(port: number, token: string | null): Promise<number> {
  return (await judgeWith(port, token)).status;
}

/**
 * Waits, at most 60 s in all, until the server has judged a harmless call and
 * allowed it; the answer without a verdict never allows. The server hands a
 * call only to a worker that is ready.
 */
async function workerAnswers({ child, log }: RunningServer, port: number, token: string | null): Promise<void> {
  let last = 'no answer';
  let over = false;
  const allowed = async (): Promise<boolean> => {
    while (!over && child.exitCode === null && child.signalCode === null) {
      try {
        const { status, body } = await judgeWith(port, token);
        if (body.includes('"decision":"allow"')) return true;
        last = `status ${status}, no verdict`;
      } catch (error) {
        last = (error as Error).message;
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    return false;
  };
  let limit: ReturnType<typeof setTimeout> | undefined;
  const tooLate = new Promise<boolean>((resolve) => (limit = setTimeout(() => resolve(false), 60_000)));
  const judged = await Promise.race([allowed(), tooLate]);
  over = true;
  clearTimeout(limit);
  if (!judged) throw new Error(`the server on port ${port} judged no call (${last}):\n${log().slice(-2000)}`);
}
