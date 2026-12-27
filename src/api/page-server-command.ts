/**
 * How the dashboard page server is started: the command that `startDashboard()`
 * in src/index.ts spawns.
 */

import path from 'path';

/**
 * The compiled host name check, as a file URL because `--import` does not take
 * a Windows path. This file is one level below `src/` or `dist/`, so the path
 * is the same from a source run.
 */
const HOST_CHECK_URL = new URL('../../dist/api/page-server-host-check.js', import.meta.url).href;

export interface PageServerCommand {
  command: string;
  args: string[];
  cwd: string;
  env: NodeJS.ProcessEnv;
}

/**
 * `standaloneDir` is the directory of the bundled server, or null in a source
 * checkout without one; that case runs `next start` in `dashboardDir`.
 */
export function pageServerCommand(
  standaloneDir: string | null,
  dashboardDir: string,
  port = '3030',
): PageServerCommand {
  if (standaloneDir !== null) {
    return {
      command: process.execPath,
      args: ['--import', HOST_CHECK_URL, 'server.js'],
      cwd: standaloneDir,
      env: { ...process.env, PORT: port, HOSTNAME: '127.0.0.1' },
    };
  }
  return {
    command: process.execPath,
    args: [
      '--import',
      HOST_CHECK_URL,
      path.join(dashboardDir, 'node_modules', 'next', 'dist', 'bin', 'next'),
      'start',
      '-H',
      '127.0.0.1',
      '-p',
      port,
    ],
    cwd: dashboardDir,
    env: { ...process.env },
  };
}
