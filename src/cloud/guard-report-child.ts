/**
 * The process that makes one guard report and ends. See guard-report-reader.ts.
 *
 * The readings run on a thread, so that this process still notices when the one
 * that started it is gone, and then ends itself. Run by hand it does nothing.
 */
import { fileURLToPath } from 'url';
import { isMainThread, parentPort, Worker, workerData } from 'worker_threads';

if (!isMainThread) {
  const { buildGuardReport } = await import('./guard-report.js');
  parentPort?.postMessage(buildGuardReport({ home: (workerData as { home: string }).home }));
} else if (process.send) {
  // Not process.exit: that waits for the thread.
  process.once('disconnect', () => process.kill(process.pid, 'SIGKILL'));
  const reader = new Worker(fileURLToPath(import.meta.url), { workerData: { home: process.argv[2] } });
  reader.on('message', (report) => process.send?.(report, () => process.exit(0)));
  reader.on('error', () => process.exit(1));
}
