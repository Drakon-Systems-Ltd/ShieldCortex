/** Worker thread of the guard report: makes one report and ends. See guard-report-reader.ts. */
import { parentPort, workerData } from 'worker_threads';
import { buildGuardReport } from './guard-report.js';

parentPort?.postMessage(buildGuardReport({ home: (workerData as { home: string }).home }));
