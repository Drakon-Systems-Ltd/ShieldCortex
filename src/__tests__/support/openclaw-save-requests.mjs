/**
 * Says when the Cloud requests of a process are over. A save and a sync start
 * their requests before they return, so a count of 0 after that is the sign that
 * nothing more comes. The count is in `open-requests` in the test home.
 */
import fs from 'node:fs';
import path from 'node:path';

const file = (home) => path.join(home, 'open-requests');

/** Count the requests of this process that have no answer yet. */
export function countRequests(home) {
  let open = 0;
  const count = (change) => { open += change; fs.writeFileSync(file(home), String(open)); };
  count(0);
  const { fetch } = globalThis;
  globalThis.fetch = (...args) => {
    count(1);
    const answer = fetch(...args);
    // After the code that waits for the answer, so its queue row is written too.
    const over = () => setImmediate(() => count(-1));
    answer.then(over, over);
    return answer;
  };
}

export async function requestsDone(home) {
  const limit = Date.now() + 30_000;
  while (fs.readFileSync(file(home), 'utf8') !== '0') {
    if (Date.now() > limit) throw new Error('a request had no answer after 30 seconds');
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}
