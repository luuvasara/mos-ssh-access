import test from 'node:test';
import assert from 'node:assert/strict';
import { ssh, userName } from '../src/api.js';

globalThis.localStorage = { getItem: () => 'token' };
const answers = (body, status = 200) => {
  globalThis.fetch = async () => new Response(body, { status });
};

test('the answer of the program', async () => {
  answers(JSON.stringify({ success: true, output: { ok: true } }));
  assert.deepEqual(await ssh('status'), { ok: true });
});

test('MOS refusing in plain text is said, not read as JSON', async () => {
  answers('Too many requests, please try again later.', 429);
  await assert.rejects(ssh('status'), /MOS takes no more requests just now/);
  assert.equal(await userName(), 'unknown');
});

test('another answer that is not JSON names its status', async () => {
  answers('<html>Bad Gateway</html>', 502);
  await assert.rejects(ssh('status'), /MOS answered 502/);
});
