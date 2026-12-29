import assert from 'node:assert/strict';
import { test } from 'node:test';
import { added, base64, hasOptions, isPrivateKey, short, typeName, newest, polite } from '../src/view.js';

test('private keys are caught in the browser', () => {
  for (const t of ['-----BEGIN OPENSSH PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----', 'PuTTY-User-Key-File-3: ssh-ed25519', '---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----']) assert.ok(isPrivateKey(t), t);
  assert.ok(!isPrivateKey('ssh-ed25519 AAAAC3Nz private laptop key'), 'the word in a comment is not a key');
});

test('restrictions are seen', () => {
  assert.ok(hasOptions('command="uptime" ssh-ed25519 AAAAC3Nz x'));
  assert.ok(hasOptions('from="10.0.0.0/8",no-pty ssh-rsa AAAAB3Nz'));
  assert.ok(!hasOptions('ssh-ed25519 AAAAC3Nz command= in the comment'));
  assert.ok(!hasOptions('hello'));
});

test('any text survives the way to the program', () => {
  const t = 'ssh-ed25519 AAAA ville@läppäri (työ)';
  assert.equal(Buffer.from(base64(t), 'base64').toString(), t);
  assert.match(base64(t), /^[A-Za-z0-9+/=]+$/);
});

test('names', () => {
  assert.equal(typeName({ type: 'ssh-rsa', bits: 3072 }), 'RSA 3072');
  assert.equal(typeName({ type: 'ecdsa-sha2-nistp256' }), 'ECDSA 256');
  assert.equal(short('SHA256:abcdefghijklmnop'), 'SHA256:abcdefghijkl…');
  assert.equal(added({}), 'put there without this page');
  assert.equal(added({ added: '2026-12-29 15:00', by: 'root' }), 'added 2026-12-29 15:00 by root');
});

test('an older answer that arrives late is dropped', async () => {
  const waiting = [];
  const ask = newest(() => new Promise((resolve, reject) => waiting.push({ resolve, reject })));
  const first = ask();
  const second = ask();
  waiting[1].resolve('new');
  assert.deepEqual(await second, { value: 'new' });
  waiting[0].resolve('old');
  assert.equal(await first, null);
  const failed = ask();
  waiting[2].reject(new Error('no'));
  assert.equal((await failed).error.message, 'no');
});

test('a public key whose comment speaks of private keys is a public key', () => {
  for (const c of ['private key laptop', 'not the PRIVATE KEY', 'private-lines']) assert.ok(!isPrivateKey(`ssh-ed25519 AAAAC3Nz ${c}`), c);
  for (const t of ['-----END OPENSSH PRIVATE KEY-----', '-----BEGIN ENCRYPTED PRIVATE KEY-----', 'PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 14', 'Private-Lines: 1']) assert.ok(isPrivateKey(t), t);
});

test('nothing new is asked while an answer is still out', async () => {
  let asked = 0;
  let answer;
  const poll = polite(() => { asked += 1; return new Promise((done) => { answer = done; }); });
  const first = poll();
  await poll();
  assert.equal(asked, 1);
  answer();
  await first;
  poll();
  assert.equal(asked, 2);
});
