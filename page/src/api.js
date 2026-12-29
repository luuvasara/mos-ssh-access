// The calls the page makes. All of them are MOS's own API with the signed-in admin's token.
async function call(path, body) {
  const res = await fetch(`/api/v1${path}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { Authorization: `Bearer ${localStorage.getItem('authToken')}`, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  // not every answer of MOS is JSON: its request limit answers in plain text
  const data = await res.json().catch(() => null);
  if (res.status === 429) throw new Error('MOS takes no more requests just now (it limits how many arrive per second), so this one was not carried out. Wait a few seconds and try again.');
  if (!data) throw new Error(`MOS answered ${res.status} without the data expected. Reload the page.`);
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

// Runs a command of mos-ssh-access and returns its JSON answer.
export async function ssh(...args) {
  const answer = await call('/mos/plugins/query', { command: 'mos-ssh-access', args, timeout: 60, parse_json: true });
  if (answer.timed_out) throw new Error('No answer within 60 seconds. Reload the page to see what was done.');
  const out = answer.output;
  if (answer.success && out && typeof out === 'object') return out;
  throw new Error(String(out || 'The program gave no answer.').trim().slice(0, 1000));
}

// Who is signed in, for the record of changes.
export async function userName() {
  try {
    return (await call('/auth/profile')).username || 'unknown';
  } catch {
    return 'unknown';
  }
}
