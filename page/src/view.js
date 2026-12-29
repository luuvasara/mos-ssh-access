// The page's own logic, apart from Vue so that it can be tested.

// A private key pasted by mistake never leaves the browser.
export function isPrivateKey(text) {
  return /(BEGIN|END)( [A-Z0-9]+)* PRIVATE KEY|PUTTY-USER-KEY-FILE|PRIVATE-LINES:/i.test(text);
}

export const privateMessage = 'That is a PRIVATE key. It was not sent to the server. Paste the public key instead: the one line from the file ending in .pub. If the private key was sent or shown anywhere else, make a new pair.';

// What a key line starts with when it has no restrictions.
const types = /^(ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-|sk-ssh-|sk-ecdsa-)/;
export const hasOptions = (text) => text.trim() !== '' && !types.test(text.trim()) && /\s(ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-\S+|sk-\S+)\s+AAAA/.test(text);

export function base64(text) {
  return btoa(Array.from(new TextEncoder().encode(text), (b) => String.fromCharCode(b)).join(''));
}

export const short = (fingerprint) => `${fingerprint.slice(0, 19)}…`;

export function typeName(key) {
  if (key.type === 'ssh-ed25519') return 'Ed25519';
  if (key.type === 'ssh-rsa') return `RSA ${key.bits}`;
  if (key.type === 'ssh-dss') return 'DSA';
  if (key.type.startsWith('ecdsa-')) return `ECDSA ${key.type.split('nistp')[1]}`;
  if (key.type.startsWith('sk-')) return 'Security key';
  return key.type;
}

export const added = (key) => (key.added ? `added ${key.added} by ${key.by}` : 'put there without this page');

// Only the answer to the newest question counts: an older one may arrive later and show
// what is no longer so, ex. a key that has been removed since. Gives null for those.
export function newest(ask) {
  let asked = 0;
  return async () => {
    const mine = ++asked;
    const answer = await ask().then((value) => ({ value }), (error) => ({ error }));
    return mine === asked ? answer : null;
  };
}

// For the page's timer: nothing new is asked while an answer is still out, or an answer
// that takes longer than the timer would always be older than the newest question.
export function polite(load) {
  let out = false;
  return async () => {
    if (out) return;
    out = true;
    try {
      await load();
    } finally {
      out = false;
    }
  };
}
