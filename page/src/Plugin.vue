<template>
  <v-container class="pa-0">
    <v-alert v-if="lost" type="error" variant="tonal" class="mb-4">{{ lost }}</v-alert>
    <v-alert v-for="p in status?.problems || []" :key="p" type="warning" variant="tonal" class="mb-4">{{ p }}</v-alert>
    <v-alert v-if="status && !status.persistent" type="warning" variant="tonal" class="mb-4">
      The folder SSH reads keys from is in memory on this server, not on the boot stick: keys added here are gone after a
      restart. MOS links /root/.ssh to the stick; something else replaced the link, ex. a line in boot.sh.
    </v-alert>

    <template v-if="status">
      <v-card class="mb-4">
        <v-card-title class="text-wrap">
          SSH access
          <Help text="SSH is a command line on this server from another computer. Only the user root logs in by SSH on MOS. A key is a file on your computer that proves who you are, without sending a password over the network." />
        </v-card-title>
        <v-card-text>
          <Field label="SSH server" note="Switched on and off on MOS's own settings page, not here.">
            {{ status.ssh_enabled ? (status.running ? 'On' : 'Switched on, but not running') : 'Off: nobody can log in by SSH' }}
            <router-link to="/mosSettings/networkServices" class="ml-2">Network services</router-link>
          </Field>
          <Field label="Allow login with the password" :note="passwordNote">
            <v-switch :model-value="!status.password_off" color="primary" aria-label="Allow login with the password" hide-details density="compact"
              :loading="busy === 'password'" :disabled="!!busy || (!status.password_off && !!status.cannot_turn_off)" @update:model-value="setPassword" />
          </Field>
          <v-btn v-if="status.password_off && status.password_login === 'yes'" size="small" variant="tonal" color="primary" class="mt-2"
            :loading="busy === 'password'" :disabled="!!busy" @click="setPassword(false)">Switch it off again</v-btn>
          <v-alert v-if="passwordError" type="error" variant="tonal" density="compact" class="mt-2">{{ passwordError }}</v-alert>
          <v-alert v-if="status.password_off && status.hook === 'foreign'" type="info" variant="tonal" density="compact" class="mt-2">
            <div>
              MOS starts SSH before plugins load, so after a restart the password is accepted for a short while. You have your
              own /boot/optional/scripts/boot.sh, which this plugin does not touch. To close that gap, add these lines to it,
              above any line that ends the script:
            </div>
            <pre class="hook">{{ status.hook_text }}</pre>
          </v-alert>
        </v-card-text>
      </v-card>

      <v-card class="mb-4">
        <v-card-title class="text-wrap">Keys that can log in as root
          <Help text='"Added by" is the user name the page sent with the change. The server does not check it, so it is a note, not proof: an administrator could send another name. Ex. "added 2026-12-29 15:10 by root". "Put there without this page" means a line written into the file by hand or by another program.' />
        </v-card-title>
        <v-card-text class="text-break">
          <div v-if="!status.keys.length" class="mb-2">No key yet. Make one on your computer and paste its public half below.</div>
          <div v-for="(k, i) in status.keys" :key="`${i}-${k.fingerprint}`" class="key">
            <div class="d-flex flex-wrap align-center ga-2">
              <v-chip size="small" variant="tonal">{{ typeName(k) }}</v-chip>
              <strong>{{ k.comment || 'no comment' }}</strong>
              <v-spacer />
              <v-btn size="small" variant="tonal" color="error" :disabled="!!busy" :aria-label="`Remove the key ${k.comment || k.fingerprint}`" @click="ask = k.fingerprint">Remove</v-btn>
            </div>
            <div class="text-body-2 mt-1"><code :title="k.fingerprint">{{ short(k.fingerprint) }}</code>, {{ added(k) }}<span v-if="k.file !== 'authorized_keys'">, in {{ k.file }}</span></div>
            <div v-if="k.options" class="text-body-2 mt-1">Restrictions: <code>{{ k.options }}</code></div>
            <div v-if="k.weak" class="text-body-2 mt-1">Not counted as a way in. {{ k.weak }}</div>
            <v-alert v-if="ask === k.fingerprint" type="warning" variant="tonal" density="compact" class="mt-2">
              Whoever uses this key can no longer log in. Sessions that are open now stay open.
              <div class="d-flex ga-2 mt-2">
                <v-btn size="small" color="error" :loading="busy === 'remove'" :disabled="!!busy" @click="remove(k)">Remove it</v-btn>
                <v-btn size="small" variant="text" @click="ask = ''">Keep it</v-btn>
              </div>
            </v-alert>
          </div>
          <v-alert v-if="removeError" type="error" variant="tonal" density="compact" class="mt-2">{{ removeError }}</v-alert>
        </v-card-text>
      </v-card>

      <v-card class="mb-4">
        <v-card-title class="text-wrap">Add a key</v-card-title>
        <v-card-text>
          <p class="mb-3">
            On your computer run <code>ssh-keygen -t ed25519</code> (the Terminal on macOS and Linux, PowerShell on Windows), then
            paste the one line of the file ending in <code>.pub</code>. Step by step:
            <a href="https://docs.github.com/en/authentication/connecting-to-github-with-ssh/generating-a-new-ssh-key-and-adding-it-to-the-ssh-agent" target="_blank" rel="noopener noreferrer">GitHub's guide for Windows, macOS and Linux</a>
            (stop before adding it to GitHub).
          </p>
          <v-textarea v-model="text" label="Public key" placeholder="ssh-ed25519 AAAA... name@computer" rows="3" auto-grow spellcheck="false" autocomplete="off"
            hide-details :disabled="busy === 'add'" @update:model-value="typed" />
          <p class="text-body-2 mt-1">One line. It is checked before it is saved. Never paste the file without .pub: that is the private key.</p>
          <v-checkbox v-if="restricted" v-model="keep" :disabled="busy === 'add'" density="compact" hide-details label="Keep these restrictions (the line starts with options such as command=, which limit what the login may do)" />
          <v-alert v-if="addError" type="error" variant="tonal" density="compact" class="mt-2">{{ addError }}</v-alert>
          <div class="d-flex flex-wrap align-center ga-3 mt-3">
            <v-btn color="primary" :loading="busy === 'add'" :disabled="!!busy || !text.trim()" @click="add">Add key</v-btn>
            <span v-if="done" role="status">{{ done }}</span>
          </div>
        </v-card-text>
      </v-card>

      <v-card class="mb-4">
        <v-card-title class="text-wrap">
          This server's fingerprints
          <Help text="The first time you connect, your computer shows a fingerprint and asks if you trust it. If it matches one of these, you reached this server and not something in between." />
        </v-card-title>
        <v-card-text class="text-break">
          <div v-if="!status.host_keys.length">No host key yet: MOS makes them when SSH is first switched on.</div>
          <div v-for="h in status.host_keys" :key="h.fingerprint" class="mb-1">{{ typeName(h) }}: <code>{{ h.fingerprint }}</code></div>
        </v-card-text>
      </v-card>

      <v-card>
        <v-card-title class="text-wrap">Locked out?</v-card-title>
        <v-card-text>
          <p class="mb-2">The web terminal of MOS works without SSH, and this page does too.</p>
          <p>
            If neither is reachable: delete the file <code>config/ssh/password-login-off</code> on the boot stick (in another
            computer, or <code>/boot/config/ssh/password-login-off</code> on the server's own screen) and restart the server.
          </p>
          <template v-if="status.changes.length">
            <h3 class="text-subtitle-1 mt-4">Last changes
              <Help text="The newest changes made with this page, kept on the boot stick. The name in each line is the one the page sent; the server does not check it. Ex. &quot;2026-12-29 15:10 root added the key SHA256:...&quot;." />
            </h3>
            <div v-for="(c, i) in status.changes" :key="i" class="text-body-2 text-break">{{ c }}</div>
          </template>
        </v-card-text>
      </v-card>
    </template>
  </v-container>
</template>

<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue';
import { ssh, userName } from './api.js';
import Field from './Field.vue';
import Help from './Help.vue';
import { added, base64, hasOptions, isPrivateKey, newest, polite, privateMessage, short, typeName } from './view.js';

const status = ref(null);
const text = ref('');
const keep = ref(false);
const busy = ref('');
const ask = ref('');
const done = ref('');
const lost = ref('');
const addError = ref('');
const removeError = ref('');
const passwordError = ref('');
let who = 'unknown';
let timer;
let gone = false;

const restricted = computed(() => hasOptions(text.value));
const passwordNote = computed(() => {
  const s = status.value;
  if (s.password_off && s.password_login === 'yes') return 'Chosen off, but the server allows the password now.';
  if (s.password_off && s.password_login === 'unknown') return 'Chosen off, but that cannot be said for everybody who connects. See the warning above.';
  if (s.password_off && !s.ssh_enabled) return 'Off, also for when SSH is switched on again. The server cannot be asked now whether a key still gets in; it is asked at the next start with SSH on. Switch this on first if you are not sure of your key.';
  if (s.password_off) return 'Off: only the keys below log in. Passwords cannot be guessed over SSH. The web page and web terminal of MOS still use your password. A key file changed by hand (ex. with an editor) leaves the password on for a few seconds after the next restart.';
  if (s.cannot_turn_off) return `It cannot be switched off yet. ${s.cannot_turn_off}`;
  return 'On, as MOS comes: anyone who reaches the server can try passwords. Before it switches off, the running SSH server is asked whether it takes one of your keys. Still, log in with your key once first: your computer has to hold the private half.';
});

const askStatus = newest(() => ssh('status'));

async function load() {
  const answer = await askStatus();
  if (!answer) return;
  if (answer.error) {
    lost.value = answer.error.message;
  } else {
    status.value = answer.value;
    lost.value = '';
  }
}

const poll = polite(load);

async function typed() {
  addError.value = '';
  done.value = '';
  if (!restricted.value) keep.value = false;
  if (!isPrivateKey(text.value)) return;
  // said at once, and the text dropped so that it is not left on the screen; a tick later,
  // or the field does not notice that its value changed back
  addError.value = privateMessage;
  await nextTick();
  text.value = '';
}

async function run(what, error, ...args) {
  if (busy.value) return false; // one change at a time
  busy.value = what;
  error.value = '';
  done.value = '';
  let ok = false;
  try {
    await ssh(...args);
    ok = true;
  } catch (e) {
    error.value = e.message;
  }
  await load();
  busy.value = '';
  return ok;
}

async function add() {
  if (isPrivateKey(text.value)) return typed();
  if (await run('add', addError, 'add', base64(text.value), who, ...(keep.value ? ['with-options'] : []))) {
    text.value = '';
    keep.value = false;
    done.value = 'Key added. Try logging in with it now.';
  }
}

async function remove(k) {
  await run('remove', removeError, 'remove', k.fingerprint, who);
  ask.value = '';
}

const setPassword = (allow) => run('password', passwordError, 'password', allow ? 'on' : 'off', who);

onMounted(async () => {
  who = await userName();
  await load();
  if (gone) return; // the page was left while it loaded
  timer = setInterval(() => { if (!busy.value && !document.hidden) poll(); }, 10000);
});
onUnmounted(() => {
  gone = true;
  clearInterval(timer);
});
</script>

<style scoped>
/* Text in a tinted box: the tint, border and icon carry the colour, the words are read like any other. */
:deep(.v-alert--variant-tonal .v-alert__content) { color: rgb(var(--v-theme-on-surface)); }
.key { padding: 8px 0; border-bottom: 1px solid rgba(var(--v-border-color), var(--v-border-opacity)); }
.hook { white-space: pre-wrap; overflow-wrap: anywhere; font-size: 0.75rem; margin-top: 8px; }
</style>
