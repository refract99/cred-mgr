let csrf = null;

export function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    node.setAttribute(key, value);
  }
  for (const child of children) {
    node.append(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

export function clear(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export class ApiFailure extends Error {
  constructor(status, code, body) {
    super('request failed');
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

const $ = (id) => document.getElementById(id);

function setStatus(text) {
  $('status').textContent = text;
}

function showLogin() {
  $('login').hidden = false;
  $('nav').hidden = true;
  $('logout').hidden = true;
}

async function request(method, path, body) {
  const headers = { Accept: 'application/json' };
  if (csrf) {
    headers['X-CSRF-Token'] = csrf;
  }
  const init = { method, credentials: 'same-origin', headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const response = await fetch(path, init);
  if (response.status === 204) {
    return null;
  }
  let parsed = null;
  try {
    parsed = await response.json();
  } catch (err) {
    if (!(err instanceof SyntaxError)) {
      throw err;
    }
  }
  if (response.status === 401) {
    csrf = null;
    clear($('main'));
    showLogin();
    setStatus('Session expired, sign in again');
    throw new ApiFailure(401, (parsed && parsed.code) || '', parsed);
  }
  if (!response.ok) {
    throw new ApiFailure(response.status, (parsed && parsed.code) || '', parsed);
  }
  return parsed;
}

export const api = {
  get: (path) => request('GET', path),
  post: (path, body) => request('POST', path, body),
  del: (path) => request('DELETE', path),
};

export function b64uToBytes(s) {
  const padded = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export function bytesToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (const b of bytes) {
    bin += String.fromCharCode(b);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const TABS = {
  credentials: () => import('./credentials.js'),
  holders: () => import('./holders.js'),
  system: () => import('./system.js'),
};

async function openTab(name) {
  const main = $('main');
  for (const button of document.querySelectorAll('#nav button')) {
    if (button.dataset.tab === name) {
      button.setAttribute('aria-current', 'page');
    } else {
      button.removeAttribute('aria-current');
    }
  }
  clear(main);
  let mod;
  try {
    mod = await TABS[name]();
  } catch (err) {
    if (err instanceof TypeError) {
      setStatus('Could not load tab');
      return;
    }
    throw err;
  }
  await mod.render(main, api);
}

async function login() {
  try {
    const { ceremony, options } = await api.post('/admin/v1/webauthn/login/start', {});
    const publicKey = options.publicKey;
    publicKey.challenge = b64uToBytes(publicKey.challenge);
    for (const item of publicKey.allowCredentials || []) {
      item.id = b64uToBytes(item.id);
    }
    const cred = await navigator.credentials.get({ publicKey });
    const res = cred.response;
    const result = await api.post('/admin/v1/webauthn/login/finish', {
      ceremony,
      credential: {
        id: cred.id,
        rawId: bytesToB64u(cred.rawId),
        type: cred.type,
        response: {
          authenticatorData: bytesToB64u(res.authenticatorData),
          clientDataJSON: bytesToB64u(res.clientDataJSON),
          signature: bytesToB64u(res.signature),
          userHandle: res.userHandle ? bytesToB64u(res.userHandle) : null,
        },
        extensions: cred.getClientExtensionResults(),
      },
    });
    csrf = result.csrf;
    $('login').hidden = true;
    $('nav').hidden = false;
    $('logout').hidden = false;
    setStatus('');
    await openTab('credentials');
  } catch (err) {
    setStatus(signInFailure(err));
  }
}

// Each sign-in refusal the vault names, and the browser's own, gets a message naming its cause.
const SIGN_IN_FAILURES = {
  no_passkey: 'No passkey is registered. Run "cred-mgr system passkey" to register one.',
  origin_mismatch: "This page's address is not the vault's ui_url. Open the vault at its configured address.",
  ceremony_expired: 'Sign-in took too long and expired. Try again.',
  credential_unknown: 'The vault does not recognise this passkey.',
};
const TOUCH_CANCELLED = 'Sign-in was cancelled or the security key touch timed out.';

function signInFailure(err) {
  if (err instanceof ApiFailure && Object.hasOwn(SIGN_IN_FAILURES, err.code)) {
    return SIGN_IN_FAILURES[err.code];
  }
  if (err instanceof DOMException && err.name === 'NotAllowedError') {
    return TOUCH_CANCELLED;
  }
  if (err instanceof DOMException && err.name === 'SecurityError') {
    return SIGN_IN_FAILURES.origin_mismatch;
  }
  return 'Sign-in failed';
}

async function register(ceremony) {
  try {
    const { options } = await api.get('/admin/v1/webauthn/register/' + encodeURIComponent(ceremony));
    const publicKey = options.publicKey;
    publicKey.challenge = b64uToBytes(publicKey.challenge);
    publicKey.user.id = b64uToBytes(publicKey.user.id);
    for (const item of publicKey.excludeCredentials || []) {
      item.id = b64uToBytes(item.id);
    }
    const cred = await navigator.credentials.create({ publicKey });
    await api.post('/admin/v1/webauthn/register/finish', {
      ceremony,
      credential: {
        id: cred.id,
        rawId: bytesToB64u(cred.rawId),
        type: cred.type,
        response: {
          attestationObject: bytesToB64u(cred.response.attestationObject),
          clientDataJSON: bytesToB64u(cred.response.clientDataJSON),
        },
        extensions: cred.getClientExtensionResults(),
      },
    });
    setStatus('Security key registered, sign in now');
  } catch {
    setStatus('Registration failed');
  }
}

async function logout() {
  try {
    await api.post('/admin/v1/webauthn/logout', {});
  } catch (err) {
    if (!(err instanceof ApiFailure)) {
      throw err;
    }
  }
  csrf = null;
  clear($('main'));
  showLogin();
  setStatus('');
}

$('login-btn').addEventListener('click', login);
$('logout').addEventListener('click', logout);
for (const button of document.querySelectorAll('#nav button')) {
  button.addEventListener('click', () => openTab(button.dataset.tab));
}

if (location.hash.startsWith('#register=')) {
  const ceremony = location.hash.slice('#register='.length);
  history.replaceState(null, '', location.pathname + location.search);
  register(ceremony);
}
