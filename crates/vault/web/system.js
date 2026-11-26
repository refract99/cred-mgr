import { el, clear, ApiFailure } from './app.js';

const NETWORK_KEYS = ['admin_listen', 'agent_listen', 'allowed_networks', 'tls_sans'];
const PUBLIC_KEYS = ['admin_listen', 'agent_listen'];
const PUBLIC_PREFIXES = ['0.0.0.0', '[::]'];
const PUBLIC_WARNING =
  "This listens on every network interface. Anyone who can reach this host can reach the vault's login.";
const SEAL_PROMPT = 'Seal the vault? Every client stops until it is unsealed on the host.';
const PAGE = 50;

let timer = null;

function stopTimer() {
  if (timer !== null) {
    clearInterval(timer);
    timer = null;
  }
}

export function renderCountdown(key, seconds) {
  return key + ' changes back in ' + seconds + ' s unless confirmed';
}

function section(title, ...content) {
  return el('section', {}, el('h2', {}, title), ...content);
}

function tableWrap(headers, rows) {
  const head = el('tr', {}, ...headers.map((h) => el('th', {}, h)));
  const table = el('table', {}, el('thead', {}, head), el('tbody', {}, ...rows));
  return el('div', { class: 'table-wrap' }, table);
}

function cell(text) {
  const td = el('td', {});
  td.textContent = text;
  return td;
}

function textOf(value) {
  return value === null || value === undefined ? '—' : `${value}`;
}

// Each setting is edited as plain text of its type: text, a number, on/off, one list item per line.
function settingEditor(item) {
  if (item.type === 'boolean') {
    const select = el('select', { 'aria-label': item.key }, el('option', {}, 'on'), el('option', {}, 'off'));
    select.value = item.value ? 'on' : 'off';
    return select;
  }
  if (item.type === 'list') {
    const area = el('textarea', { 'aria-label': item.key, rows: '3' });
    area.value = item.value.join('\n');
    return area;
  }
  const input = el('input', { type: item.type === 'number' ? 'number' : 'text', 'aria-label': item.key });
  input.value = `${item.value}`;
  return input;
}

function editedValue(item, text) {
  if (item.type === 'boolean') {
    return text === 'on';
  }
  if (item.type === 'list') {
    return text
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '');
  }
  if (item.type === 'number') {
    return text.trim() === '' ? null : Number(text);
  }
  return text;
}

function isPublicBind(key, text) {
  const trimmed = text.trim();
  return PUBLIC_KEYS.includes(key) && PUBLIC_PREFIXES.some((p) => trimmed.startsWith(p));
}

function failureCode(err) {
  if (err instanceof ApiFailure) {
    return err.code || 'error';
  }
  throw err;
}

function failureMessage(err) {
  const code = failureCode(err);
  return err.body && err.body.message ? err.body.message : code;
}

function statusLine() {
  return el('p', { role: 'status' });
}

function showPending(api, slot, pending) {
  stopTimer();
  clear(slot);
  const text = el('span', {});
  const confirmBtn = el('button', { type: 'button' }, 'Confirm');
  slot.append(text, confirmBtn);
  const left = () => Math.max(0, Math.ceil((Date.parse(pending.revert_at) - Date.now()) / 1000));
  const finish = (message) => {
    stopTimer();
    text.textContent = message;
    confirmBtn.hidden = true;
  };
  const tick = () => {
    if (!slot.isConnected) {
      stopTimer();
      return;
    }
    const n = left();
    if (n === 0) {
      finish(pending.key + ' was reverted');
    } else {
      text.textContent = renderCountdown(pending.key, n);
    }
  };
  tick();
  if (left() > 0) {
    timer = setInterval(tick, 1000);
  }
  confirmBtn.addEventListener('click', async () => {
    try {
      await api.post(
        '/admin/v1/settings/pending/' + encodeURIComponent(pending.id) + '/confirm',
        {},
      );
      finish(pending.key + ' confirmed');
    } catch (err) {
      text.textContent = failureCode(err);
    }
  });
}

function settingRow(item, api, slot, status) {
  const input = settingEditor(item);
  const save = el('button', { type: 'button' }, 'Save');
  const warnBox = el('div', {});
  const ack = el('input', { type: 'checkbox' });
  let needsAck = false;

  const sync = () => {
    const wanted = isPublicBind(item.key, input.value);
    if (wanted !== needsAck) {
      needsAck = wanted;
      clear(warnBox);
      ack.checked = false;
      if (wanted) {
        const warn = el('p', { class: 'warn' });
        warn.textContent = PUBLIC_WARNING;
        warnBox.append(warn, el('label', {}, ack, ' I understand'));
      }
    }
    save.disabled = needsAck && !ack.checked;
  };
  input.addEventListener('input', sync);
  ack.addEventListener('change', sync);

  save.addEventListener('click', async () => {
    if (needsAck && !ack.checked) {
      return;
    }
    const path = needsAck ? '/admin/v1/settings?confirm_public=true' : '/admin/v1/settings';
    try {
      const result = await api.post(path, { key: item.key, value: editedValue(item, input.value) });
      status.textContent = '';
      if (NETWORK_KEYS.includes(item.key) && result && result.revert_at) {
        showPending(api, slot, result);
      } else {
        status.textContent = item.key + ' saved';
      }
    } catch (err) {
      status.textContent = failureMessage(err);
    }
  });

  return el('tr', {}, cell(item.key), el('td', {}, input, warnBox), cell(`${item.version}`), el('td', {}, save));
}

async function settingsSection(api) {
  const status = statusLine();
  const slot = el('p', {});
  try {
    const items = await api.get('/admin/v1/settings?types=true');
    const rows = items.map((item) => settingRow(item, api, slot, status));
    return section('Settings', tableWrap(['Key', 'Value', 'Version', ''], rows), slot, status);
  } catch (err) {
    status.textContent = failureCode(err);
    return section('Settings', status);
  }
}

function sealSection(api) {
  const status = statusLine();
  const button = el('button', { type: 'button' }, 'Seal vault');
  button.addEventListener('click', async () => {
    if (!confirm(SEAL_PROMPT)) {
      return;
    }
    try {
      await api.post('/admin/v1/seal', {});
      status.textContent = 'Vault sealed';
    } catch (err) {
      status.textContent = failureCode(err);
    }
  });
  return section('Seal', button, status);
}

async function snapshotsSection(api) {
  const status = statusLine();
  const holder = el('div', {});
  const body = section('Snapshots', holder, status);
  const load = async () => {
    clear(holder);
    try {
      const list = await api.get('/admin/v1/snapshots');
      const rows = list.map((s) => {
        const tr = el('tr', {});
        if (s !== null && typeof s === 'object') {
          for (const [k, v] of Object.entries(s)) {
            tr.append(cell(k + ': ' + textOf(typeof v === 'object' && v !== null ? JSON.stringify(v) : v)));
          }
        } else {
          tr.append(cell(textOf(s)));
        }
        return tr;
      });
      holder.append(tableWrap(['Snapshot'], rows));
    } catch (err) {
      status.textContent = failureCode(err);
    }
  };
  const now = el('button', { type: 'button' }, 'Snapshot now');
  now.addEventListener('click', async () => {
    try {
      await api.post('/admin/v1/snapshots', {});
      status.textContent = '';
      await load();
    } catch (err) {
      status.textContent = failureCode(err);
    }
  });
  body.insertBefore(now, holder);
  await load();
  return body;
}

function auditRow(r) {
  return el(
    'tr',
    {},
    cell(textOf(r.seq)),
    cell(textOf(r.time)),
    cell(textOf(r.actor)),
    cell(textOf(r.action)),
    cell(textOf(r.credential)),
    cell(textOf(r.holder)),
    cell(textOf(r.outcome)),
  );
}

async function auditSection(api) {
  const status = statusLine();
  const result = el('p', { role: 'status' });
  const tbody = el('tbody', {});
  const head = el(
    'tr',
    {},
    ...['Seq', 'Time', 'Actor', 'Action', 'Credential', 'Holder', 'Outcome'].map((h) => el('th', {}, h)),
  );
  const wrap = el('div', { class: 'table-wrap' }, el('table', {}, el('thead', {}, head), tbody));
  const more = el('button', { type: 'button' }, 'Load more');
  const verify = el('button', { type: 'button' }, 'Verify chain');
  let last = 0;

  const fetchPage = async () => {
    try {
      const records = await api.get('/admin/v1/audit?after=' + last + '&limit=' + PAGE);
      for (const r of records) {
        tbody.append(auditRow(r));
        last = r.seq;
      }
      status.textContent = '';
      more.hidden = records.length < PAGE;
    } catch (err) {
      status.textContent = failureCode(err);
    }
  };
  more.addEventListener('click', fetchPage);
  verify.addEventListener('click', async () => {
    result.className = '';
    try {
      const res = await api.post('/admin/v1/audit/verify', {});
      result.textContent = 'Audit chain verified: ' + res.verified + ' entries';
    } catch (err) {
      if (err instanceof ApiFailure && err.status === 409 && err.body && err.body.broken_seq !== undefined) {
        result.className = 'danger';
        result.textContent = 'Audit chain broken at entry ' + err.body.broken_seq;
      } else {
        result.textContent = failureCode(err);
      }
    }
  });
  await fetchPage();
  return section('Audit', wrap, more, verify, result, status);
}

async function notifierSection(api) {
  const status = statusLine();
  try {
    const config = await api.get('/admin/v1/notifier');
    const fields = ['ntfy_url', 'webhook_url'];
    const inputs = {};
    const rows = fields.map((name) => {
      const input = el('input', { type: 'text', 'aria-label': name });
      input.value = config && config[name] ? config[name] : '';
      inputs[name] = input;
      return el('tr', {}, cell(name), el('td', {}, input));
    });
    const topicInput = el('input', { type: 'text', 'aria-label': 'topic' });
    topicInput.placeholder = config.topic && config.topic.set ? 'set (leave empty to keep)' : 'not set';
    rows.push(el('tr', {}, cell('topic'), el('td', {}, topicInput)));
    const tokenInput = el('input', { type: 'password', 'aria-label': 'token', autocomplete: 'off' });
    tokenInput.placeholder = config.token && config.token.set ? 'set (leave empty to keep)' : 'not set';
    const clearToken = el('input', { type: 'checkbox', 'aria-label': 'clear token' });
    rows.push(el('tr', {}, cell('token'), el('td', {}, tokenInput, el('label', {}, clearToken, ' clear'))));
    const save = el('button', { type: 'button' }, 'Save');
    save.addEventListener('click', async () => {
      const payload = {};
      for (const name of fields) {
        payload[name] = inputs[name].value === '' ? null : inputs[name].value;
      }
      if (topicInput.value !== '') {
        payload.topic = topicInput.value;
      }
      if (clearToken.checked) {
        payload.token = '';
      } else if (tokenInput.value !== '') {
        payload.token = tokenInput.value;
      }
      try {
        await api.post('/admin/v1/notifier', payload);
        status.textContent = 'Notifier saved';
      } catch (err) {
        status.textContent = failureCode(err);
      }
      tokenInput.value = '';
      clearToken.checked = false;
    });
    const test = el('button', { type: 'button' }, 'Send test');
    test.addEventListener('click', async () => {
      try {
        await api.post('/admin/v1/notifier/test', {});
        status.textContent = 'Test notification sent';
      } catch (err) {
        status.textContent = failureCode(err);
      }
    });
    return section('Notifier', tableWrap(['Field', 'Value'], rows), save, test, status);
  } catch (err) {
    status.textContent = failureCode(err);
    return section('Notifier', status);
  }
}

function driftList(label, names) {
  const list = el('ul', {});
  for (const name of names) {
    const li = el('li', {});
    li.textContent = typeof name === 'string' ? name : JSON.stringify(name);
    list.append(li);
  }
  return el('div', {}, el('h4', {}, label), list);
}

async function driftSection(api) {
  const status = statusLine();
  try {
    const reports = await api.get('/admin/v1/drift');
    const blocks = reports.map((report) => {
      const title = el('h3', {});
      title.textContent = textOf(report.holder);
      const block = el('div', {}, title);
      const kinds = ['missing', 'unexpected', 'changed', 'unmanaged_copies'];
      const any = kinds.some((k) => (report[k] || []).length > 0);
      if (!any) {
        const none = el('p', {});
        none.textContent = 'No drift';
        block.append(none);
      } else {
        for (const k of kinds) {
          if ((report[k] || []).length > 0) {
            block.append(driftList(k, report[k]));
          }
        }
      }
      return block;
    });
    return section('Drift', el('div', { class: 'table-wrap' }, ...blocks), status);
  } catch (err) {
    status.textContent = failureCode(err);
    return section('Drift', status);
  }
}

export async function render(root, api) {
  stopTimer();
  clear(root);
  root.append(
    await settingsSection(api),
    sealSection(api),
    await snapshotsSection(api),
    await auditSection(api),
    await notifierSection(api),
    await driftSection(api),
  );
}
