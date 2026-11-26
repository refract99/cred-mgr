import { el, clear, ApiFailure } from './app.js';

const MASK = '••••••••';
const DEFAULT_DISPLAY_S = 30;
const BASE = '/admin/v1/credentials';

let hideShown = null;

function path(name, action) {
  return BASE + '/' + encodeURIComponent(name) + action;
}

function button(label, onClick) {
  const node = el('button', { type: 'button' }, label);
  node.addEventListener('click', onClick);
  return node;
}

function table(headers, rows) {
  const head = el('tr', {}, ...headers.map((h) => el('th', {}, h)));
  const body = rows.map((cells) => el('tr', {}, ...cells.map((c) => (typeof c === 'string' ? el('td', {}, c) : el('td', {}, c)))));
  return el('table', {}, el('thead', {}, head), el('tbody', {}, ...body));
}

function field(label, control) {
  return el('label', {}, label + ' ', control);
}

function select(name, options) {
  return el('select', { name }, ...options.map((o) => el('option', { value: o }, o)));
}

// Tab entry point called by app.js; shaped like the other tabs' `export function render`.
export async function render(root, api) {
  if (hideShown) {
    hideShown();
  }
  clear(root);
  const status = el('p', { role: 'status' });
  const listArea = el('div', { class: 'table-wrap' });
  const detail = el('div', {});
  root.append(status, buildAddForm(), listArea, detail);

  const observer = new MutationObserver(() => {
    if (!root.isConnected || !root.contains(listArea)) {
      if (hideShown) {
        hideShown();
      }
      observer.disconnect();
    }
  });
  observer.observe(root, { childList: true });

  const fail = (err) => {
    if (err instanceof ApiFailure) {
      status.textContent = err.code || 'error';
      return;
    }
    throw err;
  };

  const mutate = async (call) => {
    status.textContent = '';
    try {
      await call();
    } catch (err) {
      fail(err);
      return;
    }
    await reload();
  };

  async function reload() {
    if (hideShown) {
      hideShown();
    }
    clear(detail);
    let rows;
    try {
      rows = await api.get(BASE);
    } catch (err) {
      fail(err);
      return;
    }
    clear(listArea);
    listArea.append(
      table(
        ['Name', 'Kind', 'Direction', 'Version', 'Rotated', 'Max age (days)', 'Holders', 'State', 'Actions'],
        rows.map((row) => [
          row.name,
          row.kind,
          row.direction,
          String(row.version),
          row.rotated,
          row.max_age_days === null || row.max_age_days === undefined ? '—' : String(row.max_age_days),
          String(row.holders.length),
          row.disabled ? 'disabled' : '',
          actions(row),
        ]),
      ),
    );
  }

  function buildAddForm() {
    const name = el('input', { type: 'text', name: 'name' });
    const kind = select('kind', ['secret', 'setting']);
    const direction = select('direction', ['outbound', 'inbound']);
    const value = el('input', { type: 'password', autocomplete: 'off', name: 'value' });
    const maxAge = el('input', { type: 'number', name: 'max_age_days', min: '1' });
    const form = el(
      'form',
      {},
      field('Name', name),
      field('Kind', kind),
      field('Direction', direction),
      field('Value', value),
      field('Max age (days)', maxAge),
      el('button', { type: 'submit' }, 'Add'),
    );
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      const body = {
        name: name.value,
        kind: kind.value,
        direction: direction.value,
        value: value.value,
        max_age_days: maxAge.value === '' ? null : Number(maxAge.value),
      };
      value.value = '';
      mutate(() => api.post(BASE, body));
    });
    return form;
  }

  function actions(row) {
    const name = row.name;
    return el(
      'div',
      {},
      button('Rotate', () => showRotate(name)),
      button('Roll back', () => {
        if (confirm('Roll back ' + name + ' to the previous version?')) {
          mutate(() => api.post(path(name, '/rollback'), {}));
        }
      }),
      button(row.disabled ? 'Enable' : 'Disable', () => {
        if (row.disabled) {
          mutate(() => api.post(path(name, '/enable'), {}));
        } else if (confirm('Disable ' + name + '?')) {
          mutate(() => api.post(path(name, '/disable'), {}));
        }
      }),
      button('Reveal', () => showReveal(name)),
      button('Status', () => showStatus(name)),
    );
  }

  function showRotate(name) {
    if (hideShown) {
      hideShown();
    }
    clear(detail);
    const value = el('input', { type: 'password', autocomplete: 'off', name: 'value' });
    const form = el('form', {}, field('New value for ' + name, value), el('button', { type: 'submit' }, 'Rotate'));
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      const body = { value: value.value };
      value.value = '';
      mutate(() => api.post(path(name, '/rotate'), body));
    });
    detail.append(form);
  }

  async function showStatus(name) {
    if (hideShown) {
      hideShown();
    }
    clear(detail);
    status.textContent = '';
    try {
      const rows = await api.get('/admin/v1/rotation/' + encodeURIComponent(name));
      detail.append(table(['Holder', 'Version', 'State'], rows.map((r) => [r.holder, String(r.version), r.state])));
    } catch (err) {
      fail(err);
    }
  }

  async function showReveal(name) {
    if (hideShown) {
      hideShown();
    }
    clear(detail);
    status.textContent = '';
    let value;
    let displayS = DEFAULT_DISPLAY_S;
    try {
      const settings = await api.get('/admin/v1/settings');
      const entry = settings.find((s) => s.key === 'admin_reveal_display_s');
      if (entry && typeof entry.value === 'number' && entry.value > 0) {
        displayS = entry.value;
      }
      const revealed = await api.post(path(name, '/reveal'), {});
      value = revealed.value;
    } catch (err) {
      fail(err);
      return;
    }
    const span = el('span', { class: 'masked' }, MASK);
    let timer = null;
    const hide = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      span.textContent = MASK;
      value = '';
      if (hideShown === hide) {
        hideShown = null;
      }
    };
    const show = button('Show', () => {
      if (value === '') {
        return;
      }
      span.textContent = value;
      if (timer !== null) {
        clearTimeout(timer);
      }
      hideShown = hide;
      timer = setTimeout(hide, displayS * 1000);
    });
    detail.append(el('p', {}, name + ': ', span, ' ', show));
  }

  await reload();
}
