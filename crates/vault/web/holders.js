import { el, clear, ApiFailure } from './app.js';

const seg = encodeURIComponent;

export function renderFingerprint(value) {
  return String(value).replace(/\s+/g, '').replace(/(.{4})(?=.)/g, '$1 ');
}

function option(value) {
  return el('option', { value }, value);
}

function select(name, values) {
  return el('select', { name, 'aria-label': name }, ...values.map(option));
}

function input(name, label) {
  return el('input', { name, type: 'text', placeholder: label, 'aria-label': label, autocomplete: 'off' });
}

function sourceText(source) {
  if (source.kind === 'import-env') {
    return 'import-env from ' + source.holder + (source.env_path ? ' ' + source.env_path : '');
  }
  return source.kind;
}

function table(headers, rows) {
  const head = el('tr', {}, ...headers.map((h) => el('th', {}, h)));
  const body = rows.map((cells) => el('tr', {}, ...cells.map((c) => el('td', {}, c))));
  return el('div', { class: 'table-wrap' }, el('table', {}, el('thead', {}, head), el('tbody', {}, ...body)));
}

export async function render(root, api) {
  clear(root);
  const status = el('p', { role: 'status' });
  const holdersBox = el('section', {});
  const grantsBox = el('section', {});
  const inventoryBox = el('section', {});
  const codesBox = el('section', {});
  const principalsBox = el('section', {});
  root.append(status, holdersBox, grantsBox, inventoryBox, codesBox, principalsBox);

  let holders = [];

  function say(text, cls) {
    status.textContent = text;
    status.setAttribute('class', cls || '');
  }

  function fail(err) {
    if (!(err instanceof ApiFailure)) {
      throw err;
    }
    say(err.code || 'Request failed');
  }

  async function attempt(action) {
    try {
      await action();
    } catch (err) {
      fail(err);
    }
  }

  function button(label, onClick) {
    const node = el('button', { type: 'button' }, label);
    node.addEventListener('click', () => attempt(onClick));
    return node;
  }

  function form(fields, label, onSubmit) {
    const node = el('form', {}, ...fields, el('button', { type: 'submit' }, label));
    node.addEventListener('submit', (event) => {
      event.preventDefault();
      attempt(() => onSubmit(node));
    });
    return node;
  }

  async function loadHolders() {
    holders = await api.get('/admin/v1/holders');
    const rows = holders.map((h) => [
      h.name,
      h.host,
      h.kind,
      h.mode,
      h.env_path,
      h.principal_id || 'not enrolled',
      button('Delete', async () => {
        if (!confirm('Delete holder ' + h.name + '?')) {
          return;
        }
        await api.del('/admin/v1/holders/' + seg(h.name));
        say('Holder deleted.');
        await reloadAll();
      }),
    ]);
    const add = form(
      [
        input('name', 'Name'),
        input('host', 'Host'),
        select('kind', ['profile', 'service']),
        input('env_path', 'Env path'),
        select('mode', ['render', 'exec']),
      ],
      'Add holder',
      async (f) => {
        const v = (n) => f.elements[n].value;
        await api.post('/admin/v1/holders', {
          name: v('name'),
          host: v('host'),
          kind: v('kind'),
          env_path: v('env_path'),
          mode: v('mode'),
          principal_id: null,
        });
        say('Holder added.');
        await reloadAll();
      },
    );
    clear(holdersBox);
    holdersBox.append(
      el('h2', {}, 'Holders'),
      table(['Name', 'Host', 'Kind', 'Mode', 'Env path', 'Principal', ''], rows),
      add,
    );
  }

  function loadGrants() {
    const add = form(
      [
        select('holder', holders.map((h) => h.name)),
        input('credential', 'Credential name'),
        select('mode', ['render', 'exec']),
      ],
      'Grant',
      async (f) => {
        await api.post('/admin/v1/grants', {
          holder: f.elements.holder.value,
          credential: f.elements.credential.value,
          mode: f.elements.mode.value,
        });
        say('Grant added.');
        await loadInventory();
      },
    );
    clear(grantsBox);
    grantsBox.append(el('h2', {}, 'Grants'), add);
  }

  async function revoke(holder, cred) {
    const result = await api.del('/admin/v1/grants/' + seg(holder) + '/' + seg(cred));
    if (result && result.rotate_recommended === true) {
      say('Grant revoked. Rotate recommended: ' + cred + ' was delivered to ' + holder + '.', 'warn');
    } else {
      say('Grant revoked.');
    }
    await loadInventory();
  }

  async function loadInventory() {
    const inventory = await api.get('/admin/v1/inventory?detail=true');
    const rows = inventory.map((row) => {
      const n = row.credentials.length;
      return [
        row.holder + ' can read ' + n + (n === 1 ? ' credential' : ' credentials'),
        el(
          'span',
          {},
          ...(row.entries || []).map((e) =>
            el(
              'span',
              {},
              e.credential + ' (' + e.mode + ', ' + sourceText(e.source) + ') ',
              button('Revoke ' + e.credential, () => revoke(row.holder, e.credential)),
              ' ',
            ),
          ),
        ),
      ];
    });
    clear(inventoryBox);
    inventoryBox.append(
      el('h2', {}, 'Inventory'),
      table(['Holder', 'Credentials (delivery mode, source)'], rows),
    );
  }

  function loadCodes() {
    const shown = el('div', {});
    const add = form(
      [select('kind', ['holder', 'admin', 'proxy']), input('name', 'Name')],
      'Create enrollment code',
      async (f) => {
        const issued = await api.post('/admin/v1/principals/codes', {
          kind: f.elements.kind.value,
          name: f.elements.name.value,
        });
        clear(shown);
        shown.append(
          el('p', { class: 'mono' }, issued.code),
          el('p', {}, 'Expires at ' + issued.expires_at),
          button('Done', async () => clear(shown)),
        );
      },
    );
    clear(codesBox);
    codesBox.append(el('h2', {}, 'Enrollment codes'), add, shown);
  }

  async function loadPrincipals() {
    const principals = await api.get('/admin/v1/principals');
    const rows = principals.map((p) => {
      const actions = [];
      if (p.status === 'pending') {
        const typed = el('input', {
          type: 'text',
          placeholder: 'Fingerprint shown on the host',
          'aria-label': 'Fingerprint shown on the host',
          autocomplete: 'off',
        });
        actions.push(
          typed,
          button('Confirm', async () => {
            await api.post('/admin/v1/principals/' + seg(p.id) + '/confirm', {
              fingerprint: typed.value.replace(/\s+/g, ''),
            });
            say('Principal confirmed.');
            await loadPrincipals();
            await loadHolders();
          }),
        );
      }
      if (p.status === 'pending' || p.status === 'confirmed') {
        actions.push(
          button('Revoke', async () => {
            if (!confirm('Revoke ' + p.name + '? Its tokens stop working.')) {
              return;
            }
            await api.post('/admin/v1/principals/' + seg(p.id) + '/revoke', {});
            say('Principal revoked.');
            await loadPrincipals();
            await loadHolders();
          }),
        );
      }
      return [
        p.id,
        p.kind,
        p.name,
        p.host,
        p.status,
        el('span', { class: 'mono' }, renderFingerprint(p.fingerprint)),
        el('span', {}, ...actions),
      ];
    });
    clear(principalsBox);
    principalsBox.append(
      el('h2', {}, 'Principals'),
      table(['Id', 'Kind', 'Name', 'Host', 'Status', 'Fingerprint', ''], rows),
    );
  }

  async function reloadAll() {
    await loadHolders();
    loadGrants();
    await loadInventory();
    await loadPrincipals();
  }

  loadCodes();
  await attempt(reloadAll);
}
