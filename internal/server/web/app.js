const $ = (id) => document.getElementById(id);
const show = (id) => ['enter', 'codes', 'account'].forEach((s) => ($(s).hidden = s !== id));

function say(text, bad = false) {
  $('message').textContent = text;
  $('message').classList.toggle('bad', bad);
  $('message').hidden = !text;
}

class ApiError extends Error {
  constructor(status, body) {
    super(body.message ?? 'No se pudo contactar al servidor.');
    this.status = status;
    this.code = body.error;
  }
}

async function api(method, path, body) {
  const res = await fetch('/api/' + path, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body && JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data);
  return data;
}
const post = (path, body = {}) => api('POST', path, body);

// El servidor decide las opciones; aquí solo se pasan al navegador y se devuelve su respuesta.
async function create(path, body, name = '') {
  const { publicKey } = await post(path + '/begin', body);
  const credential = await navigator.credentials.create({
    publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(publicKey),
  });
  return post(path + '/finish', { name, credential: credential.toJSON() });
}

async function verify(path) {
  const { publicKey } = await post(path + '/begin');
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey),
  });
  return post(path + '/finish', { credential: credential.toJSON() });
}

// Bloquea los botones mientras dura la acción y traduce los errores del navegador.
async function run(action) {
  const buttons = [...document.querySelectorAll('button')];
  buttons.forEach((b) => (b.disabled = true));
  say('');
  try {
    await action();
  } catch (e) {
    if (e.name === 'NotAllowedError') say('Se canceló o se agotó el tiempo.', true);
    else if (e.name === 'InvalidStateError') say('Este dispositivo ya tiene una passkey de tu cuenta.', true);
    else say(e.message, true);
    if (e.status === 401 && !$('account').hidden) show('enter');
  } finally {
    buttons.forEach((b) => (b.disabled = false));
  }
}
const click = (id, action) => $(id).addEventListener('click', () => run(action));
const submit = (id, action) =>
  $(id).addEventListener('submit', (ev) => {
    ev.preventDefault();
    run(() => action(Object.fromEntries(new FormData(ev.target)), ev.target));
  });

const date = new Intl.DateTimeFormat('es', { dateStyle: 'medium', timeStyle: 'short' });
const when = (iso) => date.format(new Date(iso));

const EVENTS = {
  account_created: 'Cuenta creada',
  login: 'Inicio de sesión',
  passkey_added: 'Passkey agregada',
  passkey_removed: 'Passkey quitada',
  recovery_used: 'Entrada con código de recuperación',
  codes_replaced: 'Códigos de recuperación nuevos',
  sessions_revoked: 'Demás sesiones cerradas',
  clone_suspected: 'Passkey rechazada: podría estar clonada',
};

// Todo entra por textContent: los nombres los escribe la persona.
function row(title, detail, end) {
  const li = document.createElement('li');
  const div = document.createElement('div');
  const small = document.createElement('small');
  small.textContent = detail;
  div.append(title, small);
  li.append(div);
  if (end) li.append(end);
  return li;
}

function time(iso) {
  const t = document.createElement('time');
  t.dateTime = iso;
  t.textContent = when(iso);
  return t;
}

async function openAccount() {
  const a = await api('GET', 'account');
  $('username').textContent = a.username;
  $('who').hidden = false;
  $('passkeys').replaceChildren(...a.passkeys.map((p) => {
    const used = p.lastUsed ? `usada ${when(p.lastUsed)}` : 'sin usar todavía';
    const b = document.createElement('button');
    b.textContent = 'Quitar';
    b.className = 'link';
    b.setAttribute('aria-label', `Quitar ${p.name}`);
    b.addEventListener('click', () => {
      if (!confirm(`¿Quitar "${p.name}"? Dejará de servir para entrar.`)) return;
      run(async () => {
        await verify('stepup');
        await api('DELETE', 'passkeys/' + p.id);
        await openAccount();
        say('Passkey quitada.');
      });
    });
    return row(p.name, `${p.synced ? 'Sincronizada' : 'Solo en su dispositivo'}, ${used}`, a.passkeys.length > 1 && b);
  }));
  $('codes-left').textContent = a.codesLeft === 1 ? 'Te queda 1 código.' : `Te quedan ${a.codesLeft} códigos.`;
  $('sessions').replaceChildren(...a.sessions.map((s) => row(s.device, s.current ? 'Esta sesión' : 'Otra sesión', time(s.created))));
  $('revoke').hidden = a.sessions.length < 2;
  $('events').replaceChildren(...a.events.map((e) => row(EVENTS[e.kind] ?? e.kind, e.device, time(e.at))));
  show('account');
}

function openCodes(codes) {
  $('code-list').replaceChildren(...codes.map((c) => Object.assign(document.createElement('li'), { textContent: c })));
  show('codes');
}

click('login', async () => { await verify('login'); await openAccount(); });
submit('register', async ({ username }, form) => {
  const { recoveryCodes } = await create('register', { username });
  form.reset();
  openCodes(recoveryCodes);
});
submit('recover', async (data, form) => {
  await create('recovery', data);
  form.reset();
  await openAccount();
  say('Passkey nueva registrada. Quita las que ya no tengas.');
});
click('logout', async () => { await post('logout'); $('who').hidden = true; show('enter'); });
click('add', async () => {
  await verify('stepup');
  await create('passkeys');
  await openAccount();
  say('Passkey agregada.');
});
click('new-codes', async () => { await verify('stepup'); openCodes((await post('recovery-codes')).recoveryCodes); });
click('revoke', async () => { await api('DELETE', 'sessions/others'); await openAccount(); say('Se cerraron las demás sesiones.'); });
click('copy', async () => {
  await navigator.clipboard.writeText([...$('code-list').children].map((li) => li.textContent).join('\n'));
  say('Códigos copiados.');
});
click('codes-done', async () => { $('code-list').replaceChildren(); await openAccount(); });

if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON) {
  show('enter');
  document.querySelectorAll('#enter button').forEach((b) => (b.disabled = true));
  say('Este navegador no es compatible. Actualízalo para usar passkeys.', true);
} else {
  openAccount().catch((e) => { show('enter'); if (e.status !== 401) say(e.message, true); });
}
