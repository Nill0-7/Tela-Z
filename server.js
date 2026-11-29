// TelaZ: login com Discord (OAuth2), salas, tokens do LiveKit e bot por interações (HTTP).
// O servidor só fala com o Discord no login (2 chamadas, 3 com a checagem do servidor oficial).
// A sessão vai num cookie assinado: depois do login, nenhuma página ou ação chama o Discord.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const E = process.env, PORT = E.PORT || 3000;
const KEY = E.LIVEKIT_API_KEY, SECRET = E.LIVEKIT_API_SECRET, WS = E.LIVEKIT_URL || '';
const BASE = (E.BASE_URL || E.RENDER_EXTERNAL_URL || '').replace(/\/$/, '');
const CLIENT = E.DISCORD_APP_ID, CSECRET = E.DISCORD_CLIENT_SECRET, GUILD = E.DISCORD_GUILD_ID, ROLE = E.DISCORD_ROLE_ID;
const HOURS = +E.ROOM_HOURS || 12, MAX_ROOMS = 30, MAX_MEMBERS = +E.MAX_MEMBERS || 25;
if (!KEY || !SECRET || !WS) console.warn('Faltam LIVEKIT_URL, LIVEKIT_API_KEY ou LIVEKIT_API_SECRET.');
if (!CLIENT || !CSECRET) console.warn('Login desligado: faltam DISCORD_APP_ID ou DISCORD_CLIENT_SECRET.');

/* ---------- LiveKit ---------- */
const b64 = o => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64url');
function sign(grant, name, id) {
  const n = Math.floor(Date.now() / 1000), h = b64({ alg: 'HS256', typ: 'JWT' });
  const p = b64({ iss: KEY, sub: (id || name) + '-' + crypto.randomBytes(3).toString('hex'), name, nbf: n, exp: n + 6 * 3600, video: grant });
  return h + '.' + p + '.' + crypto.createHmac('sha256', SECRET).update(h + '.' + p).digest('base64url');
}

/* ---------- sessão em cookie assinado (sem banco de dados, sem chamar o Discord) ---------- */
const mac = s => crypto.createHmac('sha256', SECRET + '|telaz-sessao').update(s).digest('base64url');
const pack = o => { const p = b64(o); return p + '.' + mac(p); };
function unpack(t) {
  const [p, m] = String(t || '').split('.'); if (!p || !m) return null;
  const a = Buffer.from(m), b = Buffer.from(mac(p)); if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const o = JSON.parse(Buffer.from(p, 'base64url')); return o.exp > Date.now() ? o : null; } catch { return null; }
}
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(/;\s*/).filter(Boolean).map(c => { const i = c.indexOf('='); return [c.slice(0, i), c.slice(i + 1)]; }));
const sessionOf = req => unpack(cookies(req).tz_sess);
const cookie = (n, v, age) => `${n}=${v}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}` + (BASE.startsWith('https') ? '; Secure' : '');

/* ---------- salas: uma só estrutura para o site e para o Discord ---------- */
const rooms = new Map();                                   // código -> { owner, expires, members }
const ABC = 'abcdefghjkmnpqrstuvwxyz23456789';
function createRoom(owner) {
  sweep();
  if (rooms.size >= MAX_ROOMS) throw new Error('Há salas demais abertas agora. Tente de novo em alguns minutos.');
  let code; do code = Array.from(crypto.randomBytes(8), b => ABC[b % 31]).join(''); while (rooms.has(code));
  rooms.set(code, { owner, expires: Date.now() + HOURS * 3600e3, members: new Map() });
  return code;
}
function closeRoom(code) {                                 // invalida o código e expulsa quem está dentro
  rooms.delete(code);
  fetch(WS.replace(/^ws/, 'http') + '/twirp/livekit.RoomService/DeleteRoom', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + sign({ roomCreate: true, roomAdmin: true, room: code }, 'servidor') },
    body: JSON.stringify({ room: code }),
  }).catch(e => console.warn('Não consegui fechar a sala no LiveKit:', e.message));
}
function sweep() { for (const [c, r] of rooms) if (r.expires < Date.now()) closeRoom(c); }
setInterval(sweep, 10 * 60e3);

/* ---------- chamadas ao Discord: respeitam o retry_after e nunca entram em ciclo ---------- */
let blockedUntil = 0;
async function dapi(p, opt) {
  if (Date.now() < blockedUntil) return { ok: false, status: 429, wait: (blockedUntil - Date.now()) / 1000 };   // em pausa: nem tenta
  const r = await fetch('https://discord.com/api/v10' + p, opt); let data = null; try { data = await r.json(); } catch {}
  if (r.status === 429) { const w = +r.headers.get('retry-after') || +data?.retry_after || 300; blockedUntil = Date.now() + w * 1000; return { ok: false, status: 429, wait: w }; }
  return { ok: r.ok, status: r.status, data };
}
const pause = r => r.status === 429 ? `O Discord pediu uma pausa. Tente de novo em ${Math.max(1, Math.ceil(r.wait / 60))} min.` : '';

/* ---------- login com Discord (OAuth2) ---------- */
const hits = new Map();
function limited(req) {                                    // no máximo 10 logins por minuto por endereço
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim(), n = Date.now() - 60e3;
  const a = (hits.get(ip) || []).filter(t => t > n); a.push(Date.now()); hits.set(ip, a); if (hits.size > 5000) hits.clear();
  return a.length > 10;
}
const redirect = (res, loc, cks = []) => { res.writeHead(302, { Location: loc, 'Set-Cookie': cks }); res.end(); };
const fail = (res, m, cks) => redirect(res, '/?erro=' + encodeURIComponent(m), cks);
function login(req, res, u) {
  if (!CLIENT || !CSECRET || !BASE) return fail(res, 'O login com Discord ainda não foi configurado no servidor.');
  if (limited(req)) return fail(res, 'Muitas tentativas. Espere um minuto.');
  if (Date.now() < blockedUntil) return fail(res, pause({ status: 429, wait: (blockedUntil - Date.now()) / 1000 }));
  const n = crypto.randomBytes(12).toString('hex'), st = pack({ n, sala: clean(u.searchParams.get('sala')), exp: Date.now() + 600e3 });
  const url = 'https://discord.com/oauth2/authorize?' + new URLSearchParams({ client_id: CLIENT, redirect_uri: BASE + '/callback',
    response_type: 'code', scope: 'identify' + (GUILD ? ' guilds.members.read' : ''), state: n, prompt: 'none' });
  redirect(res, url, [cookie('tz_state', st, 600)]);
}
async function callback(req, res, u) {
  const st = unpack(cookies(req).tz_state), code = u.searchParams.get('code'), clear = cookie('tz_state', '', 0);
  if (!st || st.n !== u.searchParams.get('state') || !code) return fail(res, 'Login inválido ou expirado. Tente entrar de novo.', [clear]);
  const t = await dapi('/oauth2/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: CLIENT, client_secret: CSECRET, grant_type: 'authorization_code', code, redirect_uri: BASE + '/callback' }) });
  if (!t.ok) return fail(res, pause(t) || 'O Discord recusou o login. Tente de novo.', [clear]);
  const auth = { Authorization: 'Bearer ' + t.data.access_token };
  const me = await dapi('/users/@me', { headers: auth });
  if (!me.ok) return fail(res, pause(me) || 'Não consegui confirmar sua conta do Discord.', [clear]);
  if (GUILD) {                                             // opcional: só entra quem está no servidor oficial (e tem o cargo, se definido)
    const m = await dapi(`/users/@me/guilds/${GUILD}/member`, { headers: auth });
    if (m.status === 429) return fail(res, pause(m), [clear]);
    if (!m.ok || (ROLE && !m.data.roles?.includes(ROLE))) return fail(res, 'Sua conta precisa estar no servidor oficial do TelaZ' + (ROLE ? ' com o cargo necessário.' : '.'), [clear]);
  }
  const s = { id: me.data.id, name: String(me.data.global_name || me.data.username).slice(0, 30), exp: Date.now() + 7 * 864e5 };
  redirect(res, st.sala ? '/?sala=' + st.sala : '/', [cookie('tz_sess', pack(s), 7 * 86400), clear]);
}

/* ---------- bot: comando /telaz por interações (o Discord chama o servidor) ---------- */
function validSignature(req, body) {
  try {
    const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(E.DISCORD_PUBLIC_KEY || '', 'hex')]);
    const pub = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
    return crypto.verify(null, Buffer.from(req.headers['x-signature-timestamp'] + body), pub, Buffer.from(req.headers['x-signature-ed25519'], 'hex'));
  } catch { return false; }
}
async function discord(req, res) {
  let body = ''; for await (const c of req) body += c;
  if (!validSignature(req, body)) { res.writeHead(401); return res.end('assinatura inválida'); }
  const i = JSON.parse(body), user = (i.member || i).user;
  const reply = o => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
  const msg = (content, extra = {}) => reply({ type: 4, data: { content, ...extra } });
  if (i.type === 1) return reply({ type: 1 });
  if (i.type === 2 && i.data.name === 'telaz') {
    try {
      const code = createRoom(user.id);
      return msg(`**Sala TelaZ criada por <@${user.id}>**\n🔗 ${BASE}/?sala=${code}\n🔑 Código: \`${code}\`\n` +
        `Para entrar: abra o link, entre com sua conta do Discord e clique em *Entrar na sala*. A sala fecha sozinha em ${HOURS} h.`,
        { components: [{ type: 1, components: [{ type: 2, style: 4, label: 'Encerrar sala', custom_id: 'fim:' + code }] }] });
    } catch (e) { return msg('Não consegui criar a sala: ' + e.message, { flags: 64 }); }
  }
  if (i.type === 3 && String(i.data.custom_id).startsWith('fim:')) {
    const code = i.data.custom_id.slice(4), r = rooms.get(code);
    if (r && r.owner !== user.id) return msg('Só quem criou a sala pode encerrá-la.', { flags: 64 });
    closeRoom(code);
    return reply({ type: 7, data: { content: `Sala \`${code}\` encerrada.`, components: [] } });
  }
  msg('Não entendi esse comando.', { flags: 64 });
}

/* ---------- servidor ---------- */
const send = (res, code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
const clean = s => String(s || '').replace(/[^\w-]/g, '').slice(0, 40);
const page = (res, f) => fs.readFile(path.join(__dirname, 'public', f), (e, d) => {
  if (e) { res.writeHead(500); return res.end('public/' + f + ' não encontrado'); }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(d);
});
http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x'), p = u.pathname, post = req.method === 'POST', s = sessionOf(req);
  if (p === '/discord' && post) return discord(req, res).catch(e => { console.warn(e); res.writeHead(500); res.end(); });
  if (p === '/login') return login(req, res, u);
  if (p === '/callback') return callback(req, res, u).catch(e => { console.warn(e.message); fail(res, 'Não consegui falar com o Discord agora. Tente de novo em alguns minutos.'); });
  if (p === '/me') return s ? send(res, 200, { id: s.id, name: s.name }) : send(res, 401, { error: 'login' });
  if (p === '/logout' && post) { res.writeHead(200, { 'Set-Cookie': cookie('tz_sess', '', 0) }); return res.end('{}'); }
  if (p === '/room' || p === '/room/end' || p === '/token') {
    if (!s) return send(res, 401, { error: 'Entre com sua conta do Discord.' });
    if (p === '/room' && post) { try { return send(res, 200, { code: createRoom(s.id) }); } catch (e) { return send(res, 429, { error: e.message }); } }
    const code = clean(u.searchParams.get('code') || u.searchParams.get('room')), r = rooms.get(code);
    if (p === '/room/end' && post) {
      if (!r || r.owner !== s.id) return send(res, 403, { error: 'Só quem criou a sala pode encerrá-la.' });
      closeRoom(code); return send(res, 200, {});
    }
    if (p === '/token') {
      if (!r || r.expires < Date.now()) return send(res, 404, { error: 'Código inválido ou sala encerrada.' });
      if (!r.members.has(s.id) && r.members.size >= MAX_MEMBERS) return send(res, 403, { error: 'A sala está cheia.' });
      r.members.set(s.id, s.name);
      return send(res, 200, { owner: r.owner === s.id, url: WS,
        token: sign({ room: code, roomJoin: true, canPublish: true, canSubscribe: true, canPublishData: true }, s.name, s.id) });
    }
  }
  page(res, s ? 'index.html' : 'login.html');
}).listen(PORT, () => console.log('TelaZ em http://localhost:' + PORT));
