// TelaZ: serve a página, controla as salas, gera tokens do LiveKit e atende o bot do Discord.
// Sem dependências: o Discord chama /discord (comandos por HTTP) e o Node valida a assinatura.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const E = process.env, PORT = E.PORT || 3000;
const KEY = E.LIVEKIT_API_KEY, SECRET = E.LIVEKIT_API_SECRET, WS = E.LIVEKIT_URL || '';
const BASE = (E.BASE_URL || E.RENDER_EXTERNAL_URL || '').replace(/\/$/, '');
const HOURS = +E.ROOM_HOURS || 12, MAX_ROOMS = 30;
if (!KEY || !SECRET || !WS) console.warn('Faltam LIVEKIT_URL, LIVEKIT_API_KEY ou LIVEKIT_API_SECRET.');

/* ---------- LiveKit ---------- */
const b64 = o => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64url');
function sign(grant, name) {
  const n = Math.floor(Date.now() / 1000), h = b64({ alg: 'HS256', typ: 'JWT' });
  const p = b64({ iss: KEY, sub: name + '-' + crypto.randomBytes(3).toString('hex'), name, nbf: n, exp: n + 6 * 3600, video: grant });
  return h + '.' + p + '.' + crypto.createHmac('sha256', SECRET).update(h + '.' + p).digest('base64url');
}

/* ---------- salas: código único, validade e encerramento ---------- */
const rooms = new Map();                                   // código -> { owner, expires }
const ABC = 'abcdefghjkmnpqrstuvwxyz23456789';
function createRoom(owner) {
  sweep();
  if (rooms.size >= MAX_ROOMS) throw new Error('Há salas demais abertas agora. Tente de novo em alguns minutos.');
  let code; do code = Array.from(crypto.randomBytes(8), b => ABC[b % 31]).join(''); while (rooms.has(code));
  rooms.set(code, { owner, expires: Date.now() + HOURS * 3600e3 });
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

/* ---------- Discord ---------- */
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
  if (i.type === 1) return reply({ type: 1 });             // o Discord testa o endereço com um "ping"
  if (i.type === 2 && i.data.name === 'telaz') {
    try {
      const code = createRoom(user.id);
      return msg(`**Sala TelaZ criada por <@${user.id}>**\n🔗 ${BASE}/?sala=${code}\n🔑 Código: \`${code}\`\n` +
        `Para entrar: abra o link (ou abra o site e digite o código), escreva seu nome e clique em *Entrar na sala*. A sala fecha sozinha em ${HOURS} h.`,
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
async function registerCommand() {                         // cria o /telaz sozinho ao ligar o servidor
  if (!E.DISCORD_APP_ID || !E.DISCORD_BOT_TOKEN) return console.log('Discord desligado (faltam as variáveis DISCORD_*).');
  const url = `https://discord.com/api/v10/applications/${E.DISCORD_APP_ID}/` + (E.DISCORD_GUILD_ID ? `guilds/${E.DISCORD_GUILD_ID}/` : '') + 'commands';
  const h = { Authorization: 'Bot ' + E.DISCORD_BOT_TOKEN, 'Content-Type': 'application/json' };
  for (let tentativa = 1; tentativa <= 5; tentativa++) {
    try {
      const lista = await fetch(url, { headers: h });      // se o comando já existe, não precisa registrar de novo
      if (lista.ok && (await lista.json()).some(c => c.name === 'telaz')) return console.log('Comando /telaz já está registrado no Discord.');
      const r = await fetch(url, { method: 'PUT', headers: h,
        body: JSON.stringify([{ name: 'telaz', type: 1, description: 'Cria uma sala TelaZ e posta o link e o código aqui' }]) });
      if (r.ok) return console.log('Comando /telaz registrado.');
      const txt = await r.text();
      console.warn(`Discord respondeu ${r.status} (tentativa ${tentativa}): ${txt.slice(0, 300)}`);
      if (r.status !== 429) return;                         // 429 = pediram demais; espera e tenta de novo
      let seg = 60; try { seg = Math.min(+JSON.parse(txt).retry_after || 60, 300); } catch {}
      console.log(`Vou tentar de novo em ${Math.ceil(seg)} s.`);
      await new Promise(ok => setTimeout(ok, seg * 1000));
    } catch (e) { return console.warn('Falha ao registrar o comando:', e.message); }
  }
}

/* ---------- servidor ---------- */
const send = (res, code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
const clean = s => String(s || '').replace(/[^\w-]/g, '').slice(0, 40);
http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname === '/discord' && req.method === 'POST') return discord(req, res).catch(e => { console.warn(e); res.writeHead(500); res.end(); });
  if (u.pathname === '/room' && req.method === 'POST') {
    try { return send(res, 200, { code: createRoom('site') }); } catch (e) { return send(res, 429, { error: e.message }); }
  }
  if (u.pathname === '/token') {
    const room = clean(u.searchParams.get('room')), r = rooms.get(room);
    if (!r || r.expires < Date.now()) return send(res, 404, { error: 'Código inválido ou sala encerrada.' });
    const name = (u.searchParams.get('name') || 'Anônimo').slice(0, 30);
    return send(res, 200, { token: sign({ room, roomJoin: true, canPublish: true, canSubscribe: true, canPublishData: true }, name), url: WS });
  }
  fs.readFile(path.join(__dirname, 'public', 'index.html'), (e, d) => {
    if (e) { res.writeHead(500); return res.end('public/index.html não encontrado'); }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); res.end(d);
  });
}).listen(PORT, () => { console.log('TelaZ em http://localhost:' + PORT); registerCommand(); });
