'use strict';
/* ADN+MSA: sign-in methods, R2 video storage, reels, follows, search */
const nodecrypto = require('crypto');
module.exports = (H) => {
  const D = () => H.db;
  const R = (res, code, obj, origin) => H.send(res, code, obj, origin);
  const E = process.env;
  const hasR2 = () => !!(E.R2_ACCOUNT && E.R2_BUCKET && E.R2_KEY && E.R2_SECRET);
  const sha = (s) => nodecrypto.createHash('sha256').update(s).digest('hex');
  const hm = (k, s) => nodecrypto.createHmac('sha256', k).update(s).digest();
  const enc = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  function presign(method, key, expires) {
    const host = `${E.R2_ACCOUNT}.r2.cloudflarestorage.com`;
    const path = '/' + E.R2_BUCKET + '/' + key.split('/').map(enc).join('/');
    const amz = new Date().toISOString().replace(/[:-]|\.\d{3}/g, ''); const date = amz.slice(0, 8);
    const scope = `${date}/auto/s3/aws4_request`;
    const q = { 'X-Amz-Algorithm': 'AWS4-HMAC-SHA256', 'X-Amz-Credential': `${E.R2_KEY}/${scope}`, 'X-Amz-Date': amz, 'X-Amz-Expires': String(expires), 'X-Amz-SignedHeaders': 'host' };
    const cq = Object.keys(q).sort().map((k) => `${enc(k)}=${enc(q[k])}`).join('&');
    const cr = `${method}\n${path}\n${cq}\nhost:${host}\n\nhost\nUNSIGNED-PAYLOAD`;
    const sts = `AWS4-HMAC-SHA256\n${amz}\n${scope}\n${sha(cr)}`;
    const kd = hm(hm(hm(hm('AWS4' + E.R2_SECRET, date), 'auto'), 's3'), 'aws4_request');
    return `https://${host}${path}?${cq}&X-Amz-Signature=${hm(kd, sts).toString('hex')}`;
  }
  async function schema(d) {
    const T = [
      "CREATE TABLE IF NOT EXISTS reels(id TEXT PRIMARY KEY, uid TEXT NOT NULL, cap TEXT NOT NULL DEFAULT '', mime TEXT NOT NULL, vid TEXT NOT NULL, ts BIGINT NOT NULL)",
      'CREATE INDEX IF NOT EXISTS reels_ts ON reels(ts)',
      'CREATE TABLE IF NOT EXISTS rlikes(rid TEXT NOT NULL, uid TEXT NOT NULL, PRIMARY KEY(rid, uid))',
      'CREATE TABLE IF NOT EXISTS rcomm(id TEXT PRIMARY KEY, rid TEXT NOT NULL, uid TEXT NOT NULL, text TEXT NOT NULL, ts BIGINT NOT NULL)',
      'CREATE INDEX IF NOT EXISTS rcomm_r ON rcomm(rid, ts)',
      'CREATE TABLE IF NOT EXISTS follows(a TEXT NOT NULL, b TEXT NOT NULL, ts BIGINT NOT NULL, PRIMARY KEY(a, b))',
      'CREATE INDEX IF NOT EXISTS follows_b ON follows(b)'
    ];
    for (const s of T) await d.run(s);
    try { await d.run("ALTER TABLE reels ADD COLUMN k TEXT NOT NULL DEFAULT ''"); } catch (e) { /* exists */ }
    try { await d.run('ALTER TABLE reels ADD COLUMN views BIGINT NOT NULL DEFAULT 0'); } catch (e) { /* exists */ }
  }
  async function session(res, origin, u) {
    const token = nodecrypto.randomBytes(32).toString('hex');
    await D().run('INSERT INTO sessions(token,uid,created) VALUES(?,?,?)', [token, u.id, H.now()]);
    return R(res, 200, { token, me: await H.pub(u, u.id), privacy: H.prv(u) }, origin);
  }
  async function newUser(ident, name, pw) {
    const id = H.uuid(); const salt = nodecrypto.randomBytes(16).toString('hex');
    await D().run('INSERT INTO users(id,phone,name,about,dp,salt,hash,privacy,created,seen) VALUES(?,?,?,?,?,?,?,?,?,?)', [id, ident, name, '', '', salt, H.hashPw(pw, salt), '{}', H.now(), H.now()]);
    return D().get('SELECT * FROM users WHERE id=?', [id]);
  }
  const jget = async (u) => { const r = await fetch(u); if (!r.ok) throw new Error('http' + r.status); return r.json(); };

  async function pub(req, res, url, origin, ip) {
    const path = url.pathname, M = req.method;
    if (M === 'GET' && path === '/config') return R(res, 200, { google: E.GOOGLE_CLIENT_ID || '', facebook: E.FB_APP_ID || '', r2: hasR2() }, origin), true;
    if (M !== 'POST' || !['/signup', '/signin', '/auth/google', '/auth/facebook'].includes(path)) return false;
    if (H.limited('auth2:' + ip, 40, 600000)) return R(res, 429, { error: 'بہت زیادہ کوششیں۔ کچھ دیر بعد۔' }, origin), true;
    const b = await H.readBody(req, 20000);
    const bad = (c, e) => { R(res, c, { error: e }, origin); return true; };
    const pw = String(b.password || '');
    if (path === '/signup') {
      const name = String(b.name || '').trim().slice(0, 40);
      const em = String(b.id || '').trim().toLowerCase();
      const ident = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(em) ? 'e:' + em : H.cleanPhone(b.id);
      if (!ident) return bad(400, 'درست ای میل یا فون نمبر (+کنٹری کوڈ) لکھیں۔');
      if (!name) return bad(400, 'نام لکھیں۔');
      if (pw.length < 6 || pw.length > 64) return bad(400, 'پاس ورڈ کم از کم 6 حروف کا ہو۔');
      if (await D().get('SELECT id FROM users WHERE phone=?', [ident])) return bad(409, 'یہ پہلے سے رجسٹر ہے۔ لاگ اِن کریں۔');
      return await session(res, origin, await newUser(ident, name, pw)), true;
    }
    if (path === '/signin') {
      const em = String(b.id || '').trim().toLowerCase();
      const ident = em.includes('@') ? 'e:' + em : H.cleanPhone(b.id);
      if (!ident) return bad(400, 'ای میل یا فون نمبر درست نہیں۔');
      if (H.limited('login2:' + ident, 10, 900000)) return bad(429, 'بہت کوششیں ہوئیں۔ 15 منٹ بعد۔');
      const u = await D().get('SELECT * FROM users WHERE phone=?', [ident]);
      const ok = u && nodecrypto.timingSafeEqual(Buffer.from(H.hashPw(pw, u.salt), 'hex'), Buffer.from(u.hash, 'hex'));
      if (!ok) return bad(401, 'آئی ڈی یا پاس ورڈ غلط ہے۔');
      return await session(res, origin, u), true;
    }
    try {
      let ident, name;
      if (path === '/auth/google') {
        if (!E.GOOGLE_CLIENT_ID) return bad(503, 'Google لاگ اِن ابھی چالو نہیں۔');
        const t = await jget('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(String(b.credential || '')));
        if (t.aud !== E.GOOGLE_CLIENT_ID || !t.sub) return bad(401, 'Google ٹوکن درست نہیں۔');
        ident = 'g:' + t.sub; name = t.name || (t.email || '').split('@')[0] || 'User';
      } else {
        if (!E.FB_APP_ID) return bad(503, 'Facebook لاگ اِن ابھی چالو نہیں۔');
        const tk = encodeURIComponent(String(b.token || ''));
        const a = await jget('https://graph.facebook.com/app?access_token=' + tk);
        if (String(a.id) !== String(E.FB_APP_ID)) return bad(401, 'Facebook ٹوکن درست نہیں۔');
        const me = await jget('https://graph.facebook.com/me?fields=id,name&access_token=' + tk);
        ident = 'f:' + me.id; name = me.name || 'User';
      }
      let u = await D().get('SELECT * FROM users WHERE phone=?', [ident]);
      if (!u) u = await newUser(ident, String(name).slice(0, 40), nodecrypto.randomBytes(24).toString('hex'));
      return await session(res, origin, u), true;
    } catch (e) { return bad(401, 'لاگ اِن تصدیق نہیں ہو سکی۔'); }
  }

  async function userCard(d, me, u) {
    const fo = await d.get('SELECT COUNT(*) AS n FROM follows WHERE b=?', [u.id]);
    const fg = await d.get('SELECT COUNT(*) AS n FROM follows WHERE a=?', [u.id]);
    const iF = await d.get('SELECT 1 AS x FROM follows WHERE a=? AND b=?', [me.id, u.id]);
    const rc = await d.get('SELECT COUNT(*) AS n FROM reels WHERE uid=?', [u.id]);
    return { user: await H.pub(u, me.id), followers: Number(fo.n), following: Number(fg.n), reels: Number(rc.n), iFollow: !!iF };
  }

  async function auth(req, res, url, origin, me) {
    const path = url.pathname, M = req.method, d = D();
    const ok = (o) => { R(res, 200, o || { ok: true }, origin); return true; };
    const bad = (c, e) => { R(res, c, { error: e }, origin); return true; };

    if (M === 'GET' && path === '/search') {
      const q = String(url.searchParams.get('q') || '').trim().slice(0, 40);
      if (q.length < 2) return ok({ users: [] });
      const rows = await d.all("SELECT * FROM users WHERE LOWER(name) LIKE ? AND id<>? LIMIT 30", ['%' + q.toLowerCase().replace(/[%_]/g, '') + '%', me.id]);
      const out = []; for (const u of rows) out.push(await userCard(d, me, u));
      return ok({ users: out });
    }
    if (M === 'GET' && path === '/profile/get') {
      const u = await d.get('SELECT * FROM users WHERE id=?', [String(url.searchParams.get('id') || me.id)]);
      if (!u) return bad(404, 'نہیں ملا');
      return ok(await userCard(d, me, u));
    }
    if (M === 'POST' && path === '/follow') {
      const b = await H.readBody(req, 2000); const id = String(b.id || '');
      if (id === me.id) return bad(400, 'خود کو نہیں');
      const has = await d.get('SELECT 1 AS x FROM follows WHERE a=? AND b=?', [me.id, id]);
      if (has) await d.run('DELETE FROM follows WHERE a=? AND b=?', [me.id, id]);
      else await d.run('INSERT INTO follows(a,b,ts) VALUES(?,?,?)', [me.id, id, H.now()]);
      return ok({ following: !has });
    }
    if (M === 'GET' && (path === '/followers' || path === '/followingl')) {
      const uid = String(url.searchParams.get('id') || me.id);
      const rows = path === '/followers' ? await d.all('SELECT a AS x FROM follows WHERE b=? LIMIT 500', [uid]) : await d.all('SELECT b AS x FROM follows WHERE a=? LIMIT 500', [uid]);
      const out = []; for (const r of rows) { const u = await d.get('SELECT * FROM users WHERE id=?', [r.x]); if (u) out.push(await userCard(d, me, u)); }
      return ok({ users: out });
    }

    if (M === 'POST' && path === '/upload/sign') {
      if (!hasR2()) return bad(503, 'ویڈیو اسٹوریج ابھی چالو نہیں۔');
      if (H.limited('up:' + me.id, 60, 3600000)) return bad(429, 'بہت زیادہ اپلوڈ، کچھ دیر بعد۔');
      const b = await H.readBody(req, 2000);
      const kind = b.kind === 'image' ? 'img' : 'vid';
      const ext = String(b.ext || '').replace(/[^a-z0-9]/gi, '').slice(0, 5).toLowerCase() || (kind === 'img' ? 'jpg' : 'mp4');
      const key = `${kind}/${me.id}/${H.now()}-${H.uuid().slice(0, 8)}.${ext}`;
      return ok({ key, url: presign('PUT', key, 900) });
    }

    if (!path.startsWith('/reel')) return false;
    if (M === 'GET' && path === '/reels') {
      const before = Number(url.searchParams.get('before')) || Date.now() + 1;
      const tab = url.searchParams.get('tab'); const only = url.searchParams.get('uid');
      const bl = await H.blockedSet(me.id);
      let rows;
      if (only) rows = await d.all('SELECT id,uid,cap,ts,k,views FROM reels WHERE uid=? AND ts<? ORDER BY ts DESC LIMIT 20', [only, before]);
      else if (tab === 'following') rows = await d.all('SELECT id,uid,cap,ts,k,views FROM reels WHERE ts<? AND uid IN (SELECT b FROM follows WHERE a=?) ORDER BY ts DESC LIMIT 20', [before, me.id]);
      else rows = await d.all('SELECT id,uid,cap,ts,k,views FROM reels WHERE ts<? ORDER BY ts DESC LIMIT 20', [before]);
      const out = [];
      for (const r of rows) {
        if (bl.has(r.uid) || (await H.blockedMe(me.id, r.uid))) continue;
        const u = await d.get('SELECT * FROM users WHERE id=?', [r.uid]); if (!u) continue;
        const lk = await d.get('SELECT COUNT(*) AS n FROM rlikes WHERE rid=?', [r.id]);
        const mine = await d.get('SELECT 1 AS x FROM rlikes WHERE rid=? AND uid=?', [r.id, me.id]);
        const cm = await d.get('SELECT COUNT(*) AS n FROM rcomm WHERE rid=?', [r.id]);
        const f = await d.get('SELECT 1 AS x FROM follows WHERE a=? AND b=?', [me.id, r.uid]);
        out.push({ id: r.id, cap: r.cap, ts: Number(r.ts), user: await H.pub(u, me.id), likes: Number(lk.n), liked: !!mine, comments: Number(cm.n), views: Number(r.views || 0), mine: r.uid === me.id, iFollow: !!f, src: r.k && hasR2() ? presign('GET', r.k, 21600) : '' });
      }
      return ok({ reels: out, next: rows.length ? Number(rows[rows.length - 1].ts) : 0 });
    }
    if (M === 'GET' && path === '/reel/v') {
      const r = await d.get('SELECT mime,vid FROM reels WHERE id=?', [String(url.searchParams.get('id') || '')]);
      if (!r || !r.vid) return bad(404, 'not found');
      const buf = Buffer.from(r.vid, 'base64'); const size = buf.length;
      const h = { 'Content-Type': r.mime, 'Accept-Ranges': 'bytes', 'Cache-Control': 'private, max-age=3600' };
      if (origin === 'https://mumuhammadshamsherali123-arch.github.io') h['Access-Control-Allow-Origin'] = origin;
      const m = /bytes=(\d*)-(\d*)/.exec(req.headers.range || '');
      if (m) {
        const a = m[1] === '' ? Math.max(0, size - Number(m[2])) : Number(m[1]);
        const bb = m[1] === '' || m[2] === '' ? size - 1 : Math.min(Number(m[2]), size - 1);
        if (a > bb || a >= size) { res.writeHead(416, { 'Content-Range': 'bytes */' + size }); res.end(); return true; }
        h['Content-Range'] = `bytes ${a}-${bb}/${size}`; h['Content-Length'] = bb - a + 1;
        res.writeHead(206, h); res.end(buf.subarray(a, bb + 1)); return true;
      }
      h['Content-Length'] = size; res.writeHead(200, h); res.end(buf); return true;
    }
    if (M === 'POST' && path === '/reel/new') {
      const b = await H.readBody(req, 9000000); const cap = String(b.cap || '').slice(0, 300);
      if (b.key) {
        if (!hasR2() || !new RegExp('^vid/' + me.id + '/[A-Za-z0-9._-]+$').test(String(b.key))) return bad(400, 'ویڈیو درست نہیں۔');
        await d.run("INSERT INTO reels(id,uid,cap,mime,vid,ts,k) VALUES(?,?,?,?,?,?,?)", [H.uuid(), me.id, cap, 'video/mp4', '', H.now(), String(b.key)]);
        return ok();
      }
      const v = String(b.video || ''); const mm = /^data:(video\/(?:mp4|webm|quicktime|3gpp|x-matroska))(?:;[^,]*)?;base64,([A-Za-z0-9+/=]+)$/.exec(v);
      if (!mm || v.length > 7000000) return bad(400, 'ویڈیو درست نہیں یا بہت بڑی ہے۔');
      await d.run('INSERT INTO reels(id,uid,cap,mime,vid,ts) VALUES(?,?,?,?,?,?)', [H.uuid(), me.id, cap, mm[1], mm[2], H.now()]);
      return ok();
    }
    if (M === 'POST' && path === '/reel/view') {
      const b = await H.readBody(req, 1000); await d.run('UPDATE reels SET views=views+1 WHERE id=?', [String(b.id || '')]); return ok();
    }
    if (M === 'POST' && path === '/reel/like') {
      const b = await H.readBody(req, 2000); const id = String(b.id || '');
      const has = await d.get('SELECT 1 AS x FROM rlikes WHERE rid=? AND uid=?', [id, me.id]);
      if (has) await d.run('DELETE FROM rlikes WHERE rid=? AND uid=?', [id, me.id]);
      else await d.run('INSERT INTO rlikes(rid,uid) VALUES(?,?)', [id, me.id]);
      const n = await d.get('SELECT COUNT(*) AS n FROM rlikes WHERE rid=?', [id]);
      return ok({ liked: !has, likes: Number(n.n) });
    }
    if (M === 'GET' && path === '/reel/comments') {
      const rows = await d.all('SELECT * FROM rcomm WHERE rid=? ORDER BY ts ASC LIMIT 300', [String(url.searchParams.get('id') || '')]);
      const out = [];
      for (const c of rows) { const u = await d.get('SELECT * FROM users WHERE id=?', [c.uid]); out.push({ id: c.id, text: c.text, ts: Number(c.ts), name: u ? u.name : '?', mine: c.uid === me.id }); }
      return ok({ comments: out });
    }
    if (M === 'POST' && path === '/reel/comment') {
      const b = await H.readBody(req, 3000); const t = String(b.text || '').trim().slice(0, 300);
      if (!t) return bad(400, 'خالی');
      await d.run('INSERT INTO rcomm(id,rid,uid,text,ts) VALUES(?,?,?,?,?)', [H.uuid(), String(b.id || ''), me.id, t, H.now()]);
      return ok();
    }
    if (M === 'POST' && path === '/reel/delete') {
      const b = await H.readBody(req, 2000); const id = String(b.id || '');
      const r = await d.get('SELECT k FROM reels WHERE id=? AND uid=?', [id, me.id]);
      if (r && r.k && hasR2()) { try { await fetch(presign('DELETE', r.k, 60), { method: 'DELETE' }); } catch (e) { /* ignore */ } }
      await d.run('DELETE FROM reels WHERE id=? AND uid=?', [id, me.id]);
      await d.run('DELETE FROM rlikes WHERE rid=?', [id]); await d.run('DELETE FROM rcomm WHERE rid=?', [id]);
      return ok();
    }
    return false;
  }
  return { schema, auth, pub };
};
