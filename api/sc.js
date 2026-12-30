// Fonction Vercel (optionnelle) : garde le Client Secret SoundCloud côté serveur.
// Variables d'environnement : SOUNDCLOUD_CLIENT_ID et SOUNDCLOUD_CLIENT_SECRET
let tok = null, pending = null;

async function token() {
  if (tok && tok.exp > Date.now()) return tok.at;
  if (pending) return pending;
  const id = process.env.SOUNDCLOUD_CLIENT_ID, secret = process.env.SOUNDCLOUD_CLIENT_SECRET;
  const post = (body) => fetch('https://secure.soundcloud.com/oauth/token', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json; charset=utf-8',
      Authorization: 'Basic ' + Buffer.from(id + ':' + secret).toString('base64'),
    },
    body: new URLSearchParams(body),
  });
  pending = (async () => {
    let r;
    if (tok?.rt) r = await post({ grant_type: 'refresh_token', refresh_token: tok.rt, client_id: id, client_secret: secret });
    if (!r?.ok) r = await post({ grant_type: 'client_credentials' });
    if (!r.ok) throw new Error('Authentification SoundCloud ' + r.status);
    const d = await r.json();
    tok = { at: d.access_token, rt: d.refresh_token, exp: Date.now() + (d.expires_in - 120) * 1000 };
    return tok.at;
  })().finally(() => { pending = null; });
  return pending;
}

const ALLOWED = /^\/(tracks(\?|\/[\w:%]+\/streams(\?|$))|resolve\?|playlists\/[\w:%]+\/tracks)/;

export default async function handler(req, res) {
  const configured = !!(process.env.SOUNDCLOUD_CLIENT_ID && process.env.SOUNDCLOUD_CLIENT_SECRET);
  if (req.query.ping) return res.status(200).json({ ok: configured });
  if (!configured) return res.status(503).json({ error: 'Clés SoundCloud absentes' });
  // Refuse les appels venant d'autres sites
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin') return res.status(403).json({ error: 'Interdit' });
  try {
    const headers = { Authorization: 'OAuth ' + (await token()), Accept: 'application/json; charset=utf-8' };
    const api = 'https://api.soundcloud.com';

    if (req.query.stream) {
      const urn = String(req.query.stream);
      if (!/^soundcloud:tracks:\d+$/.test(urn)) return res.status(400).json({ error: 'Titre invalide' });
      const r = await fetch(`${api}/tracks/${urn}/streams`, { headers });
      if (!r.ok) return res.status(r.status).json({ error: 'SoundCloud ' + r.status });
      const d = await r.json();
      const full = d.hls_aac_160_url || d.hls_aac_96_url;
      const src = full || d.preview_mp3_128_url;
      if (!src) return res.status(404).json({ error: 'Aucun flux disponible' });
      const s = await fetch(src, { headers, redirect: 'manual' });
      const url = s.headers.get('location');
      if (!url) return res.status(502).json({ error: 'Flux indisponible' });
      return res.status(200).json({ url, hls: !!full, preview: !full });
    }

    const path = String(req.query.path || '');
    if (!ALLOWED.test(path) || path.includes('..')) return res.status(400).json({ error: 'Chemin refusé' });
    const r = await fetch(api + path, { headers });
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'private, max-age=60');
    return res.status(r.status).send(await r.text());
  } catch (e) {
    return res.status(502).json({ error: e.message });
  }
}
