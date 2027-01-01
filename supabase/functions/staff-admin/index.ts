// Owner-only staff accounts. The caller's token is checked here (getUser + owner membership), so verify_jwt is off.
import { createClient } from 'npm:@supabase/supabase-js@2.120.0';

const cors = {
  'access-control-allow-origin': 'https://pahouaph22-hash.github.io',
  'access-control-allow-headers': 'content-type, apikey, authorization',
  'access-control-allow-methods': 'POST, OPTIONS',
};
const out = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, 'content-type': 'application/json' } });
const perms = (p: any) => ({ disc: p?.disc === true, exp: p?.exp === true });

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
  if (req.method !== 'POST') return out(405, { error: 'method' });
  const db = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false } });
  const token = (req.headers.get('authorization') ?? '').replace(/^Bearer /i, '');
  const who = token ? await db.auth.getUser(token) : null;
  if (!who?.data?.user) return out(401, { error: 'login' });
  const { data: shop, error: se } = await db.rpc('staff_shop', { p_user: who.data.user.id });
  if (se) { console.error('staff_shop', se.message); return out(500, { error: 'server' }); }
  if (!shop) return out(403, { error: 'owner' });

  let b: any;
  try { b = await req.json(); } catch { return out(400, { error: 'input' }); }
  const members = () => db.from('shop_members').select('user_id,name,username,perms,created_at').eq('shop_id', shop).eq('role', 'staff').order('created_at');
  const pw = typeof b.password === 'string' ? b.password : '';
  const okPw = pw.length >= 8 && pw.length <= 72;
  const log = (r: string) => console.log(JSON.stringify({ owner: who.data.user!.id, action: b.action, target: b.user_id ?? b.username, result: r }));

  if (b.action === 'create') {
    const name = String(b.name ?? '').trim(), username = String(b.username ?? '').trim().toLowerCase();
    if (!name || name.length > 60 || !/^[a-z0-9][a-z0-9._-]{2,19}$/.test(username) || !okPw) return out(400, { error: 'input' });
    const { count } = await db.from('shop_members').select('user_id', { count: 'exact', head: true }).eq('shop_id', shop);
    if ((count ?? 0) >= 30) return out(400, { error: 'limit' });
    const made = await db.auth.admin.createUser({ email: `${username}@staff.snooker-shop.local`, password: pw, email_confirm: true });
    if (made.error) { log(made.error.code ?? 'error'); return out(made.error.code === 'email_exists' ? 409 : 400, { error: made.error.code === 'email_exists' ? 'username' : 'input' }); }
    const ins = await db.from('shop_members').insert({ shop_id: shop, user_id: made.data.user.id, role: 'staff', name, username, perms: perms(b.perms) });
    if (ins.error) { await db.auth.admin.deleteUser(made.data.user.id); log(ins.error.message); return out(500, { error: 'server' }); }
  } else if (b.action !== 'list') {
    const { data: t } = await db.from('shop_members').select('user_id').eq('shop_id', shop).eq('role', 'staff').eq('user_id', String(b.user_id ?? '')).maybeSingle();
    if (!t) return out(404, { error: 'missing' });
    if (b.action === 'update') {
      if (pw && !okPw) return out(400, { error: 'input' });
      const name = String(b.name ?? '').trim();
      if (!name || name.length > 60) return out(400, { error: 'input' });
      const u = await db.from('shop_members').update({ name, perms: perms(b.perms) }).eq('shop_id', shop).eq('user_id', t.user_id);
      if (u.error) return out(500, { error: 'server' });
      if (pw) { const r = await db.auth.admin.updateUserById(t.user_id, { password: pw }); if (r.error) { log(r.error.code ?? 'error'); return out(400, { error: 'input' }); } }
    } else if (b.action === 'remove') {
      const m = await db.from('shop_members').delete().eq('shop_id', shop).eq('user_id', t.user_id);
      if (m.error) return out(500, { error: 'server' });
      const r = await db.auth.admin.deleteUser(t.user_id);
      if (r.error) console.error('deleteUser', r.error.message);
    } else return out(400, { error: 'action' });
  }
  if (b.action !== 'list') log('ok');
  const l = await members();
  return l.error ? out(500, { error: 'server' }) : out(200, { staff: l.data });
});
