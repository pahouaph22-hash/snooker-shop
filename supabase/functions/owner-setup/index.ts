// Creates the first owner account. Authorised by a one-time setup code, so verify_jwt is off.
import { createClient } from 'npm:@supabase/supabase-js@2.120.0';

const cors = {
  'access-control-allow-origin': 'https://pahouaph22-hash.github.io',
  'access-control-allow-headers': 'content-type, apikey, authorization',
  'access-control-allow-methods': 'POST, OPTIONS',
};
const out = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, 'content-type': 'application/json' } });

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
  if (req.method !== 'POST') return out(405, { error: 'method' });
  let b: Record<string, unknown>;
  try { b = await req.json(); } catch { return out(400, { error: 'input' }); }
  const s = (k: string) => (typeof b?.[k] === 'string' ? (b[k] as string) : '');
  const code = s('code').trim(), shop = s('shop').trim(), email = s('email').trim(), password = s('password');
  if (!shop || shop.length > 120 || !/^\S+@\S+\.\S+$/.test(email) || password.length < 8 || password.length > 72) return out(400, { error: 'input' });

  const db = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false } });
  const chk = await db.rpc('setup_check', { p_code: code });
  if (chk.error) { console.error('setup_check', chk.error.message); return out(500, { error: 'server' }); }
  if (!chk.data) return out(403, { error: 'code' });

  const made = await db.auth.admin.createUser({ email, password, email_confirm: true });
  if (made.error) {
    console.error('createUser', made.error.code);
    return out(made.error.code === 'email_exists' ? 409 : 400, { error: made.error.code === 'email_exists' ? 'email' : 'input' });
  }
  const claim = await db.rpc('setup_claim', { p_code: code, p_user: made.data.user.id, p_shop: shop });
  if (claim.error) {
    await db.auth.admin.deleteUser(made.data.user.id);
    console.error('setup_claim', claim.error.message);
    return out(403, { error: 'code' });
  }
  return out(200, { ok: true });
});
