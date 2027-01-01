-- ສິດແຍກແຕ່ລະໜ້າທີ່ ແລະ ພັກການໃຊ້ບັນຊີ
alter table public.shop_members add column active boolean not null default true;
grant select, update on public.shop_pulse to service_role;

-- ສິດພື້ນຖານທີ່ເປີດໄວ້ຖ້າເຈົ້າຂອງບໍ່ໄດ້ຕັ້ງ
create function private.can(p jsonb, k text) returns boolean language sql immutable set search_path = '' as $$
  select coalesce((p->>k)::boolean, k in ('order','pay','collect','credit','edit','drop','pause'))
$$;
create or replace function private.is_member(p_shop uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.shop_members m where m.shop_id = p_shop and m.user_id = (select auth.uid()) and m.active)
$$;
-- ການຫຼຸດອໍເດີເທົ່ານັ້ນ, ການພັກເວລາກວດແຍກ
create or replace function private.session_reduced(o jsonb, n jsonb) returns boolean language sql immutable set search_path = '' as $$
  select exists (select 1 from jsonb_each(coalesce(o->'items', '{}')) e(k, v)
      where coalesce((v->>'ok')::numeric, 0) > coalesce((n->'items'->k->>'ok')::numeric, 0)
         or (coalesce((v->>'ok')::numeric, 0) > 0 and (v->>'price')::numeric is distinct from (n->'items'->k->>'price')::numeric))
    or coalesce((n->>'frames')::numeric, 0) < coalesce((o->>'frames')::numeric, 0)
$$;

create or replace function public.sync_pull(p_shop uuid, p_rev bigint, p_limit int default 1000)
returns table (kind text, id text, day date, data jsonb, deleted boolean, rev bigint)
language plpgsql stable security definer set search_path = '' as $$
declare rl text; al boolean;
begin
  select m.role, m.role = 'owner' or private.can(m.perms, 'report') into rl, al from public.shop_members m where m.shop_id = p_shop and m.user_id = auth.uid() and m.active;
  if rl is null then raise exception 'not a member' using errcode = '42501'; end if;
  return query
    select r.kind, r.id, r.day,
      case when al then r.data when r.kind = 'product' then r.data - 'cost' when r.kind = 'bill' then private.no_cost(r.data) else r.data end,
      r.deleted, r.rev
    from public.records r
    where r.shop_id = p_shop and r.rev > p_rev
      and (al or r.kind in ('config','table','product','session')
        or (r.kind = 'bill' and (r.day >= current_date - 2 or (not r.data ? 'void' and private.paid(r.data) < (r.data->>'total')::numeric))))
    order by r.rev limit least(greatest(p_limit, 1), 1000);
end $$;

create or replace function public.sync_push(p_shop uuid, p_ops jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid(); mem public.shop_members; st_ boolean; op jsonb; r jsonb; res jsonb := '[]'; st text; cur public.records; has boolean; dat jsonb;
  a text; k text; rid text; dy date; n int; hist boolean; oplog boolean; opbill text[]; opses text[]; np int; opvoid boolean; opbuy text[]; p jsonb; qn numeric; am numeric; h numeric; c numeric; moved boolean;
begin
  select * into mem from public.shop_members where shop_id = p_shop and user_id = uid and active;
  if uid is null or not found then raise exception 'not a member' using errcode = '42501'; end if;
  st_ := mem.role <> 'owner'; p := mem.perms;
  if jsonb_typeof(p_ops) <> 'array' or jsonb_array_length(p_ops) > 500 then raise exception 'bad ops' using errcode = '22023'; end if;
  perform pg_advisory_xact_lock(hashtextextended(p_shop::text, 0));
  for op in select * from jsonb_array_elements(p_ops) loop
    select result into st from private.applied_ops where shop_id = p_shop and op_id = op->>'id';
    if not found then
      st := 'ok';
      begin
        if st_ then
          select coalesce(bool_or(x->>'k' = 'log'), false),
                 coalesce(array_agg(x->'d'->>'sid') filter (where x->>'k' = 'bill'), '{}'),
                 coalesce(array_agg(private.sid_of(x->'d')) filter (where x->>'k' = 'session' and x->>'a' = 'put'), '{}'),
                 coalesce(bool_or(x->>'k' = 'bill' and x->'d' ? 'void'), false),
                 coalesce(array_agg(x->'d'->>'pid') filter (where x->>'k' = 'entry' and x->'d'->>'cat' = 'buy'), '{}')
            into oplog, opbill, opses, opvoid, opbuy from jsonb_array_elements(op->'rows') x;
        end if;
        for r in select * from jsonb_array_elements(op->'rows') loop
          a := r->>'a'; k := r->>'k'; rid := r->>'id'; dy := (r->>'day')::date; dat := coalesce(r->'d', '{}');
          hist := k in ('bill','entry','log','close');
          select * into cur from public.records where shop_id = p_shop and kind = k and id = rid;
          has := found;
          if st_ then
            if k in ('config','table','close') then perform private.deny(k); end if;
            if k = 'product' then
              if a = 'inc' then
                if (dat->>'n')::numeric > 0 and not ((opvoid and private.can(p,'void')) or (rid = any(opbuy) and private.can(p,'stock'))) then perform private.deny('stock'); end if;
              else
                if not private.can(p,'menu') then perform private.deny('menu'); end if;
                -- ຕົ້ນທຶນ ແລະ ສະຕ໋ອກ ແກ້ຜ່ານໜ້າເມນູບໍ່ໄດ້
                if a <> 'del' then dat := (dat - 'cost' - 'stock' - 'track' - 'low') || case when has and not cur.deleted
                  then jsonb_build_object('cost', coalesce(cur.data->'cost', '0'), 'stock', coalesce(cur.data->'stock', '0'), 'track', coalesce(cur.data->'track', 'true'), 'low', coalesce(cur.data->'low', '0'))
                  else '{"cost":0,"stock":0,"track":false,"low":5}' end; end if;
              end if;
            end if;
            if k in ('log','entry') and has then perform private.deny('history'); end if;
            if k = 'entry' then
              if dat->>'cat' = 'adj' then
                dat := dat || jsonb_build_object('dir', 'out', 'm', 'none', 'amt', abs(coalesce((dat->>'qty')::numeric, 0)) * coalesce((select (p.data->>'cost')::numeric from public.records p where p.shop_id = p_shop and p.kind = 'product' and p.id = dat->>'pid'), 0));
              elsif dat->>'cat' = 'buy' then
                qn := (dat->>'qty')::numeric; am := coalesce((dat->>'amt')::numeric, 0);
                if not private.can(p,'stock') or dat->>'dir' <> 'out' or not qn > 0 or am < 0 then perform private.deny('stock'); end if;
                update public.records x set rev = nextval('private.rev_seq'), updated_at = now(), updated_by = uid, data = x.data || jsonb_build_object('track', true, 'stock', s.h, 'cost',
                    case when am = 0 then s.c when s.c = 0 then am / qn else (greatest(s.h, 0) * s.c + am) / (greatest(s.h, 0) + qn) end)
                  from (select z.id, case when coalesce((z.data->>'track')::boolean, true) then coalesce((z.data->>'stock')::numeric, 0) else 0 end h, coalesce((z.data->>'cost')::numeric, 0) c
                        from public.records z where z.shop_id = p_shop and z.kind = 'product' and z.id = dat->>'pid' and not z.deleted) s
                  where x.shop_id = p_shop and x.kind = 'product' and x.id = s.id;
                if not found then perform private.deny('stock'); end if;
              elsif not private.can(p,'exp') or dat->>'dir' <> 'out' or dat->>'cat' in ('asset','draw') or not (dat->>'amt')::numeric > 0 then perform private.deny('exp'); end if;
              dat := dat - 'del';
            end if;
            if k = 'bill' then
              if has and dat ? 'void' then
                if not private.can(p,'void') or not oplog or (dat - 'void') <> '{}' or coalesce(dat->>'void', '') = '' then perform private.deny('void'); end if;
              elsif has then
                if not private.can(p,'collect') then perform private.deny('collect'); end if;
                np := jsonb_array_length(coalesce(cur.data->'pays', '[]'));
                if (dat - 'pays') <> '{}' or cur.data ? 'void' or jsonb_typeof(dat->'pays') is distinct from 'array'
                  or (select coalesce(jsonb_agg(v order by i), '[]') from jsonb_array_elements(dat->'pays') with ordinality t(v, i) where i <= np) <> coalesce(cur.data->'pays', '[]')
                  or exists (select 1 from jsonb_array_elements(dat->'pays') v where not (v->>'amt')::numeric > 0)
                  or private.paid(dat) > (cur.data->>'total')::numeric then perform private.deny('bill'); end if;
              else
                if not private.can(p,'pay') or dat ? 'void' or coalesce(dat->>'sid', '') = '' or (coalesce((dat->>'disc')::numeric, 0) <> 0 and not private.can(p,'disc'))
                  or (private.paid(dat) < (dat->>'total')::numeric and not private.can(p,'credit')) then perform private.deny('bill'); end if;
                dat := dat || jsonb_build_object('items', (select coalesce(jsonb_object_agg(e.k2, e.v2 || jsonb_build_object('cost', coalesce((
                    select case when coalesce((p.data->>'track')::boolean, true) then (p.data->>'cost')::numeric else 0 end
                    from public.records p where p.shop_id = p_shop and p.kind = 'product' and p.id = e.k2), 0))), '{}')
                  from jsonb_each(coalesce(dat->'items', '{}')) e(k2, v2)));
              end if;
            end if;
            if k = 'session' and has and not cur.deleted then
              if a = 'del' then
                if not ((oplog and (private.can(p,'drop') or (cur.data->>'mode' = 'none' and private.can(p,'edit')))) or private.sid_of(cur.data) = any(opbill) or private.sid_of(cur.data) = any(opses)
                  or (cur.data->>'mode' = 'none' and not private.session_reduced(cur.data, '{}'))) then perform private.deny('session'); end if;
              else
                dat := case a when 'merge' then private.jmerge(cur.data, dat) else dat end;
                if private.sid_of(cur.data) <> private.sid_of(dat) or cur.data->'start' <> dat->'start' or cur.data->'mode' <> dat->'mode' or cur.data->'rate' is distinct from dat->'rate'
                  or cur.data->'frate' is distinct from dat->'frate' then perform private.deny('session'); end if;
                moved := coalesce((dat->>'pausedMs')::numeric, 0) <> coalesce((cur.data->>'pausedMs')::numeric, 0) or coalesce((dat->>'pausedAt')::numeric, 0) <> coalesce((cur.data->>'pausedAt')::numeric, 0);
                if moved then
                  if not private.can(p,'pause') or (coalesce((dat->>'pausedMs')::numeric, 0) <> coalesce((cur.data->>'pausedMs')::numeric, 0) and not oplog) then perform private.deny('pause'); end if;
                end if;
                if private.session_reduced(cur.data, dat) then
                  if not oplog or not private.can(p,'edit') then perform private.deny('edit'); end if;
                elsif not moved and not private.can(p,'order') then perform private.deny('order'); end if;
                a := 'put';
              end if;
            elsif k = 'session' and a <> 'del' and not private.can(p,'order') then perform private.deny('order');
            end if;
          end if;
          if not has and k in ('bill','log','entry') then dat := dat || case when mem.name <> '' then jsonb_build_object(case k when 'log' then 'who' else 'by' end, mem.name) else '{}' end; end if;
          if not has and k = 'log' and st_ then dat := (dat - 'seen') || jsonb_build_object('t', (extract(epoch from now()) * 1000)::bigint); end if;
          if has then
            if a = 'del' then
              if hist then raise exception 'history cannot be deleted' using errcode = '42501'; end if;
              update public.records set deleted = true, rev = nextval('private.rev_seq'), updated_at = now(), updated_by = uid where shop_id = p_shop and kind = k and id = rid;
              continue;
            end if;
            if cur.deleted and a <> 'put' then continue; end if;
            if k = 'log' then dat := case when dat ? 'seen' then jsonb_build_object('seen', dat->'seen') else '{}' end; a := 'merge'; end if;
            if k = 'bill' and a = 'put' then a := 'merge'; end if;
            if k = 'bill' then
              dat := dat - 'no' - 'id' - 'day' - 'by';
              if cur.data ? 'void' then dat := dat - 'void'; end if;
            end if;
            dat := case a when 'put' then dat when 'merge' then private.jmerge(cur.data, dat)
              when 'inc' then cur.data || jsonb_build_object('stock', coalesce((cur.data->>'stock')::numeric, 0) + (dat->>'n')::numeric) end;
            if dat is null then raise exception 'bad action' using errcode = '22023'; end if;
            update public.records set data = dat, deleted = false, rev = nextval('private.rev_seq'), updated_at = now(), updated_by = uid where shop_id = p_shop and kind = k and id = rid;
          elsif a = 'put' or (a = 'merge' and hist) then
            if k = 'bill' and exists (select 1 from public.records where shop_id = p_shop and kind = 'bill' and day = dy and data->>'no' = dat->>'no') then
              select coalesce(max(substring(data->>'no' from '-(\d+)$')::int), 0) + 1 into n from public.records where shop_id = p_shop and kind = 'bill' and day = dy;
              dat := dat || jsonb_build_object('no', to_char(dy, 'DDMMYY') || '-' || lpad(n::text, greatest(3, length(n::text)), '0'));
            end if;
            insert into public.records(shop_id, kind, id, day, data, rev, updated_by) values (p_shop, k, rid, dy, dat, nextval('private.rev_seq'), uid);
          end if;
        end loop;
      exception
        when unique_violation then st := 'dup';
        when check_violation or invalid_text_representation or invalid_parameter_value or datetime_field_overflow or invalid_datetime_format or not_null_violation or insufficient_privilege then st := 'bad';
      end;
      insert into private.applied_ops(shop_id, op_id, result) values (p_shop, op->>'id', st);
    end if;
    res := res || jsonb_build_object('id', op->>'id', 's', st);
  end loop;
  insert into public.shop_pulse(shop_id, rev) values (p_shop, coalesce((select max(x.rev) from public.records x where x.shop_id = p_shop), 0)) on conflict (shop_id) do update set rev = excluded.rev;
  return res;
end $$;

revoke all on function private.can(jsonb, text) from public, anon, authenticated;
