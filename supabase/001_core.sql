-- ຮ້ານສະນຸກເກີ: ຖານຂໍ້ມູນຫຼັກ. ອ່ານຜ່ານ RLS, ຂຽນຜ່ານ sync_push ເທົ່ານັ້ນ.
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create table public.shops (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(name) between 1 and 120),
  created_at timestamptz not null default now()
);
create table public.shop_members (
  shop_id uuid not null references public.shops(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null check (role in ('owner','staff')),
  name text not null default '',
  created_at timestamptz not null default now(),
  primary key (shop_id, user_id)
);
create index shop_members_user on public.shop_members(user_id);

create sequence private.rev_seq;
create table public.records (
  shop_id uuid not null references public.shops(id) on delete cascade,
  kind text not null check (kind in ('config','table','product','session','bill','entry','log','close')),
  id text not null check (length(id) between 1 and 80),
  day date,
  data jsonb not null check (jsonb_typeof(data) = 'object' and pg_column_size(data) < 400000),
  deleted boolean not null default false,
  rev bigint not null,
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null,
  primary key (shop_id, kind, id),
  check (kind not in ('bill','entry','log','close') or day is not null)
);
create unique index records_rev on public.records(shop_id, rev);
create index records_updated_by on public.records(updated_by);
create index records_bill_day on public.records(shop_id, day) where kind = 'bill';
-- ໂຕະໜຶ່ງຮອບ ອອກບິນທີ່ຍັງໃຊ້ໄດ້ໄດ້ໃບດຽວ, ເຖິງວ່າສອງເຄື່ອງຈະກົດພ້ອມກັນ
create unique index records_one_bill_per_session on public.records(shop_id, (data->>'sid'))
  where kind = 'bill' and not deleted and coalesce(data->>'sid','') <> '' and not (data ? 'void');

create table private.applied_ops (
  shop_id uuid not null references public.shops(id) on delete cascade,
  op_id text not null, result text not null, at timestamptz not null default now(),
  primary key (shop_id, op_id)
);
create table private.setup_codes (
  code_hash text primary key, expires_at timestamptz not null, used_at timestamptz
);
alter table private.applied_ops enable row level security;
alter table private.setup_codes enable row level security;

create function private.is_member(p_shop uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.shop_members m where m.shop_id = p_shop and m.user_id = (select auth.uid()))
$$;

alter table public.shops enable row level security;
alter table public.shop_members enable row level security;
alter table public.records enable row level security;
revoke all on public.shops, public.shop_members, public.records from anon, authenticated;
grant select on public.shops, public.shop_members, public.records to authenticated;
grant usage on schema private to authenticated;
revoke all on function private.is_member(uuid) from public, anon;
grant execute on function private.is_member(uuid) to authenticated;
create policy shops_read on public.shops for select to authenticated using ((select private.is_member(id)));
create policy members_read on public.shop_members for select to authenticated using (user_id = (select auth.uid()));
create policy records_read on public.records for select to authenticated
  using (shop_id in (select m.shop_id from public.shop_members m where m.user_id = (select auth.uid())));

create function private.jmerge(a jsonb, b jsonb) returns jsonb
language plpgsql immutable set search_path = '' as $$
declare k text; v jsonb;
begin
  for k, v in select * from jsonb_each(b) loop
    if jsonb_typeof(v) = 'object' and jsonb_typeof(a->k) = 'object' then a := jsonb_set(a, array[k], private.jmerge(a->k, v));
    else a := a || jsonb_build_object(k, v); end if;
  end loop;
  return a;
end $$;

-- p_ops: [{id, rows:[{a:'put'|'merge'|'del'|'inc', k, id, day, d}]}]. ແຕ່ລະ op ສຳເລັດທັງໝົດ ຫຼື ບໍ່ເຮັດເລີຍ, ສົ່ງຊ້ຳໄດ້.
create function public.sync_push(p_shop uuid, p_ops jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid(); op jsonb; r jsonb; res jsonb := '[]'; st text; cur public.records; dat jsonb;
  a text; k text; rid text; dy date; n int; hist boolean;
begin
  if uid is null or not private.is_member(p_shop) then raise exception 'not a member' using errcode = '42501'; end if;
  if jsonb_typeof(p_ops) <> 'array' or jsonb_array_length(p_ops) > 500 then raise exception 'bad ops' using errcode = '22023'; end if;
  perform pg_advisory_xact_lock(hashtextextended(p_shop::text, 0));
  for op in select * from jsonb_array_elements(p_ops) loop
    select result into st from private.applied_ops where shop_id = p_shop and op_id = op->>'id';
    if not found then
      st := 'ok';
      begin
        for r in select * from jsonb_array_elements(op->'rows') loop
          a := r->>'a'; k := r->>'k'; rid := r->>'id'; dy := (r->>'day')::date; dat := coalesce(r->'d', '{}');
          hist := k in ('bill','entry','log','close');
          select * into cur from public.records where shop_id = p_shop and kind = k and id = rid;
          if found then
            if a = 'del' then
              if hist then raise exception 'history cannot be deleted' using errcode = '42501'; end if;
              update public.records set deleted = true, rev = nextval('private.rev_seq'), updated_at = now(), updated_by = uid where shop_id = p_shop and kind = k and id = rid;
              continue;
            end if;
            if cur.deleted and a <> 'put' then continue; end if;
            if k = 'log' then dat := case when dat ? 'seen' then jsonb_build_object('seen', dat->'seen') else '{}' end; a := 'merge'; end if;
            if k = 'bill' and a = 'put' then a := 'merge'; end if;
            if k = 'bill' then
              dat := dat - 'no' - 'id' - 'day';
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
  return res;
end $$;
revoke all on function public.sync_push(uuid, jsonb) from public, anon;
grant execute on function public.sync_push(uuid, jsonb) to authenticated;
revoke all on function private.jmerge(jsonb, jsonb) from public, anon, authenticated;

-- ຕັ້ງບັນຊີເຈົ້າຂອງຄັ້ງທຳອິດ: ລະຫັດໃຊ້ໄດ້ເທື່ອດຽວ, ເອີ້ນຈາກ edge function (service_role) ເທົ່ານັ້ນ
create function public.setup_check(p_code text) returns boolean
language sql security definer set search_path = '' as $$
  select exists (select 1 from private.setup_codes where code_hash = encode(sha256(convert_to(upper(trim(p_code)), 'UTF8')), 'hex') and used_at is null and expires_at > now())
$$;
create function public.setup_claim(p_code text, p_user uuid, p_shop text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare sid uuid;
begin
  update private.setup_codes set used_at = now() where code_hash = encode(sha256(convert_to(upper(trim(p_code)), 'UTF8')), 'hex') and used_at is null and expires_at > now();
  if not found then raise exception 'bad code' using errcode = '42501'; end if;
  insert into public.shops(name) values (p_shop) returning id into sid;
  insert into public.shop_members(shop_id, user_id, role) values (sid, p_user, 'owner');
  return sid;
end $$;
revoke all on function public.setup_check(text), public.setup_claim(text, uuid, text) from public, anon, authenticated;
grant execute on function public.setup_check(text), public.setup_claim(text, uuid, text) to service_role;

alter publication supabase_realtime add table public.records;
