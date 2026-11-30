-- =====================================================================
--  Diwaan · Supabase schema
--  Ku shub dhammaan: Supabase → SQL Editor → New query → Paste → Run
--  Waa ammaan in mar kale la shubo (idempotent).
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------- Tables ----------------------------------------------------

create table if not exists public.admins (
  user_id uuid primary key references auth.users(id) on delete cascade
);

create table if not exists public.app_settings (
  key   text primary key,
  value jsonb not null
);

insert into public.app_settings(key, value) values
  ('payment',    '{"zaad":"","edahab":"","name":"Diwaan"}'),
  ('plans',      '[{"months":1,"price":3},{"months":3,"price":9},{"months":6,"price":17},{"months":12,"price":30}]'),
  ('trial_days', '14')
on conflict (key) do nothing;

create table if not exists public.shops (
  id         uuid primary key default gen_random_uuid(),
  name       text not null check (length(name) between 1 and 80),
  phone      text not null default '',
  owner      uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  trial_ends timestamptz not null,
  paid_until timestamptz,
  suspended  boolean not null default false
);
alter table public.shops add column if not exists kind text not null default 'shop';
alter table public.shops add column if not exists logo text;
alter table public.shops add column if not exists logo_v bigint not null default 0;
do $$ begin
  alter table public.shops add constraint shops_kind_chk check (kind in ('shop','whole','pharm','other'));
exception when duplicate_object then null; end $$;

create table if not exists public.members (
  shop_id    uuid not null references public.shops(id) on delete cascade,
  user_id    uuid not null references auth.users(id) on delete cascade,
  role       text not null check (role in ('owner','admin','cash')),
  email      text not null default '',
  name       text not null default '',
  created_at timestamptz not null default now(),
  primary key (shop_id, user_id)
);
create index if not exists members_user_idx on public.members(user_id);

create table if not exists public.invites (
  shop_id    uuid not null references public.shops(id) on delete cascade,
  email      text not null,
  role       text not null check (role in ('admin','cash')),
  name       text not null default '',
  created_at timestamptz not null default now(),
  primary key (shop_id, email)
);

create sequence if not exists public.records_seq;

create table if not exists public.records (
  shop_id    uuid   not null references public.shops(id) on delete cascade,
  kind       text   not null,
  id         text   not null check (length(id) between 1 and 64),
  data       jsonb  not null default '{}'::jsonb,
  u          bigint not null default 0,
  deleted    boolean not null default false,
  seq        bigint not null default nextval('public.records_seq'),
  by_user    uuid,
  updated_at timestamptz not null default now(),
  primary key (shop_id, kind, id)
);
create index if not exists records_shop_seq_idx on public.records(shop_id, seq);
-- record kinds: debt, stock, sale, exp, bill (Iga dir), cfg (sarifka, habaynta dukaanka)
alter table public.records drop constraint if exists records_kind_check;
alter table public.records add constraint records_kind_check check (kind in ('debt','stock','sale','exp','bill','cfg'));

create table if not exists public.payments (
  id          uuid primary key default gen_random_uuid(),
  shop_id     uuid not null references public.shops(id) on delete cascade,
  months      int  not null check (months between 1 and 24),
  amount      numeric(10,2) not null default 0,
  method      text not null default '',
  sender      text not null default '',
  ref         text not null default '',
  status      text not null default 'pending' check (status in ('pending','approved','rejected')),
  note        text not null default '',
  created_by  uuid,
  created_at  timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid
);
create index if not exists payments_shop_idx on public.payments(shop_id, created_at desc);

-- ---------- Row Level Security --------------------------------------
-- Dhammaan qorista waxay maraysaa functions-ka hoose (security definer),
-- kuwaas oo hubinaya xubinnimada, doorka iyo muddaysiga.

alter table public.admins       enable row level security;
alter table public.app_settings enable row level security;
alter table public.shops        enable row level security;
alter table public.members      enable row level security;
alter table public.invites      enable row level security;
alter table public.records      enable row level security;
alter table public.payments     enable row level security;

-- ---------- Helper functions ----------------------------------------

create or replace function public.my_email() returns text
language sql stable as $$
  select lower(coalesce(auth.jwt() ->> 'email', ''))
$$;

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from admins where user_id = auth.uid())
$$;

create or replace function public.my_role(p_shop uuid) returns text
language sql stable security definer set search_path = public as $$
  select role from members where shop_id = p_shop and user_id = auth.uid()
$$;

create or replace function public.is_member(p_shop uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where shop_id = p_shop and user_id = auth.uid())
$$;

create or replace function public.shop_active(p_shop uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select not s.suspended
                      and greatest(s.trial_ends, coalesce(s.paid_until, '-infinity'::timestamptz)) > now()
                   from shops s where s.id = p_shop), false)
$$;

-- Realtime: xubnaha dukaanka ayaa keliya arka isbeddellada records-ka
drop policy if exists records_member_select on public.records;
create policy records_member_select on public.records
  for select to authenticated using (public.is_member(shop_id));

-- ---------- App RPCs -------------------------------------------------

create or replace function public.get_config() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_object_agg(key, value) from app_settings
$$;

create or replace function public.claim_invites() returns int
language plpgsql security definer set search_path = public as $$
declare n int := 0; e text := my_email();
begin
  if auth.uid() is null or e = '' then return 0; end if;
  insert into members(shop_id, user_id, role, email, name)
    select i.shop_id, auth.uid(), i.role, e, i.name from invites i where lower(i.email) = e
  on conflict (shop_id, user_id) do nothing;
  get diagnostics n = row_count;
  delete from invites where lower(email) = e;
  return n;
end $$;

drop function if exists public.shop_row(uuid);
create or replace function public.shop_row(p_shop uuid)
returns table(id uuid, name text, phone text, kind text, role text, trial_ends timestamptz, paid_until timestamptz,
              suspended boolean, active boolean, pending boolean, ends timestamptz, logo_v bigint, now_ms bigint)
language sql stable security definer set search_path = public as $$
  select s.id, s.name, s.phone, s.kind, m.role, s.trial_ends, s.paid_until, s.suspended,
         shop_active(s.id),
         exists (select 1 from payments p where p.shop_id = s.id and p.status = 'pending'),
         greatest(s.trial_ends, coalesce(s.paid_until, '-infinity'::timestamptz)),
         s.logo_v, (extract(epoch from clock_timestamp()) * 1000)::bigint
  from shops s join members m on m.shop_id = s.id and m.user_id = auth.uid()
  where p_shop is null or s.id = p_shop
  order by s.created_at
$$;

drop function if exists public.create_shop(text, text);
create or replace function public.create_shop(p_name text, p_phone text default '', p_kind text default 'shop') returns uuid
language plpgsql security definer set search_path = public as $$
declare sid uuid; td int;
begin
  if auth.uid() is null then raise exception 'not_signed_in'; end if;
  if coalesce(trim(p_name), '') = '' then raise exception 'name_required'; end if;
  if (select count(*) from shops where owner = auth.uid()) >= 3 then raise exception 'too_many_shops'; end if;
  select coalesce((value #>> '{}')::int, 14) into td from app_settings where key = 'trial_days';
  insert into shops(name, phone, kind, owner, trial_ends)
    values (trim(p_name), coalesce(trim(p_phone), ''),
            case when p_kind in ('shop','whole','pharm','other') then p_kind else 'shop' end,
            auth.uid(), now() + make_interval(days => coalesce(td, 14)))
    returning id into sid;
  insert into members(shop_id, user_id, role, email) values (sid, auth.uid(), 'owner', my_email());
  return sid;
end $$;

drop function if exists public.update_shop(uuid, text, text);
create or replace function public.update_shop(p_shop uuid, p_name text, p_phone text, p_kind text default null) returns void
language plpgsql security definer set search_path = public as $$
begin
  if coalesce(my_role(p_shop), '') not in ('owner','admin') then raise exception 'forbidden'; end if;
  if coalesce(trim(p_name), '') = '' then raise exception 'name_required'; end if;
  update shops set name = trim(p_name), phone = coalesce(trim(p_phone), ''),
         kind = case when p_kind in ('shop','whole','pharm','other') then p_kind else kind end
    where id = p_shop;
end $$;

-- Logada meheradda (sawir yar oo data:image ah, ugu badnaan ~110 KB)
create or replace function public.shop_logo(p_shop uuid) returns text
language plpgsql stable security definer set search_path = public as $$
begin
  if not is_member(p_shop) and not is_admin() then raise exception 'forbidden'; end if;
  return (select logo from shops where id = p_shop);
end $$;

create or replace function public.set_shop_logo(p_shop uuid, p_logo text) returns bigint
language plpgsql security definer set search_path = public as $$
declare v bigint := (extract(epoch from clock_timestamp()) * 1000)::bigint;
begin
  if coalesce(my_role(p_shop), '') not in ('owner','admin') then raise exception 'forbidden'; end if;
  if p_logo is not null and (p_logo !~ '^data:image/(png|jpeg|webp);base64,' or length(p_logo) > 150000) then
    raise exception 'bad_logo';
  end if;
  update shops set logo = p_logo, logo_v = case when p_logo is null then 0 else v end where id = p_shop;
  return case when p_logo is null then 0 else v end;
end $$;

create or replace function public.shop_members(p_shop uuid)
returns table(user_id uuid, email text, name text, role text, pending boolean)
language plpgsql stable security definer set search_path = public as $$
begin
  if not is_member(p_shop) then raise exception 'forbidden'; end if;
  return query
    select m.user_id, m.email, m.name, m.role, false from members m where m.shop_id = p_shop
    union all
    select null::uuid, i.email, i.name, i.role, true from invites i where i.shop_id = p_shop
    order by 5, 4 desc;
end $$;

create or replace function public.invite_member(p_shop uuid, p_email text, p_role text, p_name text default '')
returns text language plpgsql security definer set search_path = public as $$
declare r text := my_role(p_shop); e text := lower(trim(p_email)); uid uuid;
begin
  if coalesce(r, '') not in ('owner','admin') then raise exception 'forbidden'; end if;
  if p_role not in ('admin','cash') then raise exception 'bad_role'; end if;
  if r = 'admin' and p_role = 'admin' then raise exception 'forbidden'; end if;
  if e !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then raise exception 'bad_email'; end if;
  if (select count(*) from members where shop_id = p_shop) + (select count(*) from invites where shop_id = p_shop) >= 25
    then raise exception 'too_many_members'; end if;
  select id into uid from auth.users where lower(email) = e;
  if uid is not null then
    insert into members(shop_id, user_id, role, email, name) values (p_shop, uid, p_role, e, coalesce(p_name, ''))
    on conflict (shop_id, user_id) do update set role = excluded.role
      where members.role <> 'owner';
    return 'added';
  end if;
  insert into invites(shop_id, email, role, name) values (p_shop, e, p_role, coalesce(p_name, ''))
  on conflict (shop_id, email) do update set role = excluded.role, name = excluded.name;
  return 'invited';
end $$;

create or replace function public.remove_member(p_shop uuid, p_email text) returns void
language plpgsql security definer set search_path = public as $$
declare r text := my_role(p_shop); e text := lower(trim(p_email)); tr text;
begin
  if coalesce(r, '') not in ('owner','admin') then raise exception 'forbidden'; end if;
  delete from invites where shop_id = p_shop and lower(email) = e;
  select role into tr from members where shop_id = p_shop and lower(email) = e;
  if tr is null then return; end if;
  if tr = 'owner' then raise exception 'cannot_remove_owner'; end if;
  if r = 'admin' and tr = 'admin' then raise exception 'forbidden'; end if;
  delete from members where shop_id = p_shop and lower(email) = e;
end $$;

create or replace function public.leave_shop(p_shop uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if my_role(p_shop) = 'owner' then raise exception 'owner_cannot_leave'; end if;
  delete from members where shop_id = p_shop and user_id = auth.uid();
end $$;

-- Sync: client pushes changed rows; newer "u" (client ms timestamp) wins.
create or replace function public.sync_push(p_shop uuid, p_rows jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r text := my_role(p_shop); x jsonb; n int := 0; skipped int := 0; c int; ns bigint;
        maxu bigint := (extract(epoch from clock_timestamp()) * 1000)::bigint + 300000;   -- phone clock may not be ahead of the server by more than 5 min
        seqs jsonb := '{}'::jsonb; conflicts jsonb := '[]'::jsonb; k text;
begin
  if r is null then raise exception 'forbidden'; end if;
  if not shop_active(p_shop) then raise exception 'subscription_inactive'; end if;
  if jsonb_typeof(p_rows) <> 'array' or jsonb_array_length(p_rows) > 500 then raise exception 'bad_rows'; end if;
  for x in select * from jsonb_array_elements(p_rows) loop
    if r = 'cash' and coalesce((x->>'deleted')::boolean, false) then skipped := skipped + 1; continue; end if;
    if length((x->'data')::text) > 200000 then skipped := skipped + 1; continue; end if;
    if coalesce(x->>'kind','') not in ('debt','stock','sale','exp','bill','cfg') then skipped := skipped + 1; continue; end if;
    k := (x->>'kind') || ':' || (x->>'id'); ns := null;
    if x ? 'b' and jsonb_typeof(x->'b') = 'number' then
      -- the phone says which server version it edited: only write if nobody changed it since (else it must merge first)
      update records set data = coalesce(x->'data', '{}'::jsonb), u = least(coalesce((x->>'u')::bigint, 0), maxu),
             deleted = coalesce((x->>'deleted')::boolean, false), seq = nextval('public.records_seq'),
             by_user = auth.uid(), updated_at = now()
       where shop_id = p_shop and kind = x->>'kind' and id = x->>'id' and seq = (x->>'b')::bigint
      returning seq into ns;
      if ns is null then conflicts := conflicts || to_jsonb(k); continue; end if;
    else
      insert into records(shop_id, kind, id, data, u, deleted, by_user, updated_at)
        values (p_shop, x->>'kind', x->>'id', coalesce(x->'data', '{}'::jsonb), least(coalesce((x->>'u')::bigint, 0), maxu),
                coalesce((x->>'deleted')::boolean, false), auth.uid(), now())
      on conflict (shop_id, kind, id) do update
        set data = excluded.data, u = excluded.u, deleted = excluded.deleted,
            seq = nextval('public.records_seq'), by_user = excluded.by_user, updated_at = now()
        where records.u <= excluded.u
      returning seq into ns;
    end if;
    if ns is not null then n := n + 1; seqs := seqs || jsonb_build_object(k, ns); end if;
  end loop;
  return jsonb_build_object('written', n, 'skipped', skipped, 'seqs', seqs, 'conflicts', conflicts);
end $$;

create or replace function public.sync_pull(p_shop uuid, p_since bigint, p_limit int default 1000)
returns table(kind text, id text, data jsonb, u bigint, deleted boolean, seq bigint)
language plpgsql stable security definer set search_path = public as $$
begin
  if not is_member(p_shop) then raise exception 'forbidden'; end if;
  return query
    select r.kind, r.id, r.data, r.u, r.deleted, r.seq from records r
    where r.shop_id = p_shop and r.seq > coalesce(p_since, 0)
    order by r.seq limit least(greatest(coalesce(p_limit, 1000), 1), 2000);
end $$;

create or replace function public.submit_payment(p_shop uuid, p_months int, p_method text, p_sender text, p_ref text)
returns uuid language plpgsql security definer set search_path = public as $$
declare pid uuid; price numeric;
begin
  if coalesce(my_role(p_shop), '') not in ('owner','admin') then raise exception 'forbidden'; end if;
  if coalesce(trim(p_ref), '') = '' and coalesce(trim(p_sender), '') = '' then raise exception 'ref_required'; end if;
  select (p->>'price')::numeric into price
    from app_settings s, jsonb_array_elements(s.value) p
    where s.key = 'plans' and (p->>'months')::int = p_months;
  if price is null then raise exception 'bad_plan'; end if;
  update payments set months = p_months, amount = price, method = coalesce(p_method, ''),
         sender = coalesce(trim(p_sender), ''), ref = coalesce(trim(p_ref), ''), created_at = now(), created_by = auth.uid()
    where shop_id = p_shop and status = 'pending' returning id into pid;
  if pid is null then
    insert into payments(shop_id, months, amount, method, sender, ref, created_by)
      values (p_shop, p_months, price, coalesce(p_method, ''), coalesce(trim(p_sender), ''), coalesce(trim(p_ref), ''), auth.uid())
      returning id into pid;
  end if;
  return pid;
end $$;

create or replace function public.shop_payments(p_shop uuid)
returns table(id uuid, months int, amount numeric, method text, ref text, status text, note text, created_at timestamptz)
language plpgsql stable security definer set search_path = public as $$
begin
  if not is_member(p_shop) then raise exception 'forbidden'; end if;
  return query select p.id, p.months, p.amount, p.method, p.ref, p.status, p.note, p.created_at
    from payments p where p.shop_id = p_shop order by p.created_at desc limit 20;
end $$;

-- ---------- Admin RPCs (adiga keliya) --------------------------------

drop function if exists public.admin_overview();
create or replace function public.admin_overview()
returns table(id uuid, name text, phone text, kind text, owner_email text, created_at timestamptz, trial_ends timestamptz,
              paid_until timestamptz, suspended boolean, active boolean, members bigint, records bigint,
              last_activity timestamptz, pending bigint)
language plpgsql stable security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  return query
    select s.id, s.name, s.phone, s.kind, u.email::text, s.created_at, s.trial_ends, s.paid_until, s.suspended,
           shop_active(s.id),
           (select count(*) from members m where m.shop_id = s.id),
           (select count(*) from records r where r.shop_id = s.id and not r.deleted),
           (select max(r.updated_at) from records r where r.shop_id = s.id),
           (select count(*) from payments p where p.shop_id = s.id and p.status = 'pending')
    from shops s left join auth.users u on u.id = s.owner
    order by s.created_at desc;
end $$;

create or replace function public.admin_payments(p_status text default 'pending')
returns table(id uuid, shop_id uuid, shop_name text, months int, amount numeric, method text, sender text, ref text,
              status text, note text, created_at timestamptz)
language plpgsql stable security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  return query
    select p.id, p.shop_id, s.name, p.months, p.amount, p.method, p.sender, p.ref, p.status, p.note, p.created_at
    from payments p join shops s on s.id = p.shop_id
    where p_status is null or p_status = '' or p.status = p_status
    order by p.created_at desc limit 300;
end $$;

create or replace function public.admin_review(p_id uuid, p_approve boolean, p_note text default '') returns void
language plpgsql security definer set search_path = public as $$
declare p payments%rowtype;
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  select * into p from payments where id = p_id for update;
  if p.id is null or p.status <> 'pending' then raise exception 'not_pending'; end if;
  update payments set status = case when p_approve then 'approved' else 'rejected' end,
         note = coalesce(p_note, ''), reviewed_at = now(), reviewed_by = auth.uid() where id = p_id;
  if p_approve then
    update shops set paid_until = greatest(now(), trial_ends, coalesce(paid_until, '-infinity'::timestamptz))
                                  + make_interval(months => p.months)
      where id = p.shop_id;
  end if;
end $$;

create or replace function public.admin_extend(p_shop uuid, p_days int) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  update shops set paid_until = greatest(now(), trial_ends, coalesce(paid_until, '-infinity'::timestamptz))
                                + make_interval(days => p_days)
    where id = p_shop;
end $$;

create or replace function public.admin_suspend(p_shop uuid, p_suspend boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  update shops set suspended = p_suspend where id = p_shop;
end $$;

create or replace function public.admin_set_setting(p_key text, p_value jsonb) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  if p_key not in ('payment','plans','trial_days') then raise exception 'bad_key'; end if;
  insert into app_settings(key, value) values (p_key, p_value)
  on conflict (key) do update set value = excluded.value;
end $$;

-- ---------- Qashin-qub: koobi xog kasta oo la beddelo ama la tirtiro (90 maalmood) ----------
create table if not exists public.records_history (
  hid        bigserial primary key,
  shop_id    uuid   not null,
  kind       text   not null,
  id         text   not null,
  data       jsonb  not null,
  u          bigint,
  op         text   not null,          -- update | delete | purge
  by_user    uuid,
  changed_at timestamptz not null default now()
);
create index if not exists records_history_shop_idx on public.records_history(shop_id, changed_at desc);
create index if not exists records_history_op_idx on public.records_history(op, changed_at desc);
alter table public.records_history enable row level security;
revoke all on public.records_history from anon, authenticated;

create or replace function public.records_keep() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'UPDATE' then
    if old.deleted then return null; end if;                       -- nothing worth keeping
    if old.data is distinct from new.data or new.deleted then
      insert into records_history(shop_id, kind, id, data, u, op, by_user)
      values (old.shop_id, old.kind, old.id, old.data, old.u,
              case when new.deleted then 'delete' else 'update' end, new.by_user);
    end if;
  elsif tg_op = 'DELETE' and not old.deleted then
    insert into records_history(shop_id, kind, id, data, u, op, by_user)
    values (old.shop_id, old.kind, old.id, old.data, old.u, 'purge', auth.uid());
  end if;
  return null;
end $$;
drop trigger if exists records_keep_t on public.records;
create trigger records_keep_t after update or delete on public.records
  for each row execute function public.records_keep();

create or replace function public.admin_trash(p_shop uuid default null, p_days int default 90)
returns table(hid bigint, shop_id uuid, shop_name text, kind text, id text, data jsonb, op text,
              changed_at timestamptz, by_email text, restorable boolean)
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  delete from records_history h where h.changed_at < now() - interval '90 days';
  return query
    select h.hid, h.shop_id, coalesce(s.name, '(dukaan la tirtiray)'), h.kind, h.id, h.data, h.op, h.changed_at,
           u.email::text,
           exists (select 1 from records r where r.shop_id = h.shop_id and r.kind = h.kind and r.id = h.id and r.deleted)
             or (s.id is not null and not exists (select 1 from records r where r.shop_id = h.shop_id and r.kind = h.kind and r.id = h.id))
    from records_history h
    left join shops s on s.id = h.shop_id
    left join auth.users u on u.id = h.by_user
    where h.op in ('delete','purge')
      and (p_shop is null or h.shop_id = p_shop)
      and h.changed_at > now() - make_interval(days => least(greatest(coalesce(p_days, 90), 1), 90))
    order by h.changed_at desc
    limit 500;
end $$;

create or replace function public.admin_restore(p_hid bigint) returns void
language plpgsql security definer set search_path = public as $$
declare h records_history; nu bigint := (extract(epoch from clock_timestamp()) * 1000)::bigint;
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  select * into h from records_history where hid = p_hid;
  if h.hid is null then raise exception 'not_found'; end if;
  if not exists (select 1 from shops where id = h.shop_id) then raise exception 'shop_gone'; end if;
  insert into records(shop_id, kind, id, data, u, deleted, by_user, updated_at)
  values (h.shop_id, h.kind, h.id, h.data, nu, false, auth.uid(), now())
  on conflict (shop_id, kind, id) do update
    set data = excluded.data, u = greatest(records.u + 1, excluded.u), deleted = false,
        seq = nextval('public.records_seq'), by_user = excluded.by_user, updated_at = now();
end $$;

drop function if exists public.admin_usage();
create or replace function public.admin_usage()
returns table(db_bytes bigint, records bigint, history bigint, shops bigint, logo_bytes bigint, data_bytes bigint)
language plpgsql stable security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  return query select pg_database_size(current_database())::bigint,
    (select count(*) from records), (select count(*) from records_history), (select count(*) from shops),
    (select coalesce(sum(length(logo)), 0) from shops)::bigint,
    (pg_total_relation_size('public.records') + pg_total_relation_size('public.records_history') + pg_total_relation_size('public.shops'))::bigint;
end $$;

-- ---------- Permissions ---------------------------------------------

revoke all on all functions in schema public from public, anon;
grant execute on all functions in schema public to authenticated;
revoke execute on function public.records_keep() from authenticated;
revoke all on all tables in schema public from anon;
grant select on public.records to authenticated;

-- ---------- Ciladaha app-ka (si admin-ku u arko ka hor intaan macmiilku sheegin) ----------
create table if not exists public.client_errors (
  id         bigserial primary key,
  user_id    uuid,
  shop_id    uuid,
  msg        text not null,
  stack      text,
  ver        text,
  ua         text,
  created_at timestamptz not null default now()
);
create index if not exists client_errors_time_idx on public.client_errors(created_at desc);
alter table public.client_errors enable row level security;
revoke all on public.client_errors from anon, authenticated;

create or replace function public.report_error(p_shop uuid, p_msg text, p_stack text, p_ver text, p_ua text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then return; end if;
  if (select count(*) from client_errors where user_id = auth.uid() and created_at > now() - interval '1 day') >= 50 then return; end if;
  insert into client_errors(user_id, shop_id, msg, stack, ver, ua)
  values (auth.uid(), case when is_member(p_shop) then p_shop end, left(coalesce(p_msg,''), 500), left(p_stack, 2000), left(p_ver, 40), left(p_ua, 300));
end $$;

create or replace function public.admin_errors()
returns table(msg text, n bigint, users bigint, last_at timestamptz, ver text, shop_name text, stack text, ua text)
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  delete from client_errors where created_at < now() - interval '60 days';
  return query
    select e.msg, count(*), count(distinct e.user_id), max(e.created_at),
           (array_agg(e.ver order by e.created_at desc))[1],
           (array_agg(s.name order by e.created_at desc))[1],
           (array_agg(e.stack order by e.created_at desc))[1],
           (array_agg(e.ua order by e.created_at desc))[1]
    from client_errors e left join shops s on s.id = e.shop_id
    group by e.msg order by max(e.created_at) desc limit 200;
end $$;

create or replace function public.admin_errors_clear() returns void
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  delete from client_errors;
end $$;

-- ---------- Bogga xisaabta macmiilka (link sir ah, wax lama beddeli karo) ----------
create table if not exists public.customer_links (
  token      text primary key,
  shop_id    uuid not null references public.shops(id) on delete cascade,
  ckey       text not null,                      -- phone digits, or lower-case name
  name       text,
  created_by uuid,
  created_at timestamptz not null default now(),
  revoked    boolean not null default false
);
create index if not exists customer_links_shop_idx on public.customer_links(shop_id, ckey);
alter table public.customer_links enable row level security;
revoke all on public.customer_links from anon, authenticated;

create or replace function public.customer_link(p_shop uuid, p_key text, p_name text, p_new boolean default false) returns text
language plpgsql security definer set search_path = public as $$
declare tk text; k text := lower(trim(coalesce(p_key, '')));
begin
  if not is_member(p_shop) then raise exception 'forbidden'; end if;
  if length(k) < 2 then raise exception 'bad_key'; end if;
  if p_new then update customer_links set revoked = true where shop_id = p_shop and ckey = k; end if;
  select token into tk from customer_links where shop_id = p_shop and ckey = k and not revoked order by created_at desc limit 1;
  if tk is null then
    tk := replace(gen_random_uuid()::text, '-', '');   -- built into Postgres, no extension needed
    insert into customer_links(token, shop_id, ckey, name, created_by) values (tk, p_shop, k, left(p_name, 80), auth.uid());
  end if;
  return tk;
end $$;

create or replace function public.customer_view(p_token text) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare l customer_links; sh shops; ds jsonb;
begin
  select * into l from customer_links where token = p_token and not revoked;
  if l.token is null then return null; end if;
  select * into sh from shops where id = l.shop_id;
  select coalesce(jsonb_agg(jsonb_build_object(
           'no', r.data->>'no', 'at', r.data->>'at', 'due', r.data->>'due', 'cur', coalesce(r.data->>'cur','USD'),
           'amount', r.data->'amount', 'paid', r.data->'paid', 'items', r.data->'items', 'name', r.data->>'name',
           'pays', (select coalesce(jsonb_agg(jsonb_build_object('a', p->'a', 'at', p->>'at', 'm', p->>'m')), '[]'::jsonb)
                    from jsonb_array_elements(coalesce(r.data->'pays','[]'::jsonb)) p))
         order by r.data->>'at' desc), '[]'::jsonb)
    into ds
    from records r
   where r.shop_id = l.shop_id and r.kind = 'debt' and not r.deleted and r.data->>'type' = 'c'
     and coalesce(nullif(regexp_replace(coalesce(r.data->>'phone',''), '\D', '', 'g'), ''), lower(trim(coalesce(r.data->>'name','')))) = l.ckey;
  return jsonb_build_object('shop', sh.name, 'phone', sh.phone, 'kind', sh.kind, 'logo', sh.logo,
                            'customer', l.name, 'debts', ds, 'now', now());
end $$;

-- ---------- Caawimaad: cabashooyinka, baadhista dukaanka, xaaladda taleefannada ----------
create table if not exists public.support_tickets (
  id         bigserial primary key,
  shop_id    uuid references public.shops(id) on delete set null,
  user_id    uuid,
  email      text,
  kind       text not null default 'cabasho',      -- cabasho | cillad | talo
  ref        text,                                  -- DD-0005 / RS-0001 ...
  msg        text not null,
  ctx        jsonb,                                 -- app version, device, pending
  status     text not null default 'new',          -- new | open | done
  reply      text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists support_tickets_status_idx on public.support_tickets(status, created_at desc);
create index if not exists support_tickets_user_idx on public.support_tickets(user_id, created_at desc);
alter table public.support_tickets enable row level security;
revoke all on public.support_tickets from anon, authenticated;

create or replace function public.submit_ticket(p_shop uuid, p_kind text, p_msg text, p_ref text, p_ctx jsonb) returns bigint
language plpgsql security definer set search_path = public as $$
declare nid bigint;
begin
  if auth.uid() is null then raise exception 'not_signed_in'; end if;
  if length(trim(coalesce(p_msg,''))) < 3 then raise exception 'bad_msg'; end if;
  if (select count(*) from support_tickets where user_id = auth.uid() and created_at > now() - interval '1 day') >= 20 then raise exception 'rate'; end if;
  insert into support_tickets(shop_id, user_id, email, kind, ref, msg, ctx)
  values (case when is_member(p_shop) then p_shop end, auth.uid(), my_email(),
          case when p_kind in ('cabasho','cillad','talo') then p_kind else 'cabasho' end,
          left(p_ref, 40), left(p_msg, 3000), p_ctx)
  returning id into nid;
  return nid;
end $$;

create or replace function public.my_tickets()
returns table(id bigint, kind text, ref text, msg text, status text, reply text, created_at timestamptz, updated_at timestamptz)
language sql stable security definer set search_path = public as $$
  select t.id, t.kind, t.ref, t.msg, t.status, t.reply, t.created_at, t.updated_at
  from support_tickets t where t.user_id = auth.uid() order by t.created_at desc limit 30
$$;

create or replace function public.admin_tickets(p_status text default null)
returns table(id bigint, shop_id uuid, shop_name text, email text, kind text, ref text, msg text, ctx jsonb,
              status text, reply text, created_at timestamptz, updated_at timestamptz)
language plpgsql stable security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  return query
    select t.id, t.shop_id, s.name, t.email, t.kind, t.ref, t.msg, t.ctx, t.status, t.reply, t.created_at, t.updated_at
    from support_tickets t left join shops s on s.id = t.shop_id
    where p_status is null or p_status = '' or t.status = p_status
    order by (t.status = 'done'), t.created_at desc limit 300;
end $$;

create or replace function public.admin_ticket_update(p_id bigint, p_status text, p_reply text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  update support_tickets set status = case when p_status in ('new','open','done') then p_status else status end,
         reply = coalesce(nullif(trim(p_reply), ''), reply), updated_at = now()
   where id = p_id;
end $$;

-- every phone reports how it is doing (at most every few minutes)
create table if not exists public.client_status (
  user_id    uuid not null,
  shop_id    uuid not null references public.shops(id) on delete cascade,
  ver        text,
  platform   text,
  pending    int not null default 0,
  last_sync  timestamptz,
  ua         text,
  updated_at timestamptz not null default now(),
  primary key (user_id, shop_id)
);
alter table public.client_status enable row level security;
revoke all on public.client_status from anon, authenticated;

create or replace function public.report_status(p_shop uuid, p_ver text, p_platform text, p_pending int, p_ua text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or not is_member(p_shop) then return; end if;
  insert into client_status(user_id, shop_id, ver, platform, pending, last_sync, ua, updated_at)
  values (auth.uid(), p_shop, left(p_ver, 40), left(p_platform, 20), greatest(coalesce(p_pending, 0), 0), now(), left(p_ua, 300), now())
  on conflict (user_id, shop_id) do update
    set ver = excluded.ver, platform = excluded.platform, pending = excluded.pending, last_sync = now(), ua = excluded.ua, updated_at = now();
end $$;

create or replace function public.admin_shop_detail(p_shop uuid) returns jsonb
language plpgsql stable security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  return jsonb_build_object(
    'counts', (select coalesce(jsonb_object_agg(kind, n), '{}'::jsonb) from
                 (select kind, count(*) filter (where not deleted) as n from records where shop_id = p_shop group by kind) c),
    'deleted', (select count(*) from records where shop_id = p_shop and deleted),
    'members', (select coalesce(jsonb_agg(jsonb_build_object('email', u.email, 'role', m.role) order by m.role), '[]'::jsonb)
                  from members m join auth.users u on u.id = m.user_id where m.shop_id = p_shop),
    'devices', (select coalesce(jsonb_agg(jsonb_build_object('email', u.email, 'ver', c.ver, 'platform', c.platform, 'pending', c.pending,
                                 'last_sync', c.last_sync, 'ua', c.ua) order by c.last_sync desc), '[]'::jsonb)
                  from client_status c left join auth.users u on u.id = c.user_id where c.shop_id = p_shop),
    'errors', (select count(*) from client_errors e where e.shop_id = p_shop and e.created_at > now() - interval '14 days'),
    'tickets', (select count(*) from support_tickets t where t.shop_id = p_shop and t.status <> 'done'));
end $$;

create or replace function public.admin_shop_records(p_shop uuid, p_kind text, p_q text default '', p_limit int default 200)
returns table(kind text, id text, data jsonb, deleted boolean, updated_at timestamptz, by_email text, versions bigint)
language plpgsql stable security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  return query
    select r.kind, r.id, r.data, r.deleted, r.updated_at, u.email::text,
           (select count(*) from records_history h where h.shop_id = r.shop_id and h.kind = r.kind and h.id = r.id)
    from records r left join auth.users u on u.id = r.by_user
    where r.shop_id = p_shop and (p_kind is null or p_kind = '' or r.kind = p_kind)
      and (coalesce(p_q,'') = '' or r.data::text ilike '%' || p_q || '%' or r.id = p_q)
    order by r.updated_at desc
    limit least(greatest(coalesce(p_limit, 200), 1), 1000);
end $$;

create or replace function public.admin_record_history(p_shop uuid, p_kind text, p_id text)
returns table(hid bigint, op text, data jsonb, changed_at timestamptz, by_email text)
language plpgsql stable security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  return query
    select h.hid, h.op, h.data, h.changed_at, u.email::text
    from records_history h left join auth.users u on u.id = h.by_user
    where h.shop_id = p_shop and h.kind = p_kind and h.id = p_id
    order by h.changed_at desc limit 100;
end $$;

-- kaydka habeenkii: hal codsi yar oo database-ka furan ku haya (ma laha xog)
-- ---------- Tirtir akoonkayga (Google Play): 7 maalmood oo laga noqon karo, kadib si buuxda ayaa loo tirtirayaa ----------
create table if not exists public.account_deletions (
  user_id      uuid primary key references auth.users(id) on delete cascade,
  email        text not null default '',
  requested_at timestamptz not null default now(),
  delete_at    timestamptz not null
);
alter table public.account_deletions enable row level security;
revoke all on public.account_deletions from anon, authenticated;

-- deletes every account whose 7 days have passed: shops it owns (records, payments, links, staff…), their history, then the login
create or replace function public.purge_due_deletions() returns int
language plpgsql security definer set search_path = public as $$
declare r record; n int := 0; sh uuid[];
begin
  for r in select user_id from account_deletions where delete_at <= now() limit 20 loop
    select coalesce(array_agg(id), '{}') into sh from shops where owner = r.user_id;
    delete from records where shop_id = any(sh);
    delete from records_history where shop_id = any(sh);
    delete from client_errors where shop_id = any(sh);
    delete from support_tickets where shop_id = any(sh) or user_id = r.user_id;
    delete from shops where id = any(sh);
    delete from members where user_id = r.user_id;
    delete from account_deletions where user_id = r.user_id;
    delete from auth.users where id = r.user_id;
    n := n + 1;
  end loop;
  return n;
end $$;
revoke all on function public.purge_due_deletions() from public, anon, authenticated;

create or replace function public.request_account_delete() returns timestamptz
language plpgsql security definer set search_path = public as $$
declare d timestamptz := now() + interval '7 days';
begin
  if auth.uid() is null then raise exception 'forbidden'; end if;
  insert into account_deletions(user_id, email, delete_at)
  values (auth.uid(), coalesce((select email from auth.users where id = auth.uid()), ''), d)
  on conflict (user_id) do nothing;
  return (select delete_at from account_deletions where user_id = auth.uid());
end $$;

create or replace function public.cancel_account_delete() returns void
language plpgsql security definer set search_path = public as $$
begin delete from account_deletions where user_id = auth.uid(); end $$;

create or replace function public.my_account_delete() returns timestamptz
language plpgsql security definer set search_path = public as $$
begin
  perform purge_due_deletions();
  return (select delete_at from account_deletions where user_id = auth.uid());
end $$;
grant execute on function public.request_account_delete() to authenticated;
grant execute on function public.cancel_account_delete() to authenticated;
grant execute on function public.my_account_delete() to authenticated;

create or replace function public.admin_deletions()
returns table(user_id uuid, email text, requested_at timestamptz, delete_at timestamptz, shops text)
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  perform purge_due_deletions();
  return query select a.user_id, a.email, a.requested_at, a.delete_at,
    coalesce((select string_agg(s.name, ', ') from shops s where s.owner = a.user_id), '')
    from account_deletions a order by a.delete_at;
end $$;
grant execute on function public.admin_deletions() to authenticated;

drop function if exists public.ping();
create or replace function public.ping() returns int
language plpgsql security definer set search_path = public as $$
begin perform purge_due_deletions(); return 1; end $$;
grant execute on function public.ping() to anon;
grant execute on function public.customer_view(text) to anon;

-- ---------- Ogeysiisyada mulkiilaha: lacag deyn ah oo la bixiyay + iib caddaan (shaqaalaha) ----------
-- Every customer payment and cash sale that someone OTHER than the owner records becomes an event.
-- The owner sees them in the app (bell). Events the owner has not seen after ~20 minutes are emailed (Brevo, via pg_net + pg_cron).
alter table public.shops add column if not exists notify_email boolean not null default true;

create table if not exists public.notify_events (
  id       bigserial primary key,
  shop_id  uuid not null references public.shops(id) on delete cascade,
  kind     text not null,                 -- pay | sale
  ref      text,                          -- DD-0005 / RS-0001
  txt      text not null,
  usd      numeric not null default 0,
  by_user  uuid,
  at       timestamptz not null default now(),
  seen     boolean not null default false,
  mailed   boolean not null default false
);
create index if not exists notify_events_shop_idx on public.notify_events(shop_id, at desc);
create index if not exists notify_events_mail_idx on public.notify_events(mailed, seen, at) where not mailed and not seen;
alter table public.notify_events enable row level security;
revoke all on public.notify_events from anon, authenticated;

create table if not exists public.private_settings (key text primary key, value text not null);
alter table public.private_settings enable row level security;
revoke all on public.private_settings from anon, authenticated;

create or replace function public.dd_money(v numeric, cur text) returns text language sql immutable as $$
  select case when cur = 'SLSH' then to_char(round(coalesce(v,0)), 'FM999,999,999,990') || ' Sh'
              else '$' || trim(trailing '.' from trim(trailing '0' from to_char(round(coalesce(v,0), 2), 'FM999,999,990.00'))) end
$$;

create or replace function public.records_notify() returns trigger
language plpgsql security definer set search_path = public as $$
declare own uuid; who text; p jsonb; cur text; nm text; o jsonb; tail text; lbl text;
begin
  if new.by_user is null then return null; end if;
  select owner into own from shops where id = new.shop_id;
  if own is null or new.by_user = own then return null; end if;            -- the owner's own entries: no alert
  select coalesce(nullif(m.name, ''), split_part(m.email, '@', 1)) into who from members m where m.shop_id = new.shop_id and m.user_id = new.by_user;
  who := coalesce(who, ''); tail := case when who <> '' then ' · ' || who else '' end;
  -- something was deleted by staff
  if new.deleted then
    if tg_op <> 'UPDATE' or old.deleted then return null; end if;
    o := old.data;
    if new.kind = 'sale' then
      if exists (select 1 from notify_events e where e.shop_id = new.shop_id and e.kind = 'del' and e.ref = o->>'rn' and e.at > now() - interval '10 minutes') then return null; end if;
      lbl := 'Rasiid la tirtiray: ' || coalesce(o->>'rn', '') || ' · ' || coalesce(o->>'n', '') || ' × ' || coalesce(o->>'q', '');
    elsif new.kind = 'debt' then
      cur := case when o->>'cur' = 'SLSH' then 'SLSH' else 'USD' end;
      lbl := case when o->>'type' = 's' then 'Voucher supplier la tirtiray: ' else 'Deyn la tirtiray: ' end || coalesce(o->>'no', '') || ' ' || coalesce(o->>'name', '') ||
             ' · ' || dd_money((o->>'amount')::numeric, cur) || ' (hadhay ' || dd_money(coalesce((o->>'amount')::numeric, 0) - coalesce((o->>'paid')::numeric, 0), cur) || ')';
    elsif new.kind = 'stock' then lbl := 'Alaab la tirtiray: ' || coalesce(o->>'name', '') || ' (tiro ' || coalesce(o->>'qty', '0') || ')';
    elsif new.kind = 'exp' then lbl := 'Kharash la tirtiray: ' || coalesce(o->>'n', '') || ' · ' || dd_money((o->>'a')::numeric, 'USD');
    elsif new.kind = 'bill' then lbl := 'Lacag-bixin (Iga dir) la tirtiray: ' || coalesce(o->>'n', '');
    else return null; end if;
    insert into notify_events(shop_id, kind, ref, txt, usd, by_user)
    values (new.shop_id, 'del', coalesce(o->>'rn', o->>'no', new.id), lbl || tail, 0, new.by_user);
    return null;
  end if;
  if new.kind = 'sale' and tg_op = 'INSERT' then
    cur := case when new.data->>'oc' = 'SLSH' then 'SLSH' else 'USD' end;
    insert into notify_events(shop_id, kind, ref, txt, usd, by_user)
    values (new.shop_id, 'sale', new.data->>'rn',
      'Iib caddaan ' || coalesce(new.data->>'rn', '') || ': ' || coalesce(new.data->>'n', '') || ' × ' || coalesce(new.data->>'q', '') || ' = ' ||
      dd_money(case when cur = 'SLSH' then (new.data->>'oa')::numeric else (new.data->>'a')::numeric end, cur) ||
      coalesce(' · ' || nullif(new.data->>'m', ''), '') || tail,
      coalesce((new.data->>'a')::numeric, 0), new.by_user);
  elsif new.kind = 'debt' then
    cur := case when new.data->>'cur' = 'SLSH' then 'SLSH' else 'USD' end; nm := coalesce(new.data->>'name', '');
    if new.data->>'type' = 'c' then
      for p in select x from jsonb_array_elements(coalesce(new.data->'pays', '[]'::jsonb)) x
               where coalesce((x->>'a')::numeric, 0) > 0
                 and (tg_op = 'INSERT' or not exists (select 1 from jsonb_array_elements(coalesce(old.data->'pays', '[]'::jsonb)) o2 where o2->>'i' = x->>'i'))
      loop
        insert into notify_events(shop_id, kind, ref, txt, usd, by_user)
        values (new.shop_id, 'pay', new.data->>'no',
          'Lacag deyn ah: ' || nm || ' (' || coalesce(new.data->>'no', '') || ') ' || dd_money((p->>'a')::numeric, cur) ||
          coalesce(' · ' || nullif(p->>'m', ''), '') || tail,
          case when cur = 'SLSH' then 0 else coalesce((p->>'a')::numeric, 0) end, new.by_user);
      end loop;
    end if;
    -- a voucher's goods, amount or name were changed by staff
    if tg_op = 'UPDATE' and not old.deleted and (old.data->'items' is distinct from new.data->'items'
         or old.data->>'amount' is distinct from new.data->>'amount' or old.data->>'name' is distinct from new.data->>'name') then
      insert into notify_events(shop_id, kind, ref, txt, usd, by_user)
      values (new.shop_id, 'edit', new.data->>'no',
        'Wax laga beddelay: ' || coalesce(new.data->>'no', '') || ' ' || nm ||
        case when old.data->>'name' is distinct from new.data->>'name' then ' (magaca hore: ' || coalesce(old.data->>'name', '') || ')' else '' end ||
        ' · ' || dd_money((old.data->>'amount')::numeric, case when old.data->>'cur' = 'SLSH' then 'SLSH' else 'USD' end) || ' → ' || dd_money((new.data->>'amount')::numeric, cur) || tail,
        0, new.by_user);
    end if;
  end if;
  return null;
exception when others then return null;      -- an alert must never block saving data
end $$;
drop trigger if exists records_notify_t on public.records;
create trigger records_notify_t after insert or update on public.records
  for each row execute function public.records_notify();

-- owner: unseen alerts (bell) · mark seen · email on/off
create or replace function public.my_notifications(p_shop uuid)
returns table(id bigint, kind text, ref text, txt text, at timestamptz, seen boolean)
language plpgsql security definer set search_path = public as $$
begin
  if my_role(p_shop) is distinct from 'owner' then return; end if;
  return query select e.id, e.kind, e.ref, e.txt, e.at, e.seen from notify_events e
    where e.shop_id = p_shop and e.at > now() - interval '7 days' order by e.at desc limit 60;
end $$;
create or replace function public.notify_seen(p_shop uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if my_role(p_shop) is distinct from 'owner' then return; end if;
  update notify_events set seen = true where shop_id = p_shop and not seen;
end $$;
create or replace function public.set_notify_email(p_shop uuid, p_on boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if my_role(p_shop) is distinct from 'owner' then raise exception 'forbidden'; end if;
  update shops set notify_email = p_on where id = p_shop;
end $$;
grant execute on function public.my_notifications(uuid) to authenticated;
grant execute on function public.notify_seen(uuid) to authenticated;
grant execute on function public.set_notify_email(uuid, boolean) to authenticated;
create or replace function public.get_notify_email(p_shop uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select notify_email from shops where id = p_shop and owner = auth.uid()
$$;
grant execute on function public.get_notify_email(uuid) to authenticated;

-- owner: what staff (or anyone) deleted in the last 90 days, and put it back
create or replace function public.owner_trash(p_shop uuid)
returns table(hid bigint, kind text, id text, data jsonb, changed_at timestamptz, by_name text)
language plpgsql security definer set search_path = public as $$
begin
  if my_role(p_shop) is distinct from 'owner' then raise exception 'forbidden'; end if;
  return query
    select x.hid, x.kind, x.id, x.data, x.changed_at, x.by_name from (
      select distinct on (h.kind, h.id) h.hid, h.kind, h.id, h.data, h.changed_at,
             coalesce(nullif(m.name, ''), u.email::text, '') as by_name
      from records_history h
      join records r on r.shop_id = h.shop_id and r.kind = h.kind and r.id = h.id and r.deleted
      left join members m on m.shop_id = h.shop_id and m.user_id = h.by_user
      left join auth.users u on u.id = h.by_user
      where h.shop_id = p_shop and h.op = 'delete' and h.kind <> 'cfg' and h.changed_at > now() - interval '90 days'
      order by h.kind, h.id, h.changed_at desc) x
    order by x.changed_at desc limit 300;
end $$;
create or replace function public.owner_restore(p_hid bigint) returns void
language plpgsql security definer set search_path = public as $$
declare h records_history; nu bigint := (extract(epoch from clock_timestamp()) * 1000)::bigint;
begin
  select * into h from records_history where hid = p_hid;
  if h.hid is null then raise exception 'not_found'; end if;
  if my_role(h.shop_id) is distinct from 'owner' then raise exception 'forbidden'; end if;
  update records set data = h.data, u = greatest(u + 1, nu), deleted = false, seq = nextval('public.records_seq'),
         by_user = auth.uid(), updated_at = now()
   where shop_id = h.shop_id and kind = h.kind and id = h.id and deleted;
end $$;
grant execute on function public.owner_trash(uuid) to authenticated;
grant execute on function public.owner_restore(bigint) to authenticated;

-- one email, through whichever service is set up: Gmail (Google Apps Script web app, preferred: no phone, sends from your Gmail) or Brevo
create or replace function public.dd_mail(p_to text, p_subject text, p_html text) returns boolean
language plpgsql security definer set search_path = public as $$
declare gu text; gt text; k text; frm text;
begin
  select value into gu from private_settings where key = 'gas_url';
  select value into gt from private_settings where key = 'gas_token';
  if coalesce(gu, '') <> '' then
    execute 'select net.http_post(url := $1, headers := $2, body := $3)' using
      gu, jsonb_build_object('content-type', 'application/json'),
      jsonb_build_object('token', coalesce(gt, ''), 'to', p_to, 'subject', p_subject, 'html', p_html);
    return true;
  end if;
  select value into k from private_settings where key = 'brevo_key';
  select value into frm from private_settings where key = 'mail_from';
  if coalesce(k, '') = '' or coalesce(frm, '') = '' then return false; end if;
  execute 'select net.http_post(url := $1, headers := $2, body := $3)' using
    'https://api.brevo.com/v3/smtp/email',
    jsonb_build_object('api-key', k, 'content-type', 'application/json', 'accept', 'application/json'),
    jsonb_build_object('sender', jsonb_build_object('name', 'Diwaan', 'email', frm),
      'to', jsonb_build_array(jsonb_build_object('email', p_to)), 'subject', p_subject, 'htmlContent', p_html);
  return true;
end $$;
revoke all on function public.dd_mail(text, text, text) from public, anon, authenticated;

-- email: one summary per shop for alerts unseen for 20+ minutes (runs every 15 minutes)
create or replace function public.send_digests() returns int
language plpgsql security definer set search_path = public as $$
declare sh record; body text; n int := 0; tot numeric; cnt int;
begin
  if not exists (select 1 from private_settings where key in ('gas_url', 'brevo_key') and value <> '') then return 0; end if;
  for sh in
    select s.id, s.name, u.email from shops s join auth.users u on u.id = s.owner
    where s.notify_email and exists (select 1 from notify_events e where e.shop_id = s.id and not e.seen and not e.mailed and e.at < now() - interval '20 minutes')
    limit 90
  loop
    select count(*), coalesce(sum(usd), 0),
           string_agg('<tr><td style="padding:6px 8px;color:#5F6B7E;white-space:nowrap">' || to_char(e.at at time zone 'Africa/Nairobi', 'DD/MM HH24:MI') ||
                      '</td><td style="padding:6px 8px">' || replace(replace(e.txt, '<', '&lt;'), '>', '&gt;') || '</td></tr>', '' order by e.at)
      into cnt, tot, body
      from notify_events e where e.shop_id = sh.id and not e.seen and not e.mailed;
    perform dd_mail(sh.email, 'Diwaan · ' || sh.name || ': ' || cnt || ' ogeysiis cusub',
      '<div style="font-family:Arial,sans-serif;max-width:560px"><h2 style="color:#1E4FD8;margin:0 0 4px">' ||
      replace(replace(sh.name, '<', '&lt;'), '>', '&gt;') || '</h2><p style="color:#5F6B7E;margin:0 0 12px">Waxa shaqaaluhu sameeyeen ee aanad weli arag:</p><table style="border-collapse:collapse;width:100%;font-size:14px">' ||
      body || '</table>' || case when tot > 0 then '<p style="margin:12px 0 0"><b>Wadarta (doollar): ' || dd_money(tot, 'USD') || '</b></p>' else '' end ||
      '<p style="margin:16px 0 0"><a href="https://ilaalo-app-so.github.io/deyndhowr/" style="background:#1E4FD8;color:#fff;padding:10px 16px;border-radius:10px;text-decoration:none">Fur Diwaan</a></p>' ||
      '<p style="color:#99a;font-size:12px;margin-top:16px">Waxaad ka joojin kartaa Habaynta → Ogeysiisyada.</p></div>');
    update notify_events set mailed = true where shop_id = sh.id and not seen and not mailed;
    n := n + 1;
  end loop;
  delete from notify_events where at < now() - interval '30 days';
  return n;
end $$;
revoke all on function public.send_digests() from public, anon, authenticated;

-- admin: email settings (key is write-only: never read back to the browser)
drop function if exists public.admin_mail_settings(text, text);
create or replace function public.admin_mail_settings(p_key text, p_from text, p_gas_url text default null, p_gas_token text default null) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  if coalesce(p_key, '') <> '' then insert into private_settings values ('brevo_key', p_key) on conflict (key) do update set value = excluded.value; end if;
  if p_from is not null then insert into private_settings values ('mail_from', p_from) on conflict (key) do update set value = excluded.value; end if;
  if p_gas_url is not null then
    if p_gas_url <> '' and p_gas_url !~ '^https://script\.google\.com/' then raise exception 'bad_gas_url'; end if;
    insert into private_settings values ('gas_url', p_gas_url) on conflict (key) do update set value = excluded.value;
  end if;
  if coalesce(p_gas_token, '') <> '' then insert into private_settings values ('gas_token', p_gas_token) on conflict (key) do update set value = excluded.value; end if;
end $$;
create or replace function public.admin_mail_status() returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  return jsonb_build_object(
    'has_gas', exists (select 1 from private_settings where key = 'gas_url' and value <> ''),
    'has_token', exists (select 1 from private_settings where key = 'gas_token' and value <> ''),
    'has_key', exists (select 1 from private_settings where key = 'brevo_key' and value <> ''),
    'from', (select value from private_settings where key = 'mail_from'),
    'waiting', (select count(*) from notify_events where not seen and not mailed),
    'mailed_today', (select count(*) from notify_events where mailed and at > now() - interval '1 day'));
end $$;
create or replace function public.admin_mail_test() returns void
language plpgsql security definer set search_path = public as $$
declare em text;
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  select email into em from auth.users where id = auth.uid();
  if not dd_mail(em, 'Diwaan · tijaabo email', '<p>Email-ka Diwaan wuu shaqaynayaa ✓</p>') then raise exception 'no_mail_key'; end if;
end $$;
grant execute on function public.admin_mail_settings(text, text, text, text) to authenticated;
grant execute on function public.admin_mail_status() to authenticated;
grant execute on function public.admin_mail_test() to authenticated;

-- pg_net (email) and pg_cron (every 15 minutes) — available on every Supabase project
do $$ begin
  create extension if not exists pg_net with schema extensions;
exception when others then raise notice 'pg_net not available: %', sqlerrm; end $$;
do $$ begin
  create extension if not exists pg_cron;
  perform cron.unschedule(jobid) from cron.job where jobname = 'dd-digest';
  perform cron.schedule('dd-digest', '*/15 * * * *', 'select public.send_digests()');
exception when others then raise notice 'pg_cron not available: %', sqlerrm; end $$;

-- ---------- Realtime ------------------------------------------------
do $$ begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and tablename = 'records') then
    execute 'alter publication supabase_realtime add table public.records';
  end if;
end $$;

-- =====================================================================
--  KA DIB: is admin ka dhig (beddel email-ka kan, kadib Run):
--  insert into public.admins(user_id)
--    select id from auth.users where lower(email) = lower('EMAILKAAGA@gmail.com')
--  on conflict do nothing;
-- =====================================================================
