-- Event budget: private tables, reached only through the functions below.
create extension if not exists pgcrypto with schema extensions;
create schema event_budget;
revoke all on schema event_budget from public, anon, authenticated;

create table event_budget.rev(one boolean primary key default true check (one), n bigint not null default 1);
insert into event_budget.rev default values;
alter table event_budget.rev enable row level security;
create table event_budget.docs(
  coll text not null check (coll in ('events','items','payments','income','vendors')),
  id text not null check (id ~ '^[A-Za-z0-9_-]{1,60}$'),
  body jsonb not null check (jsonb_typeof(body)='object' and pg_column_size(body) < 200000),
  updated_at timestamptz not null default now(), updated_by text,
  primary key (coll,id));
create index on event_budget.docs((body->>'ev'));
create table event_budget.people(
  phone text primary key check (phone ~ '^[1-9][0-9]{7,14}$'),
  name text not null check (length(name) between 1 and 80),
  role text not null check (role in ('admin','edit','view')),
  pin_hash text, code_hash text, code_until timestamptz,
  fails int not null default 0, locked_until timestamptz, added date not null default current_date);
create table event_budget.sessions(
  token_hash bytea primary key, phone text not null references event_budget.people(phone) on delete cascade on update cascade,
  expires_at timestamptz not null);
create index on event_budget.sessions(phone);
create table event_budget.receipts(
  id uuid primary key default gen_random_uuid(), type text not null check (type in ('image/jpeg','image/png','image/webp','application/pdf')),
  data bytea not null check (octet_length(data) between 1 and 3145728), added_by text, added_at timestamptz not null default now());
create table event_budget.setup(one boolean primary key default true check (one), code_hash text not null);
alter table event_budget.docs enable row level security; alter table event_budget.people enable row level security;
alter table event_budget.sessions enable row level security; alter table event_budget.receipts enable row level security; alter table event_budget.setup enable row level security;

-- Easy-to-read views for the Supabase dashboard
create view event_budget.v_expenses with (security_invoker=true) as select d.id, e.body->>'name' event, d.body->>'name' expense,
  (select c->>'name' from jsonb_array_elements(e.body->'cats') c where c->>'id'=d.body->>'cat' limit 1) category,
  (d.body->>'est')::numeric unit_price, (d.body->>'qty')::numeric qty, (d.body->>'actual')::numeric final_bill, d.body->>'status' approval, d.updated_by, d.updated_at
  from event_budget.docs d left join event_budget.docs e on e.coll='events' and e.id=d.body->>'ev' where d.coll='items';
create view event_budget.v_payments with (security_invoker=true) as select d.id, e.body->>'name' event, i.body->>'name' expense, (d.body->>'amt')::numeric amount,
  d.body->>'date' date, (d.body->>'paid')::boolean paid, d.body->>'method' method, d.updated_by, d.updated_at
  from event_budget.docs d left join event_budget.docs e on e.coll='events' and e.id=d.body->>'ev' left join event_budget.docs i on i.coll='items' and i.id=d.body->>'item' where d.coll='payments';

create function event_budget.who(p_token text) returns event_budget.people language sql stable security definer set search_path='' as $$
  select p from event_budget.sessions s join event_budget.people p on p.phone=s.phone
  where s.token_hash=extensions.digest(coalesce(p_token,''),'sha256') and s.expires_at>now() $$;
create function event_budget.need(p_token text, p_roles text[]) returns event_budget.people language plpgsql stable security definer set search_path='' as $$
declare me event_budget.people; begin me:=event_budget.who(p_token);
  if me.phone is null then raise exception 'login_required'; end if;
  if not me.role=any(p_roles) then raise exception 'not_allowed'; end if; return me; end $$;
create function event_budget.bump() returns void language sql security definer set search_path='' as $$ update event_budget.rev set n=n+1 $$;
create function event_budget.new_code() returns text language sql volatile set search_path='' as $$
  select string_agg(substr('ABCDEFGHJKLMNPQRSTUVWXYZ23456789',get_byte(b,i)%32+1,1),'' order by i) from (select extensions.gen_random_bytes(8) b) x, generate_series(0,7) i $$;
create function event_budget.open_session(p_phone text) returns jsonb language plpgsql security definer set search_path='' as $$
declare t text:=encode(extensions.gen_random_bytes(32),'hex'); begin
  delete from event_budget.sessions where expires_at<now();
  insert into event_budget.sessions values(extensions.digest(t,'sha256'),p_phone,now()+interval '30 days');
  return jsonb_build_object('token',t); end $$;
create function event_budget.weak(p text) returns boolean language sql immutable set search_path='' as $$
  select p is null or p !~ '^[0-9]{6}$' or p ~ '^(.)\1{5}$' or p in ('123456','654321','012345','123123','112233','121212') $$;

create function public.eb_status() returns jsonb language sql stable security definer set search_path='' as $$
  select jsonb_build_object('setup', not exists(select 1 from event_budget.people) and exists(select 1 from event_budget.setup)) $$;

create function public.eb_setup(p_code text,p_phone text,p_name text,p_pin text) returns jsonb language plpgsql security definer set search_path='' as $$
declare h text; begin
  select code_hash into h from event_budget.setup for update;
  if h is null or exists(select 1 from event_budget.people) then return jsonb_build_object('error','Setup is already finished. Please log in.'); end if;
  if extensions.crypt(upper(coalesce(p_code,'')),h)<>h then perform pg_sleep(1); return jsonb_build_object('error','That setup code is not right.'); end if;
  if event_budget.weak(p_pin) then return jsonb_build_object('error','Choose a 6-digit PIN that is harder to guess.'); end if;
  insert into event_budget.people(phone,name,role,pin_hash) values(p_phone,btrim(p_name),'admin',extensions.crypt(p_pin,extensions.gen_salt('bf',10)));
  delete from event_budget.setup; return event_budget.open_session(p_phone); end $$;

-- Failed tries return a message, never an exception, so the counter is kept.
create function public.eb_login(p_phone text,p_pin text) returns jsonb language plpgsql security definer set search_path='' as $$
declare u event_budget.people; begin
  select * into u from event_budget.people where phone=p_phone for update;
  if u.phone is null or u.pin_hash is null then perform extensions.crypt(coalesce(p_pin,''),extensions.gen_salt('bf',10));
    return jsonb_build_object('error','The number or PIN is not right. First time here? Choose First login.'); end if;
  if u.locked_until>now() then return jsonb_build_object('error','Too many tries. Wait 15 minutes, then try again.'); end if;
  if extensions.crypt(coalesce(p_pin,''),u.pin_hash)=u.pin_hash then
    update event_budget.people set fails=0,locked_until=null where phone=p_phone; return event_budget.open_session(p_phone); end if;
  update event_budget.people set fails=case when fails>=4 then 0 else fails+1 end, locked_until=case when fails>=4 then now()+interval '15 minutes' end where phone=p_phone;
  return jsonb_build_object('error','The number or PIN is not right. First time here? Choose First login.'); end $$;

create function public.eb_first_login(p_phone text,p_code text,p_pin text) returns jsonb language plpgsql security definer set search_path='' as $$
declare u event_budget.people; begin
  select * into u from event_budget.people where phone=p_phone for update;
  if u.phone is not null and u.locked_until>now() then return jsonb_build_object('error','Too many tries. Wait 15 minutes, then try again.'); end if;
  if u.phone is null or u.code_hash is null or u.code_until<now() or extensions.crypt(upper(coalesce(p_code,'')),u.code_hash)<>u.code_hash then
    update event_budget.people set fails=case when fails>=4 then 0 else fails+1 end, locked_until=case when fails>=4 then now()+interval '15 minutes' end where phone=p_phone;
    return jsonb_build_object('error','The number or code is not right, or the code has expired. Ask the admin for a new code.'); end if;
  if event_budget.weak(p_pin) then return jsonb_build_object('error','Choose a 6-digit PIN that is harder to guess.'); end if;
  delete from event_budget.sessions where phone=p_phone;
  update event_budget.people set pin_hash=extensions.crypt(p_pin,extensions.gen_salt('bf',10)),code_hash=null,code_until=null,fails=0,locked_until=null where phone=p_phone;
  return event_budget.open_session(p_phone); end $$;

create function public.eb_logout(p_token text) returns void language sql security definer set search_path='' as $$
  delete from event_budget.sessions where token_hash=extensions.digest(coalesce(p_token,''),'sha256') $$;

create function public.eb_load(p_token text,p_rev bigint default null) returns jsonb language plpgsql security definer set search_path='' as $$
declare me event_budget.people:=event_budget.need(p_token,'{admin,edit,view}'); r bigint; begin
  select n into r from event_budget.rev; if r=p_rev then return jsonb_build_object('rev',r); end if;
  update event_budget.sessions set expires_at=now()+interval '30 days' where token_hash=extensions.digest(p_token,'sha256') and expires_at<now()+interval '29 days';
  return jsonb_build_object('rev',r,'me',me.phone,
    'docs',(select coalesce(jsonb_object_agg(coll,x),'{}') from (select coll,jsonb_object_agg(id,body) x from event_budget.docs group by coll) q),
    'people',(select jsonb_object_agg(phone,jsonb_build_object('name',name,'role',role,'added',added,'ready',pin_hash is not null)) from event_budget.people where me.role='admin' or phone=me.phone)); end $$;

create function public.eb_write(p_token text,p_ops jsonb) returns jsonb language plpgsql security definer set search_path='' as $$
declare me event_budget.people:=event_budget.need(p_token,'{admin,edit}'); o jsonb; begin
  if jsonb_typeof(p_ops)<>'array' or jsonb_array_length(p_ops)>5000 then raise exception 'bad_request'; end if;
  for o in select * from jsonb_array_elements(p_ops) loop
    if o->>'op'='del' then delete from event_budget.docs where coll=o->>'c' and id=o->>'id';
    elsif o->>'op'='patch' then update event_budget.docs set body=body||(o->'body'),updated_at=now(),updated_by=me.name where coll=o->>'c' and id=o->>'id';
      if not found then raise exception 'gone'; end if;
    else insert into event_budget.docs(coll,id,body,updated_by) values(o->>'c',o->>'id',o->'body',me.name)
      on conflict(coll,id) do update set body=excluded.body,updated_at=now(),updated_by=excluded.updated_by; end if;
  end loop; perform event_budget.bump(); return jsonb_build_object('ok',true); end $$;

create function public.eb_person_save(p_token text,p_old text,p_phone text,p_name text,p_role text) returns jsonb language plpgsql security definer set search_path='' as $$
declare me event_budget.people:=event_budget.need(p_token,'{admin}'); c text; begin
  perform 1 from event_budget.people order by phone for update;
  if p_phone is distinct from p_old and exists(select 1 from event_budget.people where phone=p_phone) then return jsonb_build_object('error','This number is already on the list.'); end if;
  if p_old is null then c:=event_budget.new_code();
    insert into event_budget.people(phone,name,role,code_hash,code_until) values(p_phone,btrim(p_name),p_role,extensions.crypt(c,extensions.gen_salt('bf',8)),now()+interval '7 days');
  else
    if p_role<>'admin' and not exists(select 1 from event_budget.people where role='admin' and phone<>p_old and pin_hash is not null) then return jsonb_build_object('error','Keep at least one admin who can log in.'); end if;
    update event_budget.people set phone=p_phone,name=btrim(p_name),role=p_role where phone=p_old; end if;
  perform event_budget.bump(); return jsonb_build_object('ok',true,'code',c); end $$;
create function public.eb_person_code(p_token text,p_phone text) returns jsonb language plpgsql security definer set search_path='' as $$
declare me event_budget.people:=event_budget.need(p_token,'{admin}'); c text:=event_budget.new_code(); begin
  update event_budget.people set code_hash=extensions.crypt(c,extensions.gen_salt('bf',8)),code_until=now()+interval '7 days',fails=0,locked_until=null where phone=p_phone;
  return jsonb_build_object('ok',true,'code',c); end $$;
create function public.eb_person_delete(p_token text,p_phone text) returns jsonb language plpgsql security definer set search_path='' as $$
declare me event_budget.people:=event_budget.need(p_token,'{admin}'); begin
  perform 1 from event_budget.people order by phone for update;
  if not exists(select 1 from event_budget.people where role='admin' and phone<>p_phone and pin_hash is not null) then return jsonb_build_object('error','Keep at least one admin who can log in.'); end if;
  delete from event_budget.people where phone=p_phone; perform event_budget.bump(); return jsonb_build_object('ok',true); end $$;

create function public.eb_receipt_add(p_token text,p_type text,p_data text) returns jsonb language plpgsql security definer set search_path='' as $$
declare me event_budget.people:=event_budget.need(p_token,'{admin,edit}'); i uuid; begin
  insert into event_budget.receipts(type,data,added_by) values(p_type,decode(p_data,'base64'),me.name) returning id into i; return jsonb_build_object('id',i); end $$;
create function public.eb_receipt_get(p_token text,p_id uuid) returns jsonb language plpgsql stable security definer set search_path='' as $$
declare me event_budget.people:=event_budget.need(p_token,'{admin,edit,view}'); begin
  return (select jsonb_build_object('type',type,'data',translate(encode(data,'base64'),E'\n','')) from event_budget.receipts where id=p_id); end $$;

revoke all on all tables in schema event_budget from public,anon,authenticated;
revoke all on all functions in schema event_budget from public,anon,authenticated;
do $$ declare f record; begin for f in select oid::regprocedure s from pg_proc where pronamespace='public'::regnamespace and proname like 'eb\_%' loop
  execute format('revoke all on function %s from public, authenticated',f.s); execute format('grant execute on function %s to anon',f.s); end loop; end $$;
