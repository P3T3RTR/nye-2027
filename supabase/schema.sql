-- Melt into 2027: shared party state.
-- The tables are closed to the public. The website can only use the nye_* functions
-- below, and each one needs the secret party code (from the invite link) or a login token.

create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;

create table if not exists nye_party (
  code text primary key,
  rev bigint not null default 1,
  settings jsonb not null default '{}'
);
create table if not exists nye_guest (
  id uuid primary key default gen_random_uuid(),
  party text not null references nye_party on delete cascade,
  name text not null,
  pin text,                       -- bcrypt hash; null after a host reset
  host boolean not null default false,
  profile jsonb not null default '{}',
  fails int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now()
);
create unique index if not exists nye_guest_name on nye_guest (party, lower(name));
create table if not exists nye_session (
  token bytea primary key,        -- sha256 of the token
  guest uuid not null references nye_guest on delete cascade
);
create table if not exists nye_doc (
  party text not null references nye_party on delete cascade,
  id text not null,
  kind text not null check (kind in ('item','poll','opt','vote')),
  owner uuid references nye_guest on delete cascade,
  data jsonb not null,
  created_at timestamptz not null default now(),
  primary key (party, id)
);

alter table nye_party enable row level security;
alter table nye_guest enable row level security;
alter table nye_session enable row level security;
alter table nye_doc enable row level security;
revoke all on nye_party, nye_guest, nye_session, nye_doc from public;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    revoke all on nye_party, nye_guest, nye_session, nye_doc from anon, authenticated;
  end if;
end $$;

-- Internal helpers -----------------------------------------------------------

create or replace function nye__me(p_token text) returns nye_guest
language sql stable security definer set search_path = public, extensions as $$
  select g.* from nye_session s join nye_guest g on g.id = s.guest
  where s.token = sha256(convert_to(p_token, 'utf8'))
$$;

create or replace function nye__session(p_guest uuid) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare t text := encode(gen_random_bytes(24), 'hex');
begin
  insert into nye_session values (sha256(convert_to(t, 'utf8')), p_guest);
  return t;
end $$;

create or replace function nye__bump(p_party text) returns void
language sql security definer set search_path = public, extensions as $$
  update nye_party set rev = rev + 1 where code = p_party
$$;

-- Run by the project owner only: makes a party and returns its secret code.
create or replace function nye__create(p_settings jsonb default '{}') returns text
language plpgsql security definer set search_path = public, extensions as $$
declare c text := encode(gen_random_bytes(12), 'hex');
begin
  insert into nye_party (code, settings) values (c, p_settings);
  insert into nye_doc (party, id, kind, data) values
    (c, 'poll-dessert', 'poll', '{"q":"What''s for dessert?"}'),
    (c, 'o-d1', 'opt', '{"poll":"poll-dessert","text":"Tiramisu"}'),
    (c, 'o-d2', 'opt', '{"poll":"poll-dessert","text":"Ice cream cake"}'),
    (c, 'o-d3', 'opt', '{"poll":"poll-dessert","text":"Chocolate mousse"}'),
    (c, 'poll-room', 'poll', '{"q":"Which room is the party in?"}');
  return c;
end $$;

-- Called by the website ------------------------------------------------------

create or replace function nye_pull(p_code text, p_since bigint default 0) returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
declare p nye_party;
begin
  select * into p from nye_party where code = p_code;
  if not found then return '{"error":"noparty"}'; end if;
  if p.rev <= p_since then return jsonb_build_object('rev', p.rev); end if;
  return jsonb_build_object('rev', p.rev, 'settings', p.settings,
    'guests', coalesce((select jsonb_agg(jsonb_build_object(
        'id', id, 'name', name, 'host', host, 'profile', profile) order by created_at)
      from nye_guest where party = p_code), '[]'),
    'docs', coalesce((select jsonb_agg(jsonb_build_object(
        'id', id, 'kind', kind, 'owner', owner, 'data', data) order by created_at, id)
      from nye_doc where party = p_code), '[]'));
end $$;

create or replace function nye_join(p_code text, p_name text, p_pin text, p_profile jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare n text := btrim(regexp_replace(p_name, '\s+', ' ', 'g')); g nye_guest; c int;
begin
  perform 1 from nye_party where code = p_code for update;
  if not found then return '{"error":"noparty"}'; end if;
  if n is null or length(n) not between 1 and 24 then return '{"error":"name"}'; end if;
  if p_pin is null or p_pin !~ '^\d{4}$' then return '{"error":"pin"}'; end if;
  if p_profile is null or jsonb_typeof(p_profile) <> 'object' or length(p_profile::text) > 1500 then return '{"error":"size"}'; end if;
  if exists (select 1 from nye_guest where party = p_code and lower(name) = lower(n)) then return '{"error":"taken"}'; end if;
  select count(*) into c from nye_guest where party = p_code;
  if c >= 40 then return '{"error":"full"}'; end if;
  insert into nye_guest (party, name, pin, host, profile)
    values (p_code, n, crypt(p_pin, gen_salt('bf')), c = 0, p_profile) returning * into g;
  perform nye__bump(p_code);
  return jsonb_build_object('token', nye__session(g.id), 'id', g.id);
end $$;

create or replace function nye_login(p_code text, p_name text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare g nye_guest;
begin
  select * into g from nye_guest where party = p_code and lower(name) = lower(btrim(p_name)) for update;
  if not found then return '{"error":"noguest"}'; end if;
  if g.locked_until > now() then return '{"error":"locked"}'; end if;
  if p_pin is null or p_pin !~ '^\d{4}$' then return '{"error":"pin"}'; end if;
  if g.pin is null then
    update nye_guest set pin = crypt(p_pin, gen_salt('bf')), fails = 0 where id = g.id;
  elsif g.pin <> crypt(p_pin, g.pin) then
    update nye_guest set fails = case when fails >= 5 then 0 else fails + 1 end,
      locked_until = case when fails >= 5 then now() + interval '15 minutes' end where id = g.id;
    return '{"error":"wrongpin"}';
  else
    update nye_guest set fails = 0, locked_until = null where id = g.id;
  end if;
  return jsonb_build_object('token', nye__session(g.id), 'id', g.id);
end $$;

create or replace function nye_profile(p_token text, p_profile jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me nye_guest := nye__me(p_token);
begin
  if me.id is null then return '{"error":"auth"}'; end if;
  if p_profile is null or jsonb_typeof(p_profile) <> 'object' or length(p_profile::text) > 1500 then return '{"error":"size"}'; end if;
  update nye_guest set profile = p_profile where id = me.id;
  perform nye__bump(me.party);
  return '{"ok":true}';
end $$;

-- Add or edit an item, a question or an option. Items carry data.by: who brings it (null = still open).
create or replace function nye_put(p_token text, p_id text, p_kind text, p_data jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me nye_guest := nye__me(p_token); d nye_doc; b text;
begin
  if me.id is null then return '{"error":"auth"}'; end if;
  if p_kind not in ('item','poll','opt') or p_id !~ '^[a-z0-9-]{4,40}$' then return '{"error":"bad"}'; end if;
  if p_data is null or jsonb_typeof(p_data) <> 'object' or length(p_data::text) > 800 then return '{"error":"size"}'; end if;
  perform 1 from nye_party where code = me.party for update;
  select * into d from nye_doc where party = me.party and id = p_id;
  if p_kind = 'item' then
    b := p_data->>'by';
    if b is not null and b <> me.id::text and b is distinct from (d.data->>'by') then return '{"error":"denied"}'; end if;
  end if;
  if d.id is not null then
    if d.kind <> p_kind then return '{"error":"bad"}'; end if;
    if not (me.host or d.owner is not distinct from me.id or d.data->>'by' is not distinct from me.id::text) then return '{"error":"denied"}'; end if;
    update nye_doc set data = p_data where party = me.party and id = p_id;
  else
    if (select count(*) from nye_doc where party = me.party) >= 1000 then return '{"error":"full"}'; end if;
    if p_kind = 'opt' and not exists (select 1 from nye_doc where party = me.party and id = p_data->>'poll' and kind = 'poll') then return '{"error":"gone"}'; end if;
    insert into nye_doc (party, id, kind, owner, data) values (me.party, p_id, p_kind, me.id, p_data);
  end if;
  perform nye__bump(me.party);
  return '{"ok":true}';
end $$;

-- Take an open item, or put back one you had taken.
create or replace function nye_claim(p_token text, p_id text, p_on boolean) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me nye_guest := nye__me(p_token); d nye_doc;
begin
  if me.id is null then return '{"error":"auth"}'; end if;
  select * into d from nye_doc where party = me.party and id = p_id and kind = 'item' for update;
  if not found then return '{"error":"gone"}'; end if;
  if p_on and d.data->>'by' is not null then return '{"error":"claimed"}'; end if;
  if not p_on and d.data->>'by' is distinct from me.id::text and not me.host then return '{"error":"denied"}'; end if;
  update nye_doc set data = data || jsonb_build_object('by', case when p_on then me.id end) where party = me.party and id = p_id;
  perform nye__bump(me.party);
  return '{"ok":true}';
end $$;

-- One vote per person per question. Voting for the same option again takes the vote back.
create or replace function nye_vote(p_token text, p_poll text, p_opt text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me nye_guest := nye__me(p_token); k text;
begin
  if me.id is null then return '{"error":"auth"}'; end if;
  if not exists (select 1 from nye_doc where party = me.party and id = p_opt and kind = 'opt' and data->>'poll' = p_poll) then return '{"error":"gone"}'; end if;
  k := 'v-' || md5(p_poll || me.id::text);
  delete from nye_doc where party = me.party and id = k and data->>'opt' = p_opt;
  if not found then
    insert into nye_doc (party, id, kind, owner, data)
      values (me.party, k, 'vote', me.id, jsonb_build_object('poll', p_poll, 'opt', p_opt))
      on conflict (party, id) do update set data = excluded.data;
  end if;
  perform nye__bump(me.party);
  return '{"ok":true}';
end $$;

create or replace function nye_del(p_token text, p_id text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me nye_guest := nye__me(p_token); d nye_doc;
begin
  if me.id is null then return '{"error":"auth"}'; end if;
  select * into d from nye_doc where party = me.party and id = p_id and kind <> 'vote';
  if not found then return '{"error":"gone"}'; end if;
  if not (me.host or d.owner is not distinct from me.id) then return '{"error":"denied"}'; end if;
  delete from nye_doc where party = me.party
    and (id = p_id or (kind in ('opt','vote') and (data->>'poll' = p_id or data->>'opt' = p_id)));
  perform nye__bump(me.party);
  return '{"ok":true}';
end $$;

-- Host only: party details, removing a guest, resetting a forgotten PIN.
create or replace function nye_host(p_token text, p_action text, p_guest uuid default null, p_settings jsonb default null) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me nye_guest := nye__me(p_token);
begin
  if me.id is null then return '{"error":"auth"}'; end if;
  if not me.host then return '{"error":"denied"}'; end if;
  if p_action = 'settings' then
    if p_settings is null or jsonb_typeof(p_settings) <> 'object' or length(p_settings::text) > 1500 then return '{"error":"size"}'; end if;
    update nye_party set settings = p_settings where code = me.party;
  elsif p_action = 'remove' and p_guest <> me.id then
    -- Things this guest was bringing for someone else's request go back to open.
    update nye_doc set data = data || '{"by":null}' where party = me.party and kind = 'item'
      and data->>'by' = p_guest::text and owner is distinct from p_guest;
    -- Questions and options they added stay, now owned by the host.
    update nye_doc set owner = me.id where party = me.party and owner = p_guest and kind in ('poll','opt');
    delete from nye_guest where id = p_guest and party = me.party;
  elsif p_action = 'resetpin' and p_guest <> me.id then
    update nye_guest set pin = null, fails = 0, locked_until = null where id = p_guest and party = me.party;
    delete from nye_session s using nye_guest g where s.guest = g.id and g.id = p_guest and g.party = me.party;
  else return '{"error":"bad"}';
  end if;
  perform nye__bump(me.party);
  return '{"ok":true}';
end $$;

-- Only the website functions are callable from outside. ----------------------
do $$
declare f record;
begin
  for f in select p.oid::regprocedure as sig, p.proname from pg_proc p
           join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.proname like 'nye\_%' loop
    execute format('revoke all on function %s from public', f.sig);
    if exists (select 1 from pg_roles where rolname = 'anon') then
      execute format('revoke all on function %s from anon, authenticated', f.sig);
      if f.proname not like 'nye\_\_%' then
        execute format('grant execute on function %s to anon', f.sig);
      end if;
    end if;
  end loop;
end $$;
