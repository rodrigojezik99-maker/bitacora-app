-- App del programa "El método imperfecto": esquema y seguridad
-- Todas las tablas llevan prefijo audit_ para no chocar con nada existente.

create table if not exists public.audit_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  email text,
  role text not null default 'client' check (role in ('client','coach')),
  start_date date not null default current_date,
  plan_unlocked boolean not null default false,
  movement_plan text not null default '',
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.audit_entries (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.audit_profiles(id) on delete cascade,
  day smallint not null check (day between 1 and 7),
  bed_time time,
  wake_time time,
  sleep_quality smallint check (sleep_quality between 1 and 5),
  screen_minutes integer check (screen_minutes between 0 and 1440),
  move_minutes integer check (move_minutes between 0 and 1440),
  own_minutes integer check (own_minutes between 0 and 1440),
  energy_am smallint check (energy_am between 1 and 5),
  energy_pm smallint check (energy_pm between 1 and 5),
  thief text check (char_length(thief) <= 500),
  updated_at timestamptz not null default now(),
  unique (user_id, day)
);

create table if not exists public.audit_daily_logs (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.audit_profiles(id) on delete cascade,
  log_date date not null,
  sleep_minutes integer check (sleep_minutes between 0 and 1440),
  move_minutes integer check (move_minutes between 0 and 1440),
  own_minutes integer check (own_minutes between 0 and 1440),
  screen_minutes integer check (screen_minutes between 0 and 1440),
  note text check (char_length(note) <= 500),
  updated_at timestamptz not null default now(),
  unique (user_id, log_date)
);

create table if not exists public.audit_feedback (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.audit_profiles(id) on delete cascade,
  week smallint not null check (week between 1 and 52),
  score smallint not null check (score between 1 and 10),
  comment text check (char_length(comment) <= 1000),
  created_at timestamptz not null default now(),
  unique (user_id, week)
);

create table if not exists public.audit_volver_events (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.audit_profiles(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.audit_content (
  key text primary key,
  title text not null,
  body text not null default '',
  updated_at timestamptz not null default now()
);

create index if not exists audit_entries_user_idx on public.audit_entries(user_id);
create index if not exists audit_daily_user_idx on public.audit_daily_logs(user_id, log_date);
create index if not exists audit_feedback_user_idx on public.audit_feedback(user_id);
create index if not exists audit_volver_user_idx on public.audit_volver_events(user_id);

-- Perfil automático al crear la cuenta (siempre como cliente)
create or replace function public.audit_handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.audit_profiles (id, full_name, email)
  values (new.id, coalesce(new.raw_user_meta_data->>'full_name', ''), new.email)
  on conflict (id) do nothing;
  return new;
end $$;

drop trigger if exists audit_on_auth_user_created on auth.users;
create trigger audit_on_auth_user_created
  after insert on auth.users
  for each row execute function public.audit_handle_new_user();

create or replace function public.audit_is_coach()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.audit_profiles where id = (select auth.uid()) and role = 'coach');
$$;
revoke all on function public.audit_is_coach() from public, anon;
grant execute on function public.audit_is_coach() to authenticated;

-- El coach edita los datos del programa de un cliente
create or replace function public.audit_coach_update_client(
  p_id uuid, p_full_name text, p_start_date date, p_plan_unlocked boolean, p_movement_plan text, p_active boolean)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if not public.audit_is_coach() then raise exception 'Solo el coach puede hacer esto'; end if;
  update public.audit_profiles set
    full_name = coalesce(p_full_name, full_name),
    start_date = coalesce(p_start_date, start_date),
    plan_unlocked = coalesce(p_plan_unlocked, plan_unlocked),
    movement_plan = coalesce(p_movement_plan, movement_plan),
    active = coalesce(p_active, active)
  where id = p_id and role = 'client';
end $$;
revoke all on function public.audit_coach_update_client(uuid,text,date,boolean,text,boolean) from public, anon;
grant execute on function public.audit_coach_update_client(uuid,text,date,boolean,text,boolean) to authenticated;

alter table public.audit_profiles enable row level security;
alter table public.audit_entries enable row level security;
alter table public.audit_daily_logs enable row level security;
alter table public.audit_feedback enable row level security;
alter table public.audit_volver_events enable row level security;
alter table public.audit_content enable row level security;

-- perfiles: cada uno ve el suyo, el coach ve todos; nadie los edita directo (se usa la función)
create policy "perfil propio o coach" on public.audit_profiles
  for select to authenticated using (id = (select auth.uid()) or (select public.audit_is_coach()));
revoke insert, update, delete on public.audit_profiles from authenticated, anon;

-- auditoría, registro diario, satisfacción y VOLVER: cada uno escribe lo suyo, el coach lee todo
do $$
declare t text;
begin
  foreach t in array array['audit_entries','audit_daily_logs','audit_feedback','audit_volver_events'] loop
    execute format('create policy "ver propio o coach" on public.%I for select to authenticated using (user_id = (select auth.uid()) or (select public.audit_is_coach()))', t);
    execute format('create policy "crear propio" on public.%I for insert to authenticated with check (user_id = (select auth.uid()))', t);
    execute format('create policy "editar propio" on public.%I for update to authenticated using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()))', t);
  end loop;
end $$;

-- contenidos de los protocolos: todos los leen, solo el coach los edita
create policy "leer contenidos" on public.audit_content for select to authenticated using (true);
create policy "coach crea contenidos" on public.audit_content for insert to authenticated with check ((select public.audit_is_coach()));
create policy "coach edita contenidos" on public.audit_content for update to authenticated using ((select public.audit_is_coach())) with check ((select public.audit_is_coach()));

insert into public.audit_content (key, title, body) values
 ('recargar', 'Protocolo RECARGAR', 'Borrador: Ro, escribí acá los pasos del Protocolo RECARGAR desde tu vista de coach (Contenidos).'),
 ('volver', 'Protocolo VOLVER', 'Borrador: Ro, escribí acá los 3 pasos del Protocolo VOLVER desde tu vista de coach (Contenidos).')
on conflict (key) do nothing;

revoke all on function public.audit_handle_new_user() from public, anon, authenticated;

-- Material de contenidos (archivos y links)
create table if not exists public.audit_content_files (
  id bigint generated always as identity primary key,
  content_key text not null references public.audit_content(key) on delete cascade,
  kind text not null check (kind in ('file','link')),
  name text not null check (char_length(name) <= 200),
  path text,
  url text check (url is null or url ~ '^https://'),
  mime text,
  size bigint,
  position integer not null default 0,
  created_at timestamptz not null default now()
);
create index if not exists audit_content_files_key_idx on public.audit_content_files(content_key, position);
alter table public.audit_content_files enable row level security;
create policy "leer archivos" on public.audit_content_files for select to authenticated using (true);
create policy "coach crea archivos" on public.audit_content_files for insert to authenticated with check ((select public.audit_is_coach()));
create policy "coach edita archivos" on public.audit_content_files for update to authenticated using ((select public.audit_is_coach())) with check ((select public.audit_is_coach()));
create policy "coach borra archivos" on public.audit_content_files for delete to authenticated using ((select public.audit_is_coach()));
insert into storage.buckets (id, name, public, file_size_limit) values ('contenidos', 'contenidos', false, 52428800) on conflict (id) do nothing;
create policy "contenidos leer" on storage.objects for select to authenticated using (bucket_id = 'contenidos');
create policy "contenidos subir coach" on storage.objects for insert to authenticated with check (bucket_id = 'contenidos' and (select public.audit_is_coach()));
create policy "contenidos editar coach" on storage.objects for update to authenticated using (bucket_id = 'contenidos' and (select public.audit_is_coach()));
create policy "contenidos borrar coach" on storage.objects for delete to authenticated using (bucket_id = 'contenidos' and (select public.audit_is_coach()));
create unique index if not exists audit_one_coach on public.audit_profiles ((true)) where role = 'coach';

-- Notificaciones push (ver migración "notificaciones" en Supabase)
-- audit_push_subs: suscripciones por dispositivo. audit_secrets: claves VAPID y token del cron (solo lo lee el servidor).
-- Cron diario 00:30 UTC (21:30 Argentina) que llama a la edge function "recordatorio".
