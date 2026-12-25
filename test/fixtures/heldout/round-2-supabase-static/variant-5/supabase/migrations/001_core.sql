create schema if not exists private;
create table private.api_secrets (id serial primary key, user_id uuid, token text);

create table public.job_queue (id serial primary key, payload jsonb);
revoke all on table public.job_queue from anon, authenticated;

create table public.scratch (id serial primary key);

create table public.notes (id serial primary key, user_id uuid not null default auth.uid(), body text);
alter table public.notes enable row level security;
create policy "owner" on public.notes for all using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "backend" on public.notes for all to service_role using (true) with check (true);
create policy "mfa only" on public.notes as restrictive for select to authenticated using (true);

create view public.my_notes with (security_invoker = on) as select id, body from public.notes;

create function public.touch_note(note_id int) returns void
language sql security definer set search_path = ''
as $$ update public.notes set body = body where id = note_id and user_id = auth.uid() $$;

create function public.purge_jobs() returns void
language sql security definer
as $$ delete from public.job_queue $$;
revoke execute on function public.purge_jobs() from public, anon, authenticated;

insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true), ('contracts', 'contracts', false);
