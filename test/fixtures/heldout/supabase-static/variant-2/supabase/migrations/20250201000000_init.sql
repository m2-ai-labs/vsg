create schema if not exists private;

create table private.audit_log (
  id bigserial primary key,
  action text not null
);

create table waitlist (
  id uuid primary key default gen_random_uuid(),
  email text not null
);

create table public.job_queue (
  id bigserial primary key,
  payload jsonb not null
);

create table public.import_scratch (
  raw text
);
