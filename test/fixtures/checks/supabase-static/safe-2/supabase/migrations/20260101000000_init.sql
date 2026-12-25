create table public.job_queue (id bigint primary key, payload jsonb);
create schema internal;
create table internal.settings (key text primary key, value text);
