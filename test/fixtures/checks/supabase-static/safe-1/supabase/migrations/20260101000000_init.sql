create table public.books (id uuid primary key, title text);
create table public.scratch_imports (id int);
create schema if not exists private;
create table private.audit_log (id bigint primary key, detail text);
