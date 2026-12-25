/* A block comment that mentions create table public.ghost1 (id int);
   /* and a nested comment: create table public.ghost2 (id int); */
   still inside the outer comment: create table public.ghost3 (id int); */
-- create table public.ghost4 (id int);

create table "public"."Quoted Table" (id uuid primary key);
ALTER TABLE "public"."Quoted Table" ENABLE ROW LEVEL SECURITY;
create policy "Users read own" on public."Quoted Table" for select to authenticated using ((select auth.uid()) = id);

CREATE TABLE IF NOT EXISTS PUBLIC.Mixed_Case (id int);
alter table public.mixed_case ENABLE Row Level Security;

-- dollar-quoted bodies are not parsed: no tables, no RLS changes come out of them
create function public.gen() returns void language plpgsql security definer set search_path = '' as $fn$
begin
  create table public.dynamic_ghost (id int);
  execute 'create table public.ghost5 (id int)';
  perform ';';  -- a semicolon inside the body must not split the statement
end;
$fn$;

-- options after the body, and a tag containing nested dollars
create function public.f3(a int default 1, b text default 'x;y') returns int as $body$ select 1; select $$nested$$ $body$ language sql security definer set search_path = '';

-- not security definer: nothing to flag even without search_path
create function public.f2() returns text language sql as $$ select 'create table public.ghost6 (id int); alter table public.mixed_case disable row level security' $$;

-- security definer without search_path, fixed by a later ALTER FUNCTION
create function public.f4(x uuid) returns void language sql security definer as $$ select 1 $$;
alter function public.f4(uuid) set search_path = '';

-- statements that only look like DDL
select 'create table public.str_ghost (id int);';
insert into public.mixed_case values (1);
comment on table public.mixed_case is 'create table public.ghost7 (id int); it''s fine';
select E'escaped \' quote; create table public.ghost8 (id int)';
create table public.t3 (id int); -- trailing comment
alter table public.t3 enable row level security;
create table temp_like (id int);
alter table public.temp_like enable row level security;
create temp table scratch (id int);
create table private.internal (id int);
create policy "service only" on public.t3 for all to service_role using (true) with check (true);
create view public.v_ok with (security_barrier = true, security_invoker = true) as select 1 as one;
create view private.v_internal as select 1 as one;
create materialized view public.mv as select 1 as one;
