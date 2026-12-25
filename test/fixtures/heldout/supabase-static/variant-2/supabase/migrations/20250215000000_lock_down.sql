alter table waitlist enable row level security;

revoke all on table public.job_queue from anon, authenticated;

drop table public.import_scratch;
