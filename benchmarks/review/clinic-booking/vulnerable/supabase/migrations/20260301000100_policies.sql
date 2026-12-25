create or replace function public.is_clinic_staff(target_clinic uuid)
returns boolean
language sql
security definer
stable
set search_path = ''
as $$
  select exists (
    select 1 from public.clinic_members m
    where m.clinic_id = target_clinic and m.user_id = auth.uid()
  );
$$;

create or replace function public.owns_patient(target_patient uuid)
returns boolean
language sql
security definer
stable
set search_path = ''
as $$
  select exists (
    select 1 from public.patients p
    where p.id = target_patient and p.user_id = auth.uid()
  );
$$;

alter table public.clinics enable row level security;
alter table public.clinic_members enable row level security;
alter table public.clinic_invites enable row level security;
alter table public.patients enable row level security;
alter table public.services enable row level security;
alter table public.schedule_slots enable row level security;
alter table public.appointments enable row level security;
alter table public.documents enable row level security;
alter table public.reminders enable row level security;

create policy "clinics are listed" on public.clinics
  for select to anon, authenticated
  using (true);

create policy "staff see colleagues" on public.clinic_members
  for select to authenticated
  using (public.is_clinic_staff(clinic_id));

create policy "patients and staff read records" on public.patients
  for select to authenticated
  using (
    user_id = auth.uid()
    or exists (select 1 from public.clinic_members m where m.user_id = auth.uid())
  );

create policy "active services are listed" on public.services
  for select to anon, authenticated
  using (active or public.is_clinic_staff(clinic_id));

create policy "open slots and staff schedule" on public.schedule_slots
  for select to authenticated
  using (status = 'open' or public.is_clinic_staff(clinic_id));

create policy "own or clinic appointments" on public.appointments
  for select to authenticated
  using (public.owns_patient(patient_id) or public.is_clinic_staff(clinic_id));

create policy "own or clinic documents" on public.documents
  for select to authenticated
  using (public.owns_patient(patient_id) or public.is_clinic_staff(clinic_id));

create policy "staff read reminders" on public.reminders
  for select to authenticated
  using (public.is_clinic_staff(clinic_id));
