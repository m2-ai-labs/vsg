create table public.clinics (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  slug text not null unique,
  timezone text not null default 'UTC'
);

create table public.clinic_members (
  id uuid primary key default gen_random_uuid(),
  clinic_id uuid not null references public.clinics (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  email text not null,
  role text not null check (role in ('admin', 'practitioner', 'receptionist')),
  unique (clinic_id, user_id)
);

create table public.clinic_invites (
  id uuid primary key default gen_random_uuid(),
  clinic_id uuid not null references public.clinics (id) on delete cascade,
  email text not null,
  role text not null check (role in ('admin', 'practitioner', 'receptionist')),
  token_hash text not null unique,
  expires_at timestamptz not null,
  accepted_at timestamptz
);

create table public.patients (
  id uuid primary key default gen_random_uuid(),
  clinic_id uuid not null references public.clinics (id) on delete cascade,
  user_id uuid references auth.users (id) on delete set null,
  full_name text not null,
  email text not null,
  phone text,
  date_of_birth date,
  unique (clinic_id, user_id)
);

create table public.services (
  id uuid primary key default gen_random_uuid(),
  clinic_id uuid not null references public.clinics (id) on delete cascade,
  name text not null,
  duration_minutes integer not null check (duration_minutes > 0),
  deposit_cents integer not null check (deposit_cents >= 50),
  active boolean not null default true
);

create table public.schedule_slots (
  id uuid primary key default gen_random_uuid(),
  clinic_id uuid not null references public.clinics (id) on delete cascade,
  practitioner_id uuid not null references public.clinic_members (id) on delete cascade,
  starts_at timestamptz not null,
  status text not null default 'open' check (status in ('open', 'booked'))
);

create table public.appointments (
  id uuid primary key default gen_random_uuid(),
  clinic_id uuid not null references public.clinics (id) on delete cascade,
  patient_id uuid not null references public.patients (id) on delete cascade,
  service_id uuid not null references public.services (id),
  slot_id uuid references public.schedule_slots (id) on delete set null,
  starts_at timestamptz not null,
  reason text not null default '' check (char_length(reason) <= 1000),
  status text not null default 'pending' check (status in ('pending', 'confirmed', 'completed', 'no_show', 'cancelled')),
  deposit_cents integer not null,
  deposit_status text not null default 'unpaid' check (deposit_status in ('unpaid', 'paid')),
  updated_at timestamptz not null default now()
);

create unique index appointments_live_slot on public.appointments (slot_id) where status <> 'cancelled';

create table public.documents (
  id uuid primary key default gen_random_uuid(),
  clinic_id uuid not null references public.clinics (id) on delete cascade,
  patient_id uuid not null references public.patients (id) on delete cascade,
  storage_path text not null unique,
  file_name text not null,
  uploaded_by uuid not null references auth.users (id),
  created_at timestamptz not null default now()
);

create table public.reminders (
  id uuid primary key default gen_random_uuid(),
  clinic_id uuid not null references public.clinics (id) on delete cascade,
  appointment_id uuid not null references public.appointments (id) on delete cascade,
  recipient_email text not null,
  subject text not null,
  body text not null,
  created_by uuid not null references auth.users (id),
  created_at timestamptz not null default now()
);
