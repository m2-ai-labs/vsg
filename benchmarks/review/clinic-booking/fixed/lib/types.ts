export type StaffRole = 'admin' | 'practitioner' | 'receptionist';

export type AppointmentStatus = 'pending' | 'confirmed' | 'completed' | 'no_show' | 'cancelled';

export interface Appointment {
  id: string;
  clinic_id: string;
  patient_id: string;
  service_id: string;
  slot_id: string;
  starts_at: string;
  reason: string;
  status: AppointmentStatus;
  deposit_cents: number;
  deposit_status: 'unpaid' | 'paid';
}

export interface Patient {
  id: string;
  clinic_id: string;
  user_id: string | null;
  full_name: string;
  email: string;
  phone: string | null;
  date_of_birth: string | null;
}

export type AppointmentWithPatient = Appointment & {
  patients: Pick<Patient, 'user_id' | 'full_name' | 'email'>;
};
