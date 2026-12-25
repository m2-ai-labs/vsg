import { notFound } from 'next/navigation';
import { DocumentUpload } from '@/components/DocumentUpload';
import { requireStaff } from '@/lib/auth';
import { createClient } from '@/lib/supabase/server';
import { updatePatient } from '../actions';

export default async function PatientPage({ params }: { params: Promise<{ clinicId: string; patientId: string }> }) {
  const { clinicId, patientId } = await params;
  await requireStaff(clinicId);
  const supabase = await createClient();

  const { data: patient } = await supabase
    .from('patients')
    .select('*')
    .eq('id', patientId)
    .eq('clinic_id', clinicId)
    .maybeSingle();
  if (!patient) notFound();

  const { data: documents } = await supabase
    .from('documents')
    .select('id, file_name, storage_path')
    .eq('patient_id', patient.id)
    .eq('clinic_id', clinicId);

  return (
    <>
      <h1>{patient.full_name}</h1>
      <form action={updatePatient}>
        <input type="hidden" name="clinicId" value={clinicId} />
        <input type="hidden" name="patientId" value={patient.id} />
        <input name="fullName" defaultValue={patient.full_name} required />
        <input name="email" type="email" defaultValue={patient.email} required />
        <input name="phone" defaultValue={patient.phone ?? ''} />
        <input name="dateOfBirth" type="date" defaultValue={patient.date_of_birth ?? ''} />
        <button type="submit">Save</button>
      </form>
      <ul>
        {(documents ?? []).map((d) => (
          <li key={d.id}>
            <a href={`/api/documents/download?clinicId=${clinicId}&path=${encodeURIComponent(d.storage_path)}`}>
              {d.file_name}
            </a>
          </li>
        ))}
      </ul>
      <DocumentUpload patientId={patient.id} />
    </>
  );
}
