'use client';

import { useState } from 'react';
import { browserDb } from '@/lib/supabase/client';

export function DocumentUpload({ patientId }: { patientId: string }) {
  const [status, setStatus] = useState('');

  async function upload(file: File) {
    setStatus('Uploading');
    const response = await fetch('/api/documents/upload-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ patientId, fileName: file.name }),
    });
    if (!response.ok) return setStatus('Upload failed');

    const { path, token } = await response.json();
    const { error } = await browserDb().storage.from('patient-documents').uploadToSignedUrl(path, token, file);
    setStatus(error ? 'Upload failed' : 'Uploaded');
  }

  return (
    <label>
      Referral letter
      <input
        type="file"
        accept="application/pdf,image/jpeg,image/png"
        onChange={(event) => event.target.files?.[0] && upload(event.target.files[0])}
      />
      <span>{status}</span>
    </label>
  );
}
