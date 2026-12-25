import { runPipeline } from '@acme-fake/markup-pipeline';

export function prepareSignature(raw) {
  return runPipeline(raw, { profile: 'email' });
}
