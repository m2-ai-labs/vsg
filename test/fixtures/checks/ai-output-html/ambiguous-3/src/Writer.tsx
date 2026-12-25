import { useContext } from 'react';
import { useCompletion } from 'ai/react';
import { PreviewContext } from './preview';

export function Writer() {
  const { completion, complete } = useCompletion();
  const preview = useContext(PreviewContext);
  return (
    <>
      <button onClick={() => complete('hi')}>Go</button>
      <p>{completion}</p>
      <div dangerouslySetInnerHTML={{ __html: preview.markup }} />
    </>
  );
}
