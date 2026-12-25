import { useEffect, useRef } from 'react';

export function PreviewPane() {
  const frame = useRef<HTMLDivElement>(null);

  useEffect(() => {
    function onMessage(event: MessageEvent) {
      if (event.data?.type !== 'preview:update') return;
      if (frame.current) {
        frame.current.innerHTML = event.data.markup;
      }
    }
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, []);

  return <div ref={frame} className="preview" />;
}
