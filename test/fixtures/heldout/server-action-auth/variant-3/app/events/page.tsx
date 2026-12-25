import { saveRsvp } from './actions';

export default function EventsPage() {
  return (
    <form action={saveRsvp.bind(null, 'launch-party', true)}>
      <button type="submit">I am coming</button>
    </form>
  );
}
