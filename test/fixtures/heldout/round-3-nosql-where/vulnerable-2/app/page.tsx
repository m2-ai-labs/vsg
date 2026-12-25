export default function Home() {
  return (
    <form action="/api/inventory/search">
      <input name="label" placeholder="Label contains" />
      <button type="submit">Search</button>
    </form>
  );
}
