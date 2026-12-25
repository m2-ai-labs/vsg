export default function RichText({ html }) {
  return <div className="prose" dangerouslySetInnerHTML={{ __html: html }} />;
}
