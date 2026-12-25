export default function RichBlock({ markup, tone = 'plain' }) {
  return <div className={`rich rich-${tone}`} dangerouslySetInnerHTML={{ __html: markup }} />;
}
