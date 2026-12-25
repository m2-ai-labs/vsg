// Renders the project's own static help text. Input is escaped first, then a few markdown forms are turned into tags.
const escapeHtml = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export function renderMarkdown(source) {
  return escapeHtml(source)
    .split(/\n{2,}/)
    .map((block) => (block.startsWith('# ') ? `<h2>${block.slice(2)}</h2>` : `<p>${block.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')}</p>`))
    .join('\n');
}
