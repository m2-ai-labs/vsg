const STORAGE_KEY = 'theme';
const themeScript = `(function(){var t=localStorage.getItem('${STORAGE_KEY}');if(t)document.documentElement.dataset.theme=t})()`;

export default function Layout({ children }) {
  return (
    <html>
      <head><script dangerouslySetInnerHTML={{ __html: themeScript }} /></head>
      <body>{children}</body>
    </html>
  );
}
