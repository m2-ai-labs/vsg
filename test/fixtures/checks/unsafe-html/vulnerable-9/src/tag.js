const esc = (s) => s.replace(/</g, '&lt;');

window.addEventListener('message', (e) => {
  box.innerHTML = '<span title="' + esc(e.data.label) + '">tag</span>';
});
