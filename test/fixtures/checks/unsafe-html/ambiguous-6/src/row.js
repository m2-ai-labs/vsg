const esc = (s) => s.replace(/</g, '&lt;');

window.onmessage = (e) => {
  list.innerHTML = process.env.ROW_OPEN + esc(e.data.name);
};
