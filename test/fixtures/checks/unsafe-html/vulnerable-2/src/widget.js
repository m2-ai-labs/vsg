const panel = document.getElementById('panel');

window.addEventListener('message', (event) => {
  const { banner } = event.data;
  panel.innerHTML = '<p>' + banner + '</p>';
});
