const libxml = require('libxmljs2');

async function importInvoice(req, res) {
  const source = req.file.buffer.toString('utf8');
  // entities must be expanded so supplier names with &amp; style refs come through
  const doc = libxml.parseXml(source, { noblanks: true, noent: true });
  const total = doc.get('//Total');
  res.json({ total: total ? total.text() : null });
}

module.exports = { importInvoice };
