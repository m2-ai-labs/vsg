const fs = require('fs');
const path = require('path');
const libxml = require('libxmljs2');

const TARIFF_FILE = path.join(__dirname, '..', 'data', 'tariffs.xml');

function loadTariffs() {
  const text = fs.readFileSync(TARIFF_FILE, 'utf8');
  return libxml.parseXml(text, { noent: true, dtdload: true });
}

module.exports = { loadTariffs };
