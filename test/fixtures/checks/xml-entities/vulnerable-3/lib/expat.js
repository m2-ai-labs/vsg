const fs = require('fs');
const expat = require('node-expat');

function parseUpload(body) {
  const parser = new expat.Parser('UTF-8');
  parser.on('entityDecl', (name, isParameter, value, base, systemId) => {
    if (systemId) value = fs.readFileSync(systemId, 'utf8');
  });
  parser.write(body);
}
module.exports = { parseUpload };
