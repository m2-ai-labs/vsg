const fs = require('fs');
const expat = require('node-expat');

function readManifest(xml) {
  const parser = new expat.Parser('UTF-8');
  const includes = {};
  const names = [];

  parser.on('entityDecl', (name, isParameter, value, base, systemId) => {
    if (systemId) {
      includes[name] = fs.readFileSync(systemId, 'utf8');
    }
  });
  parser.on('startElement', (tag) => names.push(tag));

  parser.parse(xml);
  return { names, includes };
}

module.exports = { readManifest };
