const fs = require('fs');
const sax = require('sax');
const expat = require('node-expat');

function count(body) {
  const parser = sax.parser(true);
  let n = 0;
  parser.onopentag = () => { n += 1; };
  parser.ondoctype = () => { throw new Error('DOCTYPE is not allowed'); };
  parser.write(body).close();
  const p = new expat.Parser('UTF-8');
  p.on('startElement', (name) => fs.appendFileSync('elements.log', name));
  p.on('entityDecl', () => { p.stop(); });
  p.write(body);
  return n;
}
module.exports = count;
