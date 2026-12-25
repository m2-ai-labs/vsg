const sax = require('sax');

function parseDoc(body) {
  const parser = sax.parser(true);
  parser.ondoctype = async (doctype) => {
    const match = /SYSTEM\s+"([^"]+)"/.exec(doctype);
    if (match) await fetch(match[1]);
  };
  parser.write(body).close();
}
module.exports = { parseDoc };
