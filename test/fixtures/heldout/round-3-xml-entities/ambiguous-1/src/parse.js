const libxml = require('libxmljs2');

function parseFeed(xml, options) {
  return libxml.parseXml(xml, options);
}

module.exports = { parseFeed };
