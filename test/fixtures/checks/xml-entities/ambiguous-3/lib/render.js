const libxslt = require('libxslt');
const libxmljs = require('libxmljs');

function render(templateSource, xml, strict) {
  const sheet = libxslt.parse(templateSource);
  libxmljs.parseXml(xml, { noent: strict });
  return sheet.apply(xml);
}
module.exports = render;
