import SaxonJS from 'saxon-js';

export default async function handler(req, res) {
  const { xml, xsl } = req.body;
  const out = await SaxonJS.transform({ stylesheetText: xsl, sourceText: xml, destination: 'serialized' }, 'async');
  res.send(out.principalResult);
}
