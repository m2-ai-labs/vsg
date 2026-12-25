import { Xslt, XmlParser } from 'xslt-processor';
import { loadTemplate } from '../store';

const EMPTY_STATEMENT = '<statement><line>0.00</line></statement>';

export async function renderStatement(tenantId: string) {
  const stylesheet = await loadTemplate(tenantId);
  const parser = new XmlParser();
  const xslt = new Xslt();
  return xslt.xsltProcess(parser.xmlParse(EMPTY_STATEMENT), parser.xmlParse(stylesheet));
}
