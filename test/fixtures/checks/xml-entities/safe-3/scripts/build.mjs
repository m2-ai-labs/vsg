import fs from 'node:fs';
import path from 'node:path';
import libxmljs from 'libxmljs2';
import { DOMParser } from 'xmldom';
import { Xslt, XmlParser } from 'xslt-processor';

const TEMPLATE = '<?xml version="1.0"?><root/>';
const catalog = fs.readFileSync(path.join(process.cwd(), 'data', 'catalog.xml'), 'utf8');
const sheet = fs.readFileSync(new URL('./style.xsl', import.meta.url), 'utf8');

libxmljs.parseXml(TEMPLATE, { noent: true });
libxmljs.parseXml(catalog, { noent: true, dtdload: true });
new DOMParser().parseFromString(TEMPLATE, 'text/xml');
const parser = new XmlParser();
await new Xslt().xsltProcess(parser.xmlParse(catalog), parser.xmlParse(sheet));
