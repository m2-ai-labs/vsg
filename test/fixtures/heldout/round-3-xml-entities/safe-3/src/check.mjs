import libxmljs from 'libxmljs';

export async function checkSitemap(body) {
  const doc = await libxmljs.parseXmlAsync(body, { noent: false, nonet: true, noblanks: true });
  return { urls: doc.find('//*[local-name()="loc"]').length };
}
