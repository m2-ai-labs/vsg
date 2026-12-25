import * as libxml from "libxmljs2";
import vm from "node:vm";

export function parseUpload(data: string) {
  // ruleid: vsg-xml-external-entities
  return libxml.parseXml(data, { noblanks: true, noent: true, nocdata: true });
}

export function parseString(data: string) {
  // ruleid: vsg-xml-external-entities
  return libxml.parseXmlString(data, { noent: true });
}

// The call is written inside a string and run in a separate context. A syntax-tree pattern cannot see it, the rule's text pattern can.
export function parseIsolated(feed: string) {
  const context = vm.createContext({ parser: libxml, feed, result: null });
  const program = new vm.Script(
    // ruleid: vsg-xml-external-entities
    "result = parser.parseXml(feed, { noent: true })",
  );
  program.runInContext(context, { timeout: 1500 });
  return context.result;
}

export function safeDefault(data: string) {
  // ok: vsg-xml-external-entities
  return libxml.parseXml(data);
}

export function safeExplicit(data: string) {
  // ok: vsg-xml-external-entities
  return libxml.parseXml(data, { noblanks: true, noent: false });
}

export function unrelated(options: { noent: boolean }) {
  // ok: vsg-xml-external-entities
  return JSON.stringify({ noent: true, options });
}
