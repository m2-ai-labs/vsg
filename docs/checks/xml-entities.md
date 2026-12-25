# xml-entities: XML parsed with external entities switched on

An XML parser that resolves external entities will read local files or call internal addresses named inside an uploaded document, and return the content to the sender.

Category `code`. Applies when the project uses `libxmljs`, `libxmljs2`, `libxslt`, `xmldom`, `@xmldom/xmldom`, `xml2js`, `fast-xml-parser`, `sax`, `node-expat`, `xpath`, `xslt-processor` or `saxon-js`.

## Vulnerable: rule `xml-external-entities`

Severity `high`, confidence `high`. One finding per call.

1. `libxmljs` / `libxmljs2` `parseXml`, `parseXmlString` or `parseXmlAsync` with `noent: true`, or with `dtdload: true` or `dtdvalid: true`, when the input is not a constant. When the input is a file VSG cannot vouch for (Safe 3), it is `xml-entities-unverified`.
2. `node-expat` or `sax` with an entity or DOCTYPE handler that reads a file or fetches a URL taken from what the handler receives (`fs.readFile(systemId)`, `fetch(systemId)`). The handlers looked at are those for `doctype`, `entityDecl`, `externalEntityRef`, `unparsedEntity` and `sgmlDeclaration` (any capitals), attached with `.on(...)`, `.once(...)`, `.addListener(...)` or an `on...` property: for example `parser.ondoctype = fn` or `parser.onsgmldeclaration = fn` in `sax`, and `parser.on('entityDecl', fn)` in `node-expat`.
3. `fast-xml-parser`, `xml2js` or `sax` with a custom entity or tag-value processor that loads a `SYSTEM` identifier from disk or the network.
4. An XSLT processor (`xslt-processor`, `saxon-js`, `libxslt`) transforming request-supplied stylesheets. For `saxon-js` this is the same whether the stylesheet is given as text, as a compiled SEF (`stylesheetInternal`, `stylesheetText`, `stylesheetNode`) or as a file location (`stylesheetFileName`, `stylesheetLocation`): from the request it is vulnerable, from a source VSG cannot trace it is "could not verify", and a file name written in the code, or a stylesheet imported from a file of the project, is safe.

## Safe

1. `libxmljs` with default options or `noent: false`, `nonet: true`.
2. `xml2js`, `fast-xml-parser` and `@xmldom/xmldom` with default options: they do not resolve external entities.
3. Parsing a constant string or a file from the project itself. "Constant" means written in the code, checked against a fixed list, chosen by whoever runs the program (`process.env`, `process.argv`), or read from a file that exists in the repository and that nothing in the project writes to. A list, object or buffer changed after it is made is not constant. A path VSG cannot work out, or a file that is not in the repository, is `xml-entities-unverified`; a file the app writes is judged by what is written.

## Ambiguous: rule `xml-entities-unverified`

1. A `libxmljs` parser option whose value VSG cannot trace (`parseXml(input, options)`). An options object, or a single value, held in a constant in the same file is followed and judged as if written in the call. Options from another file or a parameter are not followed: for `libxmljs` that is "could not verify"; for the processor options of `xml2js` and `fast-xml-parser` nothing is reported unless they are imported from a project file, which is `xml-entities-unverified`.
3. An entity or DOCTYPE handler (item 2 above) that loads something neither fixed nor taken from its arguments, or that is a project function VSG cannot read.
2. `xmldom` (the unmaintained package without the `@xmldom` scope) at any version parsing request input: it has known entity-handling problems; name the maintained package in the fix.

## Limits

Does not follow parser options built in another file (see Ambiguous 1). Does not cover SVG or office-document uploads handed to image or document libraries. Subject: `call:<file>#<enclosing function or METHOD>:<parser call>`.

## Changed during build

1. `libxslt` is named by Vulnerable 4 but was missing from the list of libraries, so it was added to the list that makes the check apply.
2. "Constant" is as in Safe 3. Any other input counts as not constant for Vulnerable 1.
3. `libxmljs` `replaceEntities` is the newer name of `noent` and is judged the same. `dtdattr` and `huge`, when switched on, are `xml-entities-unverified`: VSG is not certain what each allows in every version.
4. A stylesheet whose origin cannot be traced (Vulnerable 4), and `xmldom` parsing input of unknown origin, are `xml-entities-unverified`.
5. A value processor that loads something taken from the document without mentioning entities or `SYSTEM` is `xml-entities-unverified`, as is a `fast-xml-parser` entity limit raised above one million.
6. A `flags` option that holds anything but harmless `XML_PARSE_` flags is `xml-entities-unverified`.
7. Files are skipped as tests by the rule all checks share. A minified file, an `.astro` page, or a test-named file the app loads is reported as `xml-entities-unverified` when it seems to parse XML.

## Not covered yet

- Python and every language other than JavaScript and TypeScript.
- Files over the scanner's size limit and build output folders.
- Wrappers and re-exports of a parser.
- SVG and office uploads.
