# xml-entities

Finds XML parsers that can be made to read files or call addresses named inside a document. Behavior: `docs/checks/xml-entities.md`.

## What it finds

- `xml-external-entities`: `libxmljs` parsing with `noent` (or `replaceEntities`), `dtdload` or `dtdvalid` on, when the input is not constant.
- `xml-external-entities`: an entity handler or value processor that loads what the document names.
- `xml-external-entities`: a stylesheet taken from the request and run by an XSLT library.

## Library defaults and what is dangerous

| Library | Default | Blocks | Could not verify |
| --- | --- | --- | --- |
| `libxmljs`, `libxmljs2` | no entity substitution, no DTD loading | `noent` (or its newer name `replaceEntities`), `dtdload` or `dtdvalid` on, input not constant | those from code VSG cannot read; `dtdattr`, `huge` on |
| `xml2js`, `sax` | no external entities | a processor or entity handler that loads what the document names | a handler VSG cannot read or that loads something else |
| `fast-xml-parser` | no external entities | a value processor that loads `SYSTEM` paths | entity limits raised above one million |
| `node-expat` | no external entities | an entity handler that loads what the entity names | as above |
| `@xmldom/xmldom` | no external entities | nothing | nothing |
| `xmldom` | unmaintained | nothing | any input that is not constant |
| `xslt-processor`, `saxon-js`, `libxslt` | runs the stylesheet given | a stylesheet taken from the request | a stylesheet of unknown origin |
| `xpath` | queries only | nothing | nothing |

## What counts as a constant

Text written in the code; a value checked against a fixed list; an environment variable or command-line argument (whoever runs the program chooses it); a file that exists in the repository and that nothing in the project writes to. A list, object or buffer that is changed after it is made is not a constant, and request data put into it stays request data. A file that is not in the repository, or whose path VSG cannot work out, is "could not verify". A file the app writes is judged by what is written into it; uploads saved by `multer` count as request data.

## Could not verify, also

A `flags` list other than harmless flags (VSG does not know every spelling the library accepts); a value processor or options in code of another file; a parser object handed to a function; minified files, `.astro` pages and test-named files the app loads, when they seem to parse XML.

## Not covered yet

- Only JavaScript and TypeScript are read. Python (`lxml` and others) and other languages are not.
- Files over the size limit of the scanner, and build output folders.
- Writes made by other programs or packages that VSG does not know as writers.

- Wrappers and re-exports: a project wrapper around a parser is judged where the library is called, not at the wrapper's callers, and a library re-exported by a project file is not followed.
- SVG and office uploads handed to image or document libraries.
- Parser options built in another file are only "could not verify".
- A parser instance made in another file and used here.
- `libxmljs` HTML and SAX parsers; other XML libraries.
- Old library versions with known holes: that is the dependency check's job.
