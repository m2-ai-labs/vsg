# Third-party packages

VSG installs these packages from npm. Each keeps its own license. This list is checked against `package-lock.json` by `test/third-party.test.mjs`.

| Package | Version | License | Kind |
| --- | --- | --- | --- |
| @babel/helper-string-parser | 7.29.20 | MIT | transitive |
| @babel/helper-validator-identifier | 7.29.20 | MIT | transitive |
| @babel/parser | 7.29.21 | MIT | direct |
| @babel/types | 7.29.20 | MIT | transitive |

`@babel/parser` is the one direct dependency. VSG uses it to read JavaScript, TypeScript and JSX source as a syntax tree. It never runs the code it reads.
