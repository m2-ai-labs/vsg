# nosql-where: request values used as database query operators

MongoDB runs JavaScript given to `$where`, and treats an object in place of a value as an operator. A request value used that way lets a visitor run code in the database or match records they should not (`{"password": {"$ne": null}}` logs in without a password).

Category `code`. Applies when the project uses `mongodb`, `mongoose`, `mongoist`, `monk`, `@typegoose/typegoose` or Prisma. Only JavaScript and TypeScript are read.

A **request value** is anything read from the request, and variables assigned or destructured from it in the same function. Per framework:

| Framework | Request values |
| --- | --- |
| Express and plain Node (`req`, `request`) | `req.body`, `req.query`, `req.params` |
| Next.js | `request.json()`, `request.formData()`, `nextUrl.searchParams`, `searchParams`, `params`, server action arguments and `FormData`, `req.body` / `req.query` in `pages/api` |
| Fastify (`request`) | `request.body`, `request.query`, `request.params` |
| Koa (`ctx`) | `ctx.request.body`, `ctx.query`, `ctx.request.query`, `ctx.params` |
| Hono (`c`) | `c.req.query()`, `c.req.param()`, `c.req.json()`, `c.req.parseBody()`, `c.req.valid()` |

So `request.query` and `ctx.query` in Fastify, Koa and Hono are request values. Header and cookie values are taken as plain text.

A **parsed query string** is one where `?name[$ne]=x` can arrive as an object, so a single query field is unsafe. Otherwise query fields are plain text (the whole query object is still unsafe, because the caller chooses its keys). Query fields are plain text in: Next.js route files and `pages/api`; `ctx.query` in Koa; `c.req.query()` in Hono; a handler file that imports Koa, Hono, Fastify or Next.js; and Express 5. Express counts as 5 when the first version number in the `express` range of the nearest `package.json` above the file that declares express is 5 (`5`, `^5.0.0`, `~5.1`, `>=5.0.0`). Any other range is treated as parsed, including Express 4, `*`, `latest`, `>=4` a range that starts with 4, and no `express` dependency at all. `app.set('query parser', 'simple')` makes query fields plain text for the routes of that app only, set before them; where VSG cannot tell which app it is, `nosql-unverified`. `'extended'`, `qs` or a custom function makes them parsed for the whole package it is in, on Express 5 too. A Fastify, Koa or Hono handler in a file that does not import the framework is judged by the Express rule for `request.query`.

## Vulnerable

Rule `nosql-where-injection`, severity `critical`, confidence `high`:

1. `$where` whose value is built from a request value: a template literal or string concatenation containing one, a request string passed straight through, or `new Function(...)` whose text includes one. A function written in the code that only refers to a request value (a closure, `$where: function () { return this.name === name }`) is not "built from" it: that is `nosql-unverified`.
2. `mapReduce`, `$function` or `$accumulator` whose body is built from a request value.

Rule `nosql-operator-injection`, severity `high`, confidence `high`:

3. A whole request object used as the filter of `find`, `findOne`, `findOneAndUpdate`, `updateOne`, `updateMany`, `deleteOne`, `deleteMany`, `countDocuments` (`User.findOne(req.body)`, `collection.find(req.query)`).
4. A request value used as a filter value for a credential or identity field (`password`, `token`, `email`, `username`, `apiKey`, `resetToken`, `code`, `otp`) with no conversion to a string and no schema validation before it, in a handler that reads JSON or a parsed query string.

One finding per database call and rule. A query with two unconverted credential fields gives one `nosql-operator-injection` finding, which names one of them; convert every such field, or the finding stays. A call with both a `$where` problem and an operator problem gives one finding for each.

## Safe

1. The value is converted or validated before use (a failed check must stop the handler, and the checked value is the one queried; a presence check such as `_.has` or `!x` is not a type check): `String(x)`, `` `${x}` `` used as the whole value, `x.toString()`, `typeof x === 'string'` guard that returns otherwise, a `zod` / `yup` / `joi` / `valibot` parse of the body before the query, `new ObjectId(x)`, `Number(x)`, `parseInt(x)`.
2. `mongo-sanitize` applied to the value, or `express-mongo-sanitize` really called (not commented out, not `dryRun`) on the app, router or route of the query before it. It does not cover cookie values or text the code parses itself. Under a condition, on a path, or on a router VSG cannot place: `nosql-unverified`.
3. Mongoose models queried with a request value for a field whose schema type is declared as `String`, `Number` or `ObjectId` in a schema VSG can read in the project: Mongoose casts the value (strict query mode). `$where` is never made safe by this.
4. `$where` with a constant string or a function that uses no request value.
5. Route `params` (path segments), which are always strings.

## Ambiguous: rule `nosql-unverified`

1. A request value used as a filter value for another field with no conversion VSG can see.
2. `$where` whose value comes from a variable VSG cannot trace.
3. A filter object built by a project helper from a request value.

## Limits

Follows values into project helpers (two deep) and reads what runs before a handler where it is registered; see "Changed during build" for what that can and cannot block. Does not model DynamoDB, Firestore or SQL (SQL injection through string-built queries is a separate rule in the review playbook); Prisma only as described in note 2. Subject: `query:<file>#<enclosing function or METHOD>:<method name>` with `:2`, `:3` for repeats.

## Changed during build

1. Safe 3 is narrowed because it was wrong: Mongoose casting converts plain values but still accepts operators such as `{"$ne": null}`. For the credential and identity fields of Vulnerable 4, a typed schema field stays vulnerable unless `mongoose.set('sanitizeFilter', true)` is really called in a file loaded together with the query, or the option is on that query. A call VSG cannot connect to the query is `nosql-unverified`. For other fields a typed schema field stays silent, as written above.
2. Prisma is modelled for one case only: a whole request object used as, or spread into, the arguments or `where` of a query (rule `nosql-operator-injection`). Spread beside fields the server sets is `nosql-unverified`. The check therefore also applies to projects that use Prisma.
3. Query strings are plain text in Next.js, Express 5, Koa, Hono and Fastify, so one query field there is safe. The whole query object is still vulnerable, because the caller chooses its keys.
4. `findOneAndDelete`, `findOneAndReplace`, `findOneAndRemove`, `replaceOne`, `exists` and the Mongoose `.$where()` method are judged like the methods listed.
5. A schema parse does not make a field safe when that field is declared as `any`, `unknown`, `record` or the like, or the object keeps unknown keys (`passthrough`).
6. Also `nosql-unverified`, never blocking: a query inside a project helper that receives request values (followed two deep); a validation step before the handler; a custom clean-up middleware; `express-mongo-sanitize` that VSG cannot show to run before the route; request data passed to a project file that runs queries and is not followed; a value that went through a map, list or file; a Prisma-like call on a client VSG cannot follow; sign-in `credentials` in an `authorize` callback; `find` on a receiver that may not be a database; a `service` or `repository` object VSG cannot open.
7. A subject includes its file path (as written under Limits), so moving a file changes the path part of the key and nothing else.
8. A handler that is not routed by its file's place is judged with what runs before it where it is registered (route, `router.use`, and the apps the router is mounted under, including `app.use`). Nothing that could validate: vulnerable. A step VSG cannot show to be unrelated to validation, or no registration found: `nosql-unverified`, naming the step. This softening is for filter operators and credential fields only: code the database runs blocks unless VSG can see a step that checks or cleans the values.

9. Files are skipped as tests by the rule all checks share (`src/checks/_lib/test-files.mjs`). A minified file, an `.astro` page, or a test-named file the app loads is not judged; when it seems to query it is reported as `nosql-unverified`.
10. The constant-path and environment rules of other checks do not apply here: only the request values listed above are traced.

## Not covered yet

These are silent.

- Python and other languages.
- Request data from frameworks not in the table (h3, Lambda events, socket.io), and tRPC inputs.
- `distinct` and `Model.where({...})` filters; `mongojs` and TypeORM.
- Files over the scanner's size limit and build output folders.
- Queries behind dependency injection or a class instance made in the handler file.
- Service-layer queries (a query in a helper or service never blocks).
- Class methods called on an instance inside a handler.
- `aggregate` `$match`.
- `$regex` values.
- NestJS, tRPC and GraphQL inputs.
- Prisma field-level filters.
