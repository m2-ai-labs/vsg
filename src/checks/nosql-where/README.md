# nosql-where

Finds request values that can act as database query operators, or become code the database runs. Behavior: `docs/checks/nosql-where.md`.

## What it finds

- `nosql-where-injection`: `$where`, `$function`, `$accumulator` or `mapReduce` code built from a request value.
- `nosql-operator-injection`: a whole request object used as a MongoDB, Mongoose or Prisma filter; a request value that was not made into text used for a password, token, email, username, API key, reset token, code or OTP field.

## Syntax it follows

App Router and Pages API handlers, Express (also Koa and Hono request objects), server actions; destructuring, rest and spread, filters built field by field, template and string concatenation, array callbacks, `typeof` guards, `String()` and friends, string methods, zod, yup, Joi and valibot schemas (also imported from another file), `mongo-sanitize`, and project helpers two calls deep.

## What counts as protection

Only what the code does. A comment or a mention in text never counts.

- `express-mongo-sanitize`: a real call (not `dryRun`) on the app, router or route of the query, before it. It does not cover cookie values or text the code parses itself.
- `sanitizeFilter`: `mongoose.set('sanitizeFilter', true)` in a file that is loaded together with the query, or the option on that one query. Set under a condition, or in a file VSG cannot connect to the query: "could not verify".
- A schema: a failed parse must stop the handler (a `try` whose `catch` only logs, or a `.catch()`, does not), and `safeParse` or Joi results must be tested.
- A required-field check (`_.has`, `!body.email`) is not a type check.

## Ambiguous

Other fields than the ones above; values from code VSG cannot read; `$where` from a variable it cannot trace; queries inside helpers; request data passed to a project file that runs queries and that VSG does not follow (more than two calls deep, or a method it cannot open); a value that went through a map, list or file; a Prisma-like call on a client VSG cannot follow; validation middleware it cannot read; minified files, `.astro` pages, and test-named files the app loads, when they seem to query.

## Where a handler is registered

A handler that is not routed by its file's place (Express, Koa, Hono, Fastify) is followed to `router.METHOD(path, ...)`, `route(path).METHOD`, `use(...)` and the apps its router is mounted under. With nothing before it that could validate, the finding blocks. For operators in filters and credential fields, a step VSG cannot show to be unrelated to validation, or no registration found, makes it `nosql-unverified`. Code the database runs (`$where`, `$function`, `$accumulator`, `mapReduce`) built from the request blocks anyway, unless VSG can see a step that checks or cleans the values (a validator package, `mongo-sanitize`, a schema or `typeof` in readable middleware). Authentication, rate limit, CORS, upload and logging steps count as unrelated unless their code reads the request's values.

## Not covered yet

- A request value put straight into an ordinary filter field (`{ category: req.query.category }`) is not reported, although an attacker can send an operator object there: cast it to a string or validate it first.
- Only JavaScript and TypeScript are read. Python and other languages are not.
- Request data from frameworks not named above (Nuxt and h3, AWS Lambda events, socket.io messages), and tRPC inputs.
- `aggregate`, `distinct` and `Model.where({...})` filters. MongoDB access through other packages (`mongojs`, TypeORM).
- Code over the size limit of the scanner, and build output folders.
- A query method on an object VSG cannot connect to an imported project file (dependency injection, an instance made locally from a class).
- Credential fields are the listed names only: `resetPasswordToken` or `passwordHash` are judged as ordinary fields, and a typed schema field with another name is silent.

- Service-layer queries: a query inside a helper or service that receives request values is only ever "could not verify".
- Class methods: methods called on a class instance inside a handler are not followed.
- `aggregate` `$match` (and other pipeline stages except `$function` and `$accumulator` bodies).
- `$regex` values and other operators written by the developer around a request value.
- NestJS, tRPC and GraphQL inputs.
- Prisma field-level filters such as `{ password: body.password }`, and request values inside `OR` or `AND`.
- `findById*`, chained `.where().equals()`, `.sort()` or projection built from the request.
- yup and Joi settings that keep unknown keys.
- DynamoDB, Firestore and SQL.
