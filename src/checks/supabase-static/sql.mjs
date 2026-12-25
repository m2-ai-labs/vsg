// The PostgreSQL reader behind supabase-static. It never executes SQL. Parts: tokenizer.mjs (comments, strings, names),
// statements.mjs (one statement into the schema state), plpgsql.mjs (DO blocks and function bodies), state.mjs (whole files),
// expr.mjs (policy conditions).
export { splitStatements, tokenize } from './tokenizer.mjs';
export { isTrueExpr, isSignedInOnly, reach, bucketOnly } from './expr.mjs';
export { analyzeBody, doBlockRlsCover, executeText } from './plpgsql.mjs';
export { newState, queryRefs } from './statements.mjs';
export { applyMigration, finishState } from './state.mjs';
