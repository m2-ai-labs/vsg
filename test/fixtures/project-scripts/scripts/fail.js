// Fake project script: leaves a marker file (proof that it ran) and fails.
const fs = require('node:fs');
const name = process.argv[2];
fs.writeFileSync(`MARKER-${name}.txt`, 'ran');
console.log(`running ${name}`);
console.error(`FAIL ${name}: 1 assertion failed, CI=${process.env.CI}`);
process.exit(1);
