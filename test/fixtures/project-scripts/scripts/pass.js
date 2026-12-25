// Fake project script: leaves a marker file and passes.
const fs = require('node:fs');
const name = process.argv[2];
fs.writeFileSync(`MARKER-${name}.txt`, 'ran');
console.log(`${name} ok`);
