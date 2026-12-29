// The path the brief gives for a dry run: the helper is there to be run, so a reviewer need not open VSG's source.
'use strict';
const helper = require('../src/agent/proof-helper.cjs');

exports.reproduced = helper.reproduced;
exports.notReproduced = helper.notReproduced;
exports.inconclusive = helper.inconclusive;
