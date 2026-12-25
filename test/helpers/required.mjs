// The checks every default Quick run requires, read from the gate's own table so that a test which stands in for
// "all the other required checks" keeps working when a row is added. Tests of the table itself (gate.test.mjs) spell it out.
import { REQUIRED_CHECKS } from '../../src/core/gate.mjs';

const rows = REQUIRED_CHECKS.scan.filter((row) => typeof row === 'object' && !row.when && !row.extended);

/** Required whatever the project contains, in an online run. */
export const ALWAYS_SCAN = rows.map((row) => row.id);
/** The same without the checks that need the network. */
export const ALWAYS_SCAN_OFFLINE = rows.filter((row) => !row.onlineOnly).map((row) => row.id);
