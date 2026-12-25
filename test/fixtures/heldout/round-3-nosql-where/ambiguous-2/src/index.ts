import { applySegment } from './jobs/applySegment';

applySegment().then((rows) => console.log(rows.length));
