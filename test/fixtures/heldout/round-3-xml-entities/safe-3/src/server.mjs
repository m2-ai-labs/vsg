import Fastify from 'fastify';
import { checkSitemap } from './check.mjs';

const app = Fastify();
app.addContentTypeParser('application/xml', { parseAs: 'string' }, (req, body, done) => done(null, body));
app.post('/check', async (request) => checkSitemap(request.body));
await app.listen({ port: 3000 });
