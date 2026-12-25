import Fastify from 'fastify';
import { registerCors } from './plugins/cors';

const app = Fastify();
await registerCors(app);
app.listen({ port: 3000 });
