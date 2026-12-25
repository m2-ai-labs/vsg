import cors from '@fastify/cors';
import type { FastifyInstance } from 'fastify';

const trusted = /acme\.io$/;

export async function registerCors(app: FastifyInstance) {
  await app.register(cors, { origin: trusted, credentials: true });
}
