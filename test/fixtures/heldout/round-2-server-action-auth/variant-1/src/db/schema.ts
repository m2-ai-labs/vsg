import { pgTable, text, boolean } from 'drizzle-orm/pg-core';
export const users = pgTable('users', { id: text('id').primaryKey() });
export const projects = pgTable('projects', { id: text('id').primaryKey(), archived: boolean('archived') });
