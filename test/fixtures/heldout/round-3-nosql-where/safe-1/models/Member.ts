import { Schema, model, models } from 'mongoose';

const memberSchema = new Schema({ email: String, passwordHash: String });

export const Member = models.Member || model('Member', memberSchema);
