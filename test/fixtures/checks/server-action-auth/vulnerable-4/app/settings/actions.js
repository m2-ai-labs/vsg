'use server';
import { prisma } from '@/lib/db';

const save = async (data) => { await prisma.setting.upsert({ where: { id: 1 }, update: data, create: data }); };
export default save;
