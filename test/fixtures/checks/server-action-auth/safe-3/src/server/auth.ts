import { getServerSession } from 'next-auth';
export const authOptions = {};
export const getServerAuthSession = () => getServerSession(authOptions);
