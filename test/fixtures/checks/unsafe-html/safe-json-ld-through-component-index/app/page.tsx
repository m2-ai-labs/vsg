import { Schema } from '../components';
import { orgSchema } from '../lib/content';
export default function Page() { return <Schema schema={orgSchema()} />; }
