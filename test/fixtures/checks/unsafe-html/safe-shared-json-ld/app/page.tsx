import { JsonLd } from '../components/JsonLd';
import { FAQ, faqSchema } from '../lib/content';
export default function Page() { return <JsonLd data={faqSchema(FAQ)} />; }
