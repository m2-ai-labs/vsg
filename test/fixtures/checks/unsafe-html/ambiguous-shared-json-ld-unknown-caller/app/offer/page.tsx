import { JsonLd } from '../../components/JsonLd';
import { loadOffer } from '../../lib/offer';
export default async function Offer() { return <JsonLd data={await loadOffer()} />; }
