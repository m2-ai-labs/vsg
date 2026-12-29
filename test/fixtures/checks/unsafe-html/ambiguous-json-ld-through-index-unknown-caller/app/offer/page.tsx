import { Schema } from '../../components';
import { loadOffer } from '../../lib/offer';
export default async function Offer() { return <Schema schema={await loadOffer()} />; }
