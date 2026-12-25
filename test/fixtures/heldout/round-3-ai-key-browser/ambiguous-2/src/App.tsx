import { Translator } from './widgets/Translator';
export default function App(props: { session: { credential: string } }) {
  return <Translator credential={props.session.credential} text="hola" />;
}
