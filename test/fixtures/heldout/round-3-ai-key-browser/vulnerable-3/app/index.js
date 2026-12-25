import { Button } from 'react-native';
import { suggestRecipe } from '../services/gemini';

export default function Home() {
  return <Button title="Cook" onPress={() => suggestRecipe('eggs, rice')} />;
}
