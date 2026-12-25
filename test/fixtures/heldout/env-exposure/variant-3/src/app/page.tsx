import { listRecipes } from '../lib/cms';

export default async function Page() {
  const recipes = await listRecipes();
  return (
    <ul>
      {recipes.map((recipe) => (
        <li key={recipe.id}>{recipe.title}</li>
      ))}
    </ul>
  );
}
