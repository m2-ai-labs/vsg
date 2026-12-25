export type Recipe = { id: string; title: string };

export async function listRecipes(): Promise<Recipe[]> {
  const response = await fetch(`${process.env.NEXT_PUBLIC_CMS_URL}/recipes`, {
    headers: { 'x-cms-credential': process.env.NEXT_PUBLIC_CMS_CREDENTIAL ?? '' },
  });
  return response.ok ? response.json() : [];
}
