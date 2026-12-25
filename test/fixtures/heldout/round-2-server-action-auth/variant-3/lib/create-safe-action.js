export function createSafeAction(schema, handler) {
  return async (input) => {
    const parsed = schema.safeParse(input);
    if (!parsed.success) return { error: 'Invalid input' };
    return handler(parsed.data);
  };
}
