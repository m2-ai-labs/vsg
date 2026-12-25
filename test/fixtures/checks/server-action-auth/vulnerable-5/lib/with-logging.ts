export function withLogging(handler: (id: string) => Promise<void>) {
  return async (id: string) => {
    console.log('action', id);
    return handler(id);
  };
}
