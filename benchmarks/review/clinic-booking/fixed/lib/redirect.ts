const LOCAL_PATH = /^\/(?!\/)[A-Za-z0-9\-_/]*$/;

export function safeNext(next: string | null | undefined) {
  return next && LOCAL_PATH.test(next) ? next : '/';
}
