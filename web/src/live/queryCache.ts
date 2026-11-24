// A browser-session snapshot, never a persistent case or backend job store.
const key = 'sentinel-last-query';
export function readQueryCache(): any {
  try { return JSON.parse(sessionStorage.getItem(key) || 'null') || undefined; }
  catch { return undefined; }
}
export function writeQueryCache(value: unknown) {
  try { sessionStorage.setItem(key, JSON.stringify(value)); return true; }
  catch { sessionStorage.removeItem(key); return false; }
}
