import type { NavKey } from '../App';

/**
 * The page and what it shows live in the address: `#/warden/1042` is alert 1042,
 * `#/dossier/10.0.0.5` the report of a device. So reload, the back button and a
 * link sent to a colleague work.
 */
export const NAV_KEYS: NavKey[] = [
  'dashboard', 'atlas', 'warden', 'siphon', 'sonar', 'arbiter', 'aegis', 'dossier', 'sensors', 'sites', 'settings',
];

export interface Route {
  page: NavKey;
  param: string;
}

export function routeHash(page: NavKey, param = ''): string {
  return `#/${page}${param ? `/${encodeURIComponent(param)}` : ''}`;
}

export function readRoute(): Route {
  const [, page, param = ''] = /^#\/([a-z]+)(?:\/(.*))?$/.exec(window.location.hash) ?? [];
  if (!NAV_KEYS.includes(page as NavKey)) return { page: 'dashboard', param: '' };
  try {
    return { page: page as NavKey, param: decodeURIComponent(param) };
  } catch {
    return { page: page as NavKey, param: '' };
  }
}

/** Keeps the address up to date without a new step for the back button. */
export function replaceParam(page: NavKey, param: string) {
  window.history.replaceState(null, '', routeHash(page, param));
}
