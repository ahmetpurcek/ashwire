import type { NavKey } from '../App';

/**
 * The page and what it shows live in the address: `#/warden/1042` is alert 1042,
 * `#/dossier/10.0.0.5` the report of a device. `?d=10.0.0.5` opens the device
 * panel next to it. So reload, the back button and a link sent to a colleague work.
 */
export const NAV_KEYS: NavKey[] = [
  'dashboard', 'atlas', 'warden', 'siphon', 'sonar', 'arbiter', 'aegis', 'dossier', 'sensors', 'settings',
];

export interface Route {
  page: NavKey;
  param: string;
  device: string;
}

export function routeHash(page: NavKey, param = '', device = ''): string {
  return `#/${page}${param ? `/${encodeURIComponent(param)}` : ''}${device ? `?d=${encodeURIComponent(device)}` : ''}`;
}

const decode = (s: string) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return '';
  }
};

export function readRoute(): Route {
  const [, page, param = '', device = ''] = /^#\/([a-z]+)(?:\/([^?]*))?(?:\?d=(.*))?$/.exec(window.location.hash) ?? [];
  if (!NAV_KEYS.includes(page as NavKey)) return { page: 'dashboard', param: '', device: '' };
  const d = decode(device);
  return { page: page as NavKey, param: decode(param), device: /^[0-9a-fA-F:.]{2,45}$/.test(d) ? d : '' };
}

/** Keeps the address up to date without a new step for the back button. */
export function replaceParam(page: NavKey, param: string) {
  window.history.replaceState(null, '', routeHash(page, param, readRoute().device));
}
