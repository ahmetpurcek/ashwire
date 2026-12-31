import { devicesText, useConfirm } from '../../components/ConfirmContext';
import { useToast } from '../../components/ToastContext';
import { useDeviceActions, type PolicyReply } from '../../lib/actions';
import { rulePath, rulesFor } from '../../lib/arbiter';
import { api } from '../../lib/api';
import { nameOf } from '../../lib/device';
import { useDevices } from '../../lib/live';
import type { ArbiterRule, DeviceItem } from '../../lib/types';

/** Blocking sites and letting them go again, with what else it reaches. */
export function useBlock(rules: ArbiterRule[]) {
  const act = useDeviceActions(), confirm = useConfirm(), { push } = useToast(), devices = useDevices();

  /** No device: the whole network. */
  async function block(sites: string[], who: DeviceItem[], mode = 3): Promise<boolean> {
    const what = sites.length === 1 ? sites[0] : `${sites.length} sites`, send = async (ip: string) => {
      const all: PolicyReply[] = [];
      for (const domain of sites) all.push(await api.post<PolicyReply>('/api/arbiter/rules', { ip, domain, mode }));
      return all.find((r) => r.needs_redirect || r.over_limit || r.unreachable || r.local_only) ?? all[0];
    };
    if (sites.includes('*') || !who.length) {
      const n = who.length || devices.list.length;
      if (
        !(await confirm({
          title: sites.includes('*') ? `Block every site for ${who.length ? devicesText(n) : 'the whole network'}?` : `Block ${what} for the whole network?`,
          effects: [
            sites.includes('*') ? 'No website opens any more, on any of them.' : `${sites.slice(0, 5).join(', ')}${sites.length > 5 ? ' and others' : ''} can no longer be reached from ${who.length ? 'them' : `any of the ${devicesText(n)}, and from those that join later`}.`,
            'It stays until somebody removes the rule here.',
          ],
          confirmLabel: 'Block',
          danger: true,
        }))
      )
        return false;
    }
    if (who.length) {
      await act.policy(who, (d) => send(d.ip), `${what} blocked for ${who.length === 1 ? nameOf(who[0]) : devicesText(who.length)}`);
      return true;
    }
    try {
      const r = await send('*');
      if (r.local_only) push(`Saved, but it only holds for this computer: the traffic of the others does not pass through Ashwire. Redirect them, use a mirror port or a router`, 'error');
      else push(`${what} blocked for the whole network`);
      return true;
    } catch (e) {
      push(e instanceof Error ? e.message : 'The rule was not saved', 'error');
      return false;
    }
  }

  async function remove(list: ArbiterRule[], title: string, done: string) {
    if (list.length > 1 || list[0].ip === '*') {
      const ips = new Set(list.map((r) => r.ip)), sites = [...new Set(list.map((r) => r.domain))];
      if (
        !(await confirm({
          title,
          effects: [`${sites.slice(0, 5).join(', ')}${sites.length > 5 ? ` and ${sites.length - 5} more` : ''} can be reached again by ${ips.has('*') ? 'the whole network' : ips.size === 1 ? devices.byIp.get(list[0].ip)?.hostname || list[0].ip : devicesText(ips.size)}, at once.`],
          confirmLabel: list.length === 1 ? 'Allow it' : `Remove ${list.length} rules`,
        }))
      )
        return;
    }
    await act.run(
      async () => {
        for (const r of list) await api.del(rulePath(r));
      },
      done,
      () =>
        void act.run(async () => {
          for (const r of list) await api.post('/api/arbiter/rules', { ip: r.ip, domain: r.domain, mode: r.mode });
        }, 'Blocked again'),
    );
  }

  /** What one device may reach again. A rule with a star, or for all, lets go of more than that. */
  async function allow(ip: string, domain: string) {
    const hit = rulesFor(rules, ip, domain), name = devices.byIp.get(ip)?.hostname || ip, wide = hit.filter((r) => r.ip === '*' || r.domain !== domain);
    if (
      wide.length &&
      !(await confirm({
        title: `Let ${name} reach ${domain} again?`,
        effects: [
          `This removes ${hit.length === 1 ? 'the rule' : `${hit.length} rules`} behind it: ${hit.map((r) => `${r.domain}${r.ip === '*' ? ' for the whole network' : ''}`).join(', ')}.`,
          ...(wide.some((r) => r.ip === '*') ? ['Every other device can reach it again as well.'] : []),
          ...(wide.some((r) => r.domain.includes('*')) ? ['Other sites that the pattern covers open up too.'] : []),
        ],
        confirmLabel: hit.length === 1 ? 'Remove the rule' : 'Remove the rules',
        danger: wide.some((r) => r.ip === '*'),
      }))
    )
      return;
    await act.run(() => api.post('/api/arbiter/unblock', { ip, domain }), `${name} may reach ${domain} again`);
  }

  return { block, remove, allow };
}
