import { Download } from 'lucide-react';
import { useState } from 'react';
import { DevicePicker } from '../../components/DevicePicker';
import { nameOf } from '../../lib/device';
import { FORMATS, type Format } from '../../lib/dossier';
import { useDevices } from '../../lib/live';
import { useLoad } from '../../lib/useLoad';

const PARTS = [
  ['inc_inventory', 'Device list', 'All devices with their risk'],
  ['inc_recommendations', 'What to do', 'The most urgent first'],
  ['inc_warden', 'Alerts', 'What WARDEN found'],
  ['inc_sonar', 'Ports and CVEs', 'What SONAR found'],
  ['inc_arbiter', 'Sites and limits', 'Visited and blocked sites'],
  ['inc_aegis', 'Automatic response', 'What AEGIS did'],
  ['inc_timeline', 'Timeline', 'All of it in order'],
  ['inc_compliance', 'Controls', 'CIS, ISO 27001, NIS2, KVKK'],
  ['inc_notes', 'Labels and notes', 'What you wrote about devices'],
] as const;
/* The tables hold findings only, so nothing else can be left out or named in them. */
const TABLE_PARTS = ['inc_warden', 'inc_sonar', 'inc_compliance'];
const SECRECY = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'];
const word = (s: string) => s[0] + s.slice(1).toLowerCase();

interface Names {
  title: string;
  company: string;
  client: string;
  analyst: string;
}
const saved = (): Names => {
  try {
    return { title: '', company: '', client: '', analyst: '', ...JSON.parse(localStorage.getItem('ashwire.report') ?? '{}') };
  } catch {
    return { title: '', company: '', client: '', analyst: '' };
  }
};

/** A report to hand over: about what, for whom, and which chapters. */
export function Builder({ about, busy, onAbout, onMake }: { about: string; busy: string; onAbout: (ip: string) => void; onMake: (format: Format, body: Record<string, unknown>) => void }) {
  const d = useDevices().byIp.get(about), standard = useLoad<{ whitelabel_company?: string; whitelabel_client?: string }>('/api/settings').data;
  const [format, setFormat] = useState<Format>('pdf'), [names, setNames] = useState(saved), [secrecy, setSecrecy] = useState('CONFIDENTIAL'), [text, setText] = useState(''), [off, setOff] = useState<Set<string>>(new Set());
  const table = format === 'csv' || format === 'sarif', parts = PARTS.filter(([k]) => (!table || TABLE_PARTS.includes(k)) && !(about && k === 'inc_inventory')), who = about ? (d ? nameOf(d) : about) : 'the whole network';
  const field = (k: keyof Names, label: string, hint: string, max: number) => (
    <label className="policy-field">
      {label}
      <input className="input" maxLength={max} value={names[k]} placeholder={(k === 'company' && standard?.whitelabel_company) || (k === 'client' && standard?.whitelabel_client) || hint} onChange={(e) => setNames({ ...names, [k]: e.target.value })} />
    </label>
  );
  return (
    <div className="with-devices">
      <section className="panel choose" aria-label="About what">
        <h3>About</h3>
        <button type="button" className="about-all" aria-pressed={!about} onClick={() => onAbout('')}>
          <b>The whole network</b>
          <small>every device, one report</small>
        </button>
        <DevicePicker chosen={new Set([about])} onChoose={(x) => onAbout(x.ip === about ? '' : x.ip)} />
      </section>
      <form
        className="panel builder"
        aria-label="Report"
        onSubmit={(e) => {
          e.preventDefault();
          localStorage.setItem('ashwire.report', JSON.stringify(names));
          onMake(format, {
            ...(about && { host_ip: about }),
            ...Object.fromEntries(Object.entries(names).filter(([, v]) => v.trim()).map(([k, v]) => [k, v.trim()])),
            classification: secrecy,
            ...(text.trim() && { exec_summary: text.trim() }),
            ...Object.fromEntries(PARTS.map(([k]) => [k, !off.has(k)])),
          });
        }}
      >
        <div className="builder-body">
          <section>
            <h3>File</h3>
            <div className="formats" role="radiogroup" aria-label="File">
              {FORMATS.map(([k, t, what]) => (
                <button key={k} type="button" role="radio" aria-checked={format === k} onClick={() => setFormat(k)}>
                  <b>{t}</b>
                  <small>{what}</small>
                </button>
              ))}
            </div>
          </section>
          <section>
            <h3>Chapters</h3>
            <div className="parts">
              {parts.map(([k, t, what]) => (
                <label key={k}>
                  <input
                    type="checkbox"
                    checked={!off.has(k)}
                    onChange={() => {
                      const n = new Set(off);
                      if (!n.delete(k)) n.add(k);
                      setOff(n);
                    }}
                  />
                  <span>
                    <b>{t}</b>
                    <small>{what}</small>
                  </span>
                </label>
              ))}
            </div>
          </section>
          {!table && (
            <section>
              <h3>First page</h3>
              <div className="names">
                {field('title', 'Title', 'Ashwire Network Security Audit Report', 127)}
                {field('client', 'Prepared for', 'The company or person who gets it', 63)}
                {field('company', 'Prepared by', 'Your company', 63)}
                {field('analyst', 'Author', 'Your name', 63)}
                <label className="policy-field">
                  Who may read it
                  <select className="select" value={secrecy} onChange={(e) => setSecrecy(e.target.value)}>
                    {SECRECY.map((s) => (
                      <option key={s} value={s}>
                        {word(s)}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <label className="policy-field">
                Summary in your own words
                <textarea className="textarea" maxLength={510} value={text} onChange={(e) => setText(e.target.value)} placeholder="Left empty, Ashwire writes it from what it measured" />
              </label>
            </section>
          )}
        </div>
        <footer className="builder-go">
          <p className="secondary">
            {FORMATS.find(([k]) => k === format)![1]} about {who}
            {!table && names.client.trim() && `, for ${names.client.trim()}`}
          </p>
          <button type="submit" className="btn btn-white" disabled={Boolean(busy) || !parts.some(([k]) => !off.has(k))}>
            <Download size={15} aria-hidden="true" />
            {busy ? 'Writing the report' : 'Make the report'}
          </button>
        </footer>
      </form>
    </div>
  );
}
