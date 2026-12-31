import type { ReactNode } from 'react';

const TOKEN = /(\*\*[^*]+\*\*|`[^`]+`|\b\d{1,3}(?:\.\d{1,3}){3}\b)/g;

function inline(text: string, address?: (ip: string) => ReactNode): ReactNode[] {
  return text.split(TOKEN).map((t, i) => {
    if (i % 2 === 0) return t;
    if (t.startsWith('**')) return <strong key={i}>{inline(t.slice(2, -2), address)}</strong>;
    if (t.startsWith('`')) return <code key={i}>{t.slice(1, -1)}</code>;
    return <span key={i}>{address?.(t) || t}</span>;
  });
}

/** The little Markdown that language models write. Everything stays text: no HTML, no links. `address` may turn an IP into something to click. */
export function Markdown({ text, address }: { text: string; address?: (ip: string) => ReactNode }) {
  const out: ReactNode[] = [], lines = text.trim().split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim(), item = (l: string) => /^([-*•]|\d+[.)])\s+(.*)$/.exec(l.trim());
    if (line.startsWith('```')) {
      const from = ++i;
      while (i < lines.length && !lines[i].trim().startsWith('```')) i++;
      out.push(<pre key={i}>{lines.slice(from, i).join('\n')}</pre>);
    } else if (/^#{1,6}\s/.test(line)) out.push(<h4 key={i}>{inline(line.replace(/^#+\s*/, ''), address)}</h4>);
    else if (item(line)) {
      const items: ReactNode[] = [], List = /^\d/.test(line) ? 'ol' : 'ul', at = i;
      for (let m = item(lines[i]); m; m = i + 1 < lines.length ? item(lines[i + 1]) && item(lines[++i]) : null) items.push(<li key={i}>{inline(m[2], address)}</li>);
      out.push(<List key={at}>{items}</List>);
    } else if (line) out.push(<p key={i}>{inline(line, address)}</p>);
  }
  return <div className="md">{out}</div>;
}
