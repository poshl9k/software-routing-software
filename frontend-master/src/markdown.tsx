import type { ReactNode } from "react";

// Minimal Markdown renderer for published content. It builds React nodes and
// never injects HTML: text is escaped by React itself, and links are limited to
// http(s)/mailto, so an editor cannot put markup or scripts on a public page.
// Supported: #/##/### headings, paragraphs, "-"/"*" bullet lists, `code`,
// **bold**, [label](url) and blank-line separation. Anything else stays text.
function inline(text: string, keyPrefix: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  const pattern = /(`[^`]+`)|(\*\*[^*]+\*\*)|(\[([^\]]+)\]\(([^)\s]+)\))/g;
  let cursor = 0;
  let match: RegExpExecArray | null;
  let index = 0;
  while ((match = pattern.exec(text)) !== null) {
    if (match.index > cursor) nodes.push(text.slice(cursor, match.index));
    const key = `${keyPrefix}-${index++}`;
    if (match[1]) nodes.push(<code key={key}>{match[1].slice(1, -1)}</code>);
    else if (match[2]) nodes.push(<strong key={key}>{match[2].slice(2, -2)}</strong>);
    else {
      const href = match[5] ?? "";
      const label = match[4] ?? "";
      nodes.push(/^(https?:|mailto:)/i.test(href)
        ? <a key={key} href={href} rel="noopener noreferrer">{label}</a>
        : <span key={key}>{label}</span>);
    }
    cursor = match.index + match[0].length;
  }
  if (cursor < text.length) nodes.push(text.slice(cursor));
  return nodes;
}

export type MarkdownBlock =
  | { type: "heading"; level: 1 | 2 | 3; text: string }
  | { type: "list"; items: string[] }
  | { type: "paragraph"; text: string };

export function parseMarkdown(source: string): MarkdownBlock[] {
  const blocks: MarkdownBlock[] = [];
  let list: string[] | null = null;
  const flush = () => { if (list) { blocks.push({ type: "list", items: list }); list = null; } };
  for (const raw of (source ?? "").split(/\r?\n/)) {
    const line = raw.trimEnd();
    if (!line.trim()) { flush(); continue; }
    const heading = /^(#{1,3})\s+(.*)$/.exec(line);
    if (heading) {
      flush();
      blocks.push({ type: "heading", level: heading[1].length as 1 | 2 | 3, text: heading[2] });
      continue;
    }
    const bullet = /^\s*[-*]\s+(.*)$/.exec(line);
    if (bullet) {
      if (!list) list = [];
      list.push(bullet[1]);
      continue;
    }
    flush();
    blocks.push({ type: "paragraph", text: line });
  }
  flush();
  return blocks;
}

export function renderInline(text: string, keyPrefix: string): ReactNode {
  return inline(text, keyPrefix);
}

export function Markdown({ source }: { source: string }) {
  const blocks = parseMarkdown(source);
  if (blocks.length === 0) return <p style={{ opacity: 0.6, margin: 0 }}>Пусто</p>;
  return <>{blocks.map((block, index) => {
    const key = `b${index}`;
    if (block.type === "heading") {
      const Tag = (block.level === 1 ? "h3" : block.level === 2 ? "h4" : "h5") as "h3";
      return <Tag key={key}>{inline(block.text, key)}</Tag>;
    }
    if (block.type === "list") {
      return <ul key={key}>{block.items.map((item, itemIndex) =>
        <li key={`${key}-${itemIndex}`}>{inline(item, `${key}-${itemIndex}`)}</li>)}</ul>;
    }
    return <p key={key}>{inline(block.text, key)}</p>;
  })}</>;
}
