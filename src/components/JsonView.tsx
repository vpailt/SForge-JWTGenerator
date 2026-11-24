import { Fragment, type ReactNode } from "react";

// Strings (optionally followed by a colon, i.e. object keys), literals, numbers.
const TOKEN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;

function highlight(json: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let last = 0;
  for (const match of json.matchAll(TOKEN)) {
    const index = match.index ?? 0;
    if (index > last) nodes.push(json.slice(last, index));
    const [text, str, colon, literal] = match;
    if (str !== undefined && colon !== undefined) {
      nodes.push(
        <span key={index} className="text-[hsl(var(--json-key))]">
          {str}
        </span>,
        colon
      );
    } else if (str !== undefined) {
      nodes.push(
        <span key={index} className="text-[hsl(var(--json-string))]">
          {str}
        </span>
      );
    } else if (literal !== undefined) {
      nodes.push(
        <span key={index} className="text-[hsl(var(--json-literal))]">
          {text}
        </span>
      );
    } else {
      nodes.push(
        <span key={index} className="text-[hsl(var(--json-number))]">
          {text}
        </span>
      );
    }
    last = index + text.length;
  }
  if (last < json.length) nodes.push(json.slice(last));
  return nodes;
}

export function JsonView({ json }: { json: string }) {
  return (
    <pre className="font-mono-code overflow-x-auto whitespace-pre text-[13px] leading-relaxed">
      {highlight(json).map((node, i) => (
        <Fragment key={i}>{node}</Fragment>
      ))}
    </pre>
  );
}
