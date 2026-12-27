export type Row = { count: number; decision: string; program: string; where: string };

/** Group Santa's file access log lines by program and folder, most frequent first. */
export function summarise(log: string, home: string): Row[] {
  const rows = new Map<string, Row>();
  for (const line of log.split("\n")) {
    if (!line.includes("action=FILE_ACCESS|")) continue;
    const field = (name: string) => line.match(new RegExp(`\\|${name}=([^|]*)`))?.[1] ?? "?";
    const parts = field("path").split("/");
    const folder = parts.length <= 5 ? parts.join("/") : `${parts.slice(0, 5).join("/")}/...`;
    const where = folder === home || folder.startsWith(`${home}/`) ? `~${folder.slice(home.length)}` : folder;
    const [decision, program] = [field("decision"), field("processpath")];
    const key = [decision, program, where].join("\0");
    const row = rows.get(key) ?? { count: 0, decision, program, where };
    row.count++;
    rows.set(key, row);
  }
  return [...rows.values()].sort((a, b) => b.count - a.count);
}
