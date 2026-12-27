export type Plist = string | number | boolean | Plist[] | { [key: string]: Plist };

const HEADER = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
`;

const escape = (text: string) =>
  text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

function element(value: Plist, indent: string): string {
  if (typeof value === "string") return `${indent}<string>${escape(value)}</string>\n`;
  if (typeof value === "boolean") return `${indent}<${value}/>\n`;
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new Error(`not an integer: ${value}`);
    return `${indent}<integer>${value}</integer>\n`;
  }
  const inner = `${indent}\t`;
  if (Array.isArray(value)) {
    if (value.length === 0) return `${indent}<array/>\n`;
    return `${indent}<array>\n${value.map((v) => element(v, inner)).join("")}${indent}</array>\n`;
  }
  const keys = Object.keys(value).sort();
  if (keys.length === 0) return `${indent}<dict/>\n`;
  const body = keys.map((k) => `${inner}<key>${escape(k)}</key>\n${element(value[k]!, inner)}`);
  return `${indent}<dict>\n${body.join("")}${indent}</dict>\n`;
}

export const toPlist = (value: Plist) => `${HEADER}${element(value, "")}</plist>\n`;
