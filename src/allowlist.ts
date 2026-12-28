import { existsSync, readFileSync, readlinkSync, realpathSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";

/** An error to show the user as is, without a stack trace. */
export class UserError extends Error {}

/** `pattern` entries match anything whose path starts with `path`. */
export type Entry = { path: string; pattern: boolean };

/** Characters Santa would expand as a wildcard. */
export const WILDCARD = /[*?[\]\\]/;

/** Resolve symlinks, including in the parents of a path that doesn't exist yet. */
export function realPath(path: string, depth = 0): string {
  const full = resolve(path);
  if (depth > 40) throw new UserError(`too many symlinks: ${path}`);
  try {
    return realpathSync(full);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const parent = realPath(dirname(full), depth + 1);
  let target: string;
  try {
    target = readlinkSync(full); // a symlink to something that doesn't exist
  } catch {
    return resolve(parent, basename(full));
  }
  return realPath(resolve(parent, target), depth + 1);
}

export function expandHome(path: string, home: string): string {
  return path === "~" || path.startsWith("~/") ? home + path.slice(1) : path;
}

export function readAllowlist(file: string, home: string): Entry[] {
  const name = basename(file);
  if (!existsSync(file)) throw new UserError(`there's no ${file} yet. Run: vpx _fsguard`);
  return parseAllowlist(readFileSync(file, "utf8"), name, home);
}

export function parseAllowlist(text: string, name: string, home: string): Entry[] {
  const entries: Entry[] = [];
  for (const [index, raw] of text.split("\n").entries()) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const bad = (why: string) => new UserError(`${name}:${index + 1}: ${why}: ${line}`);

    const pattern = line.endsWith("*");
    let path = expandHome(pattern ? line.slice(0, -1) : line, home);
    if (!path.startsWith("/") || (pattern && path.endsWith("/"))) throw bad("bad entry");
    if (WILDCARD.test(path)) throw bad("Santa would treat this as a wildcard");
    path = pattern ? resolve(realPath(dirname(path)), basename(path)) : realPath(path);

    // Never allow a whole protected folder, or anything containing one.
    const prefix = pattern || path === "/" ? path : `${path}/`;
    const whole = [home, "/Library", "/Users/Shared", "/private/etc", "/opt"];
    if (whole.some((folder) => `${folder}/`.startsWith(prefix))) throw bad("too broad");
    entries.push({ path, pattern });
  }
  return entries;
}
