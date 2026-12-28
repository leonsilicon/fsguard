import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { readAllowlist, realPath } from "./allowlist.ts";
import { changes, INSTALL_DIR, INSTALLED_RULES, type Mode, type Policy, Rules } from "./policy.ts";
import { toPlist } from "./plist.ts";

export const ROOT = dirname(import.meta.dir);
export const HOME = realPath(homedir());
/** Only root can change it or the folder it's in, like /etc/hosts. The tests use another file. */
export const ALLOWLIST = process.env.FSGUARD_ALLOWLIST ?? "/etc/fsguard.conf";

export const loadRules = () => new Rules(HOME, readAllowlist(ALLOWLIST, HOME));

/** Run a command on this terminal, so sudo can ask for a password. */
export function run(command: string[], stdout: "inherit" | "pipe" = "inherit"): string {
  const result = Bun.spawnSync(command, { stdin: "inherit", stdout, stderr: "inherit" });
  if (!result.success) process.exit(result.exitCode || 1);
  return result.stdout?.toString() ?? "";
}

/** Run a command quietly and return its output, or undefined if it failed. */
export function probe(command: string[]): string | undefined {
  try {
    const result = Bun.spawnSync(command, { stdin: "ignore", stdout: "pipe", stderr: "ignore" });
    return result.success ? result.stdout.toString() : undefined;
  } catch {
    return undefined; // the program isn't installed
  }
}

/** Return a new temp folder that's removed when the program ends. */
export function tempFolder(): string {
  const folder = mkdtempSync(join(tmpdir(), "fsguard-"));
  process.on("exit", () => rmSync(folder, { recursive: true, force: true }));
  return folder;
}

export function installedPolicy(): Policy | undefined {
  if (!existsSync(INSTALLED_RULES)) return undefined;
  const json = probe(["/usr/bin/plutil", "-convert", "json", "-o", "-", INSTALLED_RULES]);
  return json === undefined ? undefined : (JSON.parse(json) as Policy);
}

export function apply(mode: Mode) {
  const policy = loadRules().policy(mode);
  const installed = installedPolicy();
  if (installed) {
    const lines = changes(installed, policy);
    console.log(lines.length ? "Changes to the installed rules:" : "The installed rules are the same.");
    for (const line of lines) console.log(`  ${line}`);
  }
  const file = join(tempFolder(), "santa-rules.plist");
  writeFileSync(file, toPlist(policy));
  run([
    "/usr/bin/sudo", "/bin/sh", "-c",
    '/bin/mkdir -p "$1" && /usr/bin/install -o root -g wheel -m 644 "$2" "$3"',
    "sh", INSTALL_DIR, file, INSTALLED_RULES,
  ]);
  console.log(`Installed in ${mode} mode. Santa picks it up within about a minute.`);
}
