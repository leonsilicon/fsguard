import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { expandHome, readAllowlist, realPath, UserError } from "./allowlist.ts";
import {
  changes, INSTALL_DIR, INSTALLED_RULES, matches, type Mode, type Policy, PROFILE, Rules,
} from "./policy.ts";
import { toPlist } from "./plist.ts";
import { summarise } from "./report.ts";

const HELP = `fsguard: block writes outside the folders in allow.conf, using Santa.

usage: vpx _fsguard <command>
  check PATH...    say whether programs may write to PATH
  build            write santa-rules.plist and santa.mobileconfig for review
  apply audit      install the rules; only log what would be blocked
  apply enforce    install the rules; really block
  report           summarise what was (or would have been) blocked

\`apply\` and \`report\` ask for your password. macOS's own background programs are
exempt. Apple's command-line tools (cp, zsh, vim...) are held to the allowlist
inside your home folder only, because installers need them elsewhere.`;

const ROOT = dirname(import.meta.dir);
const HOME = realPath(homedir());
const SANTA_LOG = "/var/db/santa/santa.log";

const loadRules = () => new Rules(HOME, readAllowlist(join(ROOT, "allow.conf"), HOME));

/** Run a command on this terminal, so sudo can ask for a password. */
function run(command: string[], stdout: "inherit" | "pipe" = "inherit"): string {
  const result = Bun.spawnSync(command, { stdin: "inherit", stdout, stderr: "inherit" });
  if (!result.success) process.exit(result.exitCode || 1);
  return result.stdout?.toString() ?? "";
}

function check(paths: string[]) {
  const rules = loadRules();
  for (const arg of paths) {
    const path = realPath(expandHome(arg, HOME));
    const verdict = rules.verdict(path);
    const exempt = verdict === "blocked" && rules.forAppleTools.some((p) => matches(path, p));
    console.log(`${verdict.padEnd(8)} ${path}${exempt ? "  (except for Apple's own programs)" : ""}`);
  }
}

function build() {
  const files = {
    "santa-rules.plist": toPlist(loadRules().policy("audit")),
    "santa.mobileconfig": toPlist(PROFILE),
  };
  for (const [name, content] of Object.entries(files)) {
    writeFileSync(join(ROOT, name), content);
    console.log("wrote", join(ROOT, name));
  }
}

function showChanges(policy: Policy) {
  if (!existsSync(INSTALLED_RULES)) return console.log("No rules installed yet.");
  const json = run(["/usr/bin/plutil", "-convert", "json", "-o", "-", INSTALLED_RULES], "pipe");
  const lines = changes(JSON.parse(json) as Policy, policy);
  console.log(lines.length ? "Changes to the installed rules:" : "The installed rules are the same.");
  for (const line of lines) console.log(`  ${line}`);
}

function apply(mode: Mode) {
  const policy = loadRules().policy(mode);
  showChanges(policy);
  const temp = mkdtempSync(join(tmpdir(), "fsguard-"));
  process.on("exit", () => rmSync(temp, { recursive: true, force: true }));
  const file = join(temp, "santa-rules.plist");
  writeFileSync(file, toPlist(policy));
  run([
    "/usr/bin/sudo", "/bin/sh", "-c",
    '/bin/mkdir -p "$1" && /usr/bin/install -o root -g wheel -m 644 "$2" "$3"',
    "sh", INSTALL_DIR, file, INSTALLED_RULES,
  ]);
  console.log(`Installed in ${mode} mode. Santa picks it up within about a minute.`);
}

function report() {
  const rows = summarise(run(["/usr/bin/sudo", "/bin/cat", SANTA_LOG], "pipe"), HOME);
  if (rows.length === 0) console.log("Nothing outside the allowlist has been logged.");
  for (const { count, decision, program, where } of rows) {
    console.log(`${String(count).padStart(6)}  ${decision.padEnd(12)}  ${where}`);
    console.log(`${" ".repeat(22)}by ${program}`);
  }
}

function dispatch([command = "help", ...args]: string[]) {
  const [mode] = args;
  if (command === "check" && args.length > 0) check(args);
  else if (command === "build" && args.length === 0) build();
  else if (command === "apply" && args.length === 1 && (mode === "audit" || mode === "enforce")) apply(mode);
  else if (command === "report" && args.length === 0) report();
  else {
    console.log(HELP);
    process.exit(["help", "-h", "--help"].includes(command) ? 0 : 2);
  }
}

export function main(args: string[]) {
  try {
    dispatch(args);
  } catch (error) {
    const known = error instanceof UserError || (error instanceof Error && "code" in error);
    if (!known) throw error;
    console.error(`fsguard: ${error.message}`);
    process.exit(1);
  }
}
