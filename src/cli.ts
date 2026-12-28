import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { expandHome, realPath, UserError } from "./allowlist.ts";
import { apply, HOME, loadRules, ROOT, run } from "./install.ts";
import { matches, PROFILE } from "./policy.ts";
import { toPlist } from "./plist.ts";
import { summarise } from "./report.ts";
import { setup } from "./setup.ts";
import { watchOff, watchOn } from "./watch.ts";

const HELP = `fsguard: block writes outside the folders in /etc/fsguard.conf, using Santa.

usage: vpx _fsguard [command]
  (no command)     set everything up, or carry on where it stopped
  check PATH...    say whether programs may write to PATH
  apply audit      install the rules; only log what would be blocked
  apply enforce    install the rules; really block
  watch on         apply /etc/fsguard.conf by itself whenever it changes
  watch off        stop doing that
  report           summarise what was (or would have been) blocked
  build            write santa-rules.plist and santa.mobileconfig for review

Setup, \`apply\`, \`watch\` and \`report\` ask for your password. To change the
allowlist: sudo vim /etc/fsguard.conf

Apple's programs are held to the allowlist only for names directly in your home
folder. macOS and installers need the other places. Finder and TextEdit are exempt.`;

const SANTA_LOG = "/var/db/santa/santa.log";

function check(paths: string[]) {
  const rules = loadRules();
  for (const arg of paths) {
    const path = realPath(expandHome(arg, HOME));
    const verdict = rules.verdict(path);
    const note = rules.slipsThrough(path) ? "not on the allowlist, but its name starts like something that is"
      : verdict === "blocked" && rules.system.some((p) => matches(path, p)) ? "except for Apple's own programs" : "";
    console.log(`${verdict.padEnd(8)} ${path}${note && `  (${note})`}`);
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

function report() {
  const rows = summarise(run(["/usr/bin/sudo", "/bin/cat", SANTA_LOG], "pipe"), HOME);
  if (rows.length === 0) console.log("Nothing outside the allowlist has been logged.");
  for (const { count, decision, program, where } of rows) {
    console.log(`${String(count).padStart(6)}  ${decision.padEnd(12)}  ${where}`);
    console.log(`${" ".repeat(22)}by ${program}`);
  }
}

async function dispatch([command, ...args]: string[]) {
  const [mode] = args;
  if (command === undefined) await setup();
  else if (command === "check" && args.length > 0) check(args);
  else if (command === "build" && args.length === 0) build();
  else if (command === "apply" && args.length === 1 && (mode === "audit" || mode === "enforce")) apply(mode);
  else if (command === "watch" && args.length === 1 && mode === "on") await watchOn();
  else if (command === "watch" && args.length === 1 && mode === "off") watchOff();
  else if (command === "report" && args.length === 0) report();
  else {
    console.log(HELP);
    process.exit(["help", "-h", "--help"].includes(command) ? 0 : 2);
  }
}

export async function main(args: string[]) {
  try {
    await dispatch(args);
  } catch (error) {
    const known = error instanceof UserError || (error instanceof Error && "code" in error);
    if (!known) throw error;
    console.error(`fsguard: ${error.message}`);
    process.exit(1);
  }
}
