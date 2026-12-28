/** What launchd runs as root when the allowlist changes. `watch on` compiles it into one program. */
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { installedPolicy, probe } from "./install.ts";
import { INSTALLED_RULES, type Policy } from "./policy.ts";
import { toPlist } from "./plist.ts";
import { readProtected, reapply } from "./watch.ts";

const [allowlist, home, uid] = process.argv.slice(2) as [string, string, string];

/** With Apple's `install`, because the rules keep every other program out of this folder. */
function install(policy: Policy) {
  const folder = mkdtempSync(join(tmpdir(), "fsguard-"));
  try {
    const file = join(folder, "santa-rules.plist");
    writeFileSync(file, toPlist(policy));
    const args = ["-o", "root", "-g", "wheel", "-m", "644", file, INSTALLED_RULES];
    const { status, stderr } = spawnSync("/usr/bin/install", args, { encoding: "utf8" });
    if (status !== 0) throw new Error(`couldn't install the rules: ${stderr.trim()}`);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

/** Show a notification to the user. If they aren't logged in, the log has to do. */
function notify(text: string) {
  probe([
    "/bin/launchctl", "asuser", uid, "/usr/bin/sudo", "-u", `#${uid}`, "/usr/bin/osascript",
    "-e", "on run argv", "-e", 'display notification (item 1 of argv) with title "fsguard"', "-e", "end run",
    text,
  ]);
}

const ok = await reapply({
  home,
  read: () => readProtected(allowlist),
  installed: installedPolicy,
  install,
  notify,
  log: (text) => console.log(`${new Date().toISOString()} ${text}`),
  sleep: Bun.sleep,
});
process.exit(ok ? 0 : 1);
