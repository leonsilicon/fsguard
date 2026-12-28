import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { UserError } from "./allowlist.ts";
import { ALLOWLIST, apply, installedPolicy, loadRules, probe, ROOT, run, tempFolder } from "./install.ts";
import { changes, INSTALLED_RULES, type Mode, PROFILE } from "./policy.ts";
import { toPlist } from "./plist.ts";
import { watching, watchOn, watchUpToDate } from "./watch.ts";

export type Step = {
  title: string;
  done: () => boolean;
  /** Do the step, or open the place where the user can. */
  start: () => void | Promise<void>;
  /** Give up after this many seconds. Without it, wait for the user. */
  timeout?: number;
};

type Io = { log: (text: string) => void; sleep: (ms: number) => Promise<unknown>; interactive: boolean };

/** Do the steps that aren't done yet, waiting for each. Returns how many there were. */
export async function runSteps(steps: Step[], io: Io): Promise<number> {
  let count = 0;
  for (const [index, step] of steps.entries()) {
    const label = `[${index + 1}/${steps.length}] ${step.title}`;
    if (step.done()) {
      io.log(`${label}: done`);
      continue;
    }
    if (!io.interactive) throw new UserError(`"${step.title}" needs you. Run this in a terminal.`);
    count++;
    io.log(`\n${label}`);
    await step.start();
    for (let waited = 0; !step.done(); waited += 2) {
      if (waited === 0) io.log("  Waiting... (Ctrl-C to stop; run this again to carry on)");
      if (step.timeout !== undefined && waited >= step.timeout) {
        throw new UserError(`"${step.title}" didn't finish. Try: sudo santactl doctor`);
      }
      await io.sleep(2000);
    }
  }
  return count;
}

const SANTA_APP = "/Applications/Santa.app";
const SANTA = {
  version: "2026.11",
  sha256: "c72408b27bc6d1e03ba04e1636a76b68b59be2fa462d3ff02e216caf3867bf22",
  signer: "Developer ID Installer: North Pole Security, Inc. (ZMCG7MLDV9)",
};
const SETTINGS = "x-apple.systempreferences:com.apple.";
const MANAGED_SETTINGS = `/Library/Managed Preferences/${PROFILE.PayloadContent[0]!.PayloadType}.plist`;

const openSettings = (pane: string) => void probe(["/usr/bin/open", `${SETTINGS}${pane}`]);

/** Download Santa's installer, and refuse it unless it's the exact file we expect. */
export async function downloadSanta(): Promise<string> {
  const name = `santa-${SANTA.version}.pkg`;
  const response = await fetch(`https://github.com/northpolesec/santa/releases/download/${SANTA.version}/${name}`);
  if (!response.ok) throw new UserError(`couldn't download Santa: HTTP ${response.status}`);
  const data = await response.arrayBuffer();
  if (new Bun.CryptoHasher("sha256").update(data).digest("hex") !== SANTA.sha256) {
    throw new UserError("the Santa download doesn't match its expected checksum");
  }
  const file = join(tempFolder(), name);
  writeFileSync(file, new Uint8Array(data));
  if (!probe(["/usr/sbin/pkgutil", "--check-signature", file])?.includes(SANTA.signer)) {
    throw new UserError("the Santa installer isn't signed by North Pole Security");
  }
  return file;
}

type SantaStatus = { watch_items?: { policy_version?: string; rule_count?: number } };

/** What Santa says it has loaded, or undefined if it isn't running. */
export function santaStatus(): SantaStatus["watch_items"] {
  const json = probe(["/usr/local/bin/santactl", "status", "--json"]);
  try {
    return json ? (JSON.parse(json) as SantaStatus).watch_items : undefined;
  } catch {
    return undefined;
  }
}

const extension = () =>
  probe(["/usr/bin/systemextensionsctl", "list"])?.split("\n").find((l) => l.includes("com.northpolesec.santa.daemon"));

export async function setup() {
  // Never switch blocking off, or on, as a side effect of running setup again.
  const mode: Mode = installedPolicy()?.Version === "fsguard-enforce" ? "enforce" : "audit";
  const upToDate = () => {
    const installed = installedPolicy();
    return installed !== undefined && changes(installed, loadRules().policy(mode)).length === 0;
  };

  const steps: Step[] = [
    {
      title: "Allowlist (asks for your Mac password)",
      done: () => existsSync(ALLOWLIST),
      start: () => {
        const own = join(ROOT, "allow.conf");
        const from = existsSync(own) ? own : join(ROOT, "allow.example.conf");
        run(["/usr/bin/sudo", "/usr/bin/install", "-o", "root", "-g", "wheel", "-m", "644", from, ALLOWLIST]);
        rmSync(own, { force: true }); // changing it would no longer do anything
        console.log(`  ${from === own ? "Moved allow.conf" : "Copied the example"} to ${ALLOWLIST}. To change it: sudo vim ${ALLOWLIST}`);
      },
    },
    {
      title: "Rules (asks for your Mac password)",
      done: upToDate,
      start: () => apply(mode),
    },
    {
      title: "Settings profile",
      done: () =>
        probe(["/usr/bin/plutil", "-extract", "FileAccessPolicyPlist", "raw", "-o", "-", MANAGED_SETTINGS])?.trim() ===
        INSTALLED_RULES,
      start: async () => {
        const file = join(ROOT, "santa.mobileconfig");
        writeFileSync(file, toPlist(PROFILE));
        probe(["/usr/bin/open", file]);
        await Bun.sleep(2000);
        openSettings("Profiles-Settings.extension");
        console.log(`  In System Settings, double-click "${PROFILE.PayloadDisplayName}", then click Install.`);
      },
    },
    {
      title: `Santa ${SANTA.version} (may ask for your password again)`,
      done: () => existsSync(SANTA_APP),
      start: async () => {
        console.log("  Downloading...");
        run(["/usr/bin/sudo", "/usr/sbin/installer", "-pkg", await downloadSanta(), "-target", "/"]);
      },
    },
    {
      title: "Allow Santa's extension",
      done: () => extension()?.includes("[activated enabled]") ?? false,
      start: () => {
        if (!extension()) probe([`${SANTA_APP}/Contents/MacOS/Santa`, "--load-system-extension"]);
        openSettings("LoginItems-Settings.extension");
        console.log("  In System Settings, scroll down to Extensions, click the (i) next to");
        console.log("  Endpoint Security Extensions, and turn on Santa.");
      },
    },
    {
      title: "Give Santa Full Disk Access",
      done: () => santaStatus() !== undefined,
      start: () => {
        openSettings("settings.PrivacySecurity.extension?Privacy_AllFiles");
        console.log("  In System Settings, turn on Santa (com.northpolesec.santa.daemon).");
      },
    },
    {
      title: "Santa has loaded the rules",
      done: () => {
        const loaded = santaStatus();
        const expected = Object.keys(loadRules().policy(mode).WatchItems).length;
        return loaded?.policy_version === `fsguard-${mode}` && loaded.rule_count === expected;
      },
      start: () => {},
      timeout: 120,
    },
  ];
  // Only if it's on already. Its program is a copy, so it doesn't follow changes to this repository.
  if (watching()) {
    steps.push({ title: "Update the allowlist watcher (asks for your Mac password)", done: watchUpToDate, start: watchOn });
  }

  await runSteps(steps, { log: console.log, sleep: Bun.sleep, interactive: process.stdin.isTTY });
  if (mode === "enforce") {
    console.log("\nfsguard is set up and blocking.");
  } else {
    console.log(`
fsguard is set up. It's only logging: nothing is blocked yet.
Use your Mac normally for a few days, then run:
  vpx _fsguard report           see what would have been blocked
  vpx _fsguard apply enforce    start blocking`);
  }
}
