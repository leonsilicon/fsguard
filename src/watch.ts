import { closeSync, constants, existsSync, fstatSync, openSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseAllowlist, realPath, UserError } from "./allowlist.ts";
import { ALLOWLIST, HOME, installedPolicy, probe, ROOT, run, tempFolder } from "./install.ts";
import { changes, INSTALL_DIR, type Policy, Rules } from "./policy.ts";
import { type Plist, toPlist } from "./plist.ts";

const LABEL = "local.fsguard.watch";
const JOB = `/Library/LaunchDaemons/${LABEL}.plist`;
/** Root owns it, like the rules: a daemon running this repository would let any program that edits it become root. */
const PROGRAM = `${INSTALL_DIR}/fsguard-watch`;
const LOG = "/Library/Logs/fsguard.log";

/** Read a file, but refuse it if anyone but root could have written it: that would let them skip the password. */
export function readProtected(file: string): string | undefined {
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException;
    if (code === "ENOENT") return undefined;
    if (code === "ELOOP") throw new UserError(`${file} is a symlink`);
    throw error;
  }
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.uid !== 0 || (info.mode & 0o022) !== 0) {
      throw new UserError(`${file} must be a file that only root can change`);
    }
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

/** Which paths became allowed or stopped being allowed, for a notification. */
export function summary(before: Policy, after: Policy, home: string): string[] {
  // A folder that doesn't exist yet has two rules, and loses one once it does. That isn't a change.
  const allowed = (policy: Policy) =>
    new Set(policy.WatchItems["fsguard-allowed"]?.Paths.map(({ Path }) => Path.replace(/\/$/, "")));
  const short = (path: string) => (path.startsWith(`${home}/`) ? `~${path.slice(home.length)}` : path);
  const [old, now] = [allowed(before), allowed(after)];
  return [
    ...[...old.difference(now)].map((path) => `- ${short(path)}`),
    ...[...now.difference(old)].map((path) => `+ ${short(path)}`),
  ];
}

type Io = {
  home: string;
  read: () => string | undefined;
  installed: () => Policy | undefined;
  install: (policy: Policy) => void;
  notify: (text: string) => void;
  log: (text: string) => void;
  sleep: (ms: number) => Promise<unknown>;
};

/** Read the allowlist once it has stopped changing: an editor may be halfway through saving it. */
async function settled({ read, sleep }: Io): Promise<string | undefined> {
  for (let text = read(); ; ) {
    await sleep(1000);
    const now = read();
    if (now === text) return text;
    text = now;
  }
}

/** Install the rules for the current allowlist, in the mode they're in now. Returns whether it could. */
export async function reapply(io: Io): Promise<boolean> {
  try {
    for (;;) {
      const text = await settled(io);
      if (text === undefined) throw new UserError("the allowlist is gone");
      const entries = parseAllowlist(text, "fsguard.conf", io.home);
      if (entries.length === 0) throw new UserError("the allowlist is empty");
      const installed = io.installed();
      if (!installed) throw new UserError("no rules are installed yet");
      const policy = new Rules(io.home, entries).policy(installed.Version === "fsguard-enforce" ? "enforce" : "audit");
      const lines = changes(installed, policy);
      if (lines.length > 0) {
        io.install(policy);
        for (const line of lines) io.log(line);
        const short = summary(installed, policy, io.home);
        if (short.length > 0) io.notify(`Allowlist applied:\n${short.join("\n")}`);
      }
      if (io.read() === text) return true;
    }
  } catch (error) {
    const { message } = error as Error;
    io.log(`kept the old rules: ${message}`);
    io.notify(`Kept the old rules: ${message}`);
    return false;
  }
}

/** Changes whenever the compiled program would. */
function version(): string {
  const hash = new Bun.CryptoHasher("sha256").update(Bun.version);
  const folder = join(ROOT, "src");
  for (const name of readdirSync(folder).sort()) hash.update(`\0${name}\0`).update(readFileSync(join(folder, name)));
  return hash.digest("hex");
}

export const job = (allowlist: string, home: string, uid: number, build: string): Record<string, Plist> => ({
  Label: LABEL,
  ProgramArguments: [PROGRAM, allowlist, home, String(uid)],
  WatchPaths: [realPath(allowlist)], // /etc is a symlink
  RunAtLoad: true, // for changes made while it wasn't running
  EnvironmentVariables: { FSGUARD_BUILD: build },
  StandardOutPath: LOG,
  StandardErrorPath: LOG,
});

const currentJob = () => job(ALLOWLIST, HOME, process.getuid!(), version());

export const watching = () => existsSync(JOB);
export const watchUpToDate = () => {
  const json = probe(["/usr/bin/plutil", "-convert", "json", "-o", "-", JOB]);
  return existsSync(PROGRAM) && json !== undefined && Bun.deepEquals(JSON.parse(json), currentJob());
};

export async function watchOn() {
  if (process.getuid!() === 0) throw new UserError("run this without sudo; it asks for your password itself");
  if (!installedPolicy()) throw new UserError("no rules are installed yet. Run: vpx _fsguard");
  if (readProtected(ALLOWLIST) === undefined) throw new UserError(`there's no ${ALLOWLIST} yet. Run: vpx _fsguard`);

  const folder = tempFolder();
  const [program, plist] = [join(folder, "fsguard-watch"), join(folder, "job.plist")];
  const built = Bun.spawnSync([
    process.execPath, "build", "--compile", "--no-compile-autoload-dotenv", "--no-compile-autoload-bunfig",
    join(ROOT, "src/daemon.ts"), "--outfile", program,
  ], { cwd: folder, stdout: "ignore", stderr: "pipe" });
  if (!built.success) throw new UserError(`couldn't compile the daemon: ${built.stderr}`);
  writeFileSync(plist, toPlist(currentJob()));

  // launchd can take a moment to let go of the old job, and refuses the new one until then.
  run([
    "/usr/bin/sudo", "/bin/sh", "-c", `set -e
/usr/bin/install -o root -g wheel -m 755 "$1" "$2"
/usr/bin/install -o root -g wheel -m 644 "$3" "$4"
/bin/launchctl bootout "system/$5" 2>/dev/null || true
for try in 1 2 3 4 5; do
  /bin/launchctl bootstrap system "$4" 2>/dev/null && exit 0
  /bin/sleep 1
done
exec /bin/launchctl bootstrap system "$4"`,
    "sh", program, PROGRAM, plist, JOB, LABEL,
  ]);

  // It runs once right away, which shows whether it works.
  for (let waited = 0; waited < 15; waited++) {
    await Bun.sleep(1000);
    const code = probe(["/bin/launchctl", "print", `system/${LABEL}`])?.match(/last exit code = (\d+)/)?.[1];
    if (code === undefined) continue;
    if (code !== "0") break;
    console.log(`Watching ${ALLOWLIST}. Changes are applied when you save it, in the mode that's installed.`);
    return;
  }
  throw new UserError(`the daemon didn't run properly. See ${LOG}`);
}

export function watchOff() {
  run([
    "/usr/bin/sudo", "/bin/sh", "-c",
    '/bin/launchctl bootout "system/$1" 2>/dev/null; /bin/rm -f "$2" "$3"',
    "sh", LABEL, JOB, PROGRAM,
  ]);
  console.log("No longer watching. Run `vpx _fsguard apply enforce` (or audit) after changing the allowlist.");
}
