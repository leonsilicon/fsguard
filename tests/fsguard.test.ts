// Uses a throwaway home folder and needs no password. It doesn't run Santa: it
// evaluates the generated rules the way Santa 2026.11's source does.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, openSync, readdirSync, readSync, closeSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { readAllowlist, realPath } from "../src/allowlist.ts";
import { toPlist } from "../src/plist.ts";
import { APPLE_TOOL_IDS, changes, matches, type Policy, PROFILE, Rules } from "../src/policy.ts";
import { summarise } from "../src/report.ts";

const temp = realpathSync(mkdtempSync(join(tmpdir(), "fsguard-test-")));
const home = join(temp, "home");
const tools = join(home, "tools");
const conf = join(tools, "allow.conf");
const LIST = "# comment\n\n~/Developer\n~/we ird(1)\n~/single.txt\n~/.hist*\n~/Later\n~/a&b\n/usr/local/bin\n";

for (const dir of ["Developer", "we ird(1)", "tools", "other", "a&b"]) mkdirSync(join(home, dir), { recursive: true });
writeFileSync(join(home, "single.txt"), "");
cpSync(join(dirname(import.meta.dir), "src"), join(tools, "src"), { recursive: true });
cpSync(join(dirname(import.meta.dir), "_fsguard.ts"), join(tools, "_fsguard.ts"));
afterAll(() => rmSync(temp, { recursive: true, force: true }));

function load(text = LIST) {
  writeFileSync(conf, text);
  return new Rules(home, readAllowlist(conf, home));
}
function cli(...args: string[]) {
  const result = Bun.spawnSync([process.execPath, join(tools, "_fsguard.ts"), ...args], {
    env: { HOME: home, FSGUARD_ALLOWLIST: conf }, stdout: "pipe", stderr: "pipe",
  });
  return { code: result.exitCode, out: result.stdout.toString() + result.stderr.toString() };
}

type Who = { id: string; platform: boolean };
const app: Who = { id: "com.example.app", platform: false };
const cp: Who = { id: "com.apple.cp", platform: true };
const zsh: Who = { id: "com.apple.zsh", platform: true };
const git: Who = { id: "com.apple.git", platform: true };
const daemon: Who = { id: "com.apple.cfprefsd", platform: true };
const impostor: Who = { id: "com.apple.cp", platform: false };

function santaAllows(policy: Policy, path: string, who: Who): boolean {
  let best = { length: -1, allowed: true };
  for (const item of Object.values(policy.WatchItems)) {
    const kind = item.Options.RuleType;
    const listed = item.Processes.some((p) =>
      !p.TeamID && (!p.PlatformBinary || who.platform) && (p.SigningID ?? who.id) === who.id);
    const hits = item.Paths.filter((place) => matches(path, place));
    if (kind === "ProcessesWithAllowedPaths") {
      if (listed && hits.length === 0) return false;
      continue;
    }
    for (const { Path } of hits) {
      if (Path.length > best.length) best = { length: Path.length, allowed: listed === (kind === "PathsWithAllowedProcesses") };
    }
  }
  return best.allowed;
}

describe("who can write where", () => {
  let rules: Rules;
  let policy: Policy;
  beforeAll(() => {
    rules = load();
    policy = rules.policy("enforce");
  });

  test.each([
    ["Developer/a", true], ["Developer/a/b", true], ["we ird(1)/a", true], ["a&b/a", true],
    ["single.txt", true], [".hist.new", true], ["Later", true], ["Later/a", true],
    ["x", false], ["Developer", false], ["Developer-other/a", false], ["single.txt.bak", false],
    [".zshrc", false], ["other/a", false], ["Library/LaunchAgents/a", false],
  ])("~/%s: %p", (name, want) => {
    const path = join(home, name);
    for (const who of [app, cp, zsh, git, impostor]) expect(santaAllows(policy, path, who)).toBe(want);
    expect(santaAllows(policy, path, daemon)).toBe(true);
    expect(rules.verdict(path)).toBe(want ? "allowed" : "blocked");
  });

  test.each([
    "/Library/LaunchDaemons/a", "/private/etc/hosts", "/opt/a", "/usr/local/lib/a", "/Users/Shared/a",
    "/Library/Application Support/fsguard/santa-rules.plist",
  ])("%s: Apple's programs only", (path) => {
    expect(santaAllows(policy, path, app)).toBe(false);
    expect(santaAllows(policy, path, cp)).toBe(true);
  });

  test.each([
    "/usr/local/bin/a", "/Applications/a", "/private/tmp/a", "/private/var/db/a", "/dev/null", "/Volumes/USB/a",
  ])("%s: everyone", (path) => {
    expect(santaAllows(policy, path, app)).toBe(true);
    expect(santaAllows(policy, path, cp)).toBe(true);
  });

  // Santa checks the option before the programs, and lets macOS cache an allowed open only without it.
  test("reads are allowed everywhere, and cached in allowed folders", () => {
    const { "fsguard-allowed": allowed, ...others } = policy.WatchItems;
    expect(allowed!.Options).toMatchObject({ AllowReadAccess: false, RuleType: "PathsWithDeniedProcesses" });
    expect(allowed!.Processes).toEqual([]);
    for (const item of Object.values(others)) expect(item.Options.AllowReadAccess).toBe(true);
  });

  test("audit only logs, enforce blocks", () => {
    const flags = (p: Policy) => Object.values(p.WatchItems).map((item) => item.Options.AuditOnly);
    expect(flags(rules.policy("audit"))).toEqual([true, true, true]);
    expect(flags(policy)).toEqual([false, false, false]);
  });
});

describe("allowlist", () => {
  test.each([
    "/", "~", "~/", "/Users", "/Library", "/Lib*", "/opt", "/etc", "~/*", "/*", "~/we*ird/x", "~/a[1]",
    "relative", `${home.slice(0, -1)}*`,
  ])("refuses %s", (entry) => {
    expect(() => load(`${LIST}${entry}\n`)).toThrow("allow.conf:10");
  });

  test("resolves symlinks, even dangling ones", () => {
    symlinkSync(join(home, "other"), join(home, "link"));
    symlinkSync(join(home, "gone"), join(home, "dangling"));
    expect(realPath(join(home, "link/new/file"))).toBe(join(home, "other/new/file"));
    expect(realPath(join(home, "dangling/file"))).toBe(join(home, "gone/file"));
    symlinkSync(home, join(home, "self"));
    expect(() => load("~/self\n")).toThrow("too broad");
  });
});

test("plist output reads back unchanged", async () => {
  for (const data of [load().policy("audit"), PROFILE]) {
    const file = join(temp, "out.plist");
    await Bun.write(file, toPlist(data));
    const json = Bun.spawnSync(["/usr/bin/plutil", "-convert", "json", "-o", "-", file]).stdout.toString();
    expect(JSON.parse(json)).toEqual(data);
  }
});

test("changes lists what was added and removed", () => {
  const before = load().policy("audit");
  const after = load(`${LIST.replace("~/Developer\n", "")}~/other\n`).policy("enforce");
  const lines = changes(before, after);
  expect(lines).toContain(`+ fsguard-allowed: ${home}/other/...`);
  expect(lines).toContain(`- fsguard-allowed: ${home}/Developer/...`);
  expect(lines).toContain("+ mode: fsguard-enforce");
  expect(changes(before, before)).toEqual([]);
  const old = structuredClone(before);
  old.WatchItems["fsguard-allowed"]!.Options.AllowReadAccess = true;
  expect(changes(old, before)).toEqual([
    "- fsguard-allowed: AllowReadAccess = true",
    "+ fsguard-allowed: AllowReadAccess = false",
  ]);
});

test("report groups log lines", () => {
  const line = (path: string) =>
    `I santad: action=FILE_ACCESS|policy_name=p|path=${path}|access_type=CREATE|decision=AUDIT_ONLY|process=App|processpath=/Applications/A B.app/App|uid=1`;
  const log = [line("/etc/a"), line(`${home}/x`), line("/etc/a"), "action=EXEC|x"].join("\n");
  const [first, ...rest] = summarise(log, home);
  expect(first).toEqual({ count: 2, decision: "AUDIT_ONLY", program: "/Applications/A B.app/App", where: "/etc/a" });
  expect(rest).toHaveLength(1);
  expect(summarise(line("/Users/me/.foo"), "/Users/me")[0]?.where).toBe("~/.foo");
  expect(summarise(line("/Users/me2/.foo"), "/Users/me")[0]?.where).toBe("/Users/me2/.foo");
});

test("command line", () => {
  rmSync(conf, { force: true });
  expect(cli("check", "~/x")).toEqual({ code: 1, out: expect.stringContaining("Run: vpx _fsguard") });
  writeFileSync(conf, LIST);
  expect(cli("check", "~/x", "~/Developer/a").out).toBe(`blocked  ${home}/x\nallowed  ${home}/Developer/a\n`);
  expect(cli("check", "/Library/LaunchDaemons/a").out).toContain("(except for Apple's own programs)");
  expect(cli("build").code).toBe(0);
  for (const file of ["santa-rules.plist", "santa.mobileconfig"]) {
    expect(Bun.spawnSync(["/usr/bin/plutil", "-lint", "-s", join(tools, file)]).exitCode).toBe(0);
  }
  expect(cli("help").code).toBe(0);
  for (const args of [["nonsense"], ["apply"], ["apply", "sideways"], ["check"]]) expect(cli(...args).code).toBe(2);
});

// A typo in the list would silently leave a gap.
test("every listed Apple tool exists", () => {
  const compiled = (path: string) => {
    try {
      const fd = openSync(path, "r");
      const magic = Buffer.alloc(4);
      readSync(fd, magic, 0, 4, 0);
      closeSync(fd);
      return ["cafebabe", "cffaedfe"].includes(magic.toString("hex"));
    } catch {
      return false;
    }
  };
  // codesign stops at the first script in a batch, so only pass compiled programs.
  const files = ["/bin", "/usr/bin", "/usr/sbin"]
    .flatMap((dir) => readdirSync(dir).map((name) => join(dir, name)))
    .filter(compiled);
  // /usr/bin/git only launches the real one, which has its own signing ID.
  const git = Bun.spawnSync(["/usr/bin/xcrun", "-f", "git"]).stdout.toString().trim();
  const info = Bun.spawnSync(["/usr/bin/codesign", "-dv", ...files, "/usr/libexec/PlistBuddy", git]).stderr.toString();
  const ids = new Set([...info.matchAll(/^Identifier=(.*)$/gm)].map((match) => match[1]!));
  expect(APPLE_TOOL_IDS.filter((id) => !ids.has(id))).toEqual([]);
}, 30_000);
