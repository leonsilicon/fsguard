// Uses a throwaway home folder and needs no password. It doesn't run Santa: it
// evaluates the generated rules the way Santa 2026.11's source does.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { readAllowlist, realPath } from "../src/allowlist.ts";
import { toPlist } from "../src/plist.ts";
import { changes, matches, MAX_WATCHED, type Policy, PROFILE, Rules } from "../src/policy.ts";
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
const finder: Who = { id: "com.apple.finder", platform: true };
const impostor: Who = { id: "com.apple.finder", platform: false };

function santaAllows(policy: Policy, path: string, who: Who): boolean {
  let best = { length: -1, allowed: true };
  for (const item of Object.values(policy.WatchItems)) {
    expect(item.Options.RuleType).toBe("PathsWithAllowedProcesses");
    const listed = item.Processes.some((p) =>
      !p.TeamID && (!p.PlatformBinary || who.platform) && (p.SigningID ?? who.id) === who.id);
    const hits = item.Paths.filter((place) => matches(path, place));
    for (const { Path } of hits) {
      if (Path.length > best.length) best = { length: Path.length, allowed: listed };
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
    ["x", false], ["orca/a", false], ["Orca", false], ["Developer", false], ["Developer-other/a", false], ["Developer2", false],
    ["Dev/a", false], ["Dev", false], ["single.txt.bak", false], [".zshrc", false], ["other/a", false], ["other", false],
  ])("~/%s: %p", (name, want) => {
    const path = join(home, name);
    for (const who of [app, cp, zsh, git, impostor]) expect(santaAllows(policy, path, who)).toBe(want);
    expect(santaAllows(policy, path, finder)).toBe(true);
    expect(rules.verdict(path)).toBe(want ? "allowed" : "blocked");
  });

  test.each([
    `${home}/Library/LaunchAgents/a`, `${home}/.DS_Store`, "/usr/local/bin", "/Library/LaunchDaemons/a", "/private/etc/hosts", "/opt/a", "/usr/local/lib/a", "/Users/Shared/a",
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

  // Santa is asked about every file opened under a watched path, even an allowed one.
  test("nothing that's allowed is watched", () => {
    const watched = Object.values(policy.WatchItems).flatMap((item) => item.Paths);
    for (const { Path } of rules.allowed) expect(watched.filter((place) => matches(`${Path}x`, place))).toEqual([]);
    expect(watched.some(({ Path }) => Path === `${home}/` || Path === `${home}/Library/` && rules.allowed.some((p) => p.Path.startsWith(Path)))).toBe(false);
    for (const { Path } of watched) expect(Path).not.toMatch(/[*?[\]\\]|\/\.{1,2}(\/|$)/); // Santa would expand or skip it
  });

  test("a few new names that start like an allowed one get through, and are reported", () => {
    for (const name of ["Deve", "Devil"]) expect(rules.slipsThrough(join(home, name))).toBe(name === "Devil");
    for (const path of ["Developer/a", ".histx", "x"]) expect(rules.slipsThrough(join(home, path))).toBe(false);
    expect(rules.slipsThrough("/tmp/a")).toBe(false);
  });

  test("stays under what macOS can watch, with a long allowlist too", () => {
    const size = (r: Rules) => r.home.length + r.system.length;
    const letters = [..."abcdefghijklmnopqrstuvwxyz"];
    const long = letters.flatMap((a) => ["ab", "cd"].map((b) => `~/.${a}${b}${a}`)).join("\n");
    const many = load(`${LIST}${long}\n`);
    expect(size(many)).toBeLessThanOrEqual(MAX_WATCHED);
    expect(many.verdict(join(home, "orca"))).toBe("blocked");
    const huge = letters.flatMap((a) => letters.map((b) => `~/.${a}${b}folder`)).join("\n");
    expect(() => load(`${LIST}${huge}\n`)).toThrow("more rules than macOS can hold");
    load();
  });

  test("audit only logs, enforce blocks", () => {
    const flags = (p: Policy) => Object.values(p.WatchItems).map((item) => item.Options.AuditOnly);
    expect(flags(rules.policy("audit"))).toEqual([true, true]);
    expect(flags(policy)).toEqual([false, false]);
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
  expect(lines).toContain(`+ allowed: ${home}/other/...`);
  expect(lines).toContain(`- allowed: ${home}/Developer/...`);
  expect(lines).toContain("+ mode: fsguard-enforce");
  expect(lines.length).toBeLessThan(10); // not every watched name
  expect(changes(before, before)).toEqual([]);
  const old = structuredClone(before);
  old.WatchItems["fsguard-home"]!.Options.AllowReadAccess = false;
  expect(changes(old, before)).toEqual([
    "- fsguard-home: AllowReadAccess = false",
    "+ fsguard-home: AllowReadAccess = true",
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
