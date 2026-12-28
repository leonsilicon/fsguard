// Needs no password: it replaces the parts that install rules and show notifications.
import { afterAll, describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseAllowlist } from "../src/allowlist.ts";
import { toPlist } from "../src/plist.ts";
import { type Mode, type Policy, Rules } from "../src/policy.ts";
import { job, readProtected, reapply, summary } from "../src/watch.ts";

const temp = realpathSync(mkdtempSync(join(tmpdir(), "fsguard-watch-test-")));
const home = join(temp, "home");
mkdirSync(join(home, "Developer"), { recursive: true });
afterAll(() => rmSync(temp, { recursive: true, force: true }));

const policy = (text: string, mode: Mode) => new Rules(home, parseAllowlist(text, "fsguard.conf", home)).policy(mode);

/** Each read returns the next version of the file; the last one stays. */
async function watch(versions: (string | undefined)[], installed: Policy | undefined) {
  const seen = { installs: [] as Policy[], notes: [] as string[], logs: [] as string[] };
  const ok = await reapply({
    home,
    read: () => (versions.length > 1 ? versions.shift() : versions[0]),
    installed: () => seen.installs.at(-1) ?? installed,
    install: (p) => void seen.installs.push(p),
    notify: (text) => void seen.notes.push(text),
    log: (text) => void seen.logs.push(text),
    sleep: async () => {},
  });
  return { ok, ...seen };
}

describe("reapply", () => {
  test.each(["audit", "enforce"] as const)("installs a change and stays in %s mode", async (mode) => {
    const { ok, installs, notes } = await watch(["~/Developer\n~/New\n"], policy("~/Developer\n", mode));
    expect(ok).toBe(true);
    expect(installs).toEqual([policy("~/Developer\n~/New\n", mode)]);
    expect(notes).toEqual(["Allowlist applied:\n+ ~/New"]);
  });

  test("does nothing when the rules stay the same", async () => {
    const { ok, installs, notes } = await watch(["# new comment\n~/Developer\n"], policy("~/Developer\n", "enforce"));
    expect({ ok, installs, notes }).toEqual({ ok: true, installs: [], notes: [] });
  });

  test("waits for a save to finish", async () => {
    const { installs } = await watch([undefined, "", "~/Dev", "~/Developer\n~/New\n"], policy("~/Developer\n", "enforce"));
    expect(installs).toEqual([policy("~/Developer\n~/New\n", "enforce")]);
  });

  test("notices a change made while it was installing", async () => {
    const [a, b] = ["~/Developer\n~/A\n", "~/Developer\n~/B\n"];
    const { installs } = await watch([a, a, b], policy("~/Developer\n", "enforce"));
    expect(installs).toEqual([policy(a, "enforce"), policy(b, "enforce")]);
  });

  test.each([
    ["a mistake", "~/Developer\nrelative\n", "fsguard.conf:2: bad entry"],
    ["too much", "~\n", "too broad"],
    ["nothing", "# only a comment\n", "is empty"],
    ["no file", undefined, "is gone"],
  ])("keeps the old rules for %s", async (_, text, why) => {
    const { ok, installs, notes } = await watch([text], policy("~/Developer\n", "enforce"));
    expect({ ok, installs }).toEqual({ ok: false, installs: [] });
    expect(notes).toEqual([expect.stringContaining(why)]);
  });

  test("never installs the first rules", async () => {
    expect(await watch(["~/Developer\n"], undefined)).toMatchObject({ ok: false, installs: [] });
  });
});

test("readProtected refuses what someone other than root could have written", () => {
  const [file, link] = [join(temp, "mine.conf"), join(temp, "link")];
  writeFileSync(file, "~/Developer\n");
  chmodSync(file, 0o444);
  symlinkSync("/private/etc/hosts", link);
  expect(readProtected("/etc/hosts")).toContain("localhost");
  expect(readProtected(join(temp, "gone"))).toBeUndefined();
  expect(() => readProtected(link)).toThrow("is a symlink");
  for (const path of [file, "/private/etc"]) expect(() => readProtected(path)).toThrow("only root can change");
});

test("summary shows each path once, and not a folder that was only created", () => {
  const before = policy("/opt/a\n~/Created\n", "enforce");
  mkdirSync(join(home, "Created"));
  const after = policy("~/Created\n~/b\n", "enforce");
  expect(summary(before, after, home)).toEqual(["- /opt/a", "+ ~/b"]);
});

test("the launchd job is valid and reads back unchanged", async () => {
  const data = job("/a & b/allow.conf", home, 501, "abc");
  const file = join(temp, "job.plist");
  await Bun.write(file, toPlist(data));
  expect(Bun.spawnSync(["/usr/bin/plutil", "-lint", "-s", file]).exitCode).toBe(0);
  const json = Bun.spawnSync(["/usr/bin/plutil", "-convert", "json", "-o", "-", file]).stdout.toString();
  expect(JSON.parse(json)).toEqual(data);
  expect(job("/etc/fsguard.conf", home, 501, "abc").WatchPaths).toEqual(["/private/etc/fsguard.conf"]);
});
