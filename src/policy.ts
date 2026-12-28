import { existsSync, lstatSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { type Entry, UserError, WILDCARD } from "./allowlist.ts";

export type Mode = "audit" | "enforce";
export type Verdict = "blocked" | "allowed";
/** A path as Santa sees it: exact, or everything that starts with it. */
export type Place = { Path: string; IsPrefix: boolean };
export type Program = { SigningID?: string; TeamID?: string; PlatformBinary?: boolean };
export type WatchItem = {
  Paths: Place[];
  Options: { RuleType: string; AuditOnly: boolean; [key: string]: string | boolean };
  Processes: Program[];
};
export type Policy = {
  Version: string;
  /** Not for Santa, which ignores it: the paths below don't show what was allowed. */
  Allowlist?: Place[];
  WatchItems: Record<string, WatchItem>;
};

/** Where the live rules go. Root owns it, so apps can't change their own rules. */
export const INSTALL_DIR = "/Library/Application Support/fsguard";
export const INSTALLED_RULES = `${INSTALL_DIR}/santa-rules.plist`;

const MESSAGE = "This folder isn't on your fsguard allowlist.";
const SANTA_TEAM_ID = "ZMCG7MLDV9";

/**
 * Folders where writes are blocked unless the allowlist says otherwise. Temp
 * folders, /Applications and /private/var aren't listed: apps or macOS itself
 * write there all the time.
 */
const blockedFolders = (home: string) => [
  home, "/Users/Shared", "/Library", "/private/etc", "/usr/local", "/opt", INSTALL_DIR,
];

/** Apple apps that may write any name directly in the home folder, because a person is using them. */
const APPLE_APPS = ["com.apple.finder", "com.apple.TextEdit"];
/** Files that macOS itself keeps directly in the home folder. */
const SYSTEM_FILES = [".CFUserTextEncoding", ".DS_Store", ".localized"];

/**
 * macOS lets one program watch about 3,900 paths. Santa only logs the ones that
 * don't fit ("per-client path mute limit reached") and says the rules are loaded.
 */
export const MAX_WATCHED = 3500;
/**
 * How many characters of a new name directly in the home folder have to differ from
 * every allowed name for it to be blocked. Elsewhere it's 1. Lower if too many are needed.
 */
const HOME_DEPTHS = [3, 2, 1];
const LOWER = [..."abcdefghijklmnopqrstuvwxyz0123456789._-"];
const NAME = [...LOWER, ..."ABCDEFGHIJKLMNOPQRSTUVWXYZ "];
const PUNCTUATION = [..."!\"#$%&'()+,:;<=>@^`{|}~"]; // without the characters Santa expands
/** What a copy or variant of an allowed folder is usually called: Developer-old, Developer2. */
const SUFFIX = [..."-_. 12"];

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const byPlace = (a: Place, b: Place) =>
  byText(a.Path, b.Path) || Number(a.IsPrefix) - Number(b.IsPrefix);
const isFolder = (path: string) => lstatSync(path, { throwIfNoEntry: false })?.isDirectory() ?? false;

export const matches = (path: string, place: Place) =>
  place.IsPrefix ? path.startsWith(place.Path) : path === place.Path;

/**
 * What to block so that only the allowed paths stay writable in the blocked folders.
 *
 * Santa asks macOS about every path in a rule, and allowing a folder inside a
 * blocked one doesn't take it out: every file opened in it would still wait for
 * Santa. So nothing here contains an allowed path. A folder with something allowed
 * in it is covered by the beginnings of names that nothing allowed starts with,
 * plus what's in it now. A new name that starts like an allowed one can get through.
 */
export class Rules {
  /** Names directly in the home folder, blocked for Apple's command-line tools too. */
  readonly home: Place[];
  /** Everything else, blocked for all but Apple's programs: macOS and installers need these. */
  readonly system: Place[];
  readonly allowed: Place[];
  private readonly folders: string[];

  constructor(home: string, allowlist: Entry[]) {
    const folders = blockedFolders(home);
    this.folders = folders;
    const allowed = new Map<string, Place>();
    for (const { path, pattern } of allowlist) {
      // If nothing blocks it, it needs no exception.
      if (!folders.some((dir) => path.startsWith(`${dir}/`))) continue;
      const add = (Path: string, IsPrefix: boolean) => {
        if (!folders.includes(Path.replace(/\/$/, ""))) allowed.set(`${Path}\0${IsPrefix}`, { Path, IsPrefix });
      };
      if (pattern) add(path, true);
      else if (statSync(path, { throwIfNoEntry: false })?.isFile()) add(path, false);
      else {
        add(`${path}/`, true);
        if (!existsSync(path)) add(path, false); // let it be created
      }
    }
    this.allowed = [...allowed.values()].sort(byPlace);

    const library = join(home, "Library");
    const system = SYSTEM_FILES.map((name) => ({ Path: join(home, name), IsPrefix: false }));
    const free = [...this.allowed, ...system, { Path: `${library}/`, IsPrefix: true }];
    this.system = [
      ...system.filter((place) => !this.allows(place.Path)),
      ...[library, ...folders.filter((dir) => dir !== home)].flatMap((dir) => around(dir, this.allowed)),
    ].sort(byPlace);
    const homes = HOME_DEPTHS.map((depth) =>
      around(home, free, depth).filter((place) => !this.allows(place.Path)).sort(byPlace));
    const fits = homes.find((places) => places.length + this.system.length <= MAX_WATCHED);
    if (!fits) throw new UserError("the allowlist needs more rules than macOS can hold. Allow fewer, larger folders");
    this.home = fits;
  }

  private allows(path: string) {
    return this.allowed.some((place) => matches(path, place));
  }

  /** What Santa does for non-Apple software. */
  verdict(path: string): Verdict {
    return [...this.home, ...this.system].some((place) => matches(path, place)) ? "blocked" : "allowed";
  }

  /** Not on the allowlist, but its name starts too much like something that is. */
  slipsThrough(path: string): boolean {
    return this.verdict(path) === "allowed" && !this.allows(path) &&
      this.folders.some((dir) => path.startsWith(`${dir}/`));
  }

  policy(mode: Mode): Policy {
    const Options = {
      AllowReadAccess: true,
      AuditOnly: mode !== "enforce",
      RuleType: "PathsWithAllowedProcesses",
      BlockMessage: MESSAGE,
    };
    const santa = { TeamID: SANTA_TEAM_ID };
    return {
      Version: `fsguard-${mode}`,
      Allowlist: this.allowed,
      WatchItems: {
        "fsguard-home": {
          Paths: this.home,
          Options: { ...Options },
          Processes: [...APPLE_APPS.map((SigningID) => ({ SigningID, PlatformBinary: true })), santa],
        },
        "fsguard-system": { Paths: this.system, Options: { ...Options }, Processes: [{ PlatformBinary: true }, santa] },
      },
    };
  }
}

/** Cover everything in a folder except the allowed places. Without a depth, new names are only told apart by their first character. */
function around(folder: string, allowed: Place[], depth?: number): Place[] {
  const root = `${folder}/`;
  const inside = allowed.filter((place) => place.Path.startsWith(root) && place.Path !== root);
  if (inside.length === 0) return [{ Path: root, IsPrefix: true }];

  const places: Place[] = [];
  const covered = (path: string) => places.some((place) => matches(path, place));
  const names = [...new Set(inside.map(({ Path }) => Path.slice(root.length).split("/")[0]!))];
  // ~/.claude.json* allows every longer name too.
  const patterns = inside.filter(({ Path, IsPrefix }) => IsPrefix && !Path.slice(root.length).includes("/"));
  const block = (start: string) => {
    const path = root + start;
    if (start === "." || start === "..") return; // Santa doesn't expect a path to end in /. or /..
    if (names.some((name) => name.startsWith(start)) || patterns.some((p) => path.startsWith(p.Path))) return;
    if (!covered(path)) places.push({ Path: path, IsPrefix: true });
  };
  for (const next of depth ? [...NAME, ...PUNCTUATION] : NAME) block(next);
  if (depth) {
    for (let length = 1; length < depth; length++) {
      const starts = new Set(names.filter((name) => name.length >= length).map((name) => name.slice(0, length)));
      for (const start of starts) {
        // Deeper than two characters it's only worth it for dotfiles, which all start the same.
        if (length === 1) for (const next of NAME) block(start + next);
        else if (start.startsWith(".")) for (const next of LOWER) block(start + next);
      }
    }
    for (const name of names) for (const next of SUFFIX) block(name + next);
    // ~/.npm, when only ~/.npmrc is allowed
    for (const name of names) {
      for (let length = 1; length < name.length; length++) {
        const start = name.slice(0, length);
        const path = root + start;
        if (start === "." || names.includes(start) || covered(path) || patterns.some((p) => path.startsWith(p.Path))) continue;
        places.push({ Path: path, IsPrefix: false }, { Path: `${path}/`, IsPrefix: true });
      }
    }
  }

  for (const name of new Set([...names, ...list(folder)])) {
    const path = root + name;
    if (WILDCARD.test(name) || covered(path) || allowed.some((place) => matches(path, place))) continue;
    places.push({ Path: path, IsPrefix: false }); // the folder itself, so it can't be moved or deleted
    if (allowed.some((place) => place.Path === `${path}/`) || !isFolder(path)) continue;
    places.push(...around(path, allowed));
  }
  return places;
}

function list(folder: string): string[] {
  try {
    return readdirSync(folder);
  } catch {
    return []; // it doesn't exist, or macOS keeps it private
  }
}

/** The configuration profile that points Santa at the installed rules. */
export const PROFILE = {
  PayloadContent: [
    {
      PayloadType: "com.northpolesec.santa",
      PayloadIdentifier: "local.fsguard.santa.settings",
      PayloadUUID: "6B0C3C1E-6E0B-4B43-9C55-0D9F5B1C7A21",
      PayloadVersion: 1,
      PayloadDisplayName: "Santa settings",
      ClientMode: 1, // Monitor: Santa never stops programs from running
      FileAccessPolicyPlist: INSTALLED_RULES,
      FileAccessPolicyUpdateIntervalSec: 60,
      EventLogType: "file",
      Telemetry: ["FileAccess"], // don't log every program launch
    },
  ],
  PayloadType: "Configuration",
  PayloadIdentifier: "local.fsguard.santa",
  PayloadUUID: "D2A7F0B4-3A56-4C0C-8E0E-5F6C2E8B9D13",
  PayloadVersion: 1,
  PayloadScope: "System",
  PayloadRemovalDisallowed: false,
  PayloadDisplayName: "fsguard: Santa settings",
  PayloadDescription: "Points Santa at the fsguard file access rules.",
};

/** What a policy allows. Older versions had a rule for it. */
export const allowedBy = (policy: Policy): Place[] =>
  policy.Allowlist ?? policy.WatchItems["fsguard-allowed"]?.Paths ?? [];

/** Describe what changed between two policies: the mode, options, programs, and what's allowed. */
export function changes(before: Policy, after: Policy): string[] {
  const text = (p: Place) => `${p.Path}${p.IsPrefix ? "..." : ""}`;
  const lines = (policy: Policy) => {
    const out = new Set([`mode: ${policy.Version}`]);
    for (const p of allowedBy(policy)) out.add(`allowed: ${text(p)}`);
    for (const [name, item] of Object.entries(policy.WatchItems)) {
      for (const [key, value] of Object.entries(item.Options)) {
        if (key !== "AuditOnly") out.add(`${name}: ${key} = ${value}`); // the mode says this
      }
      for (const p of item.Processes) out.add(`${name}: applies to ${p.SigningID ?? JSON.stringify(p)}`);
    }
    return out;
  };
  const [old, now] = [lines(before), lines(after)];
  const out = [
    ...[...old.difference(now)].sort().map((line) => `- ${line}`),
    ...[...now.difference(old)].sort().map((line) => `+ ${line}`),
  ];
  // There are thousands of these, and most are only the beginning of a name.
  for (const name of new Set([...Object.keys(before.WatchItems), ...Object.keys(after.WatchItems)])) {
    const paths = (policy: Policy) => new Set(policy.WatchItems[name]?.Paths.map(text));
    const [a, b] = [paths(before), paths(after)];
    const [gone, added] = [a.difference(b).size, b.difference(a).size];
    if (gone + added > 0) out.push(`~ ${name}: ${b.size} watched names (${added} new, ${gone} gone)`);
  }
  return out;
}
