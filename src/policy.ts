import { existsSync, lstatSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { type Entry, WILDCARD } from "./allowlist.ts";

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
export type Policy = { Version: string; WatchItems: Record<string, WatchItem> };

/** Where the live rules go. Root owns it, so apps can't change their own rules. */
export const INSTALL_DIR = "/Library/Application Support/fsguard";
export const INSTALLED_RULES = `${INSTALL_DIR}/santa-rules.plist`;

const MESSAGE = "This folder isn't on your fsguard allowlist.";
const SANTA_TEAM_ID = "ZMCG7MLDV9";

/**
 * Folders where writes are blocked unless something more specific allows them.
 * Santa applies the longest matching path. Temp folders, /Applications and
 * /private/var aren't listed: apps or macOS itself write there all the time.
 */
const blockedFolders = (home: string) => [
  home, "/Users/Shared", "/Library", "/private/etc", "/usr/local", "/opt", INSTALL_DIR,
];

/**
 * Apple command-line tools that can write files, by signing ID (the part after
 * "com.apple."). To look one up: codesign -dv /usr/bin/NAME
 * Shells are here because `echo x > file` is written by the shell itself, and git
 * because `git clone` and `git worktree add` create any missing parent folders.
 */
const APPLE_TOOLS = `
  zsh bash sh dash ksh csh
  cp mv unlink ln mkdir rmdir mkfifo mktemp dd touch truncate install ditto
  trash find tee split csplit sort uniq rsync scp sftp tftp curl nscurl
  sed awk ed patch vim pico mg more xxd base64 bintrans
  bsdtar pax cpio zip zipinfo unzipsfx gzip zcat bunzip2 bzip2recover compress
  compression_tool aa aea xar xip hdiutil mkbom pkgbuild productbuild
  perl perl5 ruby expect osascript osacompile sqlite3 openssl screen script
  defaults PlistBuddy Foundation.plutil sips textutil tiffutil iconutil
  afconvert screencapture quicklook.qlmanage
  git
`;
export const APPLE_TOOL_IDS = [
  ...APPLE_TOOLS.trim().split(/\s+/).map((tool) => `com.apple.${tool}`),
  "com.tcltk.tclsh",
];

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const byPlace = (a: Place, b: Place) =>
  byText(a.Path, b.Path) || Number(a.IsPrefix) - Number(b.IsPrefix);
const isFolder = (path: string) => lstatSync(path, { throwIfNoEntry: false })?.isDirectory() ?? false;

export const matches = (path: string, place: Place) =>
  place.IsPrefix ? path.startsWith(place.Path) : path === place.Path;

export class Rules {
  readonly blocked: Place[];
  readonly allowed: Place[];
  /** Everywhere Apple's command-line tools may write. */
  readonly forAppleTools: Place[];

  constructor(home: string, allowlist: Entry[]) {
    const blockedDirs = blockedFolders(home);
    // Santa matches prefixes as plain text, so folders need a trailing slash or
    // ~/Developer would also match ~/Developer-other.
    this.blocked = blockedDirs.map((dir) => ({ Path: `${dir}/`, IsPrefix: true })).sort(byPlace);
    const isBlocked = new Set(this.blocked.map((place) => place.Path));

    const allowed = new Map<string, Place>();
    for (const { path, pattern } of allowlist) {
      // If nothing blocks it, it needs no exception.
      if (!blockedDirs.some((dir) => path.startsWith(`${dir}/`))) continue;
      const add = (Path: string, IsPrefix: boolean) => {
        if (!isBlocked.has(Path)) allowed.set(`${Path}\0${IsPrefix}`, { Path, IsPrefix });
      };
      if (pattern) add(path, true);
      else if (statSync(path, { throwIfNoEntry: false })?.isFile()) add(path, false);
      else {
        add(`${path}/`, true);
        if (!existsSync(path)) add(path, false); // let it be created
      }
    }
    this.allowed = [...allowed.values()].sort(byPlace);
    this.forAppleTools = [
      ...this.allowed.filter((place) => place.Path.startsWith(`${home}/`)),
      ...outsideHome(home),
    ].sort(byPlace);
  }

  /** The same choice Santa makes for non-Apple software: the longest match wins. */
  verdict(path: string): Verdict {
    const longest = (places: Place[]) =>
      Math.max(-1, ...places.filter((p) => matches(path, p)).map((p) => p.Path.length));
    return longest(this.blocked) > longest(this.allowed) ? "blocked" : "allowed";
  }

  policy(mode: Mode): Policy {
    const options = { AllowReadAccess: true, AuditOnly: mode !== "enforce" };
    return {
      Version: `fsguard-${mode}`,
      WatchItems: {
        "fsguard-blocked": {
          Paths: this.blocked,
          Options: { ...options, RuleType: "PathsWithAllowedProcesses", BlockMessage: MESSAGE },
          Processes: [{ PlatformBinary: true }, { TeamID: SANTA_TEAM_ID }],
        },
        // "Deny these processes" with no processes listed: everyone may read and write.
        // AllowReadAccess is off because it would allow nothing more, and Santa doesn't
        // let macOS cache what it allows for that reason: it would be asked about every open.
        "fsguard-allowed": {
          Paths: this.allowed,
          Options: { ...options, AllowReadAccess: false, RuleType: "PathsWithDeniedProcesses" },
          Processes: [],
        },
        // No pop-up here: the tool itself reports the error in the terminal.
        "fsguard-apple-tools": {
          Paths: this.forAppleTools,
          Options: {
            ...options,
            RuleType: "ProcessesWithAllowedPaths",
            BlockMessage: MESSAGE,
            EnableSilentMode: true,
          },
          Processes: APPLE_TOOL_IDS.map((SigningID) => ({ SigningID, PlatformBinary: true })),
        },
      },
    };
  }
}

/**
 * Every folder that isn't the home folder or one of its parents. Santa can limit
 * a program to a list of folders, but can't say "anywhere but here", so this
 * names each sibling on the way down from / to the home folder.
 */
function outsideHome(home: string): Place[] {
  const places: Place[] = [];
  let parent = "/";
  for (const part of home.slice(1).split("/")) {
    for (const name of readdirSync(parent)) {
      const path = join(parent, name);
      if (name !== part && isFolder(path) && !WILDCARD.test(path)) {
        places.push({ Path: `${path}/`, IsPrefix: true });
      }
    }
    parent = join(parent, part);
  }
  return places;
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

/** Describe what changed between two policies, one line per path, program or option. */
export function changes(before: Policy, after: Policy): string[] {
  const lines = (policy: Policy) => {
    const out = new Set([`mode: ${policy.Version}`]);
    for (const [name, item] of Object.entries(policy.WatchItems)) {
      for (const [key, value] of Object.entries(item.Options)) {
        if (key !== "AuditOnly") out.add(`${name}: ${key} = ${value}`); // the mode says this
      }
      for (const p of item.Paths) out.add(`${name}: ${p.Path}${p.IsPrefix ? "..." : ""}`);
      for (const p of item.Processes) out.add(`${name}: applies to ${p.SigningID ?? JSON.stringify(p)}`);
    }
    return out;
  };
  const [old, now] = [lines(before), lines(after)];
  return [
    ...[...old.difference(now)].sort().map((line) => `- ${line}`),
    ...[...now.difference(old)].sort().map((line) => `+ ${line}`),
  ];
}
