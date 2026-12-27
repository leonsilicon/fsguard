# fsguard

**Block writes on macOS outside the folders you allow.**

You keep one list of folders. When a program tries to create, change or delete a file in your home folder or a shared system folder that isn't on the list, it's refused. This covers GUI apps, terminals and coding agents, with nothing to add to your shell.

macOS only lets software approved by Apple block writes system-wide. [Santa](https://northpole.security/santa) is a free, open-source tool with that approval, and fsguard turns your list into rules for it.

This is a guard rail against stray writes, not protection from malware. See [Limits](#limits).

## Set up

You need [Homebrew](https://brew.sh) and [Bun](https://bun.sh) 1.4.5 or newer. There are no runtime dependencies.

The commands below use `vpx` from [Vite+](https://viteplus.dev), run inside this folder. Without it, replace `vpx _fsguard` with `bun _fsguard.ts`.

```sh
git clone https://github.com/leonsilicon/fsguard
cd fsguard
bun install
cp allow.example.conf allow.conf      # then edit it
vpx _fsguard build                    # writes the files to review
vpx _fsguard apply audit              # installs the rules, log-only
open santa.mobileconfig               # then approve it in System Settings
brew install --cask santa
```

Then turn Santa on in both places in System Settings:

- General > Login Items & Extensions > Endpoint Security Extensions
- Privacy & Security > Full Disk Access

`santactl status` should show `Rule Count: 3` under Watch Items. The profile runs Santa in Monitor mode, so it won't stop programs from launching.

**Stay in audit mode for a few days.** Run `vpx _fsguard report` to see what would have been blocked, and allow what's legitimate. Then start blocking:

```sh
vpx _fsguard apply enforce           # `apply audit` goes back to log-only
```

## The allowlist

```
~/Developer          a folder and everything in it, or a single file
~/.claude.json*      anything starting with this, for files with .lock or .tmp siblings
```

Run `apply` again after changing it. Santa uses its own copy, owned by root, and `apply` shows what changed before asking for your password. Entries that would allow your whole home folder or all of `/Library` are refused.

| Command | |
|---|---|
| `vpx _fsguard check PATH` | Say whether programs may write there |
| `vpx _fsguard build` | Write the rules and profile here for review |
| `vpx _fsguard apply audit` | Install the rules, log-only |
| `vpx _fsguard apply enforce` | Install the rules and block |
| `vpx _fsguard report` | Summarise what was, or would have been, blocked |

## What's covered

| | Your home folder | `/Library`, `/Users/Shared`, `/usr/local`, `/opt`, `/etc` |
|---|---|---|
| Non-Apple software | Allowlist only | Allowlist only |
| Apple's command-line tools (`cp`, `zsh`, `vim`...) | Allowlist only | Not restricted: installers need them |
| Everything else from Apple | Not restricted | Not restricted |

## Limits

- **The list of Apple tools is written by hand.** It's `APPLE_TOOLS` in `src/policy.ts`. An Apple tool that can write files but isn't listed gets through.
- **Other places aren't covered,** including `/Applications`, temp folders, `/private/var` and external drives.
- **Permission and extended attribute changes aren't blocked.**
- **It applies to you too.** While enforcing, `vim ~/.zshrc` is refused even with `sudo`. Use TextEdit, or switch to audit mode.
- **On a shared Mac,** rules cover the home folder of whoever ran `apply`. Run it again after adding a user, or Apple's command-line tools will be blocked in the new home folder.
- **It can slow down builds,** because Santa checks every file opened in the covered folders.

## Uninstall

```sh
brew uninstall --cask santa
sudo rm -r "/Library/Application Support/fsguard"
```

Then remove the "fsguard: Santa settings" profile in System Settings.

## Tests

```sh
bun test
bun run typecheck
```

The tests need no password. They check the generated rules against a reimplementation of Santa's matching logic, but don't run Santa itself.

## License

[MIT](LICENSE)
