# fsguard

**Block writes on macOS outside the folders you allow.**

You keep one list of folders. When a program tries to create, change or delete a file in your home folder or a shared system folder that isn't on the list, it's refused. This covers GUI apps, terminals and coding agents, with nothing to add to your shell.

macOS only lets software approved by Apple block writes system-wide. [Santa](https://northpole.security/santa) is a free, open-source tool with that approval, and fsguard turns your list into rules for it.

This is a guard rail against stray writes, not protection from malware. See [Limits](#limits).

## Set up

```sh
curl -fsSL https://vite.plus | bash     # skip if you have Vite+; then open a new terminal
git clone https://github.com/leonsilicon/fsguard
cd fsguard
vp i
vpx _fsguard
```

That's all you need to install: [Vite+](https://viteplus.dev) provides Bun, and fsguard downloads Santa, checking its checksum and signature first.

`vpx _fsguard` goes through each step, opens the right System Settings page, and waits for you to approve:

1. Your Mac password, to install the rules and Santa
2. The "fsguard: Santa settings" profile
3. Santa under **Endpoint Security Extensions**
4. Santa under **Full Disk Access**

You can stop at any point and run it again to carry on. It never switches blocking on or off.

**It starts by only logging.** Use your Mac normally for a few days, then see what would have been blocked, and allow what's legitimate. Then start blocking:

```sh
vpx _fsguard report
vpx _fsguard apply enforce            # `apply audit` goes back to log-only
```

Santa runs in Monitor mode, so it won't stop programs from launching. Run `vpx _fsguard` from inside this folder.

## The allowlist

```
~/Developer          a folder and everything in it, or a single file
~/.claude.json*      anything starting with this, for files with .lock or .tmp siblings
```

Setup creates `allow.conf` from `allow.example.conf`. Run `apply` again after changing it. Santa uses its own copy, owned by root, and `apply` shows what changed before asking for your password. Entries that would allow your whole home folder or all of `/Library` are refused.

| Command | |
|---|---|
| `vpx _fsguard` | Set everything up, or carry on where it stopped |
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
curl -fsSL https://raw.githubusercontent.com/northpolesec/santa/2026.11/Conf/uninstall.sh | sudo bash
sudo rm -r "/Library/Application Support/fsguard"
```

The first line is Santa's own uninstaller. If you installed Santa with Homebrew, use `brew uninstall --cask santa` instead. Then remove the "fsguard: Santa settings" profile in System Settings.

## Tests

```sh
vp i
bun test
bun run typecheck
```

The tests need no password. They check the generated rules against a reimplementation of Santa's matching logic, but don't run Santa itself.

## License

[MIT](LICENSE)
