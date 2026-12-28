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

The list is `/etc/fsguard.conf`. Like `/etc/hosts`, only root can change it, so no program can allow itself more without your password:

```sh
sudo vim /etc/fsguard.conf
```

Setup creates it from `allow.example.conf`, or from `allow.conf` if you put one in this folder first. Run `apply` again after changing it, or [let fsguard do that](#apply-changes-automatically). Santa uses its own copy, and `apply` shows what changed. Entries that would allow your whole home folder or all of `/Library` are refused.

| Command | |
|---|---|
| `vpx _fsguard` | Set everything up, or carry on where it stopped |
| `vpx _fsguard check PATH` | Say whether programs may write there |
| `vpx _fsguard build` | Write the rules and profile here for review |
| `vpx _fsguard apply audit` | Install the rules, log-only |
| `vpx _fsguard apply enforce` | Install the rules and block |
| `vpx _fsguard watch on` | Apply the allowlist whenever it changes; `watch off` stops it |
| `vpx _fsguard report` | Summarise what was, or would have been, blocked |

### Apply changes automatically

```sh
vpx _fsguard watch on     # asks for your password once; `watch off` undoes it
```

From then on, saving `/etc/fsguard.conf` applies it within about a minute, in the mode that's installed. A notification shows what changed. If the file has a mistake, is empty or is missing, the old rules stay and the notification says why. The log is `/Library/Logs/fsguard.log`.

The watcher runs as root, so it's a compiled copy of this code that only root can change, and it ignores an allowlist that others could have changed. After updating fsguard, run `vpx _fsguard` to update it too.

## What's covered

| | Your home folder | `/Library`, `/Users/Shared`, `/usr/local`, `/opt`, `/etc` |
|---|---|---|
| Non-Apple software | Allowlist only | Allowlist only |
| Apple's programs (`cp`, `zsh`, `vim`...) | Allowlist only, except in `~/Library` | Not restricted: macOS and installers need them |
| Finder and TextEdit | Not restricted | Not restricted |

### Why the rules are a list of names

Santa has to answer for every file opened in a folder it watches, and allowing `~/Developer` inside a watched home folder doesn't take it out of that. So fsguard never watches a folder that contains something allowed. It watches the beginnings of names that nothing on the list starts with, such as `~/o`, and what's already there. Opening files in allowed folders then doesn't involve Santa. macOS can watch about 3,900 paths this way, so fsguard stays under 3,500 and looks at fewer characters of each name if your list needs it.

## Limits

- **Some new names get through** because they start too much like an allowed one: with `~/Developer` allowed, `~/Devil` isn't blocked, but `~/Developer-old`, `~/Developer2` and `~/Dev` are. Names that start with an accented letter or an emoji get through too, and so do new hidden names (`.name`) directly in the folders outside your home folder. `check` tells you. What's there when you run `apply` is always covered.
- **Other places aren't covered,** including `/Applications`, temp folders, `/private/var` and external drives.
- **Permission and extended attribute changes aren't blocked.**
- **It applies to you too.** While enforcing, `vim ~/.zshrc` is refused even with `sudo`. Use TextEdit, or switch to audit mode.
- **On a shared Mac,** rules cover the home folder of whoever ran `apply`.
- **Your own exceptions for Apple's programs** are `APPLE_APPS` in `src/policy.ts`. Any other Apple app that writes directly in your home folder is blocked there.

## Uninstall

```sh
vpx _fsguard watch off
curl -fsSL https://raw.githubusercontent.com/northpolesec/santa/2026.11/Conf/uninstall.sh | sudo bash
sudo rm -r "/Library/Application Support/fsguard" /etc/fsguard.conf
```

The second line is Santa's own uninstaller. If you installed Santa with Homebrew, use `brew uninstall --cask santa` instead. Then remove the "fsguard: Santa settings" profile in System Settings.

## Tests

```sh
vp i
bun test
bun run typecheck
```

The tests need no password. They check the generated rules against a reimplementation of Santa's matching logic, but don't run Santa itself.

## License

[MIT](LICENSE)
