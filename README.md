# fsguard

**Block writes on macOS everywhere except the folders you allow.**

You keep one list of folders. Anything that tries to create, change or delete a file elsewhere gets `Operation not permitted`.

There are two parts, and you can use either one alone:

| | Covers | How |
|---|---|---|
| `fsguard` | Terminals, coding agents, and everything they launch, including `cp`, `mv` and `rm` | The macOS kernel sandbox (`sandbox-exec`) |
| `santa-rules` | Non-Apple software anywhere on the Mac, including GUI apps | Rules for [Santa](https://northpole.security/santa), which you install separately |

This is a guard rail against stray writes, not protection from malware. See [Limits](#limits).

Developed and tested on macOS 27.3, Apple silicon.

## Guard your terminals

```sh
git clone https://github.com/leonsilicon/fsguard
cd fsguard
cp allow.example.conf allow.conf      # then edit it
./fsguard shell                       # try it in one shell
./fsguard install                     # guard every new interactive zsh
```

`install` adds a hook to the top of `~/.zshrc` and saves a backup next to it. If the guard can't start, you get a warning and a normal, unguarded shell.

| Command | |
|---|---|
| `fsguard shell` | Open a guarded shell |
| `fsguard run -- CMD` | Run one command guarded |
| `fsguard check PATH` | Say whether a guarded process may write there |
| `fsguard denied [5m]` | Show recently blocked writes, to see what to allow |
| `fsguard list` | Show the resolved allowlist |
| `fsguard profile` | Print the generated sandbox profile |
| `fsguard edit` | Open the allowlist in TextEdit |
| `fsguard install`, `uninstall` | Add or remove the `~/.zshrc` hook |

### The allowlist

```
~/Developer          a folder and everything in it, or a single file
~/.claude.json*      anything starting with this, for files with .lock or .tmp siblings
```

Changes apply to newly started guarded processes. Entries that would allow all of `/` or your home folder are refused.

## Cover the rest of the Mac

macOS only lets software approved by Apple block writes system-wide. Santa has that approval, and `santa-rules` turns your allowlist into rules for it. It needs Apple's command line tools for `/usr/bin/python3`.

```sh
cp santa-allow.example.conf santa-allow.conf   # extra folders for GUI apps
./santa-rules build                            # writes the files to review
./santa-rules apply audit                      # installs the rules, log-only
open santa.mobileconfig                        # approve it in System Settings
brew install --cask santa
```

Then turn Santa on in both places in System Settings:

- General > Login Items & Extensions > Endpoint Security Extensions
- Privacy & Security > Full Disk Access

`santactl status` should show `Rule Count: 2` under Watch Items. The profile runs Santa in Monitor mode, so it won't stop programs from launching.

**Stay in audit mode for a few days.** Run `./santa-rules report` to see what would have been blocked, and allow what's legitimate. Then start blocking:

```sh
./santa-rules apply enforce     # `apply audit` goes back to log-only
```

Run `apply` again after changing either allowlist. Santa uses its own copy, owned by root.

## Limits

**`fsguard`**
- Only covers processes started inside it. A guarded process can use `open` to launch an app outside the guard.
- `sudo` and other setuid programs don't run inside it. `ps` and `top` are exempted.
- Sandboxes can't nest, so tools that sandbox themselves can fail inside it. Codex is one; turn off its own sandbox there.
- Apple has marked `sandbox-exec` as deprecated, though it still works.

**`santa-rules`**
- Apple's own programs are exempt, because macOS can't run otherwise. That includes `cp` and `mv`, which `fsguard` does cover.
- Covers your home folder, `/Users/Shared`, `/Library`, `/usr/local`, `/opt` and `/etc`. It doesn't cover `/Applications`, temp folders or `/private/var`.
- Doesn't cover changes to permissions or extended attributes.
- Santa checks every file opened in the covered folders, which can slow down builds.

**Both** protect their own folder, so guarded tools, git included, can't change it. To work on fsguard itself, use a second clone.

## Uninstall

```sh
./fsguard uninstall                  # from an unguarded shell
brew uninstall --cask santa
sudo rm -r "/Library/Application Support/fsguard"
```

Then remove the "fsguard: Santa settings" profile in System Settings. From a guarded shell, run `open -e ~/.zshrc` and delete the marked block instead.

## Tests

```sh
./tests/run
```

Runs against a throwaway home folder and needs no password. It checks the rules `santa-rules` generates, but doesn't run Santa itself.

## License

[MIT](LICENSE)
