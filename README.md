# agent-secrets-kit

Stops your API keys from ending up in an AI assistant's chat history. Three Claude Code hooks stop common accidents, and two checkers tell you what your env files hold.

Built with Claude Code.

## What it does

Three hooks run before a tool call in Claude Code:

| Hook | Watches | What it does |
|---|---|---|
| `op-secret-guard.ps1` | Bash, PowerShell | Denies a 1Password CLI (`op`) command that would print a secret, or that carries a secret in its own text. |
| `env-search-exclusion-guard.ps1` | Grep, Bash, PowerShell | Keeps `.env` and `.env.*` out of folder-wide content searches, and says what it skipped. It never blocks. |
| `bearer-token-guard.ps1` | Bash, PowerShell | Denies a shell command that carries a bearer token as literal text. |

Two checkers run by hand. Neither one prints a value:

| Checker | What it does |
|---|---|
| `check-env-sprawl.py` | Finds every env file under a folder. Sorts each credential-shaped value into secret, placeholder, `op://` reference or commented out. Reports any secret outside a file named `.env`. |
| `check-env-credentials.py` | Tests whether a key still works. It calls the service twice: once with the real key, once with a corrupted copy. |

## Why it exists

Whatever a command prints goes into the transcript on disk and to the model API. The text of the command goes there too. A key in either place has left your machine.

The hooks cover three mistakes. The first two happened in my own daily work. The third is a backstop, added before it could happen:

1. A content search for a key's variable name matches inside `.env` and prints the value.
2. A session builds a curl header file with `printf`, so the token sits in the command text.
3. A session runs `op read` or `op item get --reveal` to look at a secret.

Claude Code has its own defence for the first one, and you should use it. A `Read` deny rule covers the built-in file tools and commands such as `cat`. The [permissions page](https://code.claude.com/docs/en/permissions) (read 2026-11-04) also says these rules do not apply to "a command that reads files without naming them, such as `grep -r pattern .`". The env hook sits in that gap. Use both. The example settings file has both.

The checkers answer two other questions. After you rotate a key, how many copies of the old one are left? After you move to a new machine, does the key still work? A copied file proves the bytes moved. It does not prove the service still accepts them.

## Install

You need Claude Code, Windows with Windows PowerShell 5.1, and Python 3 for the checkers (run on 3.13.15). There are no packages to install. The 1Password CLI is only needed if you use 1Password.

1. Put this folder where you want it. The example uses `C:/tools/agent-secrets-kit`.
2. Open `examples/settings-hooks.json` and change each path to your folder.
3. Merge its `hooks` and `permissions` blocks into `~/.claude/settings.json` for all projects, or `.claude/settings.json` for one project.
4. Type `/hooks` in Claude Code and check that the three hooks are listed.
5. Run the tests. See the end of the next section.

The example follows the [hooks reference](https://code.claude.com/docs/en/hooks) (read 2026-11-04, Claude Code 2.1.302 installed):

- `powershell.exe` goes in `command` and the script goes in `args`, so no shell has to parse the path.
- `-NoProfile` matters. Anything your PowerShell profile prints would land on stdout and stop Claude Code reading the JSON.
- `"onFailure": "block"` on the two deny hooks means a wrong path or a timeout blocks every Bash and PowerShell call until you fix it. Without it, a wrong path means the hook never runs and the command goes ahead. This field needs Claude Code v2.1.295 or later.
- `"onFailure": "continue"` on the env hook means a broken env hook never stops your searches.

## How to use it

The hooks need nothing from you once they are installed. Here is what each outcome looks like, and how each one is sent. The [hooks reference](https://code.claude.com/docs/en/hooks) (read 2026-11-04) says plain stdout from a PreToolUse hook only reaches the debug log, so every message below travels in one JSON object.

| Outcome | Field | Who sees it |
|---|---|---|
| A command is denied | `permissionDecision` and `permissionDecisionReason` | Claude, who must take another route |
| A search is rewritten | `updatedInput` and `additionalContext` | Claude, who is told which env files were skipped |
| A piped search ran with env files in scope | `additionalContext` and `systemMessage` | Claude and you |

After a rewrite, "no matches" means no matches outside the env files. The hook says this every time, so Claude does not report it as a plain "no matches".

To search an env file on purpose, name it in the search. The hook leaves that alone. The `Read` deny rule in the example still blocks it, so remove that rule first if you need this.

The hook sends no `permissionDecision` with a rewrite. Sending `"allow"` would skip your permission prompt, and this hook is not a permission system.

Run the checkers from any folder:

```text
python checkers/check-env-sprawl.py --root C:/work/my-repo
python checkers/check-env-credentials.py --env C:/work/my-repo/.env
python checkers/check-env-credentials.py --env C:/work/my-repo/.env --live
```

Without `--live`, the credentials checker makes no network call. It lists names and lengths, and checks that each base URL is https.

To add a service, edit `PROBES` at the top of `check-env-credentials.py`. The one entry there is an example and points at nothing real. Pick a free, read-only endpoint that needs auth:

```python
PROBES = [
    Probe(token_var="EXAMPLE_API_KEY", base_var="EXAMPLE_API_BASE", path="/v1/me"),
]
```

| Verdict | Meaning |
|---|---|
| `PASS` | The real key worked. The report says if the corrupted copy's rejection was not observed. |
| `DEAD` | The service rejected the real key. |
| `BROKEN-PROBE` | The service accepted the corrupted copy too, so this probe proves nothing. |
| `INCONCLUSIVE` | A network failure or an unclear status. This says nothing about the key. |
| `NOT-PROBED` | The key or base URL is missing, or the base URL is not https. |

Exit codes are listed at the top of each checker.

Run the tests with `-B`, so Python leaves no cache files:

```text
python -B tests/run_tests.py
python -B tests/prove_tests_can_fail.py
```

The first command fails if a test fails, throws, or does not run. It asserts each suite's total. The second copies the repo to a temp folder, breaks one thing at a time there, and checks that the right test goes red. No test makes a network call or touches 1Password. All vault names, item names and keys in the tests are invented.

## Limits

A hook lowers the risk. It does not remove it.

The hooks are PowerShell and were only run on Windows, under Windows PowerShell 5.1. They were not run on PowerShell 7, macOS or Linux. The tests feed them the JSON the hooks reference documents. These public versions have not run inside a live Claude Code session. The one live check was the Grep glob `!.env !.env.*`, on the Grep tool in Claude Code 2.1.302 on 2026-11-04.

For all three hooks:

- A hook runs after the model has written the command. A denied command does not run, but its text is already in the transcript. If a token was in it, treat that token as exposed.
- The op and bearer hooks fail open. An error inside the script lets the command through, so a bug there cannot stop every shell command. `"onFailure": "block"` does not change this. It only covers a hook that cannot start, times out, exits with an unexpected code or prints invalid JSON.
- Files you add with `@` in a prompt are inserted with no tool call, so no PreToolUse hook fires, as the [hooks reference](https://code.claude.com/docs/en/hooks) says (read 2026-11-04). Use a `Read` deny rule for those.
- Each hook starts a PowerShell process on every matching tool call, so each shell command waits for that start-up.

`op-secret-guard.ps1` does not catch these:

- `op` inside a substitution, such as `echo $(op read ...)`. The same shape is the safe way to pass a secret to curl.
- `op` called from inside a script file.
- `OP_FORMAT` set in the environment, which has the same effect as `--format`.

It also blocks some safe commands, because an unknown field name is denied by default. That costs a rephrase. The flags it relies on come from the `op` help text of 1Password CLI 2.34.1 and the [item reference](https://www.1password.dev/cli/reference/management-commands/item) (both read 2026-11-04). Whether `op` conceals the `--fields` and `--format` forms was not tested, because testing it means printing a live secret. Those forms are blocked either way.

`bearer-token-guard.ps1` does not catch a token shorter than 40 characters, a token in another header such as `X-Api-Key`, or a low-entropy token built by a script. It can wrongly deny a long unquoted path right after the word Bearer, and a long base64 payload next to a scripted Bearer value. The header of the script lists these.

`env-search-exclusion-guard.ps1` has these limits:

- It only sees a command whose first word is `grep`, `egrep`, `fgrep`, `rg`, `Select-String`, `sls` or `findstr`. So it misses `cd src && grep -r key .` and `Get-ChildItem -Recurse | Select-String key`. It also misses a script that opens files itself.
- It rewrites the Grep tool and simple Bash searches. On the PowerShell tool, and for any piped or redirected search, it only warns. The search still runs.
- It only knows `.env` and `.env.*`. A key in `secrets.json` or `.envrc` is not skipped.
- In auto mode, the [hooks reference](https://code.claude.com/docs/en/hooks) (read 2026-11-04) says a call changed with no `permissionDecision` can be denied. Claude can then send the changed call itself, and the hook leaves it alone.

The checkers have these limits:

- `check-env-sprawl.py` goes by variable name, so a secret under a name with none of its watch words is not seen.
- Its classes are best guesses. A generated value that happens to contain a word such as `here` is called a placeholder.
- A commented-out key is listed as `COMMENTED`, not counted as sprawl. It is still a copy on disk.
- `check-env-credentials.py --live` sends your key to the service you configured, and sends a wrong key on purpose. Some services alert or lock an account after failed logins, and a paid endpoint may charge. Pick the endpoint with care.
- `--live` was never run against a real service in this form. The tests use a fake transport.

Vendor features, plans and prices change. Check the vendor's own pages before you rely on anything here:

- [Claude Code hooks reference](https://code.claude.com/docs/en/hooks), read 2026-11-04.
- [Claude Code permissions](https://code.claude.com/docs/en/permissions), read 2026-11-04.
- [1Password CLI item reference](https://www.1password.dev/cli/reference/management-commands/item), read 2026-11-04.

MIT License. See [LICENSE](LICENSE). Copyright (c) 2026 Adnan Ashraf.

Last updated: 2026-11-11
