# Install

```bash
npx skills add i098/ReClarity --skill anti-bla
npx skills add i098/ReClarity --skill setup-clarity   # then: bun <skill>/hooks/install.ts --target dist
```

Needs [Bun](https://bun.sh) and, for coverage, `bwrap`. See [docs/usage.md](usage.md).

**Agents:** follow [setup.md](../setup.md) to install the tools, run the tests and install the skill.

## Start when REA runs (no hook)

```bash
bun <skill>/scripts/install.ts           # e.g. bun .claude/skills/anti-bla/scripts/install.ts
bun <skill>/scripts/install.ts --check   # shim first on PATH? MCP entry wrapped?
bun <skill>/scripts/install.ts --remove  # plain REA again
```

Then use `rea` as before, in a shell or through the MCP tools of REA. No agent settings and no hook change.

- **Shell.** The install copies a small `rea` shim to a folder that comes before the real REA on `PATH` (or to `--bin <dir>`). It never edits a shell profile: if no such folder exists, it uses `~/.local/bin` and prints the `PATH` line to add. The shim runs the real REA once and keeps its stdout in a file. If the result shows a limit and ReClarity proves a clean copy (same program output), REA runs again on the copy. All other results pass through with the same stdout and exit code. One `[reclarity] ...` line on stderr tells what happened. Only `rea analyze-javascript-application <path>` is judged; every other command is plain REA.
- **MCP.** The install reads the REA entries from `rea setup --dry-run --json` and re-registers each owned one with `rea mcp add --command`, so the launcher becomes `bun scripts/mcp-proxy.ts -- <original launcher>`. REA writes each client's file in its own format and keeps a backup. The proxy judges the result of `analyze_javascript_application` the same way and passes all other messages through. A clean copy that needs a REA setting (for example `REA_ASAR_MAX_HEADER_BYTES`) is not read over MCP: a running server cannot get new environment.
- **Off.** `RECLARITY=off` gives plain REA, for the shim and the proxy. `--remove` puts the original launcher back and deletes the shim. After `rea setup` runs again, run the install again to wrap the new entry.

## Run

```bash
bun skills/anti-bla/scripts/run.ts <target> --work /tmp/w --rea "rea analyze-javascript-application {target}"
```
