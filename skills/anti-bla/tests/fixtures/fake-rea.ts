#!/usr/bin/env bun
// A stand-in for REA 6.10.1 in the tests of the shim, the MCP proxy and the install. It prints recorded output; it analyzes nothing.
//   rea analyze-javascript-application <path>   prints the file $FAKE_OUT and exits $FAKE_EXIT (default 0). A path that ends in `a-clean`
//                                               (a clean copy of ReClarity) gets $FAKE_CLEAN and $FAKE_CLEAN_EXIT instead.
//   rea mcp                                     MCP server on stdio. `analyze_javascript_application` gives the same two outputs; a failed
//                                               run is an error result whose text is `{"error": <the output>}`, as REA writes it.
//   rea setup --dry-run --json, rea mcp add     the registrations in $HOME/.claude.json, and the change of one with --command.
//   any other command                           exits $FAKE_EXIT.
// Every analyze call appends its path to $FAKE_LOG.
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";

const env = process.env;
const args = process.argv.slice(2);
const config = `${env.HOME}/.claude.json`;

/** The output for `path`: the text of the file, and the exit code. */
function answer(path: string): { text: string; code: number } {
  appendFileSync(env.FAKE_LOG!, `${path}\n`);
  const clean = path.endsWith("a-clean");
  return { text: readFileSync((clean ? env.FAKE_CLEAN : env.FAKE_OUT)!, "utf8"), code: Number((clean ? env.FAKE_CLEAN_EXIT : env.FAKE_EXIT) ?? 0) };
}

const send = (m: object): void => void process.stdout.write(`${JSON.stringify(m)}\n`);

if (args[0] === "analyze-javascript-application") {
  const { text, code } = answer(args[1]!);
  await Bun.write(Bun.stdout, text);
  console.error("fake rea stderr");
  process.exit(code);
} else if (args[0] === "mcp" && args.length === 1) {
  let held = "";
  for await (const chunk of Bun.stdin.stream()) {
    held += new TextDecoder().decode(chunk);
    for (let nl = held.indexOf("\n"); nl !== -1; nl = held.indexOf("\n")) {
      const m = JSON.parse(held.slice(0, nl));
      held = held.slice(nl + 1);
      if (m.id === undefined) continue;
      if (m.method === "tools/call" && m.params.name === "analyze_javascript_application") {
        const { text, code } = answer(m.params.arguments.input_path);
        send({ jsonrpc: "2.0", id: m.id, result: code ? { isError: true, content: [{ type: "text", text: JSON.stringify({ error: JSON.parse(text) }) }] } : { content: [{ type: "text", text }] } });
      } else if (m.method === "tools/call") send({ jsonrpc: "2.0", id: m.id, error: { code: -32602, message: "unknown tool" } });
      else send({ jsonrpc: "2.0", id: m.id, result: m.method === "initialize" ? { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "fake-rea", version: "0" } } : {} });
    }
  }
} else if (args[0] === "setup") {
  const rea = existsSync(config) ? JSON.parse(readFileSync(config, "utf8")).mcpServers?.rea : undefined;
  const command: string[] = rea ? [rea.command, ...rea.args] : [];
  const proxied = command.some((w) => w.endsWith("mcp-proxy.ts"));
  const registrations = rea ? [{ client: "claude_code", config_path: config, command, command_identity: proxied ? "foreign" : "owned", state: "aligned" }] : [];
  console.log(JSON.stringify({ status: "planned", doctor: { identity: { registrations } } }));
  process.exit(proxied ? 1 : 0); // REA exits 1 when a registration needs a human
} else if (args[0] === "mcp" && args[1] === "add") {
  // the shell reads the launcher text the way REA does: words, with single and double quote fragments
  const words = Bun.spawnSync(["sh", "-c", `for w in ${args[args.indexOf("--command") + 1]}; do printf '%s\\0' "$w"; done`]).stdout.toString().split("\0").slice(0, -1);
  // the real `rea mcp add --agent` knows `claude-code`, not the `claude_code` of the setup report
  if (args[args.indexOf("--agent") + 1] !== "claude-code") {
    console.error("Unknown MCP client. Select a supported --agent value.");
    process.exit(1);
  }
  const json = existsSync(config) ? JSON.parse(readFileSync(config, "utf8")) : {};
  json.mcpServers = { ...json.mcpServers, rea: { command: words[0], args: words.slice(1) } };
  writeFileSync(config, JSON.stringify(json, null, 2));
  console.log("{}");
} else process.exit(Number(env.FAKE_EXIT ?? 0));
