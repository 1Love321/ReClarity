#!/usr/bin/env bun
// Launcher wrap for the MCP server of REA: `bun mcp-proxy.ts -- <server command...>` (install.ts registers it). The proxy passes
// every JSON-RPC line through. Only the result of a `tools/call` for `analyze_javascript_application` is judged by decide.ts.
// A `hardened` verdict sends the call again, with the same id, on the clean copy; the client sees one answer. Every other
// result goes through unchanged. RECLARITY=off, a failed decision, or a failed second call: the first answer goes through.
// shortcut: decide() is synchronous, so other MCP traffic waits while a result is judged (seconds); upgrade when a client times out.
// shortcut: a running server cannot get new environment, so a clean copy that needs a REA setting (`d.env`) is not read; upgrade: a second server with that environment.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { decide, reaLimit, summary, type ReaResult } from "./decide.ts";

const TOOL = "analyze_javascript_application";
// JSON-RPC is open-ended here: the proxy reads only the fields it names.
type Json = Record<string, any>;

// bun drops the first `--` from process.argv; a launcher run another way keeps it.
const cmd = process.argv.slice(2);
if (cmd[0] === "--") cmd.shift();
if (!cmd.length) {
  console.error("usage: bun mcp-proxy.ts -- <server command...>");
  process.exit(64);
}
const off = process.env.RECLARITY === "off";
const server = Bun.spawn(cmd, { stdin: "pipe", stdout: "pipe", stderr: "inherit" });
for (const s of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(s, () => server.kill(s));

/** The lines of a stream. A line can span chunks (a result of REA is up to 10 MiB). */
async function* lines(stream: ReadableStream<Uint8Array>): AsyncGenerator<string> {
  const text = new TextDecoder();
  let held = "";
  let from = 0;
  for await (const chunk of stream) {
    held += text.decode(chunk, { stream: true });
    for (let nl = held.indexOf("\n", from); nl !== -1; nl = held.indexOf("\n", from)) {
      yield held.slice(0, nl);
      held = held.slice(nl + 1);
      from = 0;
    }
    from = held.length;
  }
  if (held) yield held;
}

const parse = (line: string): Json | undefined => {
  try {
    const m = JSON.parse(line);
    return m && typeof m === "object" ? m : undefined;
  } catch {
    return undefined;
  }
};

/** A tool call that is judged, by JSON-RPC id. `first` is the first answer, held while the second call runs. */
interface Call {
  target: string;
  args: Json;
  dir: string;
  first?: string;
  note?: string;
}
const calls = new Map<unknown, Call>();
const root = mkdtempSync(join(tmpdir(), "reclarity-mcp-"));
let count = 0;
process.on("exit", () => rmSync(root, { recursive: true, force: true }));

// client -> server
void (async () => {
  for await (const line of lines(Bun.stdin.stream())) {
    const m = off ? undefined : parse(line);
    const path = m?.params?.arguments?.input_path;
    if (m?.method === "tools/call" && m.params?.name === TOOL && m.id !== undefined && typeof path === "string") {
      const dir = join(root, String(count++));
      mkdirSync(dir);
      calls.set(m.id, { target: resolve(path), args: m.params.arguments, dir });
    }
    server.stdin.write(`${line}\n`);
    server.stdin.flush();
  }
  server.stdin.end();
})();

/** The result of a tool call as `decide` reads it: its text in the file `spool`. An error result is exit 1, and its `error` object is what the CLI of REA prints for a failure. */
function toRea(m: Json, spool: string): ReaResult | undefined {
  const res = m.result;
  if (!Array.isArray(res?.content)) return undefined; // a JSON-RPC error
  let text = res.content.filter((c: Json) => c?.type === "text").map((c: Json) => String(c.text)).join("\n");
  if (res.isError) {
    try {
      const body = JSON.parse(text);
      text = JSON.stringify(body.error ?? body);
    } catch {
      /* not JSON: the text stays */
    }
  }
  writeFileSync(spool, text);
  return { exitCode: res.isError ? 1 : 0, stderr: "", spool };
}

const emit = (line: string): Promise<number> => Bun.write(Bun.stdout, `${line}\n`);
const say = (line: string): void => void process.stderr.write(`[reclarity] ${line}\n`);

/** One line from the server. */
async function relay(line: string): Promise<void> {
  const m = calls.size ? parse(line) : undefined;
  const call = m && m.method === undefined ? calls.get(m.id) : undefined;
  if (!m || !call) return void (await emit(line));
  const spool = join(call.dir, call.first === undefined ? "rea-1.stdout" : "rea-2.stdout");
  const rea = toRea(m, spool);
  if (call.first !== undefined) {
    // the second answer: the clean copy, unless REA failed on it for a reason that is not a limit
    const failed = !rea || (rea.exitCode !== 0 && !reaLimit(rea));
    calls.delete(m.id);
    say(`${call.note}; ${failed ? "REA failed on the clean copy, so this is the answer for the original" : "REA read the clean copy"}`);
    rmSync(spool, { force: true });
    return void (await emit(failed ? call.first : line));
  }
  calls.delete(m.id);
  if (!rea) return void (await emit(line));
  try {
    const d = decide(call.target, rea, { work: join(call.dir, "work") });
    const note = summary(d);
    if (d.verdict === "hardened" && !Object.keys(d.env).length) {
      calls.set(m.id, { ...call, first: line, note });
      server.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: m.id, method: "tools/call", params: { name: TOOL, arguments: { ...call.args, input_path: d.path } } })}\n`);
      server.stdin.flush();
      return;
    }
    if (note) say(d.verdict === "hardened" ? `${note}; the clean copy needs ${Object.entries(d.env).map(([k, v]) => `${k}=${v}`).join(" ")} in the environment of the MCP server, so REA was not asked to read it` : note);
  } catch (e) {
    say(`error: ${(e as Error).message}; the answer of REA is unchanged`);
  }
  rmSync(spool, { force: true });
  await emit(line);
}

// server -> client
for await (const line of lines(server.stdout)) await relay(line);
// the server ended: a first answer that waits for a second call goes out now
for (const call of calls.values()) if (call.first !== undefined) await emit(call.first);
// the client's stdin may stay open: the proxy ends with its server
await server.exited;
process.exit(server.exitCode ?? 0);
