import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FIXTURES, readFixture } from "./fixtures/make.ts";

const SKILL = join(import.meta.dir, "..");
const PROXY = join(SKILL, "scripts", "mcp-proxy.ts");
const FAKE = join(import.meta.dir, "fixtures", "fake-rea.ts");
const sandboxWorks = !!Bun.which("bwrap") && Bun.spawnSync(["bwrap", "--ro-bind", "/", "/", "true"]).exitCode === 0;
const tmp = mkdtempSync(join(tmpdir(), "antibla-proxy-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

const record = (name: string): string => join(FIXTURES, "rea-record", name);
const PLAIN = record("plain.json");
const LIMITED = record("limited.json");
// what REA 6.10.1 says for a BLA build over MCP: the result is more than the stdio budget (plan probe P8, MCP run on the 3.6.1 folder)
const OVER_BUDGET = join(tmp, "over-budget.json");
writeFileSync(OVER_BUDGET, JSON.stringify({ code: "resource_constraint", category: "resource_constraint", message: "The operation completed, but its complete MCP response exceeds the stdio response budget." }));
const BROKEN = join(tmp, "broken.json");
writeFileSync(BROKEN, JSON.stringify({ code: "internal_error", message: "boom" }));

function app(name: string, main: string): string {
  const dir = join(tmp, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "main.js"), main);
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name, main: "main.js" }));
  return dir;
}
const plain = (name: string): string => app(name, readFixture("main.js").toString());

type Msg = { jsonrpc: "2.0"; id?: number; method?: string; params?: unknown; result?: { isError?: boolean; content?: { text: string }[] }; error?: { code: number } };
const callTool = (id: number, name: string, input_path: string): Msg => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: { input_path } } });

let n = 0;
/** One MCP session through the proxy: initialize, the `calls`, then a `ping` that must come back. Returns every line the client got. */
async function session(calls: Msg[], env: Record<string, string>) {
  const log = join(tmp, `calls-${n++}`);
  const p = Bun.spawn(["bun", PROXY, "--", "bun", FAKE, "mcp"], { env: { ...process.env, FAKE_LOG: log, ...env }, stdin: "pipe", stdout: "pipe", stderr: "pipe" });
  const stderr = new Response(p.stderr).text();
  const send = (m: Msg): void => {
    p.stdin.write(`${JSON.stringify(m)}\n`);
    p.stdin.flush();
  };
  send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } } });
  send({ jsonrpc: "2.0", method: "notifications/initialized" });
  for (const c of calls) send(c);
  send({ jsonrpc: "2.0", id: 99, method: "ping" });
  const got: Msg[] = [];
  let held = "";
  let ended = false;
  for await (const chunk of p.stdout) {
    held += new TextDecoder().decode(chunk);
    for (let nl = held.indexOf("\n"); nl !== -1; nl = held.indexOf("\n")) {
      got.push(JSON.parse(held.slice(0, nl)));
      held = held.slice(nl + 1);
    }
    // the client closes only when every call is answered; the proxy then ends with its server
    if (!ended && [1, 99, ...calls.map((c) => c.id!)].every((id) => got.some((m) => m.id === id))) {
      ended = true;
      p.stdin.end();
    }
  }
  await p.exited;
  return { got, stderr: await stderr, paths: existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : [] };
}
const answers = (got: Msg[], id: number): Msg[] => got.filter((m) => m.id === id);
const text = (m: Msg | undefined): string | undefined => m?.result?.content?.[0]?.text;

describe("the MCP proxy", () => {
  test("clear: initialize, ping and the tool result pass through, and the server is asked one time", async () => {
    const dir = plain("clear-app");
    const r = await session([callTool(2, "analyze_javascript_application", dir)], { FAKE_OUT: PLAIN });
    expect(r.paths).toEqual([dir]);
    expect(answers(r.got, 1)[0]?.result).toMatchObject({ serverInfo: { name: "fake-rea" } });
    expect(answers(r.got, 99)).toHaveLength(1);
    expect(answers(r.got, 2)).toHaveLength(1);
    expect(text(answers(r.got, 2)[0])).toBe(readFileSync(PLAIN, "utf8"));
    expect(r.stderr).not.toContain("[reclarity]");
  });

  test("limited-real: one call, the result as it is, and the line names the limit", async () => {
    const dir = plain("limited-app");
    const r = await session([callTool(2, "analyze_javascript_application", dir)], { FAKE_OUT: LIMITED });
    expect(r.paths).toEqual([dir]);
    expect(text(answers(r.got, 2)[0])).toBe(readFileSync(LIMITED, "utf8"));
    expect(r.stderr).toContain("[reclarity] limited-real: REA status limited (alias-selections, primitive-bytes, primitive-candidates)");
  });

  test("a result that is an error of REA but not a limit, a JSON-RPC error, and other tools pass through and are not judged", async () => {
    const dir = plain("not-judged-app");
    const broken = await session([callTool(2, "analyze_javascript_application", dir)], { FAKE_OUT: BROKEN, FAKE_EXIT: "1" });
    expect(broken.paths).toEqual([dir]);
    expect(answers(broken.got, 2)[0]?.result?.isError).toBe(true);
    expect(JSON.parse(text(answers(broken.got, 2)[0])!)).toEqual({ error: { code: "internal_error", message: "boom" } });
    const other = await session([callTool(2, "list_tools_of_the_future", dir), callTool(3, "analyze_javascript_application", join(tmp, "no-such-dir"))], { FAKE_OUT: OVER_BUDGET, FAKE_EXIT: "1" });
    expect(answers(other.got, 2)[0]?.error?.code).toBe(-32602);
    // a missing target is still sent to REA as it is; its own error comes back
    expect(answers(other.got, 3)[0]?.result?.isError).toBe(true);
    expect(other.paths).toEqual([join(tmp, "no-such-dir")]);
  });

  describe.skipIf(!sandboxWorks)("a hardened build", () => {
    const bla = (name: string): string => app(name, readFixture("main.bla.js").toString());
    const hardened = { FAKE_OUT: OVER_BUDGET, FAKE_EXIT: "1", FAKE_CLEAN: PLAIN, FAKE_CLEAN_EXIT: "0" };

    test("the server is asked a second time on the clean copy with the same id, and the client gets one answer: the clean one", async () => {
      const dir = bla("hardened-app");
      const r = await session([callTool(2, "analyze_javascript_application", dir)], hardened);
      expect(r.paths).toHaveLength(2);
      expect(r.paths[0]).toBe(dir);
      expect(r.paths[1]).toMatch(/reclarity-mcp-.*\/work\/a-clean$/);
      const a = answers(r.got, 2);
      expect(a).toHaveLength(1);
      expect(a[0]?.result?.isError).toBeUndefined();
      expect(text(a[0])).toBe(readFileSync(PLAIN, "utf8"));
      expect(r.stderr).toMatch(/\[reclarity\] hardened: .*; REA read the clean copy\n/);
      expect(existsSync(r.paths[1]!)).toBe(false); // the proxy removes its folder when it ends
    });

    test("the second call fails and shows no limit: the client gets the first answer", async () => {
      const r = await session([callTool(2, "analyze_javascript_application", bla("broken-copy-app"))], { ...hardened, FAKE_CLEAN: BROKEN, FAKE_CLEAN_EXIT: "1" });
      expect(r.paths).toHaveLength(2);
      const a = answers(r.got, 2);
      expect(a).toHaveLength(1);
      expect(JSON.parse(text(a[0])!).error.code).toBe("resource_constraint");
      expect(r.stderr).toContain("REA failed on the clean copy, so this is the answer for the original");
    });

    test("RECLARITY=off: plain REA, one call, no line", async () => {
      const r = await session([callTool(2, "analyze_javascript_application", bla("off-app"))], { ...hardened, RECLARITY: "off" });
      expect(r.paths).toHaveLength(1);
      expect(JSON.parse(text(answers(r.got, 2)[0])!).error.code).toBe("resource_constraint");
      expect(r.stderr).not.toContain("[reclarity]");
    });
  });
});
