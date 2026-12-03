import { spawn } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const tsxCli = createRequire(import.meta.url).resolve("tsx/cli");
const scratch = mkdtempSync(join(tmpdir(), "heimdall-entrypoint-"));
chmodSync(scratch, 0o755);
const CANARY = "CANARY";

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

function secretFile(name: string, contents: string): string {
  const filePath = join(scratch, name);
  writeFileSync(filePath, contents);
  return filePath;
}

function canaryTokenKey(): string {
  return `${CANARY}key`.padEnd(43, "A") + "=";
}

function killProcessTree(child: ReturnType<typeof spawn>): void {
  if (process.platform !== "win32" && child.pid) {
    try {
      process.kill(-child.pid, "SIGKILL");
      return;
    } catch {
      // fall through if already exited
    }
  }
  child.kill("SIGKILL");
}

function runEntrypoint(name: string, env: Record<string, string>): Promise<{ code: number | null; signal: NodeJS.Signals | null; output: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [tsxCli, "src/index.ts"], {
      cwd: repoRoot,
      detached: process.platform !== "win32",
      env: {
        PATH: process.env.PATH ?? "",
        HOME: scratch,
        GC_ACCESS_DATA_ROOT: join(scratch, `data-${name}`),
        PORT: "0",
        GC_ACCESS_PRIVATE_COMMAND_PORT: "0",
        ...env,
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let output = "";
    child.stdout.on("data", (chunk: Buffer) => (output += chunk.toString("utf8")));
    child.stderr.on("data", (chunk: Buffer) => (output += chunk.toString("utf8")));
    const timer = setTimeout(() => killProcessTree(child), 30_000);
    child.on("error", reject);
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, output });
    });
  });
}

describe("entrypoint startup and secret redaction smoke checks", () => {
  it("startup failure redacts configured secrets from stdout and stderr", async () => {
    const run = await runEntrypoint("redact", {
      HOST: "203.0.113.1",
      GC_ACCESS_TOKEN_ENCRYPTION_KEY_BASE64_FILE: secretFile("token-key", `${canaryTokenKey()}\n`),
      GC_ACCESS_APP_BIFROST_SHARED_SECRET_FILE: secretFile("bifrost-secret", `${CANARY}bifrost\n`),
      GC_ACCESS_PROVIDER_GITHUB_CLIENT_SECRET_FILE: secretFile("github-secret", `${CANARY}github\n`),
    });

    expect(run.signal).toBeNull();
    expect(run.code).not.toBe(0);
    expect(run.output).toMatch(/Heimdall failed to start/);
    expect(run.output).not.toContain(CANARY);
  }, 45_000);

  it("missing required config fails cleanly", async () => {
    const run = await runEntrypoint("missing-base-url", {
      GAMECULT_IDUNN_CANDIDATE_BIND: "127.0.0.1:4100",
    });

    expect(run.signal).toBeNull();
    expect(run.code).not.toBe(0);
    expect(run.output).toMatch(/GC_ACCESS_BASE_URL is required when GAMECULT_IDUNN_CANDIDATE_BIND is set/);
  }, 45_000);

  it("valid config starts and listens without printing configured secrets", async () => {
    const output = await new Promise<string>((resolve, reject) => {
      const child = spawn(process.execPath, [tsxCli, "src/index.ts"], {
        cwd: repoRoot,
        detached: process.platform !== "win32",
        env: {
          PATH: process.env.PATH ?? "",
          HOME: scratch,
          GC_ACCESS_DATA_ROOT: join(scratch, "data-valid"),
          PORT: "0",
          GC_ACCESS_PRIVATE_COMMAND_PORT: "0",
          GC_ACCESS_TOKEN_ENCRYPTION_KEY_BASE64_FILE: secretFile("valid-token-key", `${canaryTokenKey()}\n`),
          GC_ACCESS_APP_BIFROST_SHARED_SECRET_FILE: secretFile("valid-bifrost", `${CANARY}bifrost\n`),
          GC_ACCESS_PROVIDER_DISCORD_CLIENT_ID: "discord-client-id",
          GC_ACCESS_PROVIDER_DISCORD_CLIENT_SECRET_FILE: secretFile("valid-discord", `${CANARY}discord\n`),
        },
        stdio: ["ignore", "pipe", "pipe"],
      });

      let buf = "";
      let stopping = false;
      let finishErr: Error | undefined;

      const stop = (err?: Error) => {
        if (stopping) return;
        stopping = true;
        finishErr = err;
        clearTimeout(timer);
        killProcessTree(child);
      };

      const onData = (chunk: Buffer) => {
        buf += chunk.toString("utf8");
        if (buf.includes("Heimdall listening on")) {
          stop();
        }
      };

      child.stdout.on("data", onData);
      child.stderr.on("data", onData);
      const timer = setTimeout(() => stop(new Error(`Timed out waiting for listener; output:\n${buf}`)), 30_000);
      child.on("error", (err) => stop(err));
      child.on("close", (code) => {
        clearTimeout(timer);
        if (finishErr) reject(finishErr);
        else if (!stopping) reject(new Error(`Exited unexpectedly with code ${code}; output:\n${buf}`));
        else resolve(buf);
      });
    });

    expect(output).toContain("Heimdall listening on");
    expect(output).not.toContain(CANARY);
  }, 45_000);
});
