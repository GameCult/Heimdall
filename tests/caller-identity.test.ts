import { encode, decode } from "@msgpack/msgpack";
import { invokeCultNetOperation } from "cultnet-ts";
import { afterEach, describe, expect, it } from "vitest";
import { buildApp, getHeimdallRuntimeContext, refreshAppSession, startOAuthFlow } from "../src/app.js";
import { callerFromOpenedEnvelope, resolveAppCaller, secretMatches } from "../src/app-caller.js";
import { type HeimdallConfig } from "../src/config.js";
import { entitlementFacts } from "../src/facts.js";
import { type OAuthProviderRuntime } from "../src/oauth.js";
import { startHeimdallPrivateCommandPlane } from "../src/private-command-plane.js";
import { openPrivateEnvelope, sealPrivateEnvelope, type HeimdallPrivateEnvelope } from "../src/private-command-security.js";
import { InMemoryStore } from "../src/store/index.js";
import { createTestConfig, launchFlow, launchState } from "./oauth-flow.js";

const ghostlightSecret = "ghostlight-private-command-secret";
const resources: Array<{ close(): Promise<unknown> }> = [];

afterEach(async () => {
  await Promise.all(resources.splice(0).reverse().map((resource) => resource.close()));
});

function callerTestConfig(): HeimdallConfig {
  const base = createTestConfig();
  return {
    ...base,
    privateCommandHost: "127.0.0.1",
    privateCommandPort: 0,
    appSharedSecrets: {
      ...base.appSharedSecrets,
      ghostlight: ghostlightSecret,
    },
    appRuntimeIds: {
      ghostlight: ["yggdrasil-ghostlight"],
    },
  };
}

function identityByCodeRuntime(): OAuthProviderRuntime {
  return {
    async exchangeAuthorizationCode({ code }) {
      return { accessToken: code, tokenType: "Bearer", scope: ["identify"], raw: {} };
    },
    async resolveIdentity({ accessToken }) {
      return { provider: "discord", providerUserId: accessToken, displayName: accessToken, profile: {} };
    },
    async evaluateEntitlements() {
      return { facts: [entitlementFacts.appAccess], snapshots: [] };
    },
  };
}

async function createHarness() {
  const config = callerTestConfig();
  const store = new InMemoryStore();
  const app = await buildApp({ config, store, oauthRuntimes: { discord: identityByCodeRuntime() } });
  resources.push(app);
  return { app, store, config };
}

function jwtPayload(token: string): Record<string, unknown> {
  const [, body] = token.split(".");
  return JSON.parse(Buffer.from(body ?? "", "base64url").toString("utf8")) as Record<string, unknown>;
}

describe("caller identity and secret comparison", () => {
  it("secretMatches rejects mismatches of any length and empty/missing inputs", () => {
    expect(secretMatches("abc", "abd")).toBe(false);
    expect(secretMatches("abc", "abcd")).toBe(false);
    expect(secretMatches("abc", "")).toBe(false);
    expect(secretMatches(undefined, "abc")).toBe(false);
    expect(secretMatches("abc", undefined)).toBe(false);
    expect(secretMatches("", "")).toBe(false);
    expect(secretMatches("abc", "abc")).toBe(true);
  });

  it("refuses missing or wrong secrets on startRequiresAppCaller and policy routes", async () => {
    const { app, config } = await createHarness();
    const ctx = getHeimdallRuntimeContext(app);

    for (const headers of [undefined, {}, { "x-heimdall-app-secret": "wrong-secret" }, { "x-heimdall-app-secret": "repixelizer-secret" }]) {
      const response = await app.inject({
        method: "POST",
        url: "/v1/oauth/discord/start",
        ...(headers ? { headers } : {}),
        payload: {
          appSlug: "ghostlight",
          mode: "sign_in",
          returnTo: "https://yggdrasil.gamecult.org/ghostlight/",
        },
      });
      expect([response.statusCode, response.json().error]).toEqual([401, "app_auth_required"]);
    }

    const repixelizerCaller = resolveAppCaller(config, "repixelizer", { "x-heimdall-app-secret": "repixelizer-secret" });
    expect(repixelizerCaller?.appSlug).toBe("repixelizer");

    const policy = { kind: "discord_role_access" as const, guildId: "g", allowedRoleIds: ["r"] };
    expect(await startOAuthFlow(ctx, "discord", null, {
      appSlug: "repixelizer",
      mode: "sign_in",
      returnTo: "https://repixelizer.gamecult.org/app/",
      entitlementPolicy: policy,
    })).toEqual({ statusCode: 401, body: { error: "app_auth_required" } });

    expect(await refreshAppSession(ctx, "repixelizer", callerFromOpenedEnvelope("ghostlight"), {
      refreshToken: "irrelevant",
      entitlementPolicies: [policy],
    })).toEqual({ statusCode: 401, body: { error: "app_auth_required" } });
  });

  it("drops caller-supplied attemptId on HTTP starts and rejects untrusted returnTo origins", async () => {
    const { app } = await createHarness();

    const untrustedReturn = await app.inject({
      method: "POST",
      url: "/v1/oauth/discord/start",
      payload: { appSlug: "repixelizer", mode: "sign_in", returnTo: "https://attacker.example/collect" },
    });
    expect(untrustedReturn.statusCode).toBe(400);

    const start = await app.inject({
      method: "POST",
      url: "/v1/oauth/discord/start",
      payload: {
        appSlug: "repixelizer",
        mode: "sign_in",
        returnTo: "https://repixelizer.gamecult.org/app/",
        handoff: { kind: "browser_completion", attemptId: "attacker-fixed-code" },
      },
    });
    expect(start.statusCode).toBe(201);
    expect(start.json().handoff).toEqual({ kind: "browser_completion" });

    const flow = await launchFlow(app, start.json());
    const callback = await app.inject({
      method: "GET",
      url: `/v1/oauth/discord/callback?code=victim&state=${encodeURIComponent(flow.state)}`,
      headers: { accept: "application/json", cookie: flow.cookie },
    });
    expect(callback.statusCode).toBe(201);
    const mintedCode = callback.json().completion.code as string;
    expect(mintedCode).not.toBe("attacker-fixed-code");

    const byAttempt = await app.inject({
      method: "POST",
      url: "/v1/apps/repixelizer/auth-completions/redeem",
      payload: { completionCode: "attacker-fixed-code" },
    });
    expect(byAttempt.statusCode).toBe(410);

    const crossApp = await app.inject({
      method: "POST",
      url: "/v1/apps/bifrost/auth-completions/redeem",
      payload: { completionCode: mintedCode },
    });
    expect(crossApp.statusCode).toBe(410);
  });

  it("returns 404 for unknown and prototype keys on GET /v1/apps/:appSlug", async () => {
    const { app } = await createHarness();
    for (const key of ["nope", "constructor", "toString", "__proto__", "hasOwnProperty"]) {
      const response = await app.inject({ method: "GET", url: `/v1/apps/${key}` });
      expect(response.statusCode, key).toBe(404);
    }
  });
});

describe("private command plane caller authentication", () => {
  function envelopeRequest(operation: string, messageId: string, envelope: HeimdallPrivateEnvelope, sourceRuntimeId: string) {
    return {
      schemaVersion: "cultnet.operation_request.v0" as const,
      messageId,
      serviceId: "heimdall.private.commands",
      operation,
      payloadSchema: "heimdall.private_command_envelope.v1",
      payloadEncoding: "messagepack-base64" as const,
      payload: Buffer.from(encode(envelope)).toString("base64"),
      sourceRuntimeId,
    };
  }

  it("refuses an unconfigured sourceRuntimeId before creating an auth attempt", async () => {
    const { app, store, config } = await createHarness();
    const plane = await startHeimdallPrivateCommandPlane(app, config);
    resources.push(plane);

    const envelope = sealPrivateEnvelope({
      appSlug: "ghostlight",
      operation: "heimdall.auth.begin",
      contentSchema: "heimdall.auth_begin_command.v1",
      idempotencyKey: "wrong-runtime-begin",
      secret: ghostlightSecret,
      payload: {
        provider: "discord",
        mode: "sign_in",
        returnTo: "https://yggdrasil.gamecult.org/ghostlight/",
      },
    });

    const response = await invokeCultNetOperation(
      plane.endpoint,
      envelopeRequest("heimdall.auth.begin", "msg-wrong-runtime", envelope, "not-ghostlight"),
      { runtimeId: "not-ghostlight" }
    );
    expect(response.status).toBe("denied");
    expect((store as unknown as { authAttempts: Map<string, unknown> }).authAttempts.size).toBe(0);
  }, 20_000);

  it("binds server-minted attempt handle on begin, correlates callback, and redeems on complete", async () => {
    const { app, store, config } = await createHarness();
    const plane = await startHeimdallPrivateCommandPlane(app, config);
    resources.push(plane);

    const beginEnvelope = sealPrivateEnvelope({
      appSlug: "ghostlight",
      operation: "heimdall.auth.begin",
      contentSchema: "heimdall.auth_begin_command.v1",
      idempotencyKey: "legit-begin",
      secret: ghostlightSecret,
      payload: {
        provider: "discord",
        mode: "sign_in",
        returnTo: "https://yggdrasil.gamecult.org/ghostlight/",
      },
    });
    const beginResponse = await invokeCultNetOperation(
      plane.endpoint,
      envelopeRequest("heimdall.auth.begin", "msg-begin", beginEnvelope, "yggdrasil-ghostlight"),
      { runtimeId: "yggdrasil-ghostlight" }
    );
    expect(beginResponse.status).toBe("accepted");
    const receipt = openPrivateEnvelope(decode(Buffer.from(beginResponse.payload, "base64")) as HeimdallPrivateEnvelope, ghostlightSecret);
    expect(receipt.status).toBe("pending");

    const handle = String(receipt.handle);
    const state = new URL((receipt.navigation as { url: string }).url).searchParams.get("state") ?? "";
    expect(jwtPayload(state).handoff).toEqual({ kind: "browser_completion", attemptId: handle });

    const { cookie } = await launchState(app, state);
    const callback = await app.inject({
      method: "GET",
      url: `/v1/oauth/discord/callback?code=victim&state=${encodeURIComponent(state)}`,
      headers: { accept: "application/json", cookie },
    });
    expect(callback.statusCode).toBe(201);
    expect((await store.findAuthAttempt("ghostlight", handle))?.status).toBe("completed");

    const completeEnvelope = sealPrivateEnvelope({
      appSlug: "ghostlight",
      operation: "heimdall.auth.complete",
      contentSchema: "heimdall.auth_complete_command.v1",
      idempotencyKey: "legit-complete",
      secret: ghostlightSecret,
      payload: { handle },
    });
    const completeResponse = await invokeCultNetOperation(
      plane.endpoint,
      envelopeRequest("heimdall.auth.complete", "msg-complete", completeEnvelope, "yggdrasil-ghostlight"),
      { runtimeId: "yggdrasil-ghostlight" }
    );
    expect(completeResponse.status).toBe("accepted");
    const completed = openPrivateEnvelope(decode(Buffer.from(completeResponse.payload, "base64")) as HeimdallPrivateEnvelope, ghostlightSecret);
    expect(completed.status).toBe("authenticated");
    expect(completed.accessToken).toEqual(expect.any(String));
    expect((await store.findAuthAttempt("ghostlight", handle))?.status).toBe("consumed");
  }, 20_000);
});
