import { createHash, createSign, generateKeyPairSync } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type FastifyInstance } from "fastify";
import { decode, encode } from "@msgpack/msgpack";
import { invokeCultNetOperation } from "cultnet-ts";
import { buildApp } from "../src/app.js";
import { loadConfig, type HeimdallConfig } from "../src/config.js";
import { resetGoogleJwksCache } from "../src/google-oidc.js";
import { type OAuthProviderRuntime } from "../src/oauth.js";
import { startHeimdallPrivateCommandPlane } from "../src/private-command-plane.js";
import { openPrivateEnvelope, sealPrivateEnvelope, type HeimdallPrivateEnvelope } from "../src/private-command-security.js";
import { decodeJwt } from "../src/signing.js";
import { IdentityHeldElsewhereError, InMemoryStore } from "../src/store/index.js";
import { launchFlow, launchWithRedirect, stateOf, type LaunchedFlow } from "./oauth-flow.js";

const CLIENT_ID = "google-client";
const GHOSTLIGHT_SECRET = "ghostlight-private-command-secret";
const REDIRECT = "https://heimdall.gamecult.org/v1/oauth/google/callback";
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const originalFetch = globalThis.fetch;
const apps: FastifyInstance[] = [];
const planes: Array<{ close(): Promise<unknown> }> = [];

function config(): HeimdallConfig {
  const base = loadConfig({
    GC_ACCESS_BASE_URL: "https://heimdall.gamecult.org",
    GC_ACCESS_PROVIDER_GOOGLE_CLIENT_ID: CLIENT_ID,
    GC_ACCESS_PROVIDER_DISCORD_CLIENT_ID: "discord-client",
  } as NodeJS.ProcessEnv);
  return {
    ...base,
    storage: { backend: "memory", applySchemaOnStartup: true },
    tokenEncryptionKeyBase64: Buffer.alloc(32, 7).toString("base64"),
    bootstrapSigningPrivateKeyOnMissing: true,
    privateCommandHost: "127.0.0.1",
    privateCommandPort: 0,
    appSharedSecrets: { ...base.appSharedSecrets, bifrost: "bifrost-secret", repixelizer: "repixelizer-secret", ghostlight: GHOSTLIGHT_SECRET },
    appRuntimeIds: { ghostlight: ["yggdrasil-ghostlight"] },
    providers: {
      ...base.providers,
      google: { clientId: CLIENT_ID, clientSecret: "google-secret" },
      discord: { clientId: "discord-client", clientSecret: "discord-secret" },
    },
  };
}

function discordRuntime(providerUserId: string, name: string): OAuthProviderRuntime {
  return {
    async exchangeAuthorizationCode() {
      return { accessToken: "d-at", refreshToken: "d-rt", tokenType: "Bearer", scope: ["identify"], expiresAt: "2099-01-01T00:00:00.000Z", raw: {} };
    },
    async resolveIdentity() {
      return { provider: "discord", providerUserId, username: name, displayName: name, profile: { id: providerUserId } };
    },
    // Discord grants app access only under a policy the app named at start.
    async evaluateEntitlements(input) {
      return { facts: input.callback.entitlementPolicy ? ["entitlement.app_access"] : [], snapshots: [] };
    },
  };
}

// Bifrost refuses an unauthenticated start: its backend holds the app secret.
const BIFROST_APP = { "x-heimdall-app-secret": "bifrost-secret" };

function b64(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function signedIdToken(claims: Record<string, unknown>): string {
  const now = Math.floor(Date.now() / 1000);
  const body = `${b64({ alg: "RS256", kid: "k1" })}.${b64({
    iss: "https://accounts.google.com",
    aud: CLIENT_ID,
    azp: CLIENT_ID,
    sub: "g-sub-1",
    email: "person@example.org",
    email_verified: true,
    name: "Person",
    iat: now,
    exp: now + 600,
    ...claims,
  })}`;
  return `${body}.${createSign("RSA-SHA256").update(body).sign(rsa.privateKey).toString("base64url")}`;
}

interface GoogleLeg {
  tokenRequests: URLSearchParams[];
}

/** Google's two endpoints: the key set, and a token endpoint whose id_token echoes the nonce it was told. */
function fakeGoogle(options: { nonceFrom: () => string | undefined; claims?: Record<string, unknown> }): GoogleLeg {
  const leg: GoogleLeg = { tokenRequests: [] };
  globalThis.fetch = (async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === "https://www.googleapis.com/oauth2/v3/certs") {
      return new Response(
        JSON.stringify({ keys: [{ ...(rsa.publicKey.export({ format: "jwk" }) as object), kid: "k1", alg: "RS256" }] }),
        { status: 200 }
      );
    }
    if (url === "https://oauth2.googleapis.com/token") {
      leg.tokenRequests.push(new URLSearchParams(String(init?.body)));
      return new Response(
        JSON.stringify({
          access_token: "g-at",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid email profile",
          id_token: signedIdToken({ nonce: options.nonceFrom(), ...options.claims }),
        }),
        { status: 200 }
      );
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;
  return leg;
}

function accountCount(store: InMemoryStore): number {
  return (store as unknown as { accounts: Map<string, unknown> }).accounts.size;
}

async function signInWithDiscord(app: FastifyInstance, providerUserId = "discord-1"): Promise<{ accessToken: string; accountId: string }> {
  const start = await app.inject({
    method: "POST",
    url: "/v1/oauth/discord/start",
    headers: BIFROST_APP,
    payload: { appSlug: "bifrost", mode: "sign_in", returnTo: "https://bifrost.gamecult.org/auth/heimdall/complete" },
  });
  expect(start.statusCode).toBe(201);
  const flow = await launchFlow(app, start.json());
  const callback = await app.inject({
    method: "GET",
    url: `/v1/oauth/discord/callback?code=c&state=${encodeURIComponent(flow.state)}`,
    headers: { cookie: flow.cookie },
  });
  expect(callback.statusCode).toBe(201);
  const body = callback.json();
  return { accessToken: body.accessToken as string, accountId: body.account.id as string };
}

async function build(store = new InMemoryStore(), discordUser = "discord-1", discordName = "Person") {
  const app = await buildApp({ config: config(), store, oauthRuntimes: { discord: discordRuntime(discordUser, discordName) } });
  apps.push(app);
  return { app, store };
}

function startGoogle(app: FastifyInstance, accessToken?: string, mode: "link" | "sign_in" = "link") {
  return app.inject({
    method: "POST",
    url: "/v1/oauth/google/start",
    headers: { ...BIFROST_APP, ...(accessToken ? { authorization: `Bearer ${accessToken}` } : {}) },
    payload: { appSlug: "bifrost", mode, returnTo: "https://bifrost.gamecult.org/auth/heimdall/complete" },
  });
}

function callbackGoogle(app: FastifyInstance, flow: LaunchedFlow) {
  return app.inject({
    method: "GET",
    url: `/v1/oauth/google/callback?code=g-code&state=${encodeURIComponent(flow.state)}`,
    headers: { cookie: flow.cookie },
  });
}

const DISCORD_POLICY = { kind: "discord_role_access", guildId: "g", allowedRoleIds: ["member"] } as const;

/** Begin a link with `token`, let Google answer as `claims` says, and return the callback's answer. */
async function linkGoogleCallback(app: FastifyInstance, token: string, claims?: Record<string, unknown>) {
  const start = await startGoogle(app, token);
  expect(start.statusCode).toBe(201);
  const startFlow = await launchWithRedirect(app, start.json());
  const url = startFlow.url;
  fakeGoogle({ nonceFrom: () => url.searchParams.get("nonce") ?? undefined, ...(claims ? { claims } : {}) });
  return callbackGoogle(app, startFlow);
}

function confirmLink(app: FastifyInstance, token: string | undefined, pendingLinkId: string) {
  return app.inject({
    method: "POST",
    url: "/v1/apps/bifrost/links/confirm",
    headers: token ? { authorization: `Bearer ${token}` } : {},
    payload: { pendingLinkId },
  });
}

/** The whole link: callback, then the initiator's confirm. */
async function linkGoogle(app: FastifyInstance, token: string, claims?: Record<string, unknown>) {
  const done = await linkGoogleCallback(app, token, claims);
  expect(done.statusCode).toBe(201);
  const confirmed = await confirmLink(app, token, done.json().pendingLinkId);
  expect(confirmed.statusCode).toBe(201);
  return confirmed;
}

afterEach(async () => {
  globalThis.fetch = originalFetch;
  resetGoogleJwksCache();
  while (planes.length) await planes.pop()?.close();
  while (apps.length) await apps.pop()?.close();
});

describe("a link write that loses the race to another account", () => {
  it("links/confirm answers 409 identity_linked_elsewhere when the store refuses the move after the check passed", async () => {
    const { app, store } = await build();
    const { accessToken } = await signInWithDiscord(app);
    const done = await linkGoogleCallback(app, accessToken);
    expect(done.statusCode).toBe(201);
    vi.spyOn(store, "upsertLinkedIdentity").mockRejectedValueOnce(new IdentityHeldElsewhereError());
    const confirmed = await confirmLink(app, accessToken, done.json().pendingLinkId);
    expect([confirmed.statusCode, confirmed.json().error]).toEqual([409, "identity_linked_elsewhere"]);
  });
});

describe("Google as a Heimdall OIDC provider", () => {
  it("builds the authorization request: openid email profile, the exact callback, state, nonce and an S256 challenge", async () => {
    const { app } = await build();
    const { accessToken } = await signInWithDiscord(app);
    const start = await startGoogle(app, accessToken);

    expect(start.statusCode).toBe(201);
    expect(start.json().callbackUrl).toBe(REDIRECT);
    const startFlow = await launchWithRedirect(app, start.json());
    const url = startFlow.url;
    expect(`${url.origin}${url.pathname}`).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    expect(url.searchParams.get("client_id")).toBe(CLIENT_ID);
    expect(url.searchParams.get("redirect_uri")).toBe(REDIRECT);
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("scope")).toBe("openid email profile");
    expect(url.searchParams.get("state")).toBe(stateOf(start.json()));
    expect(url.searchParams.get("nonce")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(url.searchParams.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
  });

  it("links Google to the account that asked, with PKCE proven end to end and the id_token's nonce matched", async () => {
    const { app, store } = await build();
    const { accessToken, accountId } = await signInWithDiscord(app);
    const start = await startGoogle(app, accessToken);
    const startFlow = await launchWithRedirect(app, start.json());
    const url = startFlow.url;
    const leg = fakeGoogle({ nonceFrom: () => url.searchParams.get("nonce") ?? undefined });

    const done = await callbackGoogle(app, startFlow);

    // Phase one verified the identity and recorded it; it linked nothing and issued no session.
    expect(done.statusCode).toBe(201);
    expect(done.json().status).toBe("link_pending");
    expect(done.json().accessToken).toBeUndefined();
    expect(await store.findStoredLinkedIdentity("google", "g-sub-1")).toBeNull();
    const confirmed = await confirmLink(app, accessToken, done.json().pendingLinkId);
    expect(confirmed.statusCode).toBe(201);
    expect(confirmed.json().accountId).toBe(accountId);
    expect(accountCount(store)).toBe(1);
    const sent = leg.tokenRequests[0]!;
    expect(sent.get("grant_type")).toBe("authorization_code");
    expect(sent.get("redirect_uri")).toBe(REDIRECT);
    // The verifier Heimdall sent hashes to the challenge it put in the authorization URL.
    expect(createHash("sha256").update(sent.get("code_verifier") ?? "", "ascii").digest("base64url")).toBe(
      url.searchParams.get("code_challenge")
    );
    const stored = await store.findStoredLinkedIdentity("google", "g-sub-1");
    expect(stored?.accountId).toBe(accountId);
    expect(stored?.primaryEmail).toBe("person@example.org");
  });

  it("signs in the account Google is linked to, with no session, and mints nothing", async () => {
    const { app, store } = await build();
    const { accessToken, accountId } = await signInWithDiscord(app);
    await linkGoogle(app, accessToken);

    const signIn = await startGoogle(app, undefined, "sign_in");
    expect(signIn.statusCode).toBe(201);
    const signInFlow = await launchWithRedirect(app, signIn.json());
    const signInUrl = signInFlow.url;
    fakeGoogle({ nonceFrom: () => signInUrl.searchParams.get("nonce") ?? undefined });
    const done = await callbackGoogle(app, signInFlow);

    expect(done.statusCode).toBe(201);
    expect(done.json().account.id).toBe(accountId);
    expect(accountCount(store)).toBe(1);
  });

  it("preserves an existing account displayName when re-signing in via Google with a different name", async () => {
    const { app, store } = await build(new InMemoryStore(), "discord-1", "Deru Vens");
    const { accessToken, accountId } = await signInWithDiscord(app);
    await linkGoogle(app, accessToken, { name: "Old Legal Name" });

    const signIn = await startGoogle(app, undefined, "sign_in");
    expect(signIn.statusCode).toBe(201);
    const signInFlow = await launchWithRedirect(app, signIn.json());
    const signInUrl = signInFlow.url;
    fakeGoogle({ nonceFrom: () => signInUrl.searchParams.get("nonce") ?? undefined, claims: { name: "Old Legal Name" } });
    const done = await callbackGoogle(app, signInFlow);

    expect(done.statusCode).toBe(201);
    expect(done.json().account.id).toBe(accountId);
    expect(done.json().account.displayName).toBe("Deru Vens");
    expect((await store.findAccountById(accountId))?.displayName).toBe("Deru Vens");
    expect((await store.findStoredLinkedIdentity("google", "g-sub-1"))?.displayName).toBe("Old Legal Name");
    expect(decodeJwt(done.json().accessToken as string).payload.display_name).toBe("Deru Vens");
  });

  it("refuses a link start whose named initiator is not the bearer's account", async () => {
    const { app, store } = await build();
    const a = await signInWithDiscord(app, "discord-1");
    const start = await app.inject({
      method: "POST",
      url: "/v1/oauth/google/start",
      headers: { ...BIFROST_APP, authorization: `Bearer ${a.accessToken}` },
      payload: {
        appSlug: "bifrost",
        mode: "link",
        returnTo: "https://bifrost.gamecult.org/auth/heimdall/complete",
        initiatingAccountId: `${a.accountId}-other`,
      },
    });
    expect([start.statusCode, start.json().error]).toEqual([400, "link_initiator_conflict"]);
    expect(accountCount(store)).toBe(1);
  });

  it("refuses a link start with no Heimdall session", async () => {
    const { app, store } = await build();
    const start = await startGoogle(app);
    expect(start.statusCode).toBe(401);
    expect(start.json().error).toBe("link_session_required");
    expect(accountCount(store)).toBe(0);
  });

  it.each([
    ["a garbage bearer", () => "not-a-token"],
    ["a token for another app", async (app: FastifyInstance) => {
      const start = await app.inject({
        method: "POST",
        url: "/v1/oauth/discord/start",
        payload: { appSlug: "repixelizer", mode: "sign_in", returnTo: "https://repixelizer.gamecult.org/app/" },
      });
      const flow = await launchFlow(app, start.json());
      const cb = await app.inject({ method: "GET", url: `/v1/oauth/discord/callback?code=c&state=${encodeURIComponent(flow.state)}`, headers: { cookie: flow.cookie } });
      return cb.json().accessToken as string;
    }],
  ])("refuses a link start carrying %s", async (_name, token) => {
    const { app, store } = await build();
    const bearer = await token(app);
    const before = accountCount(store);
    const start = await startGoogle(app, bearer);
    expect(start.statusCode).toBe(401);
    expect(start.json().error).toBe("invalid_link_session");
    expect(accountCount(store)).toBe(before);
  });

  it("refuses a first Google login from a subject no account holds, and mints no account for it", async () => {
    // The person who has a Discord account arrives with Google for the first time, signing in rather than linking.
    const { app, store } = await build();
    await signInWithDiscord(app);
    const start = await startGoogle(app, undefined, "sign_in");
    expect(start.statusCode).toBe(201);
    const startFlow = await launchWithRedirect(app, start.json());
    const url = startFlow.url;
    fakeGoogle({ nonceFrom: () => url.searchParams.get("nonce") ?? undefined });

    const before = accountCount(store);
    const done = await callbackGoogle(app, startFlow);

    expect(done.statusCode).toBe(403);
    expect(done.json().error).toBe("identity_not_linked");
    expect(accountCount(store)).toBe(before);
    expect(await store.findStoredLinkedIdentity("google", "g-sub-1")).toBeNull();
  });

  it("never moves or merges: a Google subject already linked to one account cannot be linked to another", async () => {
    const store = new InMemoryStore();
    const first = await build(store, "discord-1");
    const a = await signInWithDiscord(first.app, "discord-1");
    await linkGoogle(first.app, a.accessToken);

    // A second person, a second account, the same Google subject.
    const second = await build(store, "discord-2");
    const b = await signInWithDiscord(second.app, "discord-2");
    expect(b.accountId).not.toBe(a.accountId);
    const startB = await startGoogle(second.app, b.accessToken);
    const startBFlow = await launchWithRedirect(second.app, startB.json());
    const urlB = startBFlow.url;
    fakeGoogle({ nonceFrom: () => urlB.searchParams.get("nonce") ?? undefined });
    const done = await callbackGoogle(second.app, startBFlow);

    expect(done.statusCode).toBe(403);
    expect((await store.findStoredLinkedIdentity("google", "g-sub-1"))?.accountId).toBe(a.accountId);
  });

  it.each([
    ["an unverified email", { email_verified: false }],
    ["another client's audience", { aud: "other-client", azp: "other-client" }],
    ["a nonce this request did not carry", { nonce: "replayed" }],
    ["an expired token", { exp: Math.floor(Date.now() / 1000) - 3600 }],
  ])("links nothing when the id_token has %s", async (_name, claims) => {
    const { app, store } = await build();
    const { accessToken } = await signInWithDiscord(app);
    const start = await startGoogle(app, accessToken);
    const startFlow = await launchWithRedirect(app, start.json());
    const url = startFlow.url;
    fakeGoogle({ nonceFrom: () => url.searchParams.get("nonce") ?? undefined, claims });

    const done = await callbackGoogle(app, startFlow);

    expect(done.statusCode).toBe(502);
    expect(await store.findStoredLinkedIdentity("google", "g-sub-1")).toBeNull();
    expect(accountCount(store)).toBe(1);
  });

  it("keys the identity by sub: the same email under a different sub is a different, unlinkable identity", async () => {
    const { app, store } = await build();
    const { accessToken, accountId } = await signInWithDiscord(app);
    await linkGoogle(app, accessToken, { sub: "g-sub-2" });
    expect((await store.findStoredLinkedIdentity("google", "g-sub-2"))?.accountId).toBe(accountId);
    expect(await store.findStoredLinkedIdentity("google", "person@example.org")).toBeNull();
  });

  describe("link is two-phase", () => {
    it("a victim completing an attacker's link URL attaches the victim's Google sub to no account", async () => {
      const store = new InMemoryStore();
      const attacker = await build(store, "discord-attacker");
      const a = await signInWithDiscord(attacker.app, "discord-attacker");
      const victim = await build(store, "discord-victim");
      const v = await signInWithDiscord(victim.app, "discord-victim");

      // The attacker begins a link and sends the Google URL to the victim, who finishes it as themselves.
      const done = await linkGoogleCallback(attacker.app, a.accessToken, { sub: "victim-google-sub" });
      expect(done.statusCode).toBe(201);
      expect(await store.findStoredLinkedIdentity("google", "victim-google-sub")).toBeNull();

      // The victim's app holds the victim's token: Heimdall refuses it, and the link stays unwritten.
      const asVictim = await confirmLink(victim.app, v.accessToken, done.json().pendingLinkId);
      expect(asVictim.statusCode).toBe(410);
      expect(await store.findStoredLinkedIdentity("google", "victim-google-sub")).toBeNull();

      // No token at all, and a garbage token, are refused the same way.
      expect((await confirmLink(attacker.app, undefined, done.json().pendingLinkId)).statusCode).toBe(401);
      expect((await confirmLink(attacker.app, "garbage", done.json().pendingLinkId)).statusCode).toBe(401);
      expect(await store.findStoredLinkedIdentity("google", "victim-google-sub")).toBeNull();

      // The refused attempts did not burn the pending link: its initiator can still confirm it.
      expect((await confirmLink(attacker.app, a.accessToken, done.json().pendingLinkId)).statusCode).toBe(201);
    });

    it("signing in with Google cannot reach a Google sub the attacker's pending link recorded", async () => {
      const { app } = await build();
      const a = await signInWithDiscord(app);
      await linkGoogleCallback(app, a.accessToken, { sub: "victim-google-sub" });

      const signIn = await startGoogle(app, undefined, "sign_in");
      const signInFlow = await launchWithRedirect(app, signIn.json());
      const url = signInFlow.url;
      fakeGoogle({ nonceFrom: () => url.searchParams.get("nonce") ?? undefined, claims: { sub: "victim-google-sub" } });
      expect((await callbackGoogle(app, signInFlow)).statusCode).toBe(403);
    });

    it("a pending link is single-use", async () => {
      const { app } = await build();
      const a = await signInWithDiscord(app);
      const done = await linkGoogleCallback(app, a.accessToken);
      expect((await confirmLink(app, a.accessToken, done.json().pendingLinkId)).statusCode).toBe(201);
      expect((await confirmLink(app, a.accessToken, done.json().pendingLinkId)).statusCode).toBe(410);
    });

    it("a pending link expires after the completion TTL", async () => {
      const { app, store } = await build();
      const a = await signInWithDiscord(app);
      const done = await linkGoogleCallback(app, a.accessToken);
      const ttlMs = Date.parse(done.json().expiresAt) - Date.now();
      expect(ttlMs).toBeGreaterThan(0);
      expect(ttlMs).toBeLessThanOrEqual(300_000);

      vi.useFakeTimers({ toFake: ["Date"], now: Date.now() + 301_000 });
      try {
        expect((await confirmLink(app, a.accessToken, done.json().pendingLinkId)).statusCode).toBe(410);
      } finally {
        vi.useRealTimers();
      }
      expect(await store.findStoredLinkedIdentity("google", "g-sub-1")).toBeNull();
    });

    it("a pending link is bound to its app: another app's session cannot confirm it", async () => {
      const { app, store } = await build();
      const a = await signInWithDiscord(app);
      const done = await linkGoogleCallback(app, a.accessToken);
      const other = await app.inject({
        method: "POST",
        url: "/v1/oauth/discord/start",
        payload: { appSlug: "repixelizer", mode: "sign_in", returnTo: "https://repixelizer.gamecult.org/app/" },
      });
      const flow = await launchFlow(app, other.json());
      const cb = await app.inject({ method: "GET", url: `/v1/oauth/discord/callback?code=c&state=${encodeURIComponent(flow.state)}`, headers: { cookie: flow.cookie } });
      const res = await app.inject({
        method: "POST",
        url: "/v1/apps/repixelizer/links/confirm",
        headers: { authorization: `Bearer ${cb.json().accessToken}` },
        payload: { pendingLinkId: done.json().pendingLinkId },
      });
      expect(res.statusCode).toBe(410);
      expect(await store.findStoredLinkedIdentity("google", "g-sub-1")).toBeNull();
    });

    it("refuses at confirm a sub another account linked in between, and never moves it", async () => {
      const store = new InMemoryStore();
      const first = await build(store, "discord-1");
      const a = await signInWithDiscord(first.app, "discord-1");
      const second = await build(store, "discord-2");
      const b = await signInWithDiscord(second.app, "discord-2");

      const pendingA = await linkGoogleCallback(first.app, a.accessToken);
      const pendingB = await linkGoogleCallback(second.app, b.accessToken);
      expect((await confirmLink(first.app, a.accessToken, pendingA.json().pendingLinkId)).statusCode).toBe(201);
      const lost = await confirmLink(second.app, b.accessToken, pendingB.json().pendingLinkId);

      expect(lost.statusCode).toBe(409);
      expect((await store.findStoredLinkedIdentity("google", "g-sub-1"))?.accountId).toBe(a.accountId);
    });
  });

  describe("entitlements at the callback", () => {
    it("a Discord-origin member returning through Google keeps entitlement.app_access under the start-time policy", async () => {
      const { app } = await build();
      const member = await signInWithDiscord(app);
      await linkGoogle(app, member.accessToken);

      const start = await app.inject({
        method: "POST",
        url: "/v1/oauth/google/start",
        headers: { "x-heimdall-app-secret": "bifrost-secret" },
        payload: {
          appSlug: "bifrost",
          mode: "sign_in",
          returnTo: "https://bifrost.gamecult.org/auth/heimdall/complete",
          entitlementPolicy: DISCORD_POLICY,
        },
      });
      expect(start.statusCode).toBe(201);
      const startFlow = await launchWithRedirect(app, start.json());
      const url = startFlow.url;
      fakeGoogle({ nonceFrom: () => url.searchParams.get("nonce") ?? undefined });
      const done = await callbackGoogle(app, startFlow);

      expect(done.statusCode).toBe(201);
      expect(done.json().claimSet.facts).toContain("entitlement.app_access");
    });

    it("without a start-time policy the other identities grant nothing", async () => {
      const { app } = await build();
      const member = await signInWithDiscord(app);
      await linkGoogle(app, member.accessToken);

      const start = await startGoogle(app, undefined, "sign_in");
      const startFlow = await launchWithRedirect(app, start.json());
      const url = startFlow.url;
      fakeGoogle({ nonceFrom: () => url.searchParams.get("nonce") ?? undefined });
      const done = await callbackGoogle(app, startFlow);

      expect(done.statusCode).toBe(201);
      expect(done.json().claimSet.facts).not.toContain("entitlement.app_access");
    });
  });

  it("leaves the six existing providers minting on first login", async () => {
    const { app, store } = await build();
    await signInWithDiscord(app);
    expect(accountCount(store)).toBe(1);
  });
});

describe("an invite grant lets Bifrost's sign-in start mint the first Google account", () => {
  const RETURN = "https://bifrost.gamecult.org/auth/heimdall/complete";

  function startGrant(app: FastifyInstance, extra: Record<string, unknown> = {}, headers: Record<string, string> = BIFROST_APP) {
    return app.inject({
      method: "POST",
      url: "/v1/oauth/google/start",
      headers,
      payload: { appSlug: "bifrost", mode: "sign_in", returnTo: RETURN, firstLoginGrant: "invite", ...extra },
    });
  }

  async function googleCallback(app: FastifyInstance, start: { json(): never }, claims?: Record<string, unknown>) {
    const flow = await launchWithRedirect(app, start.json());
    fakeGoogle({ nonceFrom: () => flow.url.searchParams.get("nonce") ?? undefined, ...(claims ? { claims } : {}) });
    return { flow, done: await callbackGoogle(app, flow) };
  }

  const auditEvents = (store: InMemoryStore) =>
    [...(store as unknown as { auditEvents: Map<string, { eventType: string; eventPayloadJson?: unknown }> }).auditEvents.values()];

  it("google_first_login_without_grant_refused: no grant, identity_not_linked, nothing minted", async () => {
    const { app, store } = await build();
    const start = await startGoogle(app, undefined, "sign_in");
    const { done } = await googleCallback(app, start);
    expect([done.statusCode, done.json().error]).toEqual([403, "identity_not_linked"]);
    expect(accountCount(store)).toBe(0);
  });

  it("google_first_login_with_bifrost_grant_mints: one account, the identity linked to it, audited", async () => {
    const { app, store } = await build();
    const start = await startGrant(app);
    expect(start.statusCode).toBe(201);
    const { done } = await googleCallback(app, start);
    expect(done.statusCode).toBe(201);
    expect(accountCount(store)).toBe(1);
    expect((await store.findStoredLinkedIdentity("google", "g-sub-1"))?.accountId).toBe(done.json().account.id);
    const minted = auditEvents(store).filter((e) => e.eventType === "account_minted_by_grant");
    expect(minted.map((e) => e.eventPayloadJson)).toEqual([{ provider: "google", appSlug: "bifrost" }]);
  });

  it("a granted state is single-use: replaying the callback mints nothing more", async () => {
    const { app, store } = await build();
    const start = await startGrant(app);
    const { flow } = await googleCallback(app, start);
    const again = await callbackGoogle(app, flow);
    expect(again.statusCode).toBeGreaterThanOrEqual(400);
    expect(accountCount(store)).toBe(1);
  });

  it("grant_from_other_app_refused: an app whose profile may not grant gets first_login_grant_refused", async () => {
    const { app, store } = await build();
    const res = await app.inject({
      method: "POST",
      url: "/v1/oauth/discord/start",
      headers: { "x-heimdall-app-secret": "repixelizer-secret" },
      payload: { appSlug: "repixelizer", mode: "sign_in", returnTo: "https://repixelizer.gamecult.org/app/", firstLoginGrant: "invite" },
    });
    expect([res.statusCode, res.json().error]).toEqual([400, "first_login_grant_refused"]);
    // Another app's secret on Bifrost's start is no Bifrost caller.
    const other = await startGrant(app, {}, { "x-heimdall-app-secret": "repixelizer-secret" });
    expect(other.statusCode).toBe(401);
    expect(accountCount(store)).toBe(0);
  });

  it("grant_without_app_caller_refused: a public start with firstLoginGrant is refused", async () => {
    const { app, store } = await build();
    for (const headers of [{}, { "x-heimdall-app-secret": "wrong" }]) {
      const res = await startGrant(app, {}, headers);
      expect(res.statusCode, JSON.stringify(headers)).toBeGreaterThanOrEqual(400);
      expect(res.json().authorizationUrl).toBeUndefined();
    }
    // An app that does not require a caller is still refused: a grant is a start only the app itself may make.
    const open = await app.inject({
      method: "POST",
      url: "/v1/oauth/discord/start",
      payload: { appSlug: "repixelizer", mode: "sign_in", returnTo: "https://repixelizer.gamecult.org/app/", firstLoginGrant: "invite" },
    });
    expect([open.statusCode, open.json().error]).toEqual([401, "app_auth_required"]);
    expect(accountCount(store)).toBe(0);
  });

  it("refuses a grant on link mode and a grant value other than invite", async () => {
    const { app } = await build();
    const { accessToken } = await signInWithDiscord(app);
    const link = await app.inject({
      method: "POST",
      url: "/v1/oauth/google/start",
      headers: { ...BIFROST_APP, authorization: `Bearer ${accessToken}` },
      payload: { appSlug: "bifrost", mode: "link", returnTo: RETURN, firstLoginGrant: "invite" },
    });
    expect([link.statusCode, link.json().error]).toEqual([400, "first_login_grant_refused"]);
    expect((await startGrant(app, { firstLoginGrant: "admin" })).statusCode).toBe(400);
  });

  it("grant_ignored_for_existing_account: a Google identity already held signs in to its account, no second account", async () => {
    const { app, store } = await build();
    const { accessToken, accountId } = await signInWithDiscord(app);
    await linkGoogle(app, accessToken);
    const start = await startGrant(app);
    const { done } = await googleCallback(app, start);
    expect(done.statusCode).toBe(201);
    expect(done.json().account.id).toBe(accountId);
    expect(accountCount(store)).toBe(1);
    expect(auditEvents(store).some((e) => e.eventType === "account_minted_by_grant")).toBe(false);
  });

  it("a grant never attaches an identity to an existing account: a new sub mints its own account and an held sub is never moved", async () => {
    const store = new InMemoryStore();
    const first = await build(store, "discord-1");
    const a = await signInWithDiscord(first.app, "discord-1");
    await linkGoogle(first.app, a.accessToken);
    const second = await build(store, "discord-2");
    const b = await signInWithDiscord(second.app, "discord-2");
    const start = await startGrant(second.app);
    const { done } = await googleCallback(second.app, start, { sub: "g-sub-new" });
    expect(done.statusCode).toBe(201);
    expect(done.json().account.id).not.toBe(a.accountId);
    expect(done.json().account.id).not.toBe(b.accountId);
    expect((await store.findStoredLinkedIdentity("google", "g-sub-1"))?.accountId).toBe(a.accountId);
    expect((await store.findStoredLinkedIdentity("google", "g-sub-new"))?.accountId).toBe(done.json().account.id);
  });

  it("grant_tampered_state_refused: a first_login_grant added to a signed state fails verification", async () => {
    const { app, store } = await build();
    const plain = await startGoogle(app, undefined, "sign_in");
    const [head, body, sig] = stateOf(plain.json()).split(".");
    const payload = JSON.parse(Buffer.from(body!, "base64url").toString());
    const forged = [head, Buffer.from(JSON.stringify({ ...payload, first_login_grant: "invite" })).toString("base64url"), sig].join(".");
    const launched = await app.inject({ method: "GET", url: `/v1/oauth/google/launch?state=${encodeURIComponent(forged)}` });
    expect(launched.statusCode).toBe(400);
    expect(launched.headers.location).toBeUndefined();
    const cb = await app.inject({ method: "GET", url: `/v1/oauth/google/callback?code=g-code&state=${encodeURIComponent(forged)}` });
    expect(cb.statusCode).toBeGreaterThanOrEqual(400);
    expect(accountCount(store)).toBe(0);
  });
});

describe("ghostlight admits Google over the private command plane, and the Dungeon's invite is the only grant", () => {
  const RETURN = "https://yggdrasil.gamecult.org/ghostlight/";
  let seq = 0;

  async function buildGhostlight() {
    const store = new InMemoryStore();
    const cfg = config();
    const app = await buildApp({ config: cfg, store, oauthRuntimes: { discord: discordRuntime("discord-1", "Person") } });
    apps.push(app);
    const plane = await startHeimdallPrivateCommandPlane(app, cfg);
    planes.push(plane);
    return { app, store, plane };
  }

  /** One sealed command to the plane as Ghostlight's own runtime; the opened receipt, or the transport status when refused. */
  async function command(plane: { endpoint: string }, operation: string, contentSchema: string, payload: Record<string, unknown>) {
    const id = `gl-${++seq}`;
    const envelope = sealPrivateEnvelope({ appSlug: "ghostlight", operation, contentSchema, idempotencyKey: id, secret: GHOSTLIGHT_SECRET, payload });
    const response = await invokeCultNetOperation(
      plane.endpoint,
      {
        schemaVersion: "cultnet.operation_request.v0" as const,
        messageId: id,
        serviceId: "heimdall.private.commands",
        operation,
        payloadSchema: "heimdall.private_command_envelope.v1",
        payloadEncoding: "messagepack-base64" as const,
        payload: Buffer.from(encode(envelope)).toString("base64"),
        sourceRuntimeId: "yggdrasil-ghostlight",
      },
      { runtimeId: "yggdrasil-ghostlight" }
    );
    if (response.status !== "accepted") return { status: response.status, receipt: undefined };
    const wire = decode(Buffer.from(response.payload, "base64")) as HeimdallPrivateEnvelope;
    return { status: response.status, receipt: openPrivateEnvelope(wire, GHOSTLIGHT_SECRET) as Record<string, unknown> };
  }

  const begin = (plane: { endpoint: string }, payload: Record<string, unknown>) =>
    command(plane, "heimdall.auth.begin", "heimdall.auth_begin_command.v1", { mode: "sign_in", returnTo: RETURN, ...payload });
  const complete = (plane: { endpoint: string }, handle: unknown) =>
    command(plane, "heimdall.auth.complete", "heimdall.auth_complete_command.v1", { handle });

  /** Begin google as Ghostlight, walk the browser to Google and back, and return the callback answer plus the attempt handle. */
  async function googleSignIn(app: FastifyInstance, plane: { endpoint: string }, payload: Record<string, unknown>, claims?: Record<string, unknown>) {
    const started = await begin(plane, { provider: "google", ...payload });
    expect(started.status).toBe("accepted");
    const receipt = started.receipt as { handle: string; navigation: { url: string } };
    const flow = await launchWithRedirect(app, { authorizationUrl: receipt.navigation.url });
    fakeGoogle({ nonceFrom: () => flow.url.searchParams.get("nonce") ?? undefined, ...(claims ? { claims } : {}) });
    return { handle: receipt.handle, done: await callbackGoogle(app, flow) };
  }

  const auditEvents = (store: InMemoryStore) =>
    [...(store as unknown as { auditEvents: Map<string, { eventType: string; eventPayloadJson?: unknown }> }).auditEvents.values()];
  const attemptCount = (store: InMemoryStore) => (store as unknown as { authAttempts: Map<string, unknown> }).authAttempts.size;
  const capabilitiesOf = (receipt: Record<string, unknown> | undefined) =>
    decodeJwt(String(receipt?.accessToken)).payload.capabilities as string[];

  it("a first Google sign-in under the Dungeon's invite grant mints one account, audits it, and the claim carries app_access", async () => {
    const { app, store, plane } = await buildGhostlight();
    const { handle, done } = await googleSignIn(app, plane, { firstLoginGrant: "invite" });
    expect(done.statusCode, done.body).toBe(201);
    expect(accountCount(store)).toBe(1);
    const minted = auditEvents(store).filter((e) => e.eventType === "account_minted_by_grant");
    expect(minted.map((e) => e.eventPayloadJson)).toEqual([{ provider: "google", appSlug: "ghostlight" }]);
    const completion = (await complete(plane, handle)).receipt;
    expect(completion).toMatchObject({ status: "authenticated", handle });
    expect(capabilitiesOf(completion)).toContain("app_access");
  });

  it("a first Google sign-in with no live grant is refused identity_not_linked and mints nothing", async () => {
    const { app, store, plane } = await buildGhostlight();
    for (const extra of [{}, { firstLoginGrant: null }]) {
      const { handle, done } = await googleSignIn(app, plane, extra);
      expect([done.statusCode, done.json().error]).toEqual([403, "identity_not_linked"]);
      expect(auditEvents(store).some((e) => e.eventType === "account_minted_by_grant")).toBe(false);
      expect((await complete(plane, handle)).receipt?.status).toBe("denied");
    }
    expect(accountCount(store)).toBe(0);
  });

  it("a returning Google identity signs in to its own account with or without the grant, and the grant attaches nothing", async () => {
    const { app, store, plane } = await buildGhostlight();
    const first = await googleSignIn(app, plane, { firstLoginGrant: "invite" });
    const accountId = first.done.json().account.id;
    for (const extra of [{}, { firstLoginGrant: "invite" }]) {
      const again = await googleSignIn(app, plane, extra);
      expect(again.done.statusCode, again.done.body).toBe(201);
      expect(again.done.json().account.id).toBe(accountId);
    }
    // A different Google subject under the grant is its own new account; the held one is never moved.
    const other = await googleSignIn(app, plane, { firstLoginGrant: "invite" }, { sub: "g-sub-2" });
    expect(other.done.json().account.id).not.toBe(accountId);
    expect((await store.findStoredLinkedIdentity("google", "g-sub-1"))?.accountId).toBe(accountId);
    expect(accountCount(store)).toBe(2);
    expect(auditEvents(store).filter((e) => e.eventType === "account_minted_by_grant")).toHaveLength(2);
  });

  it("discord begins and refreshes with no entitlement policy, and the claim carries app_access", async () => {
    const { app, plane } = await buildGhostlight();
    const started = await begin(plane, { provider: "discord" });
    expect(started.status).toBe("accepted");
    const receipt = started.receipt as { handle: string; navigation: { url: string } };
    const flow = await launchFlow(app, { authorizationUrl: receipt.navigation.url });
    const callback = await app.inject({
      method: "GET",
      url: `/v1/oauth/discord/callback?code=c&state=${encodeURIComponent(flow.state)}`,
      headers: { cookie: flow.cookie },
    });
    expect(callback.statusCode, callback.body).toBe(201);
    const completion = (await complete(plane, receipt.handle)).receipt;
    expect(completion?.status).toBe("authenticated");
    expect(capabilitiesOf(completion)).toContain("app_access");
    const refreshed = await command(plane, "heimdall.auth.refresh", "heimdall.auth_refresh_command.v1", { refreshToken: completion?.refreshToken });
    expect(refreshed.receipt).toMatchObject({ schema: "heimdall.auth_refresh_receipt.v1", status: "authenticated" });
    expect(capabilitiesOf(refreshed.receipt)).toContain("app_access");
  });

  it("a public ghostlight start, with no secret or the wrong one, is refused app_auth_required for every provider", async () => {
    const { app, store } = await buildGhostlight();
    for (const provider of ["google", "discord"]) {
      for (const headers of [{}, { "x-heimdall-app-secret": "wrong" }, { "x-heimdall-app-secret": "bifrost-secret" }]) {
        const res = await app.inject({
          method: "POST",
          url: `/v1/oauth/${provider}/start`,
          headers,
          payload: { appSlug: "ghostlight", mode: "sign_in", returnTo: RETURN },
        });
        expect([res.statusCode, res.json().error], `${provider} ${JSON.stringify(headers)}`).toEqual([401, "app_auth_required"]);
        expect(res.json().authorizationUrl).toBeUndefined();
      }
    }
    // The same start with a grant is no easier without the app's secret.
    const granted = await app.inject({
      method: "POST",
      url: "/v1/oauth/google/start",
      payload: { appSlug: "ghostlight", mode: "sign_in", returnTo: RETURN, firstLoginGrant: "invite" },
    });
    expect([granted.statusCode, granted.json().error]).toEqual([401, "app_auth_required"]);
    expect(accountCount(store)).toBe(0);
    expect(attemptCount(store)).toBe(0);
  });

  it("a begin whose firstLoginGrant is anything but 'invite' is refused before any attempt or state is minted", async () => {
    const { plane, store } = await buildGhostlight();
    for (const bad of ["yes", "admin", true, 1, {}]) {
      const res = await begin(plane, { provider: "google", firstLoginGrant: bad });
      expect(res.status, JSON.stringify(bad)).not.toBe("accepted");
    }
    expect(attemptCount(store)).toBe(0);
  });

  it("a grant on link mode is refused by startOAuthFlow's gate, not smuggled past it", async () => {
    const { plane } = await buildGhostlight();
    const res = await begin(plane, { provider: "google", mode: "link", firstLoginGrant: "invite" });
    expect(res.status).not.toBe("accepted");
  });

  it("other apps are unchanged: repixelizer's public start still opens and its grant is still first_login_grant_refused", async () => {
    const { app } = await buildGhostlight();
    const open = await app.inject({
      method: "POST",
      url: "/v1/oauth/discord/start",
      payload: { appSlug: "repixelizer", mode: "sign_in", returnTo: "https://repixelizer.gamecult.org/app/" },
    });
    expect(open.statusCode).toBe(201);
    const granted = await app.inject({
      method: "POST",
      url: "/v1/oauth/discord/start",
      headers: { "x-heimdall-app-secret": "repixelizer-secret" },
      payload: { appSlug: "repixelizer", mode: "sign_in", returnTo: "https://repixelizer.gamecult.org/app/", firstLoginGrant: "invite" },
    });
    expect([granted.statusCode, granted.json().error]).toEqual([400, "first_login_grant_refused"]);
  });
});
