import {
  evaluateCapabilityRules,
  type CapabilityDefinition,
  type CapabilityMode,
} from "./capability-rules.js";
import { type AppSlug, type LinkedIdentityInput, type OAuthConnectionBinding, type OAuthEntitlementPolicy, type OAuthMode, type Provider } from "./contracts.js";
import { entitlementFacts, grantFacts, identityFacts } from "./facts.js";

export type { CapabilityDefinition, CapabilityMode };

export interface ClaimEvaluationContext {
  accountId: string;
  facts: Set<string>;
  identities: LinkedIdentityInput[];
}

/**
 * An app's auth profile. Entirely data.
 *
 * It used to carry an evaluateSharedCapabilities function beside a sharedRule
 * string that described what the function did — two representations of one rule,
 * free to drift, and the reason a profile could not arrive at runtime. Every
 * rule was a disjunction over a closed vocabulary, so anyOf now carries it and
 * evaluation is a free function over the data.
 */
export interface AppProfile {
  slug: AppSlug;
  displayName: string;
  profileVersion: string;
  identityProviders: Provider[];
  entitlementSources: Provider[];
  managedConnectionProviders: Provider[];
  capabilities: CapabilityDefinition[];
  /**
   * Origins `returnTo` may land on for this app. A caller-chosen returnTo is
   * where the browser handoff page postMessages the completion payload
   * (src/browser-handoff.ts), so an unlisted origin is an exfiltration
   * primitive, not a convenience. Compared by URL origin, not prefix.
   */
  allowedReturnOrigins: readonly string[];
  /**
   * Some apps require the caller to supply an entitlement policy of a
   * specific kind on every begin/refresh (ghostlight's caller-owned Discord
   * role gate). Data instead of a per-slug branch in the private command
   * plane; absent for apps with no such requirement.
   */
  requiredEntitlementPolicyKind?: OAuthEntitlementPolicy["kind"];
  /**
   * The app binds browser completion to its own pending attempt, and the
   * binding is the secrecy of the attempt nonce, which rides readable in the
   * signed (not encrypted) state's return_to. If anyone could start a flow for
   * this app, whoever learned a victim's nonce could mint a completion bound
   * to it and sign the victim's browser in as themselves (login CSRF, finding
   * known-nonce-login-csrf). So a start for this app is refused unless the
   * caller is this app's authenticated caller: only the app can mint its own
   * state. Absent for apps whose browser starts are public by design.
   */
  startRequiresAppCaller?: boolean;
  /**
   * The app decides who is invited. Its authenticated sign_in start may carry
   * `firstLoginGrant: "invite"`, which lets a provider that otherwise requires a
   * link (Google) mint the account for an identity no account holds. The grant
   * never attaches an identity to an existing account. Absent for every app that
   * may not grant.
   */
  mayGrantFirstLogin?: true;
  /**
   * The app may assert, with its secret and a member's live bearer, that the
   * member just passed a factor the app itself checked (POST
   * /v1/apps/{app}/step-up). Heimdall cannot see that factor and trusts the
   * app, so the grant is explicit per app and closed per method: only these
   * labels may be asserted, and they end up in the claim's step_up_method.
   * Absent for every app that may not assert.
   */
  stepUpAssertion?: { methods: readonly string[] };
  /**
   * The app may move linked identities between two accounts it holds proofs
   * for (POST /v1/apps/{app}/identity-moves). `accountProofMethods` are the
   * asserted step_up_method labels that prove a whole account rather than one
   * login; each must be one of stepUpAssertion.methods. Absent: the app may not move.
   */
  identityMoves?: { accountProofMethods: readonly string[] };
}

/** The membership signal shared by every app that gates on GameCult membership. */
const gameCultMembership = [
  entitlementFacts.appAccess,
  grantFacts.globalMember,
  grantFacts.appAccess,
];

const repixelizerProfile: AppProfile = {
  slug: "repixelizer",
  displayName: "Repixelizer",
  profileVersion: "2026-04-26.1",
  identityProviders: ["discord", "patreon"],
  entitlementSources: ["discord", "patreon"],
  managedConnectionProviders: [],
  allowedReturnOrigins: ["https://repixelizer.gamecult.org"],
  capabilities: [
    {
      key: "app_access",
      mode: "shared",
      summary: "May load the protected hosted GUI.",
      anyOf: gameCultMembership,
    },
    {
      key: "queue_submit",
      mode: "shared",
      summary: "May create a repixelizer job.",
      anyOf: ["app_access"],
    },
    {
      key: "job_read_own",
      mode: "hybrid",
      summary: "May read own job state, event stream, and final output.",
      localRequirement: "Host app must combine app_access with job ownership.",
    },
    {
      key: "job_cancel_own",
      mode: "hybrid",
      summary: "May cancel own queued or running job.",
      localRequirement: "Host app must combine app_access with job ownership.",
    },
    {
      key: "admin_access",
      mode: "shared",
      summary: "May inspect grant/admin surfaces.",
      anyOf: [grantFacts.operator, grantFacts.adminAccess],
    },
  ],
};

const streampixelsProfile: AppProfile = {
  slug: "streampixels",
  displayName: "StreamPixels",
  profileVersion: "2026-10-19",
  identityProviders: ["twitch", "youtube"],
  entitlementSources: [],
  managedConnectionProviders: ["twitch", "youtube", "joystick"],
  allowedReturnOrigins: ["https://streampixels.gamecult.org"],
  capabilities: [
    {
      key: "viewer_access",
      mode: "shared",
      summary: "Authenticated viewer session for control-plane surfaces.",
      anyOf: [identityFacts.authenticated],
    },
    {
      key: "creator_access",
      mode: "hybrid",
      summary: "Creator-scoped route access.",
      localRequirement:
        "Host app must combine authenticated session claims with local creator membership.",
    },
    {
      key: "creator_admin",
      mode: "hybrid",
      summary: "Creator-scoped write/admin access.",
      localRequirement:
        "Host app must combine authenticated session claims with local creator admin membership.",
    },
    {
      key: "operator_access",
      mode: "shared",
      summary: "Global operator access.",
      anyOf: [grantFacts.operator],
    },
  ],
};

const bifrostProfile: AppProfile = {
  slug: "bifrost",
  displayName: "Bifrost",
  profileVersion: "2026-11-04",
  identityProviders: ["discord", "patreon", "google"],
  entitlementSources: ["discord", "patreon"],
  managedConnectionProviders: [],
  allowedReturnOrigins: ["https://bifrost.gamecult.org"],
  startRequiresAppCaller: true,
  mayGrantFirstLogin: true,
  stepUpAssertion: { methods: ["bifrost-passkey", "bifrost-email-code"] },
  // A passkey proves the account; an email code proves an inbox, which is one login's worth at most.
  identityMoves: { accountProofMethods: ["bifrost-passkey"] },
  capabilities: [
    {
      key: "member_access",
      mode: "shared",
      summary: "May enter the Bifrost member alpha through a Heimdall-verified GameCult membership signal.",
      anyOf: gameCultMembership,
    },
  ],
};

const ghostlightProfile: AppProfile = {
  slug: "ghostlight",
  displayName: "Ghostlight Dungeon",
  profileVersion: "2026-08-22",
  identityProviders: ["discord"],
  entitlementSources: ["discord"],
  managedConnectionProviders: [],
  allowedReturnOrigins: ["https://yggdrasil.gamecult.org"],
  requiredEntitlementPolicyKind: "discord_role_access",
  capabilities: [
    {
      key: "app_access",
      mode: "shared",
      summary: "May enter Ghostlight Dungeon after Heimdall verifies the app-supplied GameCult Discord role policy.",
      anyOf: gameCultMembership,
    },
    {
      key: "campaign_play",
      mode: "hybrid",
      summary: "May play campaigns owned by the authenticated Ghostlight account.",
      localRequirement: "Ghostlight must combine app_access with local campaign ownership.",
    },
  ],
};

/**
 * Profiles that ship with Heimdall. This is the whole set: runtime app
 * registration (POST /v1/apps, and the `registered_apps` table it fed) was
 * deleted with the caller-identity cut (R21.3) after Soul showed it was
 * unreachable dead code — every HTTP route already enumerates these four
 * slugs in its own JSON schema, so a registered row could never be resolved
 * from a request. A future app with a genuine dynamic-registration need adds
 * that back as a designed, authenticated feature, not by resurrecting this.
 */
export const builtInAppProfiles: Record<AppSlug, AppProfile> = {
  repixelizer: repixelizerProfile,
  streampixels: streampixelsProfile,
  bifrost: bifrostProfile,
  ghostlight: ghostlightProfile,
};

export const appProfiles = builtInAppProfiles;

export function getAppProfile(appSlug: AppSlug): AppProfile | undefined {
  // Own keys only. `GET /v1/apps/:appSlug` is the one profile route without a
  // slug enum, so a bare index answered 200 for `__proto__`, `constructor` and
  // every other Object.prototype key.
  if (!Object.hasOwn(appProfiles, appSlug)) {
    return undefined;
  }
  return appProfiles[appSlug];
}

/** Shared capabilities the account holds for this app, from the profile's rules. */
export function evaluateSharedCapabilities(profile: AppProfile, context: ClaimEvaluationContext): string[] {
  return evaluateCapabilityRules(profile.capabilities, context.facts);
}

export function serializeAppProfile(profile: AppProfile): Record<string, unknown> {
  return {
    slug: profile.slug,
    displayName: profile.displayName,
    profileVersion: profile.profileVersion,
    identityProviders: profile.identityProviders,
    entitlementSources: profile.entitlementSources,
    managedConnectionProviders: profile.managedConnectionProviders,
    capabilities: profile.capabilities,
  };
}

/**
 * Whether the profile admits this provider for this mode. The role lists
 * decide: `sign_in` and `link` mint viewer identity, so they take only
 * `identityProviders`; a provider that is only a managed connection (Joystick)
 * can never sign anyone in or link. `connect` takes either list:
 * `managedConnectionProviders` for creator credentials, and
 * `identityProviders` because Bifrost and its siblings already connect their
 * identity providers. A provider in neither list is refused before any redirect.
 */
export function admitsProviderForMode(profile: AppProfile, provider: Provider, mode: OAuthMode): boolean {
  return mode === "connect"
    ? profile.managedConnectionProviders.includes(provider) || profile.identityProviders.includes(provider)
    : profile.identityProviders.includes(provider);
}

/**
 * Whether `returnTo` may be handed back to the browser for this app. Origin
 * comparison only (scheme + host + port) — the allowlist names an app's
 * origin once rather than every path it might redirect to. An unparseable
 * URL is refused rather than throwing.
 */
export function isAllowedReturnOrigin(profile: AppProfile, returnTo: string): boolean {
  try {
    return profile.allowedReturnOrigins.includes(new URL(returnTo).origin);
  } catch {
    return false;
  }
}

/**
 * A connection target names something: at least one letter or number that is
 * not a default-ignorable code point (the Hangul and Khmer fillers are letters
 * that render as nothing). An allowlist, so marks, private-use, unassigned and
 * surrogate code points and symbols cannot stand in for a name. The one
 * definition the start gate and the callback mint both use.
 */
export function isUsableConnectionTarget(targetId: string): boolean {
  return /(?![\p{Default_Ignorable_Code_Point}])[\p{L}\p{N}]/u.test(targetId);
}

/**
 * What a completed OAuth callback may mint, decided at the callback from the
 * signed state's mode and the provider's role in the profile (the start gate
 * is only an early refusal). `viewer_session`: the provider is one of the
 * profile's `identityProviders`, so the completion signs the account in with
 * the profile's capabilities. `custody_only`: a `connect` for a provider that
 * is only a managed connection (Joystick on StreamPixels), bound to a creator
 * target, stores the creator credential and mints a claim with no capabilities
 * and no refresh token. Without a creator binding it is `refused`, as is any
 * other combination. The start gate asks this same question, so an unbound
 * connect never reaches a redirect.
 */
export type CallbackMint = "viewer_session" | "custody_only" | "refused";

export function callbackMint(
  profile: AppProfile,
  provider: Provider,
  mode: OAuthMode,
  connection: OAuthConnectionBinding | null | undefined
): CallbackMint {
  if (profile.identityProviders.includes(provider)) {
    return "viewer_session";
  }
  return mode === "connect" &&
    profile.managedConnectionProviders.includes(provider) &&
    connection?.kind === "creator" &&
    isUsableConnectionTarget(connection.targetId)
    ? "custody_only"
    : "refused";
}
