import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { appSlugs, providers, type AppSlug, type Provider } from "./contracts.js";

export interface ProviderClientConfig {
  clientId?: string;
  clientSecret?: string;
}

export interface StorageConfig {
  backend: "memory" | "postgres";
  databaseUrl?: string;
  applySchemaOnStartup: boolean;
}

export interface HeimdallConfig {
  serviceName: string;
  host: string;
  port: number;
  privateCommandHost?: string;
  privateCommandPort?: number;
  workspaceRoot: string;
  dataRoot: string;
  cultCachePath: string;
  idunnWriteLeasePath?: string | undefined;
  idunnRuntimeBundlePath?: string | undefined;
  publicBaseUrl: string;
  issuer: string;
  daemonId: string;
  idunnRudpHealth: string | undefined;
  idunnHealthContract: string;
  odinCultMeshUri?: string;
  providerHealthIdentityPath: string;
  sessionTtlSeconds: number;
  refreshTtlSeconds: number;
  stateTtlSeconds: number;
  completionTtlSeconds: number;
  signingPrivateKeyPath?: string;
  bootstrapSigningPrivateKeyOnMissing: boolean;
  signingKeyId?: string;
  tokenEncryptionKeyBase64?: string;
  appSharedSecrets: Partial<Record<AppSlug, string>>;
  appRuntimeIds?: Partial<Record<AppSlug, string[]>>;
  appBackendCallbacks: Partial<Record<AppSlug, string[]>>;
  bifrostPatronSupportEndpoint?: string;
  bifrostPatronSupportSecret?: string;
  storage: StorageConfig;
  providers: Record<Provider, ProviderClientConfig>;
}

/** Secret inputs read via `readSecretInput` (as `NAME_FILE` under Idunn, or legacy plaintext `NAME`). */
export const SECRET_ENV_NAMES: readonly string[] = [
  "GC_ACCESS_DATABASE_URL",
  "GC_ACCESS_TOKEN_ENCRYPTION_KEY_BASE64",
  "GC_ACCESS_BIFROST_PATRON_SUPPORT_SECRET",
  ...providers.map((provider) => `GC_ACCESS_PROVIDER_${provider.toUpperCase()}_CLIENT_SECRET`),
  ...appSlugs.map((appSlug) => `GC_ACCESS_APP_${appSlug.toUpperCase()}_SHARED_SECRET`),
];

const NON_SECRET_ENV_NAMES: readonly string[] = [
  "HOST",
  "PORT",
  "GAMECULT_IDUNN_CANDIDATE_BIND",
  "GAMECULT_IDUNN_PROCESS_WRITE_LEASE",
  "GAMECULT_IDUNN_RUNTIME_BUNDLE",
  "GC_ACCESS_BASE_URL",
  "GC_ACCESS_ISSUER",
  "GC_ACCESS_DATA_ROOT",
  "GC_ACCESS_STORAGE_BACKEND",
  "GC_ACCESS_PRIVATE_COMMAND_HOST",
  "GC_ACCESS_PRIVATE_COMMAND_PORT",
  "GC_ACCESS_CULTCACHE_PATH",
  "GC_ACCESS_IDUNN_DAEMON",
  "GC_ACCESS_IDUNN_RUDP_HEALTH",
  "GC_ACCESS_IDUNN_HEALTH_CONTRACT",
  "GC_ACCESS_PROVIDER_HEALTH_IDENTITY_PATH",
  "GC_ACCESS_SESSION_TTL_SECONDS",
  "GC_ACCESS_REFRESH_TTL_SECONDS",
  "GC_ACCESS_STATE_TTL_SECONDS",
  "GC_ACCESS_COMPLETION_TTL_SECONDS",
  "GC_ACCESS_SIGNING_PRIVATE_KEY_BOOTSTRAP",
  "GC_ACCESS_APPLY_SCHEMA_ON_STARTUP",
  "GC_ACCESS_ODIN_CULTMESH_URI",
  "GC_ACCESS_SIGNING_PRIVATE_KEY_PATH",
  "GC_ACCESS_SIGNING_KEY_ID",
  "GC_ACCESS_BIFROST_PATRON_SUPPORT_ENDPOINT",
  ...providers.map((provider) => `GC_ACCESS_PROVIDER_${provider.toUpperCase()}_CLIENT_ID`),
  ...appSlugs.map((appSlug) => `GC_ACCESS_APP_${appSlug.toUpperCase()}_BACKEND_CALLBACK_URLS`),
  ...appSlugs.map((appSlug) => `GC_ACCESS_APP_${appSlug.toUpperCase()}_RUNTIME_IDS`),
];

/** Canonical environment variable names read by `loadConfig` (using `*_FILE` for secrets). */
export const ENV_NAMES: readonly string[] = [
  ...NON_SECRET_ENV_NAMES,
  ...SECRET_ENV_NAMES.map((name) => `${name}_FILE`),
];

function trimTrailingSlash(value: string): string {
  return value.replace(/\/+$/, "");
}

/**
 * Distance from a candidate's assigned HTTP port to its private command port.
 * Large enough that the derived ports cannot land inside the route's candidate
 * range and collide with another generation's HTTP listener.
 */
const PRIVATE_COMMAND_PORT_OFFSET = 1000;

function readInt(envValue: string | undefined, fallback: number): number {
  if (!envValue) {
    return fallback;
  }

  const parsed = Number.parseInt(envValue, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function readBoolean(envValue: string | undefined, fallback: boolean): boolean {
  if (!envValue) {
    return fallback;
  }

  const normalized = envValue.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) {
    return true;
  }

  if (["0", "false", "no", "off"].includes(normalized)) {
    return false;
  }

  return fallback;
}

/**
 * Parse `GAMECULT_IDUNN_CANDIDATE_BIND`, the loopback socket Idunn assigns to
 * a candidate incarnation. Returns undefined when unset, so a developer run
 * and a plain systemd unit keep using HOST/PORT.
 *
 * Loopback is required: the candidate is reached through Idunn's route, never
 * directly. A non-loopback or zero-port value means the launch inputs are
 * wrong, and starting anyway would expose an unrouted generation.
 */
function readIdunnCandidateBind(
  value: string | undefined
): { host: string; port: number } | undefined {
  if (!value) {
    return undefined;
  }

  const separator = value.lastIndexOf(":");
  if (separator <= 0) {
    throw new Error(`GAMECULT_IDUNN_CANDIDATE_BIND is not host:port: ${value}`);
  }

  const host = value.slice(0, separator).replace(/^\[|\]$/g, "");
  const port = Number(value.slice(separator + 1));

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`GAMECULT_IDUNN_CANDIDATE_BIND has no usable port: ${value}`);
  }

  if (host !== "127.0.0.1" && host !== "::1" && host !== "localhost") {
    throw new Error(`GAMECULT_IDUNN_CANDIDATE_BIND must be loopback: ${value}`);
  }

  return { host, port };
}

/**
 * Read one secret input. Its value lives in a file named by `NAME_FILE`: under
 * Idunn that is a systemd credential, so the value never enters a binding, a
 * unit, a plan or the process environment. One trailing newline is stripped.
 *
 * LEGACY SHIM, deleted with the legacy EnvironmentFile unit (secret-files
 * Cut 5): when `NAME_FILE` is absent, the plaintext `NAME` is read instead.
 * Setting both is refused, so one input has one owner. Under Idunn the recipe
 * declares only the `_FILE` names, so the plaintext form cannot be bound there.
 *
 * `NAME_FILE` must be an absolute path, and a value that is empty or only
 * whitespace is refused: a blank secret is a misconfiguration, never "unset".
 *
 * Errors name only the variable and an error code. They never carry the path,
 * a value or a file's contents: Idunn admits any string for a declared name, so
 * a secret bound into a `_FILE` slot by mistake would otherwise be printed.
 */
export function readSecretInput(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const fileVariable = `${name}_FILE`;
  const filePath = env[fileVariable];
  const plaintext = env[name];

  if (filePath !== undefined && plaintext !== undefined) {
    throw new Error(`${name} and ${fileVariable} are both set; set only ${fileVariable}.`);
  }

  let value: string;
  let source: string;
  if (filePath === undefined) {
    if (plaintext === undefined) {
      return undefined;
    }
    value = plaintext;
    source = name;
  } else {
    if (!path.isAbsolute(filePath)) {
      throw new Error(`${fileVariable} is not an absolute path.`);
    }
    try {
      value = readFileSync(filePath, "utf8").replace(/\r?\n$/, "");
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? "read error";
      throw new Error(`${fileVariable} could not be read (${code}).`);
    }
    source = fileVariable;
  }

  if (value.trim() === "") {
    throw new Error(`${source} is empty.`);
  }
  return value;
}

function readProviderConfig(env: NodeJS.ProcessEnv, provider: Provider): ProviderClientConfig {
  const prefix = `GC_ACCESS_PROVIDER_${provider.toUpperCase()}`;
  const config: ProviderClientConfig = {};
  const clientId = env[`${prefix}_CLIENT_ID`];
  const clientSecret = readSecretInput(env, `${prefix}_CLIENT_SECRET`);

  if (clientId) {
    config.clientId = clientId;
  }

  if (clientSecret) {
    config.clientSecret = clientSecret;
  }

  return config;
}

function readList(envValue: string | undefined): string[] {
  return envValue?.split(",").map((entry) => entry.trim()).filter(Boolean) ?? [];
}

function readOptionalString(envValue: string | undefined): string | undefined {
  const value = envValue?.trim();
  return value ? value : undefined;
}

/**
 * `--state-root PATH`, the directory Idunn assigns for this target's persistent
 * state. Idunn owns that location: the recipe declares state slots relative to
 * it and the operator binding supplies the absolute path, so the service is
 * told rather than choosing. Absent outside Idunn, where GC_ACCESS_DATA_ROOT
 * and the repo-local default still apply.
 */
function readStateRootArgument(argv: readonly string[]): string | undefined {
  const index = argv.indexOf("--state-root");
  if (index === -1) {
    return undefined;
  }

  const value = argv[index + 1];
  if (!value || value.startsWith("--")) {
    throw new Error("--state-root requires a path");
  }

  if (!path.isAbsolute(value)) {
    throw new Error(`--state-root must be absolute: ${value}`);
  }

  return value;
}

export function loadConfig(
  env: NodeJS.ProcessEnv = process.env,
  argv: readonly string[] = process.argv.slice(2)
): HeimdallConfig {
  const sourceRoot = fileURLToPath(new URL("../", import.meta.url));
  const workspaceRoot = path.resolve(sourceRoot, "..");
  const stateRootArgument = readStateRootArgument(argv);
  // Where Heimdall listens and what Heimdall advertises are two different
  // authorities, and Idunn is the reason they must not be conflated. Under
  // Idunn a candidate and the incumbent run at once, so the candidate is told
  // which loopback socket to take; that address is ephemeral by design. The
  // advertised base URL builds the OAuth callback registered with each
  // provider, and cannot move.
  const candidateBind = readIdunnCandidateBind(env.GAMECULT_IDUNN_CANDIDATE_BIND);
  const host = candidateBind?.host ?? env.HOST ?? "127.0.0.1";
  const port = candidateBind?.port ?? readInt(env.PORT, 4100);

  if (candidateBind && !env.GC_ACCESS_BASE_URL) {
    throw new Error(
      "GC_ACCESS_BASE_URL is required when GAMECULT_IDUNN_CANDIDATE_BIND is set: " +
        "deriving the public base URL from an Idunn candidate socket would advertise " +
        "an ephemeral port as the provider-registered OAuth callback."
    );
  }

  const publicBaseUrl = trimTrailingSlash(env.GC_ACCESS_BASE_URL ?? `http://${host}:${port}`);
  const issuer = trimTrailingSlash(env.GC_ACCESS_ISSUER ?? publicBaseUrl);
  const dataRoot =
    stateRootArgument ?? env.GC_ACCESS_DATA_ROOT ?? path.join(workspaceRoot, ".heimdall-data");
  const databaseUrl = readSecretInput(env, "GC_ACCESS_DATABASE_URL");
  const storageBackend =
    env.GC_ACCESS_STORAGE_BACKEND === "postgres" || databaseUrl ? "postgres" : "memory";
  const providersConfig = Object.fromEntries(
    providers.map((provider) => [provider, readProviderConfig(env, provider)])
  ) as Record<Provider, ProviderClientConfig>;
  const appSharedSecrets = Object.fromEntries(
    appSlugs
      .map((appSlug) => {
        const envKey = `GC_ACCESS_APP_${appSlug.toUpperCase()}_SHARED_SECRET`;
        return [appSlug, readSecretInput(env, envKey)];
      })
      .filter(([, value]) => Boolean(value))
  ) as Partial<Record<AppSlug, string>>;
  const appBackendCallbacks = Object.fromEntries(
    appSlugs
      .map((appSlug) => {
        const envKey = `GC_ACCESS_APP_${appSlug.toUpperCase()}_BACKEND_CALLBACK_URLS`;
        return [appSlug, readList(env[envKey])];
      })
      .filter(([, value]) => Array.isArray(value) && value.length > 0)
  ) as Partial<Record<AppSlug, string[]>>;
  const appRuntimeIds = Object.fromEntries(
    appSlugs
      .map((appSlug) => {
        const envKey = `GC_ACCESS_APP_${appSlug.toUpperCase()}_RUNTIME_IDS`;
        return [appSlug, readList(env[envKey])];
      })
      .filter(([, value]) => Array.isArray(value) && value.length > 0)
  ) as Partial<Record<AppSlug, string[]>>;

  const config: HeimdallConfig = {
    serviceName: "heimdall",
    host,
    port,
    privateCommandHost: env.GC_ACCESS_PRIVATE_COMMAND_HOST ?? "127.0.0.1",
    // The private command plane is a second listener belonging to the same
    // generation as the HTTP one, so under Idunn its port has to move with the
    // candidate too. A fixed port makes two generations impossible: the
    // candidate collides with the incumbent on bind and the deployment dies
    // before it can warm. Offsetting from the assigned candidate port keeps
    // each generation's pair together and keeps the published command-boundary
    // endpoint truthful, since it reads this same value.
    privateCommandPort: candidateBind
      ? candidateBind.port + PRIVATE_COMMAND_PORT_OFFSET
      : readInt(env.GC_ACCESS_PRIVATE_COMMAND_PORT, 4101),
    workspaceRoot,
    dataRoot,
    idunnWriteLeasePath: env.GAMECULT_IDUNN_PROCESS_WRITE_LEASE,
    idunnRuntimeBundlePath: env.GAMECULT_IDUNN_RUNTIME_BUNDLE,
    cultCachePath: env.GC_ACCESS_CULTCACHE_PATH ?? path.join(dataRoot, "cultcache", "heimdall.service.cc"),
    publicBaseUrl,
    issuer,
    daemonId: env.GC_ACCESS_IDUNN_DAEMON ?? "yggdrasil-heimdall",
    idunnRudpHealth: readOptionalString(env.GC_ACCESS_IDUNN_RUDP_HEALTH),
    idunnHealthContract: env.GC_ACCESS_IDUNN_HEALTH_CONTRACT ?? "heimdall.cultnet-rudp-provider-health",
    providerHealthIdentityPath:
      env.GC_ACCESS_PROVIDER_HEALTH_IDENTITY_PATH ?? path.join(dataRoot, "provider-health-identity.cc"),
    sessionTtlSeconds: readInt(env.GC_ACCESS_SESSION_TTL_SECONDS, 3600),
    refreshTtlSeconds: readInt(env.GC_ACCESS_REFRESH_TTL_SECONDS, 60 * 60 * 24 * 30),
    stateTtlSeconds: readInt(env.GC_ACCESS_STATE_TTL_SECONDS, 600),
    completionTtlSeconds: readInt(env.GC_ACCESS_COMPLETION_TTL_SECONDS, 300),
    bootstrapSigningPrivateKeyOnMissing: readBoolean(env.GC_ACCESS_SIGNING_PRIVATE_KEY_BOOTSTRAP, false),
    appSharedSecrets,
    appRuntimeIds,
    appBackendCallbacks,
    storage: {
      backend: storageBackend,
      applySchemaOnStartup: readBoolean(env.GC_ACCESS_APPLY_SCHEMA_ON_STARTUP, true),
    },
    providers: providersConfig,
  };

  const odinCultMeshUri = readOptionalString(env.GC_ACCESS_ODIN_CULTMESH_URI);
  if (odinCultMeshUri) {
    config.odinCultMeshUri = odinCultMeshUri;
  }

  // The signing key path follows the secret reader's rules: it must be
  // absolute, and no error repeats it. An operator moving off the deleted
  // inline PEM input who binds the key text here would otherwise have the
  // private key printed back into the journal.
  const signingPrivateKeyPath = env.GC_ACCESS_SIGNING_PRIVATE_KEY_PATH;
  if (signingPrivateKeyPath) {
    if (!path.isAbsolute(signingPrivateKeyPath)) {
      throw new Error("GC_ACCESS_SIGNING_PRIVATE_KEY_PATH is not an absolute path.");
    }
    config.signingPrivateKeyPath = signingPrivateKeyPath;
  }

  if (env.GC_ACCESS_SIGNING_KEY_ID) {
    config.signingKeyId = env.GC_ACCESS_SIGNING_KEY_ID;
  }

  const tokenEncryptionKeyBase64 = readSecretInput(env, "GC_ACCESS_TOKEN_ENCRYPTION_KEY_BASE64");
  if (tokenEncryptionKeyBase64) {
    config.tokenEncryptionKeyBase64 = tokenEncryptionKeyBase64;
  }

  if (env.GC_ACCESS_BIFROST_PATRON_SUPPORT_ENDPOINT) {
    config.bifrostPatronSupportEndpoint = env.GC_ACCESS_BIFROST_PATRON_SUPPORT_ENDPOINT;
  }

  const bifrostPatronSupportSecret = readSecretInput(env, "GC_ACCESS_BIFROST_PATRON_SUPPORT_SECRET");
  if (bifrostPatronSupportSecret) {
    config.bifrostPatronSupportSecret = bifrostPatronSupportSecret;
  }

  if (databaseUrl) {
    config.storage.databaseUrl = databaseUrl;
  }

  return config;
}
