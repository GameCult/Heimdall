import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { appProfiles } from "../src/app-profiles.js";
import { ENV_NAMES, SECRET_ENV_NAMES } from "../src/config.js";
import { providers } from "../src/contracts.js";
import { providerCatalog } from "../src/providers.js";

const recipe = readFileSync(new URL("../deployment/idunn/recipe.toml", import.meta.url), "utf8").replace(/\r\n/g, "\n");

function stringArray(text: string, key: string): string[] {
  const match = new RegExp(`^${key}\\s*=\\s*\\[([^\\]]*)\\]`, "m").exec(text);
  return match ? [...match[1]!.matchAll(/"([^"]+)"/g)].map((name) => name[1]!) : [];
}

const serviceSection = /^\[service\]\n([\s\S]*?)(?=^\[)/m.exec(recipe)?.[1] ?? "";
const serviceNames = new Set([
  ...stringArray(serviceSection, "optional_environment"),
  ...stringArray(serviceSection, "required_environment"),
]);
const everyDeclaredName = new Set(
  [...recipe.matchAll(/^\w+_environment\s*=\s*\[([^\]]*)\]/gm)].flatMap(
    (match) => [...match[1]!.matchAll(/"([^"]+)"/g)].map((name) => name[1]!)
  )
);

const secretShaped =
  /SECRET|PASSWORD|PASSPHRASE|TOKEN|API_KEY|PRIVATE_KEY|ENCRYPTION_KEY|SALT|CREDENTIAL|DATABASE_URL|_DSN|_PEM|HMAC/;

const notSecrets = new Set([
  "GC_ACCESS_SIGNING_PRIVATE_KEY_PATH",
  "GC_ACCESS_SIGNING_PRIVATE_KEY_BOOTSTRAP",
]);

const neverBound = new Set([
  "HOST",
  "PORT",
  "GC_ACCESS_DATA_ROOT",
  "GC_ACCESS_CULTCACHE_PATH",
  "GC_ACCESS_PROVIDER_HEALTH_IDENTITY_PATH",
  "GC_ACCESS_IDUNN_DAEMON",
]);

describe("Idunn recipe secret declarations", () => {
  it("declares every expected _FILE secret and never binds plaintext secrets", () => {
    const expectedSecretFiles = new Set([
      ...SECRET_ENV_NAMES.map((name) => `${name}_FILE`),
      ...providers.map((provider) => providerCatalog[provider].clientSecretEnv),
      ...Object.values(appProfiles).map((profile) => `GC_ACCESS_APP_${profile.slug.toUpperCase()}_SHARED_SECRET_FILE`),
    ]);

    const missingSecretFiles = [...expectedSecretFiles].filter((name) => !serviceNames.has(name));
    expect(missingSecretFiles).toEqual([]);

    const boundPlaintext = SECRET_ENV_NAMES.filter((name) => everyDeclaredName.has(name));
    expect(boundPlaintext).toEqual([]);

    const secretShapedPlaintext = [...everyDeclaredName].filter(
      (name) => secretShaped.test(name) && !name.endsWith("_FILE") && !notSecrets.has(name)
    );
    expect(secretShapedPlaintext).toEqual([]);
  });

  it("declares every config ENV_NAME except host-fixed exclusions", () => {
    const undeclared = ENV_NAMES.filter((name) => !everyDeclaredName.has(name) && !neverBound.has(name));
    expect(undeclared).toEqual([]);
  });
});
