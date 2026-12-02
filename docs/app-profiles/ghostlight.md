# Ghostlight Dungeon Access Profile

Ghostlight Dungeon uses Heimdall's private CultNet authentication commands and
the `gamecult.heimdall.access` Eve plugin. Heimdall owns provider OAuth,
persistent attempts, local account identity, entitlement evaluation, signed
access claims, completion redemption, refresh, and exact-session revocation. Ghostlight verifies claims
locally and owns app sessions, campaigns, campaign membership, current campaign
selection, and every world mutation.

## App identity

- `app_slug`: `ghostlight`
- public URL: `https://yggdrasil.gamecult.org/ghostlight/`
- identity providers: Discord and Google
- access rule: Heimdall authenticates; `app_access` is `identity.authenticated`.
  Who may play is the Dungeon's account catalog and its one-time invites, not a
  Discord role. No Discord role policy is required of begin or refresh, and one
  a caller still sends is evaluated by nobody for this app
- starts: every start is app-authenticated (`startRequiresAppCaller`); a public
  start without the app secret is `401 app_auth_required`
- first Google sign-in: Google is linked-identity only, so a `sub` no account
  holds is refused (`identity_not_linked`) unless the begin carried
  `firstLoginGrant: "invite"`, which the Dungeon sends only for an invite its
  catalog holds live. The grant mints a Heimdall account for a new `sub`; it
  never attaches to or moves an existing account

## Capabilities

- `app_access`: shared capability; every authenticated identity has it, and
  admission is the Dungeon's catalog
- `campaign_play`: hybrid capability; Ghostlight must also prove that the
  authenticated account owns the selected campaign

The browser never carries provider tokens or a completion code. The access
plugin stores only an opaque attempt handle. Ghostlight redeems that handle over
the encrypted loopback command plane, verifies the resulting `aud=ghostlight`
claim against Heimdall JWKS, and establishes app-local campaign authority.
Short-lived local access continues without a Heimdall round trip. Scheduled
refresh re-evaluates nothing app-specific; explicit logout
revokes both Ghostlight's local session and the matching Heimdall refresh
custody record.
