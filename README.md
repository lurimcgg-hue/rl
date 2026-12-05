# RevonLogin (by RevonMC) - login/register + premium detection, Spigot/Paper 1.21 - 1.21.11, Java 21

Build: `mvn clean package` -> `target/RevonLogin.jar` -> `plugins/`

## How premium and cracked players are told apart (server.properties: online-mode=false)

1. **RevonAPI** (needs ProtocolLib) runs the real Mojang encryption handshake for players whose name exists at Mojang.
   A client that passes it is a verified premium owner, RevonAPI tells RevonLogin and hands over the Mojang UUID.
2. **Mojang API check (name -> UUID).** A player that was *not* verified but uses a name that exists at Mojang is an
   impersonator and is kicked (`premium.protect-unknown-premium-names`). A name unknown to Mojang is a cracked
   player: `/register` + `/login`.
3. Verified names are stored with the Mojang UUID (`accounts.yml`) and become protected.
4. Existing cracked password accounts keep working (RevonAPI policy: if a cracked player registered a name before its
   real owner ever joined, the real owner types `/premium` once).

Result: premium = no password. Cracked = password. Nobody can use a premium name without owning it.

## Online-mode servers and cracked players
With `online-mode=true` Minecraft itself rejects cracked clients before any plugin runs, so a plugin cannot let them in.
The supported way to have both: `online-mode=false` + RevonAPI + RevonLogin (premium stays Mojang-verified).
With `online-mode=true` RevonLogin simply treats everybody as premium. `cracked.allow: false` gives a premium-only
server even in offline mode.

## Setup
1. ProtocolLib build that supports your exact version (1.21.9+ / 1.21.11 needs 5.4.0 or a dev build).
2. `RevonAPI.jar` + `RevonLogin.jar` in `plugins/`; `autoRegister: true` in `plugins/RevonAPI/config.yml`,
   `premiumUuid: false` recommended (players keep their UUID and data).

## Commands
`/register`, `/login` | OP (`revonlogin.admin`): `/renlogin unregister <name>`, `/renlogin pass <name> <newpass>`,
`/renlogin info <name>`, `/renpremium <name>`

## Security notes
- Players stay frozen/blocked until the decision is made; unknown state = locked (fail closed).
- Wrong passwords lock the *name* (`security.lockout-seconds`), re-joining does not reset it.
- PBKDF2-SHA256 (120k iterations) with a random salt per password.
- Mojang down? `api.on-error: KICK` (secure default) or `ALLOW` (treat as cracked).
