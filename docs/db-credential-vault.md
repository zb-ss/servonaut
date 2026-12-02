# Database credential vault

*Solo and Teams plans — requires a configured [secret store](../README.md#secrets-management-solo).*

Give the database introspection tools (`db_processlist`, `db_top_queries`) the
credentials your apps already use, without ever putting a password in your
config or in an AI agent's context. Servonaut scans a server for the DB
credentials its applications already have on disk, stages them **server-side**,
and — on one confirmation — stores the password in your secret vault under a
per-site label. From then on the tools resolve the credential **by name**, with
no re-SSH and no plaintext in the model context.

## How it works

1. **Scan** a server (read-only). Servonaut looks for the credentials an app
   already ships with and parses them locally:
   - `.env` / `.env.local` / `.env.production` — `DATABASE_URL` (and
     environment-suffixed variants like `DATABASE_URL_PROD` /
     `DATABASE_URL_STAGING`), plus `DB_*`, `POSTGRES_*`, `MYSQL_*` fields
   - `wp-config.php` (WordPress), `configuration.php` (Joomla), `env.php`
     (Magento)
   - `docker-compose*.yml` / `compose*.yaml` — DB credentials in `environment:`
     blocks, resolving `${VAR}` references against a co-located `.env`
   - Root-owned config files are read with a non-interactive `sudo -n` fallback
     (read-only) so **containerized stacks whose `.env` isn't world-readable**
     are still discovered.
2. **Review** the redacted candidates. Only masked previews (`pw=****xyz`) and
   the connection shape (`engine user@host:port/db`) are shown — the plaintext
   password stays in server-side staging and is never rendered.
3. **Label** the credential. Each site gets a label derived from its config path
   (e.g. `shop.example.com`). You can accept it, edit it, or clear it for a
   single/default DB. Give each site on a multi-DB box its own label — including
   separate labels for a prod vs. staging DB on the same site.
4. **Store.** The password goes to your secret vault (name `db/<instance>/<label>`);
   the non-secret connection metadata (`user`, `host`, `port`, `engine`,
   `database`) goes to `~/.servonaut/config.json`. The two are recombined at
   connect time.

## Using stored credentials

Once stored, the introspection tools resolve the credential by name — no
password argument, no re-scan:

```
db_processlist(instance_id)                    # single DB on the instance
db_processlist(instance_id, app="shop")        # pick a site when several exist
db_top_queries(instance_id, app="shop.example.com")
```

`app=` matches loosely (exact → unique prefix → unique substring). When an
instance has several DBs and you omit `app`, the tool lists the stored sites so
you can name one.

## Scanning, coverage & management

- **Scan a server:** click an instance → **Scan DB** (`d`). Already-vaulted
  sites are flagged on re-scan.
- **From the command line:** `servonaut db setup <instance>` lists what it
  found by number and stores your pick in one step (`--yes` stores everything,
  `--pick 1,3` stores by number, `--manual` lets you type the details instead
  of scanning). The CLI prints neither the password nor its masked preview.
  See the [CLI reference](cli-reference.md#servonaut-db-setup).
- **Coverage view:** **Secrets → DB coverage** lists one row per server and
  site (Server · Status · Site · Profile · Secret · In store). A summary line
  reads "<n> with stored credentials · <n> missing · <n> total", and each row's
  status is "credentials stored", "no database set up" or "credentials
  missing", so you can see which servers still need attention across the fleet:
  - Press `s` (**Scan selected**) to run a DB credential scan for the highlighted server row.
  - Press `f` (**Scan fleet**) to launch a fleet-wide DB credential scan across all instances.
- **Remove:** press `d` on a coverage row to remove a stored credential, with an
  optional "also delete the secret from the vault" toggle.

## Security model

- **The scan is read-only.** The on-box command only lists and reads config
  files (`find` + `sed`, plus a read-only `sudo -n` fallback). It never writes.
- **The password never enters an AI agent's context.** Candidates are held in
  server-side staging; agents and the audit trail only ever see the masked
  preview and the opaque staging token. A staging token expires after 15
  minutes (`mcp.db_staging_ttl_seconds`), and at most 50 are held at once
  (`mcp.db_staging_max_tokens`, oldest dropped first); an expired token's
  password is dropped from memory, so scan again to re-stage it.
- **Each credential belongs to the scanned server.** It is stored under that
  server's instance id (`db/<instance-id>[/<site>]`), never under the DB host,
  so two servers whose apps both use `localhost` keep separate secrets. Naming
  a different server when saving is allowed, but the result carries a warning.
- **Only the password is encrypted in the vault.** The username, host, port, and
  database name are non-secret connection metadata kept in local config; if you
  open the vault entry on its own you'll see a password with no username by
  design.
