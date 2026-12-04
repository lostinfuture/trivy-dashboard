# trivy-dashboard

`trivy-dashboard` (`tvd`) scans local Docker images with Trivy and serves the results on port `9093`. It compiles to one static Go binary using only the Go standard library, rescans every image once a day, scans newly pulled, loaded, or tagged images automatically, stores reports and CycloneDX SBOMs as local files, and exposes a JSON API and MCP endpoint for scripts and LLM clients.

Do not forward port `9093` on your router. The dashboard has no login password.

## Architecture and security model

Two containers run from the same image to keep `/var/run/docker.sock` out of the web and scanner process. `trivy-dashboard` runs `tvd run`, which owns the schedule, spawns `trivy` as a child process, writes reports to `/data`, and serves the web interface on port `9093`. It never mounts the Docker socket.

`trivy-dashboard-proxy` runs `tvd proxy`. It is the only container with `/var/run/docker.sock` mounted, sits on an internal Docker network with no published ports and no internet egress, and forwards only `GET` and `HEAD` requests to a fixed allow-list of read-only Docker Engine API endpoints (`/_ping`, `/version`, `/images/json`, `/images/{name}/json`, `/images/{name}/history`, `/images/{name}/get`, `/images/get`, `/containers/json`, and `/events`). All other endpoints, write methods, connection upgrades, and non-canonical paths receive `403`.

The HTTP server rejects non-IP, non-localhost `Host` headers with `421` to block DNS rebinding. Every `POST` checks a per-process CSRF token or strict `Origin`/`Referer` match, returning `403` on mismatch and fixed `303` redirects on success. Responses use a strict Content-Security-Policy (`script-src 'self'; style-src 'self'`) with no inline scripts or styles. Both containers run as non-root users with read-only root filesystems, all Linux capabilities dropped, and `no-new-privileges:true`.

## Quick start

Check the numeric group ID of your Docker socket:

```sh
stat -c %g /var/run/docker.sock
```

Copy `.env.example` to `.env` and set `DOCKER_GID` to that number (along with `TZ` and `TVD_HOST_LABEL` if desired). Create the host directories owned by your container user (`1000:1000` by default) and start the stack:

```sh
cp .env.example .env
mkdir -p data cache updater
docker compose up -d
```

Open `http://<host>:9093/` on your LAN. On first start, the page waits while Trivy downloads the vulnerability database, then scans the images on the host.

To trigger a scan cycle from the command line:

```sh
docker exec trivy-dashboard /usr/bin/tvd scan-now
```

Pass `--wait` to block until the cycle finishes. The command exits `1` if every image in the cycle fails.

## What the dashboard shows

The overview page (`/`) leads with how many images currently used by containers have a fixable Critical or High vulnerability, followed by severity totals, schedule and database status, and an image table split into `In use` and `All` tabs. Below the image table is a cross-image summary of vulnerabilities affecting two or more active images.

Each image page (`/image/<id>`) groups findings by OS packages and language lockfiles, filters by severity, fixability, or search text, shows new and fixed findings since the previous scan, and provides raw Trivy JSON and CycloneDX SBOM downloads. Clicking any CVE or GHSA opens `/vuln/<id>` with affected images sorted with active containers first. The changes page (`/changes`) lists new and fixed findings across the last 1 to 90 days.

## Environment variables

Setting `DOCKER_HOST` on `trivy-dashboard` is rejected; use `TVD_DOCKER_HOST` with a `tcp://` address pointing at the proxy. Unknown `TVD_*` variable names stop startup so typos do not go unnoticed.

| Variable | Default | Notes |
| :--- | :--- | :--- |
| `TZ` | `UTC` | IANA timezone for schedules and timestamps |
| `TVD_LISTEN` | `0.0.0.0:9093` | HTTP bind address and port |
| `TVD_HOST_LABEL` | `this host` | Display label in the page heading (1 to 64 printable chars) |
| `TVD_DOCKER_HOST` | `tcp://trivy-dashboard-proxy:2375` | Proxy URL (`tcp://` only; `unix://` is refused) |
| `TVD_SCAN_AT` | `05:15` | Daily scan time (`HH:MM` in `TZ`) |
| `TVD_SCAN_TIMEOUT` | `20m` | Per-image Trivy timeout (`1m` to `60m`) |
| `TVD_EVENT_DEBOUNCE` | `60s` | Wait time before scanning newly pulled/tagged images (`10s` to `600s`) |
| `TVD_JAVA_DB` | `true` | Download and use Trivy's Java vulnerability database |
| `TVD_DB_MAX_AGE` | `72h` | Database age before healthcheck and banner warn (`24h` to `336h`) |
| `TVD_EXCLUDE` | empty | Comma-separated `repo:tag` glob patterns to skip |
| `TVD_INCLUDE_UNTAGGED` | `false` | Scan dangling untagged images not used by any container |
| `TVD_RETENTION_DAYS` | `90` | Days of history and change logs kept (`7` to `730`) |
| `TVD_KEEP_REPORTS` | `14` | Full compressed JSON reports kept per image (`1` to `100`) |
| `TVD_SCAN_CACHE_MAX_GB` | `5` | Max Trivy layer cache size before cleanup (`1` to `100`) |
| `TVD_LOG_LEVEL` | `info` | Structured log level (`info` or `debug`) |
| `TVD_AGENT_ACTIONS` | `false` | Allow scan and database-refresh actions through the API and MCP |
| `TRIVY_DB_REPOSITORY` | unset | Custom Trivy DB OCI repository, passed through when set |
| `TRIVY_JAVA_DB_REPOSITORY` | unset | Custom Trivy Java DB OCI repository, passed through when set |

`trivy-dashboard-proxy` reads `TVD_PROXY_LISTEN` (default `0.0.0.0:2375`), `TVD_PROXY_SOCKET` (default `/var/run/docker.sock`), and `TVD_LOG_LEVEL` (`info` or `debug`).

## CLI subcommands

| Command | Purpose |
| :--- | :--- |
| `tvd run` | Start the scheduler, Trivy supervisor, web UI, API, and MCP server (default) |
| `tvd proxy` | Start the read-only Docker Engine API allow-list proxy |
| `tvd version` | Print `tvd`, Go runtime, and bundled Trivy versions |
| `tvd healthcheck` | Exit `0` when `/run/tvd/status.json` is fresh and healthy |
| `tvd proxy-healthcheck` | Check `GET /_ping` on the local proxy |
| `tvd scan-now [--wait]` | Queue a scan cycle over `/run/tvd/ctl.sock` |
| `tvd mcp [--url URL]` | Bridge stdio MCP to a running `tvd` HTTP endpoint |
| `tvd self-test --docker-host URL <id>` | Verify vulnerability scanning and CycloneDX SBOM generation against an image ID |

## API and MCP interface

`GET /llms.txt` and `GET /api/v1/summary` are the entry points for scripts and LLM clients on the LAN. Image tags containing a slash can be queried with `GET /api/v1/image?target=repo/name:tag`. `POST /mcp` implements Streamable HTTP MCP, and `tvd mcp` bridges stdio to that endpoint over SSH or `docker exec`:

```sh
docker exec -i trivy-dashboard /usr/bin/tvd mcp
```

Scan and database-refresh actions stay disabled over the API and MCP unless `TVD_AGENT_ACTIONS=true`. Advisory text fields (`title`, `description`, `pkg_path`, and `error_tail`) come from external vulnerability feeds and image metadata and should be treated as untrusted data.

## Automatic host updates

For unattended container updates with health-gated rollback, `scripts/host/` includes `update.sh` and systemd user units (`trivy-dashboard-update.service` and `trivy-dashboard-update.timer`). The updater pulls the configured image tag, recreates the containers, waits for both healthchecks to turn healthy, and rolls back to the previous local image tag if startup fails or a container restarts. Control state stays on the host in `updater-state.json`; only a read-only display file (`updater/host-update.json`) is mounted into the dashboard.

## Scope

`trivy-dashboard` scans local Docker images for OS and language package vulnerabilities and builds CycloneDX SBOMs. It does not scan running container filesystems, host packages, secrets, misconfigurations, or licenses, does not pull or delete images, and does not send notifications.

## Development

Run unit checks locally with Go 1.27:

```sh
sh scripts/unit.sh
```

Run the isolated container smoke test against a local `tvd:dev` build:

```sh
sh scripts/smoke.sh
```

Prebuilt `linux/amd64` and `linux/arm64` images are published to `ghcr.io/lostinfuture/trivy-dashboard` (`edge` for `main`, `latest` and semver tags for releases).

## License

Licensed under the [Apache License 2.0](LICENSE). This project is independent and not affiliated with or endorsed by Aqua Security.
