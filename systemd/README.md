# Linux service deployment

The units run each service under its own account. Install a root-owned checkout under `/opt/unified-gateway` and install the dependencies in its `.venv` as described in the project README. Choose another install location by adapting the unit paths before installation. Keep the application, interpreter, and their parent directories outside writable user homes.

The following commands assume a fresh Debian/Ubuntu host with systemd and Python 3.12. Run them as an administrator from the installed repository. `init-site` creates new keys and refuses to replace an existing site.

```sh
systemd-sysusers "$PWD/systemd/accounts.conf"
systemd-tmpfiles --create "$PWD/systemd/directories.conf"
UNIFIED_GATEWAY_CONFIG_DIR=/etc/unified-gateway .venv/bin/python bin/init-site
install -m 0644 systemd/collector.example.json /etc/unified-gateway/collector.json
chmod 0755 /etc/unified-gateway
```

Edit `/etc/unified-gateway/gateway.env`. Set the model URLs and, if necessary, their exact advertised IDs. Use the following absolute values for the four local directories so that they match the units' filesystem permissions.

```ini
PRIMARY_STATE_DIR=/var/lib/unified-gateway/primary
PRIMARY_RUNTIME_DIR=/run/unified-gateway/primary
INBOUND_RUNTIME_DIR=/run/unified-gateway/inbound
OUTBOUND_RUNTIME_DIR=/run/unified-gateway/outbound
```

Keep the control listener on loopback. If you change its port, update `collector.json` to match. The site file contains non-secret endpoint addresses and model IDs. Keep the generated `credentials/` directory mode 0700 and its files mode 0600. systemd supplies per-service credentials through `LoadCredential`. Preserve `primary.env` with the ledger across restarts; it contains the identity of the ledger export. Give a new, empty ledger its own epoch.

```sh
.venv/bin/python bin/probe-endpoints.py --config /etc/unified-gateway/gateway.env --output /etc/unified-gateway/endpoint-contracts.json
chmod 0644 /etc/unified-gateway/gateway.env /etc/unified-gateway/endpoint-contracts.json
install -m 0644 systemd/*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now unified-gateway-primary.service
curl --fail --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:8081/health
systemctl enable --now unified-gateway-inbound.service
curl --fail --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:8000/health
```

Use the ports selected in `gateway.env` for the health checks. After changing a model address or ID, run the probe again before restarting services. Refreshing a regular contract file preserves its public read permission and retains group read access when the group stays the same.

## Optional services

Enable a service with `systemctl enable --now UNIT` when you need the corresponding feature.

| Unit | Configuration |
| --- | --- |
| `unified-gateway-lifecycle-collector.service` | The supplied `collector.json` reads event metadata from Primary's authenticated loopback export. |
| `unified-gateway-outbound.service` | Primary performs normal Outbound review directly. To also submit shadow reviews to this Unix-socket service, add `P2_SHADOW_ENABLED=1` to the existing `/etc/unified-gateway/primary.env` and restart Primary. |
| `unified-gateway-raw-archive.service` | To capture request or response bodies, set `GATEWAY_RAW_ARCHIVE_SOCKET=/run/unified-gateway-raw-archive/capture.sock` in `/etc/unified-gateway/inbound.env` or the existing `primary.env` for each producer you choose, then restart those producers. The archive has no automatic deletion. Set storage limits and retention procedures, and protect its decryption key separately. |
