# Self-host Heya Relay

The standalone v1 relay uses an account file to admit hosts and paired clients.
Enable cloud accounts if your Heya build connects through account sign-in and
the v2 relay. Both modes use the same TLS reverse proxy.

## Build and run

Install Go 1.27.3 or later. From the relay source directory, run:

```sh
mkdir -p dist
go build -o dist/heya-relay ./cmd/heya-relay
HEYA_RELAY_ACCOUNTS=./accounts.json ./dist/heya-relay
```

In another shell, check `curl -f http://127.0.0.1:18790/healthz`. This checks
the listener. For v1, add an account as described below before connecting a host.

## Run with systemd

On Linux, install the binary and prepare a system account and state directory:

```sh
sudo install -m 0755 dist/heya-relay /usr/local/bin/heya-relay
sudo useradd --system --user-group --no-create-home heya-relay
sudo install -d -m 0750 -o heya-relay -g heya-relay /var/lib/heya-relay
```

Save this as `/etc/systemd/system/heya-relay.service`:

```ini
[Unit]
Description=Heya Relay
After=network.target

[Service]
User=heya-relay
Group=heya-relay
WorkingDirectory=/var/lib/heya-relay
Environment=HEYA_RELAY_LISTEN=127.0.0.1:18790
Environment=HEYA_RELAY_ACCOUNTS=/var/lib/heya-relay/accounts.json
ExecStart=/usr/local/bin/heya-relay
Restart=on-failure
UMask=0077

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now heya-relay
```

## Terminate TLS with nginx

Point your relay DNS name at the nginx server and obtain a certificate for
that name. Replace `relay.example.com` and the certificate paths with yours.
Place the `map` and `server` blocks in nginx's `http` context.

```nginx
map $http_upgrade $heya_connection {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name relay.example.com;
    ssl_certificate     /etc/ssl/relay.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/relay.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:18790;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $heya_connection;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
        proxy_buffering off;
    }
}
```

Run `sudo nginx -t` and reload nginx. Check
`curl -f https://relay.example.com/healthz` with your relay hostname.

## Connect the host and Heya

For standalone v1:

1. Run `heya app relay` on the host. It generates a relay identity and prints
   the account record with token hashes. Add that record under `accounts` in
   the server's account file so the relay service can read it. See the
   [account file format](protocol.md#中转端).
2. In the host's Heya configuration, set `app.relay.url` to
   `wss://relay.example.com` and restart the host daemon. Use the base URL
   without a trailing slash or a WebSocket endpoint path.
3. Pair Heya with the host using the normal pairing flow, then choose the
   relay connection in Heya. On an already paired client with direct access,
   Heya can fetch updated relay details over the existing connection. The
   host dials `/v1/host` and Heya dials `/v1/client` on the same relay.

For account-based v2, set `HEYA_NODE=intl`, provision the cluster key and
configure a sign-in provider below. Configure the host and Heya build to use
the same HTTPS cloud node. The host and Mac client accept
`HEYA_CLOUD_NODES=intl=https://relay.example.com`. For mobile builds set
`HEYA_CLOUD_NODES` in the iOS build configuration or `heyaCloudINTL` in the
Android Gradle configuration. Sign in on Heya for Mac, then use its add-computer flow to get a join code
and the Mac's public key. Run the join command on the host using those values:

```sh
heya app cloud join "<join code>" --trust "<Heya Mac public key>" --api https://relay.example.com
```

Sign in to the same account on each Heya client that should reach the host.
Enable the invitation requirement if registration is restricted.

## Environment variables

Paths default to the process working directory when relative. Secret files
must be readable by the service and deny group and other permissions
(for example, mode `0600`). The server trims leading and trailing whitespace
when reading secrets.

| Variable | Behavior |
|---|---|
| `HEYA_RELAY_LISTEN` | HTTP listen address. Defaults to `127.0.0.1:18790`. |
| `HEYA_RELAY_ACCOUNTS` | Standalone v1 account file. Defaults to `accounts.json`. |
| `HEYA_RELAY_DUMP` | Optional file for hex dumps of up to the first 64 bytes of relayed binary frames. Leave unset to disable. |
| `HEYA_RELAY_REPORTS` | Optional directory for crash reports and feedback. Enables `POST /v1/reports`. |
| `HEYA_NODE` | Enables cloud accounts, v2 relay and v3 peer sessions when set. Use `intl` or `cn` for the cloud node identity. |
| `HEYA_CLOUD_DIR` | Cloud state directory. Defaults to `cloud`. |
| `HEYA_CLOUD_REBUILD` | Set to `1` to rebuild the local cloud store from the configured peer. Required to resume an interrupted rebuild. |
| `HEYA_CLUSTER_KEY_FILE` | Required for cloud mode. File containing a key of at least 32 bytes. Both nodes use the same key. |
| `HEYA_PUBLIC_URL` | Public base HTTPS URL, such as `https://relay.example.com`. Required if OAuth is enabled. |
| `HEYA_RESEND_FROM` | Enables Resend for email codes when set. Example sender is `Heya <no-reply@example.com>`. |
| `HEYA_RESEND_KEY_FILE` | File containing the Resend API key. |
| `HEYA_DAILY_CODES` | Positive limit on codes sent per node per UTC day. Defaults to 500. |
| `HEYA_SMTP_HOST` | Enables SMTP for email codes when set. Takes precedence over Resend. |
| `HEYA_SMTP_PORT` | SMTP port. Defaults to `465`. |
| `HEYA_SMTP_USER` | SMTP username. |
| `HEYA_SMTP_PASSWORD_FILE` | File containing the SMTP password. |
| `HEYA_SMTP_FROM` | SMTP sender address. |
| `HEYA_GITHUB_CLIENT_ID` | Enables GitHub OAuth when set. |
| `HEYA_GITHUB_SECRET_FILE` | File containing the GitHub OAuth client secret. |
| `HEYA_GOOGLE_CLIENT_ID` | Enables Google OAuth when set. |
| `HEYA_GOOGLE_SECRET_FILE` | File containing the Google OAuth client secret. |
| `HEYA_INVITES` | Set to `required` to restrict new accounts to invited users. |
| `HEYA_REVIEW_EMAIL` | Optional reviewer sign-in email. Leave unset to disable fixed-code sign-in. |
| `HEYA_REVIEW_CODE_FILE` | File containing the fixed reviewer code (minimum 12 bytes after trimming). Required when reviewer sign-in is enabled. |
| `HEYA_RELAY_COURSES` | Optional directory for course downloads. Download logs go into `course-downloads` under the cloud state directory. |
| `HEYA_ADMINS` | Comma-separated cloud account IDs allowed to administer invites and accounts. |
| `HEYA_NODES_FILE` | Optional file containing the node directory returned by the cloud API. |
| `HEYA_PEER_URL` | Optional HTTPS base URL of the other cloud node. Enables replication. |
| `HEYA_PEER_SECRET_FILE` | File containing the shared peer authentication secret, at least 32 bytes. Required with `HEYA_PEER_URL`. |
| `HEYA_PEER_PUSH` | Set to `1` for push replication to the peer when configured. |
