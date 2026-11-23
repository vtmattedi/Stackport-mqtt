## NightMare profile

This deployment serves the NightMare fleet. Gateways and devices use the `nmnw` role, which lets a client publish and subscribe to every application topic but never reach `$CONTROL`. Create gateway clients with `provision-client.sh <user> nmnw`, or in this console with the `nmnw` role.

Firmware that stores its credentials in `creds.h` needs the host, the port, the CA certificate and the client's username and password:

```c
#define MQTT_HOST "{{host}}"
#define MQTT_PORT {{port}}
#define MQTT_USER "<username>"
#define MQTT_PASS "<password>"
```

### Namespaced topics and roles

NightMare is moving to namespaced topics, `nm/<namespace>/...`, where a namespace id matches `[a-z][a-z0-9-]{0,15}`. The broker is shared with services that are not NightMare, so the NightMare roles and users carry the `nm-` prefix and the topics live under `nm/`:

| Role | Topics | Who holds it |
| --- | --- | --- |
| `nmnw` | `#` (everything except `$` topics) | legacy gateways and devices on unprefixed topics, and the NightMare backend while the migration runs |
| `nm-backend` | `nm/#` | the NightMare backend (created by `setup-roles.sh nightmare`) |
| `nm-<ns>` | `nm/<ns>/#` | the gateways and devices of namespace `<ns>`; created later by the backend through the admin API, not by the profile |

Each role gets publish, subscribe and receive on its topic filter. A device of namespace `home` is given the role `nm-home`, so it can only reach `nm/home/#`.

**Migration.** `nmnw` stays until every device has moved to namespaced topics: live devices keep their legacy credentials and `#` access, and nothing changes for them. During the migration the backend user holds both `nmnw` (legacy `#`) and `nm-backend`. When the last device has moved, remove `nmnw` from the backend user and delete the role.

**Admin token for the backend.** The backend creates namespace roles and clients through the admin API with a token restricted to NightMare names and topics (see the token section of the API documentation):

```sh
mqtt-admin token new --name nightmare-backend \
  --scopes mqtt.clients.read+mqtt.clients.write+mqtt.credentials.rotate+mqtt.clients.delete+mqtt.roles.read+mqtt.roles.write \
  --prefix nm- --topics nm/ --expires 2027-12-31
```

With it the backend can manage only clients and roles named `nm-...` and only grant topics under `nm/`. It cannot see or change other services' users or roles, cannot grant `#` or `$` topics, and cannot touch `nmnw` (no `nm-` prefix).
