## Perfil NightMare

Esta implantação atende a frota NightMare. Gateways e dispositivos usam a função `nmnw`, que permite publicar e assinar em todos os tópicos de aplicação, mas nunca acessar `$CONTROL`. Crie clientes de gateway com `provision-client.sh <usuario> nmnw`, ou neste console com a função `nmnw`.

Firmware que guarda as credenciais em `creds.h` precisa do host, da porta, do certificado da CA e do usuário e senha do cliente:

```c
#define MQTT_HOST "{{host}}"
#define MQTT_PORT {{port}}
#define MQTT_USER "<usuario>"
#define MQTT_PASS "<senha>"
```

### Tópicos e funções com namespace

O NightMare está migrando para tópicos com namespace, `nm/<namespace>/...`, em que o id do namespace segue `[a-z][a-z0-9-]{0,15}`. O broker é compartilhado com serviços que não são NightMare; por isso as funções e usuários NightMare levam o prefixo `nm-` e os tópicos ficam sob `nm/`:

| Função | Tópicos | Quem a possui |
| --- | --- | --- |
| `nmnw` | `#` (tudo, exceto tópicos `$`) | gateways e dispositivos legados em tópicos sem prefixo, e o backend NightMare durante a migração |
| `nm-backend` | `nm/#` | o backend NightMare (criada por `setup-roles.sh nightmare`) |
| `nm-<ns>` | `nm/<ns>/#` | os gateways e dispositivos do namespace `<ns>`; criada depois pelo backend pela API de administração, não pelo perfil |

Cada função recebe publicar, assinar e receber no seu filtro de tópico. Um dispositivo do namespace `home` recebe a função `nm-home` e só alcança `nm/home/#`.

**Migração.** `nmnw` permanece até que todos os dispositivos tenham migrado para tópicos com namespace: os dispositivos em campo mantêm as credenciais legadas e o acesso a `#`, e nada muda para eles. Durante a migração o usuário do backend tem `nmnw` (`#` legado) e `nm-backend`. Quando o último dispositivo migrar, remova `nmnw` do usuário do backend e exclua a função.

**Token de administração do backend.** O backend cria funções e clientes de namespace pela API de administração com um token restrito a nomes e tópicos NightMare (veja a seção de tokens da documentação da API):

```sh
mqtt-admin token new --name nightmare-backend \
  --scopes mqtt.clients.read+mqtt.clients.write+mqtt.credentials.rotate+mqtt.clients.delete+mqtt.roles.read+mqtt.roles.write \
  --prefix nm- --topics nm/ --expires 2027-12-31
```

Com ele o backend só gerencia clientes e funções chamados `nm-...` e só concede tópicos sob `nm/`. Não vê nem altera usuários ou funções de outros serviços, não concede `#` nem tópicos `$` e não toca em `nmnw` (sem o prefixo `nm-`).
