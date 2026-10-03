# LINK-Device — pile LINK v2 pour microcontrôleurs (STM32)

Implémentation C99 du protocole **LINK v2** côté appareil, compatible avec le
SDK client [.NET LINK-Client](https://github.com/LOGDrakon/LINK-Client) et
rétro-compatible avec les clients LINK v1.

- Spécification du protocole : [`docs/LINK_Protocol_v2.md`](docs/LINK_Protocol_v2.md)
- Guide de portage STM32 : [`docs/PORTING_STM32.md`](docs/PORTING_STM32.md)

## Fonctionnalités

| | |
|---|---|
| Transports | USB CDC, UART (DMA), **Wi-Fi** (module ESP32/ESP8266 ESP-AT : TCP + découverte UDP + mDNS), **BLE** (STM32WB natif, ou module BLE-UART transparent) |
| Tramage | v1 texte (`LINK\x1f…\0`) + v2 binaire (COBS, séquence, CRC-16), détection automatique |
| Sécurité | identité ECDSA P-256 par device, poignée de main ECDH éphémère, AES-128-GCM, anti-rejeu, mot de passe stocké sous forme de vérificateur PBKDF2, temporisation anti force brute persistante, reset usine |
| Multi-canal | une session indépendante par canal (USB + BLE + plusieurs clients TCP en même temps) |
| Mémoire | aucune allocation dynamique dans la pile LINK ; tailles configurables |
| Crypto | interface `link_crypto.h`, backend mbedTLS (2.28/3.x) fourni — remplaçable par PKA/AES matériel ou cmox |

## Arborescence

```
link/include/link/   API publique (link.h), configuration, interface port & crypto
link/src/            cœur du protocole (tramage, session, commandes standard)
link/crypto/         backend mbedTLS + HKDF / comparaisons à temps constant
ports/stm32/         HAL STM32Cube : RNG, UID, flash, UART DMA, USB CDC, ESP-AT, STM32WB BLE
ports/posix/         port hôte (Linux/macOS) pour tests et simulation
examples/stm32_nucleo/  intégration type dans un projet CubeMX
examples/host_device/   simulateur : le vrai code C exposé en TCP / UDP / PTY série
tools/linkctl.py     client v2 indépendant en Python (diagnostic, provisioning)
tests/               tests unitaires + stubs HAL pour vérifier la compilation des ports
```

## Démarrage rapide (hôte, sans matériel)

```bash
sudo apt install libmbedtls-dev cmake          # macOS : brew install mbedtls cmake
cmake -S . -B build && cmake --build build
./build/link_tests                             # tests unitaires
./build/link_host_device --pty                 # device simulé : TCP 5000, UDP 47800, port série virtuel
```

Puis, depuis un autre terminal :

```bash
pip install cryptography
python tools/linkctl.py discover
python tools/linkctl.py --tcp 127.0.0.1:5000 info
python tools/linkctl.py --tcp 127.0.0.1:5000 setpwd monSecret        # provisioning
python tools/linkctl.py --tcp 127.0.0.1:5000 --password monSecret call SETLED ON
```

Ou avec le SDK .NET (`LINK-Client`, exemple `LINK.Example.Console.SecureV2`).

## Utilisation dans un firmware

```c
#include "link/link.h"

static void on_gettemp(link_request_t *req, void *user)
{
    link_reply_begin(req);
    link_reply_argf(req, "%.1f", read_temperature());
    link_reply_end(req);
}

static const link_command_t cmds[] = {
    { "GETTEMP", on_gettemp, LINK_CMD_PUBLIC },   /* sans mot de passe */
    { "SETLED",  on_setled,  0 },                 /* AUTH obligatoire  */
};

static const link_device_config_t cfg = {
    .app_id = "DRAGON", .model = "Dragon-STM32", .fw_version = "2.0.0",
    .commands = cmds, .command_count = 2,
};

link_device_init(&dev, &cfg);
link_stm32_uart_init(&uart, &huart2, &dev, "UART");
while (1) {
    link_stm32_uart_poll(&uart);
}
```

Un handler qui ne répond pas explicitement renvoie automatiquement `OK`.
Les évènements non sollicités s'envoient avec `link_send_event()` (chiffrés si
une session est ouverte).

## Cycle de vie de la sécurité

1. **Premier démarrage** : génération de la clé d'identité (RNG matériel), le
   device n'est **pas provisionné** (`PROV=0`).
2. **Provisioning** : le premier client ouvre une session chiffrée et envoie
   `SETPWD` (ou injection en usine via `link_device_set_password_verifier`).
   Notez l'empreinte `FP=` (affichée par `GETV`/`DISCOVER`) sur l'étiquette.
3. **Utilisation** : `HELLO` → `AUTH` → commandes, tout est chiffré.
4. **Reset usine** : bouton maintenu au démarrage (exemple fourni) ou `FRESET`
   authentifié.

### Check-list production

- [ ] RNG matériel actif (sinon `LINK_STM32_NO_RNG` + source d'entropie externe)
- [ ] Zone flash LINK réservée dans le `.ld`
- [ ] Protection en lecture **RDP niveau 1** (ou 2) activée
- [ ] Pile ≥ 4 Ko et tas mbedTLS ≥ 8 Ko (voir `ports/stm32/mbedtls_config_link.h`)
- [ ] `LINK_V1_APP_COMMANDS 0` si aucun client v1 ne doit piloter un device neuf
- [ ] Empreinte du device imprimée / affichée pour l'épinglage côté client

## Licence

Apache-2.0 — voir [`LICENSE`](LICENSE).
