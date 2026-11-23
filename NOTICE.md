# Third-party components and licensing

This project uses or is based on the following upstream projects. Check their
repositories for the exact license texts and keep the required notices.

| Component | Used for | Upstream |
|---|---|---|
| impacket | DPAPI parsing, `impacket-dpapi`, `LSASecrets` | https://github.com/fortra/impacket |
| dploot | Yandex Browser support | https://github.com/zblurx/dploot |
| python-registry | Registry hive parsing for v20 / Wi-Fi | https://github.com/williballenthin/python-registry |
| pycryptodomex | AES / DPAPI primitives | https://github.com/Legrandin/pycryptodome |
| cryptography | AES-GCM / ChaCha20 for v20 | https://github.com/pyca/cryptography |
| pyasn1 | Firefox `key4.db` parsing | https://github.com/pyasn1/pyasn1 |
| firefox_decrypt | Firefox `key3.db` / `key4.db` approach | https://github.com/unode/firefox_decrypt |

`dpapi_collector_decrypt/modules/core/firefox_core.py` follows the public
`firefox_decrypt` implementation. That project is distributed under GPLv3 —
keep its copyright/license notice and verify compatibility before choosing a
license for this repository.

Chrome App-Bound Encryption (v20) constants and format handling are based on
public research; keep the upstream attribution when redistributing.

## Project license

The project license has not been chosen yet. Before publishing, pick a license
that is compatible with the GPLv3-derived Firefox code, or replace that module
with an independently licensed implementation.
