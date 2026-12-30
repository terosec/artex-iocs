# ARTEX IOCs — Threat Intelligence Comunitario (TeroSec)

**TLP:CLEAR** | Compilación pública de indicadores de compromiso (**IOCs**) asociados a campañas, infraestructura y artefactos de **ARTEX**, mantenida por [TeroSec](https://github.com/terosec) para ingesta directa por la comunidad de ciberseguridad (SOC, SIEM, EDR, XDR, MISP, OpenCTI, Wazuh, Microsoft Sentinel y firewalls).

> **Advertencia antes de bloquear:** No aplique bloqueos automáticos sobre indicadores de nivel `C` ni sobre entradas marcadas con `no_bloquear`. Las listas planas de `feeds/` ya excluyen automáticamente los **52 indicadores** marcados con `no_bloquear` (incluyendo propagación cruzada `ipv4` ↔ `host`).

---

## Resumen del snapshot

| Campo | Valor |
| --- | --- |
| **Última actualización de datos** | `2026-12-29` |
| **Rango temporal de reportes** | `2026-07-09` a `2026-12-29` |
| **Total de indicadores (CSV maestro)** | **8.586** únicos (`tipo` + `indicador`) |
| **Tipos de indicador** | **32** |
| **Distribución por nivel** | **A:** 1.440 · **B:** 5.235 · **C:** 1.911 |
| **Marcados `no_bloquear`** | **52** (solo *hunting* / *allowlist*) |
| **Fuentes únicas acreditadas** | **209** combinaciones de fuentes públicas |
| **Novedades del último corte (`29/12`)** | **22** indicadores |
| **SHA-256 de `ARTEX IOCs.csv`** | `807aeda4fc67a99efdfd7e836643a9eaf704c77914f05a6f77bc03c8d9cde45f` |

---

## Estructura del repositorio

```text
artex-iocs/
├── ARTEX IOCs.csv          # CSV maestro original (8.586 filas, byte-a-byte)
├── by-type/                # 32 archivos CSV separados por columna `tipo`
├── feeds/                  # Listas planas .txt (LF, deduplicadas, sin `no_bloquear`)
├── scripts/
│   └── build_feeds.py      # Generador reproducible (solo stdlib Python 3)
├── LICENSE                 # CC BY 4.0
└── README.md
```

---

## Feeds listos para ingesta (`feeds/`)

Todos los archivos `.txt` usan codificación UTF-8, saltos de línea `LF`, un indicador por línea, están deduplicados y **excluyen los indicadores marcados con `no_bloquear`**.

| Archivo | Entradas | Descripción |
| --- | ---: | --- |
| [`feeds/ipv4-nivel-a.txt`](feeds/ipv4-nivel-a.txt) | 308 | IPv4 de confianza alta (**A**), aptas como prioridad para bloqueo/alertas |
| [`feeds/ipv4-nivel-ab.txt`](feeds/ipv4-nivel-ab.txt) | 3.372 | IPv4 de confianza alta y media (**A + B**) |
| [`feeds/ipv4-nivel-b.txt`](feeds/ipv4-nivel-b.txt) | 3.064 | IPv4 de confianza media (**B**) |
| [`feeds/ipv4-nivel-c.txt`](feeds/ipv4-nivel-c.txt) | 1.673 | IPv4 de confianza baja (**C**), recomendadas solo para *hunting* / alertas |
| [`feeds/ipv4-all.txt`](feeds/ipv4-all.txt) | 5.045 | Unión deduplicada de IPv4 (`ipv4` ∪ `host`), excluyendo `no_bloquear` |
| [`feeds/ipv6-nivel-a.txt`](feeds/ipv6-nivel-a.txt) | 2 | IPv6 de confianza alta (**A**) |
| [`feeds/ipv6-all.txt`](feeds/ipv6-all.txt) | 9 | Unión deduplicada de IPv6 (`ipv6` ∪ `host`) |
| [`feeds/cidr-all.txt`](feeds/cidr-all.txt) | 4 | Rangos CIDR asociados |
| [`feeds/domains-nivel-a.txt`](feeds/domains-nivel-a.txt) | 31 | Dominios de confianza alta (**A**), sin `no_bloquear` |
| [`feeds/domains-all.txt`](feeds/domains-all.txt) | 43 | Dominios bloqueables (sin `no_bloquear`) |
| [`feeds/urls-nivel-a.txt`](feeds/urls-nivel-a.txt) | 8 | URLs de confianza alta (**A**), sin `no_bloquear` |
| [`feeds/urls-all.txt`](feeds/urls-all.txt) | 25 | URLs reportadas (sin `no_bloquear`; incluye rutas específicas — ver notas abajo) |
| [`feeds/ip-port-all.txt`](feeds/ip-port-all.txt) | 8 | Pares `IP:puerto` |
| [`feeds/sha256-nivel-a.txt`](feeds/sha256-nivel-a.txt) | 394 | Hashes SHA-256 de confianza alta (**A**) |
| [`feeds/sha256-all.txt`](feeds/sha256-all.txt) | 434 | Todos los hashes SHA-256 |
| [`feeds/sha1-all.txt`](feeds/sha1-all.txt) | 13 | Todos los hashes SHA-1 |
| [`feeds/md5-all.txt`](feeds/md5-all.txt) | 4 | Todos los hashes MD5 |
| [`feeds/cve-all.txt`](feeds/cve-all.txt) | 43 | CVEs explotados reportados |
| [`feeds/no-bloquear.csv`](feeds/no-bloquear.csv) | 52 | Listado completo de indicadores marcados `no_bloquear` con motivo |
| [`feeds/no-bloquear-ipv4.txt`](feeds/no-bloquear-ipv4.txt) | 13 | IPv4 que **NO** deben bloquearse (Tor, Cloudflare, infraestructura compartida) |
| [`feeds/no-bloquear-domains.txt`](feeds/no-bloquear-domains.txt) | 13 | Dominios que **NO** deben bloquearse (APIs LLM, OAST, servicios legítimos) |

### URLs raw de ejemplo

```bash
# IPv4 nivel A (bloqueo prioritario)
curl -fsSL https://raw.githubusercontent.com/terosec/artex-iocs/main/feeds/ipv4-nivel-a.txt

# IPv4 nivel A + B
curl -fsSL https://raw.githubusercontent.com/terosec/artex-iocs/main/feeds/ipv4-nivel-ab.txt

# Dominios bloqueables
curl -fsSL https://raw.githubusercontent.com/terosec/artex-iocs/main/feeds/domains-all.txt

# Hashes SHA-256
curl -fsSL https://raw.githubusercontent.com/terosec/artex-iocs/main/feeds/sha256-all.txt

# CSV maestro completo
curl -fsSL "https://raw.githubusercontent.com/terosec/artex-iocs/main/ARTEX%20IOCs.csv" -o artex-iocs.csv
```

---

## Notas de higiene de datos (`no_bloquear` y cruces)

Al generar `feeds/` con `scripts/build_feeds.py` se aplicaron dos reglas clave de seguridad para evitar falsos positivos:

1. **Deduplicación cruzada `host` ↔ `ipv4` / `ipv6`:** En el CSV maestro, el tipo `host` (3.839 filas) contiene únicamente direcciones IP (3.833 IPv4 y 6 IPv6), con 2.315 IPv4 solapadas con `tipo=ipv4`. Los feeds `ipv4-*.txt` e `ipv6-*.txt` deduplican ambas fuentes conservando el nivel más alto reportado (no hay discrepancias de nivel en las IP solapadas).
2. **Propagación de `no_bloquear`:** Dos direcciones IP marcadas explícitamente como `no_bloquear` en `tipo=ipv4` por infraestructura compartida (Tor/Cloudflare) también figuraban en `tipo=host` sin la etiqueta:
   - `171.25.193.79`
   - `192.42.116.64`

   Ambas quedan **excluidas** de todos los feeds `feeds/ipv4-*.txt` y listadas en `feeds/no-bloquear-ipv4.txt`.
3. **URLs específicas sobre servicios compartidos/comprometidos:** `feeds/urls-all.txt` conserva rutas específicas reportadas en incidentes bajo `webhook.site` (1 URL nivel A) y `deutz-diagnose.de` (5 URLs nivel C). Los **dominios raíz** sí están marcados como `no_bloquear` y excluidos de `domains-*.txt`; no bloquee el dominio completo.

---

## Esquema del CSV maestro (`ARTEX IOCs.csv`)

| Columna | Descripción |
| --- | --- |
| `tipo` | Categoría del indicador (32 tipos; ver tabla inferior) |
| `indicador` | Valor del indicador (IP, dominio, hash, URL, ruta, patrón, CVE, etc.) |
| `nivel` | Clasificación de confianza: `A` (alta), `B` (media), `C` (baja / contexto de *hunting*) |
| `confianza_origen` | Confianza reportada por la fuente original o derivada por *pivot* (ej. `confirmed`, `high`, `medium`, `reported-high`, `pivot-high`, `suspected`) |
| `no_bloquear` | Motivo cuando el indicador **no debe bloquearse** (infraestructura compartida, APIs legítimas, user-agents genéricos, etc.) |
| `fecha_reporte` | Fecha de reporte en formato `YYYY-MM-DD` (cuando está disponible) |
| `fuente` | Nombre de la fuente o fuentes públicas de inteligencia |
| `url` | Enlace(s) al reporte/aviso público original |
| `notas` | Contexto adicional, advertencias y observaciones |
| `novedad` | Marcador incremental de actualización (ej. `nuevo 29/12`) |

---

## Desglose por tipo (`by-type/`)

| Tipo | Total | A | B | C | `no_bloquear` | Archivo |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `account` | 9 | 9 | 0 | 0 | 0 | [`by-type/account.csv`](by-type/account.csv) |
| `asn` | 1 | 0 | 0 | 1 | 0 | [`by-type/asn.csv`](by-type/asn.csv) |
| `azure_app_id` | 7 | 7 | 0 | 0 | 0 | [`by-type/azure_app_id.csv`](by-type/azure_app_id.csv) |
| `cidr` | 4 | 1 | 1 | 2 | 0 | [`by-type/cidr.csv`](by-type/cidr.csv) |
| `container_image` | 12 | 5 | 1 | 6 | 0 | [`by-type/container_image.csv`](by-type/container_image.csv) |
| `detection_name` | 4 | 1 | 0 | 3 | 0 | [`by-type/detection_name.csv`](by-type/detection_name.csv) |
| `domain` | 56 | 34 | 3 | 19 | 13 | [`by-type/domain.csv`](by-type/domain.csv) |
| `email` | 9 | 9 | 0 | 0 | 0 | [`by-type/email.csv`](by-type/email.csv) |
| `exploited_cve` | 43 | 35 | 4 | 4 | 0 | [`by-type/exploited_cve.csv`](by-type/exploited_cve.csv) |
| `favicon_mmh3` | 6 | 6 | 0 | 0 | 0 | [`by-type/favicon_mmh3.csv`](by-type/favicon_mmh3.csv) |
| `file_path` | 190 | 128 | 8 | 54 | 0 | [`by-type/file_path.csv`](by-type/file_path.csv) |
| `git_commit` | 8 | 8 | 0 | 0 | 0 | [`by-type/git_commit.csv`](by-type/git_commit.csv) |
| `github_repo` | 5 | 5 | 0 | 0 | 0 | [`by-type/github_repo.csv`](by-type/github_repo.csv) |
| `host` | 3.839 | 203 | 2.110 | 1.526 | 0 | [`by-type/host.csv`](by-type/host.csv) |
| `http_header` | 13 | 11 | 0 | 2 | 0 | [`by-type/http_header.csv`](by-type/http_header.csv) |
| `ip_port` | 8 | 4 | 0 | 4 | 0 | [`by-type/ip_port.csv`](by-type/ip_port.csv) |
| `ipv4` | 3.540 | 317 | 3.068 | 155 | 13 | [`by-type/ipv4.csv`](by-type/ipv4.csv) |
| `ipv6` | 3 | 2 | 0 | 1 | 0 | [`by-type/ipv6.csv`](by-type/ipv6.csv) |
| `md5` | 4 | 4 | 0 | 0 | 0 | [`by-type/md5.csv`](by-type/md5.csv) |
| `mutex` | 1 | 0 | 0 | 1 | 0 | [`by-type/mutex.csv`](by-type/mutex.csv) |
| `port` | 2 | 0 | 2 | 0 | 2 | [`by-type/port.csv`](by-type/port.csv) |
| `registry_run` | 1 | 0 | 0 | 1 | 0 | [`by-type/registry_run.csv`](by-type/registry_run.csv) |
| `runner_label` | 4 | 4 | 0 | 0 | 0 | [`by-type/runner_label.csv`](by-type/runner_label.csv) |
| `scheduled_task` | 13 | 3 | 0 | 10 | 0 | [`by-type/scheduled_task.csv`](by-type/scheduled_task.csv) |
| `sha1` | 13 | 4 | 0 | 9 | 0 | [`by-type/sha1.csv`](by-type/sha1.csv) |
| `sha256` | 434 | 394 | 9 | 31 | 0 | [`by-type/sha256.csv`](by-type/sha256.csv) |
| `string_marker` | 195 | 129 | 26 | 40 | 0 | [`by-type/string_marker.csv`](by-type/string_marker.csv) |
| `tls_cert_cn` | 2 | 1 | 0 | 1 | 0 | [`by-type/tls_cert_cn.csv`](by-type/tls_cert_cn.csv) |
| `url` | 26 | 8 | 2 | 16 | 1 | [`by-type/url.csv`](by-type/url.csv) |
| `url_path` | 24 | 21 | 1 | 2 | 0 | [`by-type/url_path.csv`](by-type/url_path.csv) |
| `user_agent` | 106 | 83 | 0 | 23 | 23 | [`by-type/user_agent.csv`](by-type/user_agent.csv) |
| `yara_rule` | 4 | 4 | 0 | 0 | 0 | [`by-type/yara_rule.csv`](by-type/yara_rule.csv) |

---

## Regenerar feeds localmente

Si se actualiza `ARTEX IOCs.csv`, regenerar `by-type/` y `feeds/` con:

```bash
python3 scripts/build_feeds.py
```

---

## Atribución y licencia

Esta compilación se publica bajo [CC BY 4.0](LICENSE) con fines exclusivamente defensivos. Los indicadores subyacentes provienen de reportes y alertas públicas acreditadas individualmente en las columnas `fuente` y `url` (incluyendo, entre otros, Cisco Talos, ReversingLabs, FBI FLASH, Group-IB, VulnCheck, SOCRadar, JFrog, Microsoft Threat Intelligence, Huntress, Eye Security, MalwareMustDie y ThreatDefence).
