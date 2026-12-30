# ARTEX IOCs — Threat Intelligence Comunitario (TeroSec)

**TLP:CLEAR** | Compilación pública de indicadores de compromiso (**IOCs**) asociados a campañas, infraestructura y artefactos de **ARTEX**, mantenida por [TeroSec](https://github.com/terosec) para ingesta directa por la comunidad de ciberseguridad (SOC, SIEM, EDR, XDR, MISP, OpenCTI, Wazuh, Microsoft Sentinel y firewalls).

> **Advertencia antes de bloquear:** No aplique bloqueos automáticos sobre indicadores de nivel `C` ni sobre entradas marcadas con `no_bloquear`. Las listas planas de `feeds/` ya excluyen automáticamente los **58 indicadores** marcados con `no_bloquear` (incluyendo propagación cruzada `ipv4`/`domain` ↔ `host` y exclusión del MD5 de favicon).

---

## Resumen del snapshot

| Campo | Valor |
| --- | --- |
| **Última actualización de datos** | `2026-12-30` |
| **Rango temporal de reportes** | `2026-07-09` a `2026-12-30` |
| **Total de indicadores (CSV maestro)** | **6.335** únicos (`tipo` + `indicador`) tras deduplicación de `host` ↔ `ipv4` |
| **Tipos de indicador** | **32** |
| **Distribución por nivel** | **A:** 1.273 · **B:** 3.153 · **C:** 1.909 |
| **Marcados `no_bloquear`** | **58** (solo *hunting* / *allowlist*) |
| **Fuentes únicas acreditadas** | **199** combinaciones de fuentes públicas |
| **Novedades marcadas en el CSV** | **65** (`nuevo 30/12`) · **22** (`nuevo 29/12`) |
| **SHA-256 de `ARTEX IOCs.csv`** | `c045e11ec49a3419652ae32eb4fa4f20c34be76cdce89c9dccae64337de3ba3f` |

---

## Estructura del repositorio

```text
artex-iocs/
├── ARTEX IOCs.csv          # CSV maestro original (6.335 filas, byte-a-byte)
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
| [`feeds/ipv4-nivel-ab.txt`](feeds/ipv4-nivel-ab.txt) | 3.397 | IPv4 de confianza alta y media (**A + B**) |
| [`feeds/ipv4-nivel-b.txt`](feeds/ipv4-nivel-b.txt) | 3.089 | IPv4 de confianza media (**B**) |
| [`feeds/ipv4-nivel-c.txt`](feeds/ipv4-nivel-c.txt) | 1.669 | IPv4 de confianza baja (**C**), recomendadas solo para *hunting* / alertas |
| [`feeds/ipv4-all.txt`](feeds/ipv4-all.txt) | 5.066 | Unión deduplicada de IPv4 (`ipv4` ∪ `host`), excluyendo `no_bloquear` |
| [`feeds/ipv6-nivel-a.txt`](feeds/ipv6-nivel-a.txt) | 2 | IPv6 de confianza alta (**A**) |
| [`feeds/ipv6-all.txt`](feeds/ipv6-all.txt) | 9 | Unión deduplicada de IPv6 (`ipv6` ∪ `host`) |
| [`feeds/cidr-all.txt`](feeds/cidr-all.txt) | 4 | Rangos CIDR asociados |
| [`feeds/domains-nivel-a.txt`](feeds/domains-nivel-a.txt) | 32 | Dominios de confianza alta (**A**), sin `no_bloquear` |
| [`feeds/domains-all.txt`](feeds/domains-all.txt) | 46 | Dominios y hostnames bloqueables (`domain` ∪ hostnames en `host`), sin `no_bloquear` |
| [`feeds/urls-nivel-a.txt`](feeds/urls-nivel-a.txt) | 8 | URLs de confianza alta (**A**), sin `no_bloquear` |
| [`feeds/urls-all.txt`](feeds/urls-all.txt) | 25 | URLs reportadas (sin `no_bloquear`; incluye rutas específicas — ver notas abajo) |
| [`feeds/ip-port-all.txt`](feeds/ip-port-all.txt) | 8 | Pares `IP:puerto` |
| [`feeds/sha256-nivel-a.txt`](feeds/sha256-nivel-a.txt) | 420 | Hashes SHA-256 de confianza alta (**A**) |
| [`feeds/sha256-all.txt`](feeds/sha256-all.txt) | 460 | Todos los hashes SHA-256 |
| [`feeds/sha1-all.txt`](feeds/sha1-all.txt) | 13 | Todos los hashes SHA-1 |
| [`feeds/md5-all.txt`](feeds/md5-all.txt) | 4 | Hashes MD5 de malware (excluye el MD5 de favicon marcado `no_bloquear`) |
| [`feeds/cve-all.txt`](feeds/cve-all.txt) | 43 | CVEs explotados reportados |
| [`feeds/no-bloquear.csv`](feeds/no-bloquear.csv) | 58 | Listado completo de indicadores marcados `no_bloquear` con motivo |
| [`feeds/no-bloquear-ipv4.txt`](feeds/no-bloquear-ipv4.txt) | 13 | IPv4 que **NO** deben bloquearse (Tor, Cloudflare, infraestructura compartida) |
| [`feeds/no-bloquear-domains.txt`](feeds/no-bloquear-domains.txt) | 15 | Dominios que **NO** deben bloquearse (APIs LLM, OAST, servicios de terceros) |

### URLs raw de ejemplo

```bash
# IPv4 nivel A (bloqueo prioritario)
curl -fsSL https://raw.githubusercontent.com/terosec/artex-iocs/main/feeds/ipv4-nivel-a.txt

# IPv4 nivel A + B
curl -fsSL https://raw.githubusercontent.com/terosec/artex-iocs/main/feeds/ipv4-nivel-ab.txt

# Dominios y hostnames bloqueables
curl -fsSL https://raw.githubusercontent.com/terosec/artex-iocs/main/feeds/domains-all.txt

# Hashes SHA-256
curl -fsSL https://raw.githubusercontent.com/terosec/artex-iocs/main/feeds/sha256-all.txt

# CSV maestro completo
curl -fsSL "https://raw.githubusercontent.com/terosec/artex-iocs/main/ARTEX%20IOCs.csv" -o artex-iocs.csv
```

---

## Notas de higiene de datos (`no_bloquear` y cruces)

Al generar `feeds/` con `scripts/build_feeds.py` se aplican estas reglas de seguridad para evitar falsos positivos:

1. **Deduplicación cruzada `host` ↔ `ipv4` / `ipv6` / `domain`:** En el corte `2026-12-30`, el CSV maestro ya consolidó las 2.315 IPv4 que estaban duplicadas entre `host` y `ipv4`. El tipo `host` conserva ahora 1.519 entradas (1.512 IPv4, 6 IPv6 y 1 hostname: `artex.112.213.123.38.sslip.io`), que `build_feeds.py` integra automáticamente en `ipv4-*.txt`, `ipv6-*.txt` y `domains-*.txt`.
2. **Propagación de `no_bloquear`:** El script propaga cualquier exclusión `no_bloquear` entre tipos cruzados (`ipv4`/`domain` ↔ `host`). En el corte actual `2026-12-30` hay **0** colisiones cruzadas en el CSV maestro.
3. **Hashes no ejecutables:** El hash MD5 `cd3ebd16437d6d3963592f7365dd3980` corresponde a una huella de favicon (no a malware) y queda **excluido** de `feeds/md5-all.txt` (listado en `feeds/no-bloquear.csv`).
4. **URLs específicas sobre servicios compartidos/comprometidos:** `feeds/urls-all.txt` conserva rutas específicas reportadas en incidentes bajo `webhook.site` (1 URL nivel A) y `deutz-diagnose.de` (5 URLs nivel C). Los **dominios raíz** sí están marcados como `no_bloquear` y excluidos de `domains-*.txt`; no bloquee el dominio completo.

---

## Esquema del CSV maestro (`ARTEX IOCs.csv`)

| Columna | Descripción |
| --- | --- |
| `tipo` | Categoría del indicador (32 tipos; ver tabla inferior) |
| `indicador` | Valor del indicador (IP, dominio, hash, URL, ruta, patrón, CVE, etc.) |
| `nivel` | Clasificación de confianza: `A` (alta), `B` (media), `C` (baja / contexto de *hunting*) |
| `confianza_origen` | Confianza reportada por la fuente original o derivada por *pivot* (ej. `confirmed`, `high`, `medium`, `reported-high`, `pivot-high`, `suspected`) |
| `no_bloquear` | Motivo cuando el indicador **no debe bloquearse** (infraestructura compartida, APIs legítimas, user-agents genéricos, huellas de favicon, etc.) |
| `fecha_reporte` | Fecha de reporte en formato `YYYY-MM-DD` (cuando está disponible) |
| `fuente` | Nombre de la fuente o fuentes públicas de inteligencia |
| `url` | Enlace(s) al reporte/aviso público original |
| `notas` | Contexto adicional, advertencias y observaciones |
| `novedad` | Marcador incremental de actualización (ej. `nuevo 30/12`, `nuevo 29/12`) |

---

## Desglose por tipo (`by-type/`)

| Tipo | Total | A | B | C | `no_bloquear` | Archivo |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `account` | 9 | 9 | 0 | 0 | 0 | [`by-type/account.csv`](by-type/account.csv) |
| `asn` | 1 | 0 | 0 | 1 | 0 | [`by-type/asn.csv`](by-type/asn.csv) |
| `azure_app_id` | 7 | 7 | 0 | 0 | 0 | [`by-type/azure_app_id.csv`](by-type/azure_app_id.csv) |
| `cidr` | 4 | 1 | 1 | 2 | 0 | [`by-type/cidr.csv`](by-type/cidr.csv) |
| `container_image` | 14 | 7 | 1 | 6 | 2 | [`by-type/container_image.csv`](by-type/container_image.csv) |
| `detection_name` | 4 | 1 | 0 | 3 | 0 | [`by-type/detection_name.csv`](by-type/detection_name.csv) |
| `domain` | 60 | 35 | 4 | 21 | 15 | [`by-type/domain.csv`](by-type/domain.csv) |
| `email` | 9 | 9 | 0 | 0 | 0 | [`by-type/email.csv`](by-type/email.csv) |
| `exploited_cve` | 43 | 35 | 4 | 4 | 0 | [`by-type/exploited_cve.csv`](by-type/exploited_cve.csv) |
| `favicon_mmh3` | 6 | 6 | 0 | 0 | 0 | [`by-type/favicon_mmh3.csv`](by-type/favicon_mmh3.csv) |
| `file_path` | 191 | 128 | 8 | 55 | 0 | [`by-type/file_path.csv`](by-type/file_path.csv) |
| `git_commit` | 8 | 8 | 0 | 0 | 0 | [`by-type/git_commit.csv`](by-type/git_commit.csv) |
| `github_repo` | 5 | 5 | 0 | 0 | 0 | [`by-type/github_repo.csv`](by-type/github_repo.csv) |
| `host` | 1.519 | 0 | 1 | 1.518 | 0 | [`by-type/host.csv`](by-type/host.csv) |
| `http_header` | 14 | 12 | 0 | 2 | 0 | [`by-type/http_header.csv`](by-type/http_header.csv) |
| `ip_port` | 8 | 4 | 0 | 4 | 0 | [`by-type/ip_port.csv`](by-type/ip_port.csv) |
| `ipv4` | 3.567 | 317 | 3.093 | 157 | 13 | [`by-type/ipv4.csv`](by-type/ipv4.csv) |
| `ipv6` | 3 | 2 | 0 | 1 | 0 | [`by-type/ipv6.csv`](by-type/ipv6.csv) |
| `md5` | 5 | 4 | 1 | 0 | 1 | [`by-type/md5.csv`](by-type/md5.csv) |
| `mutex` | 1 | 0 | 0 | 1 | 0 | [`by-type/mutex.csv`](by-type/mutex.csv) |
| `port` | 2 | 0 | 2 | 0 | 2 | [`by-type/port.csv`](by-type/port.csv) |
| `registry_run` | 1 | 0 | 0 | 1 | 0 | [`by-type/registry_run.csv`](by-type/registry_run.csv) |
| `runner_label` | 4 | 4 | 0 | 0 | 0 | [`by-type/runner_label.csv`](by-type/runner_label.csv) |
| `scheduled_task` | 13 | 3 | 0 | 10 | 0 | [`by-type/scheduled_task.csv`](by-type/scheduled_task.csv) |
| `sha1` | 13 | 4 | 0 | 9 | 0 | [`by-type/sha1.csv`](by-type/sha1.csv) |
| `sha256` | 460 | 420 | 9 | 31 | 0 | [`by-type/sha256.csv`](by-type/sha256.csv) |
| `string_marker` | 197 | 131 | 26 | 40 | 0 | [`by-type/string_marker.csv`](by-type/string_marker.csv) |
| `tls_cert_cn` | 2 | 1 | 0 | 1 | 0 | [`by-type/tls_cert_cn.csv`](by-type/tls_cert_cn.csv) |
| `url` | 26 | 8 | 2 | 16 | 1 | [`by-type/url.csv`](by-type/url.csv) |
| `url_path` | 24 | 21 | 1 | 2 | 0 | [`by-type/url_path.csv`](by-type/url_path.csv) |
| `user_agent` | 111 | 87 | 0 | 24 | 24 | [`by-type/user_agent.csv`](by-type/user_agent.csv) |
| `yara_rule` | 4 | 4 | 0 | 0 | 0 | [`by-type/yara_rule.csv`](by-type/yara_rule.csv) |

---

## Historial de cambios

- **`2026-12-30`**: Consolidación de `host` ↔ `ipv4` (2.315 duplicados fusionados con enriquecimiento de `fecha_reporte`, `fuente`, `url` y `notas`; 0 IPs perdidas). Se suman **+71** registros nuevos (65 marcados `nuevo 30/12`, incluyendo **+21** IPv4 nuevas, **+26** SHA-256, **+4** dominios, **+1** hostname `artex.112.213.123.38.sslip.io`, **+5** user-agents, **+3** string markers, **+2** container images, **+1** file path, **+1** HTTP header y **+1** MD5 de favicon en `no_bloquear`) y **+6** entradas `no_bloquear` (total: 58). Eliminado 1 marcador (`string_marker`: `artex-sni-scan`). `scripts/build_feeds.py` actualizado para incluir hostnames de `host` en `domains-*.txt`.
- **`2026-12-29`**: Publicación inicial (8.586 filas, 32 tipos, 52 `no_bloquear`).

---

## Regenerar feeds localmente

Si se actualiza `ARTEX IOCs.csv`, regenerar `by-type/` y `feeds/` con:

```bash
python3 scripts/build_feeds.py
```

---

## Atribución y licencia

Esta compilación se publica bajo [CC BY 4.0](LICENSE) con fines exclusivamente defensivos. Los indicadores subyacentes provienen de reportes y alertas públicas acreditadas individualmente en las columnas `fuente` y `url` (incluyendo, entre otros, Cisco Talos, ReversingLabs, FBI FLASH, Group-IB, VulnCheck, SOCRadar, JFrog, Microsoft Threat Intelligence, Huntress, Eye Security, MalwareMustDie, ThreatDefence, Segu-Info, HECAVEX, Security Joes, Etugen, Brandefense y Corelight).
