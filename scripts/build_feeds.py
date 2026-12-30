#!/usr/bin/env python3
"""Regenera los archivos derivados en by-type/ y feeds/ a partir de 'ARTEX IOCs.csv'.

Solo usa la biblioteca estándar de Python 3.
"""

from __future__ import annotations

import collections
import csv
import ipaddress
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MASTER_CSV = ROOT / "ARTEX IOCs.csv"
BY_TYPE_DIR = ROOT / "by-type"
FEEDS_DIR = ROOT / "feeds"

LEVEL_RANK = {"A": 0, "B": 1, "C": 2}


def best_level(levels: set[str]) -> str:
    return min(levels, key=lambda lv: LEVEL_RANK.get(lv, 99))


def ipv4_sort_key(ip: str) -> tuple[int, str]:
    return (int(ipaddress.IPv4Address(ip)), ip)


def ipv6_sort_key(ip: str) -> tuple[int, str]:
    return (int(ipaddress.IPv6Address(ip)), ip)


def write_lines(path: pathlib.Path, items: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(items) + ("\n" if items else "")
    path.write_text(content, encoding="utf-8", newline="\n")


def write_csv(path: pathlib.Path, fieldnames: list[str], rows: list[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    if not MASTER_CSV.exists():
        print(f"ERROR: no se encuentra {MASTER_CSV}", file=sys.stderr)
        return 1

    with MASTER_CSV.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        rows = list(reader)

    # Limpiar carpetas derivadas antes de regenerar
    for d in (BY_TYPE_DIR, FEEDS_DIR):
        d.mkdir(parents=True, exist_ok=True)
        for p in d.iterdir():
            if p.is_file():
                p.unlink()

    # 1. Separar por tipo (preservando columnas y valores exactos)
    by_type: dict[str, list[dict[str, str]]] = collections.defaultdict(list)
    for row in rows:
        by_type[row["tipo"].strip()].append(row)

    for tipo in sorted(by_type):
        write_csv(BY_TYPE_DIR / f"{tipo}.csv", fieldnames, by_type[tipo])

    # 2. Recopilar todos los valores marcados como no_bloquear
    #    (y propagar el bloqueo a cualquier coincidencia cruzada, p.ej. ipv4 <-> host)
    nb_rows = [r for r in rows if r["no_bloquear"].strip()]
    write_csv(FEEDS_DIR / "no-bloquear.csv", fieldnames, nb_rows)

    nb_ipv4 = {r["indicador"].strip() for r in nb_rows if r["tipo"].strip() in ("ipv4", "host")}
    nb_ipv6 = {r["indicador"].strip() for r in nb_rows if r["tipo"].strip() == "ipv6"}
    nb_domains = {r["indicador"].strip() for r in nb_rows if r["tipo"].strip() in ("domain", "host")}
    nb_urls = {r["indicador"].strip() for r in nb_rows if r["tipo"].strip() == "url"}

    write_lines(FEEDS_DIR / "no-bloquear-ipv4.txt", sorted(nb_ipv4, key=ipv4_sort_key))
    write_lines(FEEDS_DIR / "no-bloquear-domains.txt", sorted(nb_domains))

    # 3. Construir mapas deduplicados IPv4 / IPv6 / hostnames desde ipv4, ipv6, domain y host
    ipv4_levels: dict[str, set[str]] = collections.defaultdict(set)
    ipv6_levels: dict[str, set[str]] = collections.defaultdict(set)
    domain_levels: dict[str, set[str]] = collections.defaultdict(set)
    cross_nb_hits: list[str] = []

    for r in rows:
        t = r["tipo"].strip()
        val = r["indicador"].strip()
        lv = r["nivel"].strip()
        if t in ("ipv4", "host"):
            try:
                ipaddress.IPv4Address(val)
                if val in nb_ipv4:
                    if not r["no_bloquear"].strip():
                        cross_nb_hits.append(f"{val} ({t}, nivel {lv})")
                    continue
                ipv4_levels[val].add(lv)
                continue
            except ipaddress.AddressValueError:
                pass
        if t in ("ipv6", "host"):
            try:
                ipaddress.IPv6Address(val)
                if val in nb_ipv6:
                    continue
                ipv6_levels[val].add(lv)
                continue
            except ipaddress.AddressValueError:
                pass
        if t in ("domain", "host"):
            if val in nb_domains:
                continue
            domain_levels[val].add(lv)

    ipv4_best = {ip: best_level(lvs) for ip, lvs in ipv4_levels.items()}
    ipv6_best = {ip: best_level(lvs) for ip, lvs in ipv6_levels.items()}
    domain_best = {d: best_level(lvs) for d, lvs in domain_levels.items()}

    write_lines(FEEDS_DIR / "ipv4-all.txt", sorted(ipv4_best, key=ipv4_sort_key))
    write_lines(
        FEEDS_DIR / "ipv4-nivel-a.txt",
        sorted((ip for ip, lv in ipv4_best.items() if lv == "A"), key=ipv4_sort_key),
    )
    write_lines(
        FEEDS_DIR / "ipv4-nivel-ab.txt",
        sorted((ip for ip, lv in ipv4_best.items() if lv in ("A", "B")), key=ipv4_sort_key),
    )
    write_lines(
        FEEDS_DIR / "ipv4-nivel-b.txt",
        sorted((ip for ip, lv in ipv4_best.items() if lv == "B"), key=ipv4_sort_key),
    )
    write_lines(
        FEEDS_DIR / "ipv4-nivel-c.txt",
        sorted((ip for ip, lv in ipv4_best.items() if lv == "C"), key=ipv4_sort_key),
    )

    write_lines(FEEDS_DIR / "ipv6-all.txt", sorted(ipv6_best, key=ipv6_sort_key))
    write_lines(
        FEEDS_DIR / "ipv6-nivel-a.txt",
        sorted((ip for ip, lv in ipv6_best.items() if lv == "A"), key=ipv6_sort_key),
    )

    # 4. Otros feeds planos deduplicados (excluyendo no_bloquear)
    def collect_tipo(tipo: str, exclude: set[str] | None = None, nivel_filter: set[str] | None = None) -> list[str]:
        excl = exclude or set()
        seen: set[str] = set()
        for r in by_type.get(tipo, []):
            if r["no_bloquear"].strip():
                continue
            val = r["indicador"].strip()
            if val in excl:
                continue
            if nivel_filter and r["nivel"].strip() not in nivel_filter:
                continue
            seen.add(val)
        return sorted(seen)

    write_lines(FEEDS_DIR / "cidr-all.txt", collect_tipo("cidr"))
    write_lines(FEEDS_DIR / "domains-all.txt", sorted(domain_best))
    write_lines(
        FEEDS_DIR / "domains-nivel-a.txt",
        sorted(d for d, lv in domain_best.items() if lv == "A"),
    )
    write_lines(FEEDS_DIR / "urls-all.txt", collect_tipo("url", exclude=nb_urls))
    write_lines(FEEDS_DIR / "urls-nivel-a.txt", collect_tipo("url", exclude=nb_urls, nivel_filter={"A"}))
    write_lines(FEEDS_DIR / "ip-port-all.txt", collect_tipo("ip_port"))
    write_lines(FEEDS_DIR / "sha256-all.txt", collect_tipo("sha256"))
    write_lines(FEEDS_DIR / "sha256-nivel-a.txt", collect_tipo("sha256", nivel_filter={"A"}))
    write_lines(FEEDS_DIR / "sha1-all.txt", collect_tipo("sha1"))
    write_lines(FEEDS_DIR / "md5-all.txt", collect_tipo("md5"))
    write_lines(FEEDS_DIR / "cve-all.txt", collect_tipo("exploited_cve"))

    # 5. Resumen
    print(f"Maestro: {len(rows)} filas, {len(by_type)} tipos, {len(nb_rows)} no_bloquear")
    print(f"Exclusiones cruzadas propagadas (ipv4 -> host): {len(cross_nb_hits)}")
    for hit in sorted(cross_nb_hits):
        print(f"  - {hit}")
    print("\nFeeds generados:")
    for p in sorted(FEEDS_DIR.iterdir()):
        if p.suffix == ".txt":
            count = len([ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()])
            print(f"  {p.name:28s} {count:5d} entradas")
        else:
            with p.open("r", encoding="utf-8", newline="") as f:
                count = sum(1 for _ in csv.DictReader(f))
            print(f"  {p.name:28s} {count:5d} filas")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
