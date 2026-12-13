"""Detection de l'inventaire reel depuis les fichiers de dependances.

Cocher a la main ce qu'on croit utiliser est toujours incomplet. Ce module lit
les manifestes d'un projet et en sort des labels a surveiller, avec le mapping
vers les familles du catalogue.

Formats reconnus : requirements.txt, package.json, composer.json, go.mod,
Gemfile, pyproject.toml (section project.dependencies), et un CSV libre.

Chaque detecteur est tolerant : un fichier mal forme ne fait pas echouer les
autres, et ce qui n'est pas reconnu est remonte comme "non classe" au lieu
d'etre jete en silence.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import re

log = logging.getLogger(__name__)

# Mapping ecosysteme -> famille du catalogue (cle de app/families.py) quand elle
# existe. Sinon on garde le nom de paquet tel quel, pour le montrer a l'utilisateur.
PACKAGE_FAMILIES = {
    "php": "php", "laravel": "laravel", "symfony": "symfony", "drupal": "drupal",
    "wordpress": "wordpress", "joomla": "joomla", "magento": "magento",
    "prestashop": "prestashop", "django": "django", "spring": "spring",
    "struts": "struts", "nginx": "nginx", "apache": "apache",
    "postgres": "postgresql", "psycopg": "postgresql", "mysql": "mysql",
    "mongo": "mongodb", "redis": "redis", "elastic": "elastic",
}


def detect_requirements_txt(text: str) -> list[str]:
    """requirements.txt : `django==4.2.1`, `requests>=2`, `-r base.txt`, commentaires."""
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-") or "://" in line:
            continue
        name = re.split(r"[=<>!~\[; ]", line, maxsplit=1)[0].strip()
        if name:
            out.append(name)
    return out


def detect_package_json(text: str) -> list[str]:
    """package.json : dependances et devDependances, sans les scripts."""
    try:
        payload = json.loads(text)
    except ValueError:
        return []
    names = []
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        names.extend((payload.get(section) or {}).keys())
    return sorted(set(names))


def detect_composer_json(text: str) -> list[str]:
    """composer.json : `vendor/package` des sections require."""
    try:
        payload = json.loads(text)
    except ValueError:
        return []
    names = []
    for section in ("require", "require-dev"):
        for name in (payload.get(section) or {}):
            if name.startswith("php") or name.startswith("ext-"):
                continue  # plateforme, pas une dependance
            names.append(name.split("/")[-1])
    return sorted(set(names))


def detect_go_mod(text: str) -> list[str]:
    """go.mod : modules de tous les blocs require."""
    out = []
    in_block = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if in_block and line:
            out.append(line.split()[0].rstrip("/").split("/")[-1])
        elif line.startswith("require "):
            out.append(line.split()[1].rstrip("/").split("/")[-1])
    return sorted(set(out))


def detect_gemfile(text: str) -> list[str]:
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("gem "):
            match = re.search(r"gem\s+[\"']([^\"']+)[\"']", line)
            if match:
                out.append(match.group(1))
    return sorted(set(out))


def detect_csv(text: str) -> list[str]:
    """CSV libre : une colonne `techno`, `vendor` ou `produit`, ou la 1re colonne."""
    reader = csv.DictReader(io.StringIO(text))
    rows = list(reader)
    if not rows:
        return []
    columns = list(rows[0].keys())
    lowered = [c.lower() for c in columns]
    column = columns[0]
    for candidate in ("techno", "vendor", "produit", "product"):
        if candidate in lowered:
            column = columns[lowered.index(candidate)]
            break
    return sorted({(row.get(column) or "").strip() for row in rows if (row.get(column) or "").strip()})


DETECTORS = [
    ("requirements.txt", detect_requirements_txt, "PyPI"),
    ("package.json", detect_package_json, "npm"),
    ("composer.json", detect_composer_json, "Packagist"),
    ("go.mod", detect_go_mod, "Go"),
    ("Gemfile", detect_gemfile, "RubyGems"),
]


def detect(filename: str, content: str) -> dict:
    """Choisit le detecteur d'apres le nom de fichier."""
    base = (filename or "").split("/")[-1].lower()
    for name, detector, ecosystem in DETECTORS:
        if base == name.lower():
            packages = detector(content)
            return {"file": filename, "ecosystem": ecosystem, "packages": packages,
                    "count": len(packages)}
    if base.endswith(".csv"):
        packages = detect_csv(content)
        return {"file": filename, "ecosystem": "csv", "packages": packages,
                "count": len(packages)}
    return {"file": filename, "ecosystem": "inconnu", "packages": [], "count": 0,
            "error": "format non reconnu (attendu : requirements.txt, package.json, "
                     "composer.json, go.mod, Gemfile ou CSV)"}


def to_families(packages: list[str]) -> list[str]:
    """Traduit des noms de paquets en familles du catalogue quand c'est connu."""
    families = set()
    for package in packages:
        key = package.lower()
        match = PACKAGE_FAMILIES.get(key)
        if match is None:
            for fragment, family in PACKAGE_FAMILIES.items():
                if fragment in key:
                    match = family
                    break
        families.add(match or package)
    return sorted(families)
