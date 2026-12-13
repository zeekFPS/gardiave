"""Regroupement en FAMILLES de produits pour la page de coche.

Pourquoi pas le vendor brut : `microsoft` porte 678 technos (Office, Windows,
Exchange, Copilot, Azure...). Une case "microsoft" seule est inutilisable.
Pourquoi pas le produit precis : `Oracle` publie 346 couples, et cocher
`oracle:database_server_19c` est un travail de comptable.

La famille est le bon grain : "Microsoft Office", "Microsoft Windows", "PHP",
"Apache HTTP Server". Le catalogue NVD est indexe par versions d'un meme
produit ; on ne veut pas 8000 cases pour PHP, on veut une case.
"""
from __future__ import annotations

import re

# Familles connues : (regex sur vendor+produit, cle, libelle lisible).
# L'ordre compte : le premier motif qui matche gagne.
FAMILIES = [
    # --- Microsoft (678 technos brutes) ---
    (r"\b(office|word|excel|powerpoint|outlook|onenote|visio|365)\b",
     "microsoft-office", "Microsoft Office", "client"),
    (r"\b(windows|win_?32|win_?64|win_?server|winsxs|windows_server)\b",
     "microsoft-windows", "Microsoft Windows", "systeme"),
    (r"\b(exchange|sharepoint|lync|skype_for_business|microsoft_teams)\b",
     "microsoft-365-server", "Microsoft 365 côté serveur", "bureautique_serveur"),
    (r"\b(edge|internet_explorer|ie_?[0-9]+)\b", "microsoft-edge", "Microsoft Edge", "client"),
    (r"\b(sql_server|mssql|azure|dynamics|defender|intune|entra|active_directory)\b",
     "microsoft-azure", "Microsoft Azure et infrastructure", "serveur"),
    (r"\b(copilot)\b", "microsoft-copilot", "Microsoft Copilot", "agent"),
    (r"\b(visual_studio_code|vscode|visual_studio)\b", "microsoft-devtools",
     "Microsoft outils de dev", "client"),

    # --- Langages ---
    (r"\bphp\b", "php", "PHP", "langage"),
    (r"\bpython\b", "python", "Python", "langage"),
    (r"\b(node(js|_js)?|npm)\b", "nodejs", "Node.js", "langage"),
    (r"\b(java|jre|jdk|openjdk)\b", "java", "Java", "langage"),
    (r"\b(dotnet|\.net|net_framework|asp_net|c#)\b", "dotnet", ".NET", "langage"),
    (r"\b(ruby|rails)\b", "ruby", "Ruby", "langage"),
    (r"\b(golang|\bgo\b)\b", "golang", "Go", "langage"),
    (r"\b(rust|cargo)\b", "rust", "Rust", "langage"),
    (r"\b(perl)\b", "perl", "Perl", "langage"),

    # --- Serveurs web et bases ---
    (r"\bnginx\b", "nginx", "nginx", "serveur"),
    (r"\b(apache_http_server|httpd|apache)\b", "apache", "Apache HTTP Server", "serveur"),
    (r"\b(postgres(ql)?)\b", "postgresql", "PostgreSQL", "serveur"),
    (r"\b(mysql|mariadb)\b", "mysql", "MySQL / MariaDB", "serveur"),
    (r"\b(mongodb|mongo)\b", "mongodb", "MongoDB", "serveur"),
    (r"\b(redis)\b", "redis", "Redis", "serveur"),
    (r"\b(elastic_?search|elastic|opensearch)\b", "elastic", "Elasticsearch", "serveur"),
    (r"\b(openssl|openssh|ssh)\b", "openssl", "OpenSSL / OpenSSH", "serveur"),
    (r"\b(docker|containerd|podman)\b", "docker", "Docker", "serveur"),
    (r"\b(kubernetes|k8s|openshift)\b", "kubernetes", "Kubernetes", "serveur"),
    (r"\b(tomcat|jetty|wildfly|jboss)\b", "java-server", "Serveurs d'applications Java", "serveur"),

    # --- Clients ---
    (r"\b(chrome|chromium)\b", "chrome", "Google Chrome", "client"),
    (r"\b(firefox|thunderbird)\b", "firefox", "Mozilla Firefox", "client"),
    (r"\b(safari)\b", "safari", "Safari", "client"),
    (r"\b(teamviewer)\b", "teamviewer", "TeamViewer", "client"),
    (r"\b(anydesk|rustdesk)\b", "anydesk", "AnyDesk / RustDesk", "client"),
    (r"\b(acrobat|reader|foxit|pdf)\b", "pdf-reader", "Lecteurs PDF", "client"),
    (r"\b(zoom|webex|skype)\b", "visio", "Visioconférence", "client"),
    (r"\b(slack|discord|telegram|whatsapp|signal)\b", "messaging", "Messagerie", "client"),
    (r"\b(bitwarden|1password|keepass|lastpass)\b", "password-manager", "Gestionnaires de mots de passe", "client"),
    (r"\b(jetbrains|intellij|pycharm|webstorm|goland)\b", "jetbrains", "JetBrains", "client"),

    # --- Systèmes ---
    (r"\blinux\b", "linux", "Linux", "systeme"),
    (r"\b(macos|mac_os|os_x|apple)\b", "macos", "macOS", "systeme"),
    (r"\b(android)\b", "android", "Android", "systeme"),
    (r"\b(ios|ipados)\b", "ios", "iOS", "systeme"),
    (r"\b(ubuntu|debian|fedora|centos|red_?hat|rhel|alpine)\b", "linux-distro",
     "Distributions Linux", "systeme"),

    # --- Web ---
    (r"\b(wordpress|woocommerce|elementor)\b", "wordpress", "WordPress", "web"),
    (r"\b(drupal)\b", "drupal", "Drupal", "web"),
    (r"\b(joomla)\b", "joomla", "Joomla", "web"),
    (r"\b(magento|adobe_commerce)\b", "magento", "Magento", "web"),
    (r"\b(prestashop)\b", "prestashop", "PrestaShop", "web"),
    (r"\b(laravel)\b", "laravel", "Laravel", "web"),
    (r"\b(symfony)\b", "symfony", "Symfony", "web"),
    (r"\b(django)\b", "django", "Django", "web"),
    (r"\b(spring)\b", "spring", "Spring", "web"),
    (r"\b(struts)\b", "struts", "Apache Struts", "web"),
    (r"\b(phpmyadmin|phpbb|phpmyfaq)\b", "php-apps", "Applications PHP tierces", "web"),

    # --- Réseau ---
    (r"\b(cisco)\b", "cisco", "Cisco", "reseau"),
    (r"\b(fortinet|fortigate|fortios)\b", "fortinet", "Fortinet", "reseau"),
    (r"\b(juniper)\b", "juniper", "Juniper", "reseau"),
    (r"\b(palo_?alto)\b", "paloalto", "Palo Alto Networks", "reseau"),
    (r"\b(netgear|tp_?link|d_?link|zyxel|tenda)\b", "soho-router", "Routeurs grand public", "reseau"),
    (r"\b(synology|qnap|nas)\b", "nas", "NAS (Synology, QNAP)", "reseau"),
    (r"\b(camera|ip_camera|dvr|nvr|hikvision|dahua|milesight)\b", "camera", "Caméras IP", "reseau"),
    (r"\b(printer|imprimante|canon|epson|brother|xerox|kyocera)\b", "printer", "Imprimantes", "reseau"),
    (r"\b(f5|big_?ip|citrix|netscaler)\b", "adc", "Répartiteurs de charge", "reseau"),

    # --- Agents ---
    (r"\bmcp\b", "mcp", "Serveurs MCP", "agent"),
    (r"\b(langchain|llamaindex)\b", "agent-framework", "Frameworks d'agents", "agent"),

    # --- Industriel ---
    (r"\b(siemens|simatic|simotion)\b", "siemens", "Siemens", "industriel"),
    (r"\b(mitsubishi)\b", "mitsubishi", "Mitsubishi Electric", "industriel"),
    (r"\b(schneider|rockwell|allen_?bradley|honeywell|abb)\b", "automation",
     "Automatisation industrielle", "industriel"),
]

_COMP = [(re.compile(pattern), key, label, category) for pattern, key, label, category in FAMILIES]


def family_of(vendor_n: str, product_n: str, category: str | None = None):
    """Retourne (cle, libelle, categorie) de la famille, ou None.

    On teste sur `vendor produit` pour attraper `microsoft / office_2019`
    comme `microsoft_office / 2019`.
    """
    haystack = "%s %s" % ((vendor_n or "").replace("_", " "),
                          (product_n or "").replace("_", " "))
    for regex, key, label, family_category in _COMP:
        if regex.search(haystack):
            return key, label, family_category
    return None


# Variantes de raison sociale -> nom canonique. Sans ca, `microsoft`,
# `microsoft_corporation` et `microsoft_inc` font trois familles distinctes.
_VENDOR_NOISE = {"inc", "corp", "corporation", "company", "co", "ltd", "limited", "llc",
                 "gmbh", "sa", "sas", "bv", "ag", "plc", "software", "technologies",
                 "technology", "systems", "system", "group", "international", "the"}

# Nom de marque quand le vendor normalise ne suffit pas a le deviner.
_VENDOR_DISPLAY = {
    "microsoft": "Microsoft (autres produits)", "oracle": "Oracle (autres produits)",
    "adobe": "Adobe (autres produits)", "cisco": "Cisco (autres produits)",
    "ibm": "IBM", "sap_se": "SAP", "dell": "Dell", "hp_inc": "HP", "lenovo": "Lenovo",
    "unknown": "Éditeur non renseigné", "n_a": "Éditeur non renseigné",
}


def _canonical_vendor(vendor_n: str) -> str:
    parts = [p for p in (vendor_n or "").split("_") if p]
    if not parts:
        return "inconnu"
    kept = [p for p in parts if p not in _VENDOR_NOISE] or parts[:1]
    return "_".join(kept[:2])


def _vendor_label(vendor_n: str) -> str:
    if vendor_n in _VENDOR_DISPLAY:
        return _VENDOR_DISPLAY[vendor_n]
    return " ".join(w.capitalize() for w in (vendor_n or "inconnu").split("_"))


def family_buckets(rows, categories: dict[str, str] | None = None):
    """Regroupe les couples (vendor_n, product_n) par famille.

    Les couples sans famille connue sont regroupes par (categorie, vendor) :
    on garde une case par vendor, mais on prefere une famille nommee quand
    elle existe.
    """
    buckets: dict[str, dict] = {}
    for row in rows:
        vendor_n, product_n = row[0], row[1]
        category = (categories or {}).get("%s|%s" % (vendor_n, product_n))
        found = family_of(vendor_n, product_n, category)
        if found:
            key, label, family_category = found
        else:
            # Vendor canonique : on rabat les variantes de raison sociale sur
            # la meme case. `microsoft`, `microsoft_corporation` et `microsoft_inc`
            # sont un seul editeur, pas trois lignes dans la page de coche.
            canonical = _canonical_vendor(vendor_n)
            key = "vendor:" + canonical
            label = _vendor_label(canonical)
            family_category = category or "autre"
        bucket = buckets.setdefault(key, {"key": key, "label": label,
                                          "category": family_category,
                                          "vendors": set(), "count": 0})
        bucket["vendors"].add(vendor_n)
        bucket["count"] += 1
    for bucket in buckets.values():
        bucket["vendors"] = sorted(bucket["vendors"])
    return buckets
