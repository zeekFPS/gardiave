"""Tests de categorisation : cas reels du catalogue et robustesse."""
import pytest

from app import categories
from app.categories import CATEGORY_LABELS, classify


@pytest.mark.parametrize("vendor,product,expected", [
    # clients : ce que l'utilisateur veut retrouver dans "bureautique et clients"
    ("mozilla", "firefox", "client"),
    ("google", "chrome", "client"),
    ("microsoft", "edge", "client"),
    ("microsoft", "office", "client"),
    ("teamviewer", "teamviewer", "client"),
    ("adobe", "acrobat_reader", "client"),
    ("zoom", "zoom", "client"),
    # langages
    ("php_group", "php", "langage"),
    ("python", "python", "langage"),
    ("oracle", "oracle_jre", "langage"),
    ("nodejs", "node_js", "langage"),
    # serveurs et bases
    ("nginx", "nginx", "serveur"),
    ("apache", "http_server", "serveur"),
    ("postgresql", "postgresql", "serveur"),
    ("docker", "docker", "serveur"),
    ("openssl", "openssl", "serveur"),
    # systemes
    ("microsoft", "windows", "systeme"),
    ("linux", "linux_kernel", "systeme"),
    ("apple", "macos", "systeme"),
    # web
    ("wordpress", "wordpress", "web"),
    ("automattic", "woocommerce", "web"),
    ("drupal", "drupal", "web"),
    # reseau
    ("cisco", "ios_xe", "reseau"),
    ("fortinet", "fortigate", "reseau"),
    ("synology", "dsm", "reseau"),
    # agent
    ("00kisumi00", "mcp_file_analyzer", "agent"),
    ("github", "github_mcp_server", "agent"),
    # industriel
    ("siemens", "simatic", "industriel"),
    ("mitsubishi_electric_corporation", "room_air_conditioners", "industriel"),
])
def test_classification_cas_reels(vendor, product, expected):
    assert classify(vendor, product) == expected


def test_faux_positifs_evites():
    """`acrobat_for_edge` ne doit pas classer Adobe en navigateur."""
    assert classify("adobe", "adobe_acrobat_pdf_extension_chrome") == "client"
    # un appareil qui embarque Linux est classe systeme : c'est defendable
    assert classify("advantech", "iot_edge_linux_docker") == "systeme"
    assert classify("apache", "openoffice") == "client"


@pytest.mark.parametrize("vendor,product", [
    ("", ""), (None, None), ("xyz_inconnu", "truc_mystere"),
])
def test_le_reste_tombe_dans_autre(vendor, product):
    assert classify(vendor, product) == "autre"


def test_aucune_categorie_vide_dans_la_liste():
    keys = [key for key, _, _ in categories.CATEGORIES]
    assert "autre" in keys
    assert len(keys) == len(set(keys))
    assert all(CATEGORY_LABELS[key] == label for key, label, _ in categories.CATEGORIES)


def test_toutes_les_categories_des_regles_existent():
    declared = {key for key, _, _ in categories.CATEGORIES}
    for category, _keywords in categories.RULES:
        assert category in declared


def test_classify_technos_repartit_sans_perdre_de_ligne():
    rows = [("php_group", "php"), ("nginx", "nginx"), ("inconnu", "inconnu")]
    buckets = categories.classify_technos(rows)
    assert sum(len(v) for v in buckets.values()) == 3
    assert ("php_group", "php") in buckets["langage"]
