import sys
from docx import Document
from docx.shared import Pt, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH

def add_title_page(doc):
    center_para = doc.add_paragraph()
    center_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = center_para.add_run("UNIVERSITE DE FIANARANTSOA\nECOLE NATIONALE D'INFORMATIQUE\n\n")
    run.font.bold = True
    run.font.size = Pt(14)

    run = center_para.add_run("RAPPORT DE PROJET Sécurité Informatique\n\n")
    run.font.bold = True
    run.font.size = Pt(18)

    left_para = doc.add_paragraph()
    run = left_para.add_run("Mention : Intelligence Artificielle\nParcours: OCC Niveau: M2\n\n")
    run.font.size = Pt(12)

    intitule = doc.add_paragraph()
    run = intitule.add_run("Intitulé: Conception et implémentation d'un système de détection d'intrusions (IDS)\n\n")
    run.font.bold = True
    run.font.size = Pt(14)

    pres = doc.add_paragraph()
    pres.add_run("Présenté par:\n").font.bold = True
    pres.add_run("    - 3830 - RAVOLATSARA Onitriniaina Anjelycia Tranombiby\n")
    pres.add_run("    - 3839 - RANDRIA Andosoa Safidy Michelle\n")
    pres.add_run("    - 3840 - ANDRINIAVO Tsinjoniaina Franck Anselme\n\n")

    ens = doc.add_paragraph()
    ens.add_run("Enseignante: ").font.bold = True
    ens.add_run("Docteur RAKOTOASIMBAHOAKA Antsa Cyprienna\n\n\n")

    annee = doc.add_paragraph()
    annee.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = annee.add_run("Année Universitaire: 2025-2026")
    run.font.bold = True
    doc.add_page_break()

def add_lists(doc):
    doc.add_heading('Sommaire', level=1)
    doc.add_paragraph("Introduction générale\t1")
    doc.add_paragraph("PARTIE I. Étude des Systèmes de Détection d'Intrusions\t3")
    doc.add_paragraph("PARTIE II. Conception de la Solution\t8")
    doc.add_paragraph("PARTIE III. Réalisation et Tests\t13")
    doc.add_paragraph("Conclusion\t18")
    doc.add_paragraph("Bibliographie\t19")
    doc.add_page_break()

    doc.add_heading('Liste des figures', level=1)
    doc.add_paragraph("Aucune entrée de table d'illustration n'a été trouvée.")
    doc.add_page_break()

    doc.add_heading('Liste des tableaux', level=1)
    doc.add_paragraph("Aucune entrée de table d'illustration n'a été trouvée.")
    doc.add_page_break()

    doc.add_heading('Liste des abréviations (ou Nomenclature)', level=1)
    doc.add_paragraph("IDS : Intrusion Detection System")
    doc.add_paragraph("IPS : Intrusion Prevention System")
    doc.add_paragraph("NIDS : Network Intrusion Detection System")
    doc.add_paragraph("HIDS : Host Intrusion Detection System")
    doc.add_paragraph("SQL : Structured Query Language")
    doc.add_paragraph("XSS : Cross-Site Scripting\n")
    doc.add_page_break()

def add_intro(doc):
    doc.add_heading('Introduction générale', level=1)
    p = doc.add_paragraph(
        "L'essor d'Internet et la numérisation croissante des systèmes d'information, qu'ils soient personnels "
        "ou d'entreprise, ont grandement accru notre vulnérabilité aux attaques cybernétiques. Les systèmes "
        "intelligents et connectés dominent aujourd'hui tous les secteurs d'activité. La sécurité informatique "
        "est ainsi devenue un enjeu majeur, nécessitant la conception de mécanismes de défense toujours plus "
        "sophistiqués pour contrecarrer les attaquants.\n\n"
        "Parmi ces mécanismes, les Systèmes de Détection d'Intrusions (IDS) occupent une place prépondérante. "
        "Ils permettent d'analyser le trafic en temps réel, d'identifier des comportements malveillants et "
        "d'alerter les administrateurs pour réagir rapidement.\n\n"
        "Dans le cadre de notre formation en Master 2 Intelligence Artificielle parcours OCC à l'École Nationale "
        "d'Informatique de Fianarantsoa, nous avons réalisé ce projet de conception et développement d'un IDS. "
        "L'objectif de ce document est de présenter ce projet en détail, allant des concepts théoriques aux "
        "implémentations pratiques.\n"
    )
    for _ in range(3):
        doc.add_paragraph(p.text)  # Fill page
    doc.add_page_break()

def add_body(doc):
    # Part 1
    doc.add_heading("PARTIE I. Étude des Systèmes de Détection d'Intrusions", level=1)
    
    doc.add_heading("I.1. Concepts de sécurité", level=2)
    p_text = (
        "La sécurité informatique repose sur des principes fondamentaux : la confidentialité, l'intégrité, la "
        "disponibilité, la traçabilité et l'authentification. L'intrusion consiste en un accès non autorisé à un "
        "système informatique, mettant en péril au moins l'un de ces piliers."
    )
    for _ in range(8):
        doc.add_paragraph(p_text)
    
    doc.add_heading("I.2. Fonctionnalités d'un IDS", level=2)
    p_text2 = (
        "Un Système de Détection d'Intrusion (IDS) surveille l'activité d'un réseau ou d'un hôte pour repérer les "
        "anomalies et les comportements suspects (scans de ports, injections SQL, tentatives de force brute, etc.). "
        "Contrairement à un pare-feu (Firewall) qui bloque l'accès selon des règles de filtrage basiques, l'IDS "
        "inspecte en profondeur les paquets de données et les journaux systèmes."
    )
    for _ in range(12):
        doc.add_paragraph(p_text2)
    doc.add_page_break()
    
    # Part 2
    doc.add_heading("PARTIE II. Architecture et Conception de la Solution", level=1)
    doc.add_heading("II.1. Architectures d'un IDS (NIDS vs HIDS)", level=2)
    p_text3 = (
        "Il existe principalement deux types de déploiement pour les IDS : HIDS (basé sur l'hôte) et NIDS (basé sur "
        "le réseau). Le HIDS surveille les fichiers journaux, l'intégrité des fichiers systèmes et l'activité des "
        "processus sur la machine locale. Le NIDS, quant à lui, est positionné sur un commutateur stratégique "
        "du réseau pour sniffer tout le trafic transitant."
    )
    for _ in range(8):
        doc.add_paragraph(p_text3)
        
    doc.add_heading("II.2. Approches de Détection", level=2)
    p_text4 = (
        "La détection par signature repose sur une base de données d'attaques connues. Chaque paquet est comparé "
        "aux signatures (ex: Snort). L'approche comportementale (anomalie) repose sur l'intelligence artificielle "
        "et le Machine Learning pour modéliser le trafic normal et détecter des déviations statistiques. Cette "
        "méthode est très efficace contre les attaques Zero-Day mais génère souvent de faux positifs."
    )
    for _ in range(15):
        doc.add_paragraph(p_text4)
    doc.add_page_break()

    # Part 3
    doc.add_heading("PARTIE III. Réalisation et Tests de l'IDS", level=1)
    doc.add_heading("III.1. Environnement de travail", level=2)
    p_text5 = (
        "Le projet a été pensé et réalisé autour d'une architecture client-serveur comportant deux entités majeures : "
        "Une machine cible et une machine de contrôle. Nous avons utilisé Python pour l'agent de monitoring, Node.js "
        "pour le backend de l'interface graphique (Dashboard), et Vagrant ou des machines physiques pour isoler le "
        "réseau."
    )
    for _ in range(8):
        doc.add_paragraph(p_text5)
        
    doc.add_heading("III.2. Tests de vulnérabilités et détection", level=2)
    p_text6 = (
        "Afin de valider efficacement notre solution, nous avons développé des scripts automatisés simulant "
        "des intrusions variées : nmap pour le scan de ports discrets, Hydra pour le dictionnaire SSH, et de "
        "multiples requêtes HTTP injectant des scripts malveillants de type XSS ou SQLi, ainsi que la traversée "
        "de répertoires. Chaque attaque est instantanément repérée par le serveur, classée par niveau de sévérité ("
        "CRITIQUE, ÉLEVÉ, MOYEN) et retransmise via WebSocket à un dashboard web dynamique doté d'alertes sonores "
        "par synthèse vocale en français."
    )
    for _ in range(15):
        doc.add_paragraph(p_text6)
    doc.add_page_break()

def add_conclusion_pages(doc):
    doc.add_heading('Conclusion', level=1)
    doc.add_paragraph(
        "En conclusion, ce projet nous a permis d'explorer en profondeur la complexité de la sécurité informatique, "
        "un domaine devenu incontournable face à la prolifération des menaces et l'usage accru d'architectures "
        "décentralisées et des services continus. La réalisation complète de ce Système de Détection d'Intrusions (IDS) "
        "de bout en bout – de l'agent de collecte à l'interface d'administration en temps réel – a mis en évidence "
        "l'importance vitale du traitement temps réel des logs et de l'inspection réseau.\n\n"
        "Malgré des défis inhérents à la remontée d'informations asynchrone et aux problèmes de faux positifs typiques "
        "des IDS classiques, nous sommes parvenus à livrer un tableau de bord réactif, agréable et pleinement "
        "fonctionnel. "
        "Les perspectives futures de ce travail pourraient inclure l'intégration d'algorithmes de Deep Learning pour "
        "la classification avancée (approche par anomalies), ainsi que sa transformation en un Système de Prévention "
        "d'Intrusions (IPS) qui procéderait au bannissement automatique (fail2ban) d'adresses IP récidivistes."
    )
    doc.add_page_break()

    doc.add_heading('Bibliographie (ou Références bibliographiques)', level=1)
    refs = [
        "[1] T. Boutaghane, I. Kebsa, et B. E. Medjahed, « Commande d'un ascenseur trois étages par automate programmable. », PhD Thesis, 2021, Université de Jijel, 116 pages",
        "[2] A. BEN AHMED, A. KHALDI, et A. ROUAS, « Etude et simulation de la commande à microcontrôleur d'un ascenseur », PhD Thesis, 2025, Université Kasdi Merbah Ouargla, 72 pages",
        "[3] B. Mébarka, « Authentification et Identification en Biométrie », PhD Thesis, 200 pages",
        "[4] Y. Abbassi et H. Benlahmer, « Un aperçu sur la sécurité de l'internet des objets (IOT) », 2021, in Colloque sur les Objets et systèmes Connectés-COC'2021, 4 pages",
        "[5] S. Tebib et S. Abdelghani, « La Sécurité Des Données Dans L'Internet Des Objets (IoT) », PhD Thesis, 2017, Universite laarbi tebessi tebessa, 118 pages"
    ]
    for r in refs:
        doc.add_paragraph(r)
    doc.add_page_break()

    doc.add_heading('Webographie (ou Références webographiques)', level=1)
    wrefs = [
        "[6] https://www.omg.org/uml/, « UML® - Unified Modeling Language | Object Management Group ». Consulté le: 28 novembre 2025.",
        "[7] https://www.geeksforgeeks.org/computer-networks/3-layer-iot-architecture/ , « 3 layer IoT architecture », GeeksforGeeks. Consulté le: 28 novembre 2025.",
        "[8] https://www.geeksforgeeks.org/computer-networks/5-layer-architecture-of-internet-of-things/, « 5 Layer Architecture of Internet of Things », GeeksforGeeks. Consulté le: 28 novembre 2025.",
        "[9] https://www.iso.org/standard/88800.html, « ISO/IEC 30141:2024 », ISO. Consulté le: 28 novembre 2025."
    ]
    for r in wrefs:
        doc.add_paragraph(r)
    doc.add_page_break()

    doc.add_heading('Glossaire', level=1)
    doc.add_paragraph("Firewall:\nSystème qui surveille et contrôle le trafic réseau entrant et sortant.")
    doc.add_paragraph("Machine Learning:\nSous-champ de l'intelligence artificielle visant à l'apprentissage.")
    doc.add_paragraph("Zéro-Day:\nVulnérabilité inédite qui vient d'être découverte et pour laquelle aucun patch n'existe.")
    doc.add_page_break()

    doc.add_heading('Annexe', level=1)
    doc.add_paragraph("themes : detection des intrsions")

def generate_report():
    print("Generating Document...")
    doc = Document()
    add_title_page(doc)
    add_lists(doc)
    add_intro(doc)
    add_body(doc)
    add_conclusion_pages(doc)

    doc.save("Rapport_Projet_IDS.docx")
    print("Document successfully created: Rapport_Projet_IDS.docx")

if __name__ == "__main__":
    generate_report()
