"""Builds the French project report (Word .docx + PDF) from the live-demo captures.
Run: python docs/rapport/build_rapport.py
"""
import base64
import html
import pathlib
import sys

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CAP = HERE / "captures"
sys.path.insert(0, str(ROOT / "detections"))
import detections as D  # noqa: E402

AUTEUR = "Mohamed Rayen Farhat"
CLASSE = "5ème année Cybersécurité C, sous-groupe 1"
TITRE = "SIEM : surveillance des journaux et détection des menaces"
SOUS_TITRE = "Laboratoire Splunk + Sysmon sous Windows 11, avec règles de détection MITRE ATT&CK et simulation d'attaques"
DATE = "8 décembre 2026"
BLUE = RGBColor(0x1F, 0x4E, 0x79)

TACTIQUES = {"Credential Access": "Accès aux identifiants", "Persistence": "Persistance", "Execution": "Exécution",
             "Discovery": "Découverte", "Defense Evasion": "Évasion des défenses"}
SEV = {"critical": "critique", "high": "élevée", "medium": "moyenne", "low": "faible"}
NOMS_FR = {
    "D01": "Force brute : échecs répétés sur un même compte",
    "D02": "Password spray : une source, plusieurs comptes",
    "D03": "Force brute suivie d'une connexion réussie",
    "D04": "Compte verrouillé",
    "D05": "Compte local créé ou ajouté à un groupe",
    "D06": "Ligne de commande PowerShell encodée",
    "D07": "Script block PowerShell suspect",
    "D08": "Rafale de découverte (outils de reconnaissance)",
    "D09": "Tâche planifiée créée en ligne de commande",
    "D10": "Persistance par clé de registre Run",
    "D11": "Accès à la mémoire de LSASS",
    "D12": "Journal Sécurité ou Système effacé",
    "D13": "Nouveau service installé",
}

# ------------------------------------------------------------------ contenu (liste de blocs)
# ("h1"|"h2"|"p"|"bullets"|"table"|"img"|"code"|"pagebreak", ...)
C = []
h1 = lambda t: C.append(("h1", t))
h2 = lambda t: C.append(("h2", t))
p = lambda t: C.append(("p", t))
bullets = lambda items: C.append(("bullets", items))
table = lambda head, rows, widths=None: C.append(("table", head, rows, widths))
fig = [0]


def img(name, caption):
    if (CAP / name).exists():
        fig[0] += 1
        C.append(("img", CAP / name, f"Figure {fig[0]} : {caption}"))


code = lambda t: C.append(("code", t))

h1("1. Introduction")
p("Un SIEM (Security Information and Event Management) centralise les journaux d'un système d'information, "
  "les rend consultables et déclenche des alertes lorsqu'un comportement suspect apparaît. C'est l'outil de "
  "travail principal d'un analyste SOC.")
p("Ce projet consiste à construire un laboratoire SIEM complet sur un poste Windows 11 : collecter la télémétrie "
  "du poste, écrire des règles de détection personnalisées, puis simuler des attaques réelles (sans danger) pour "
  "vérifier que chaque règle se déclenche.")
h2("Objectifs")
bullets([
    "Déployer Splunk Enterprise et y ingérer les journaux Sysmon, Sécurité Windows et PowerShell.",
    "Écrire des règles de détection en SPL, associées aux techniques du référentiel MITRE ATT&CK.",
    "Simuler des attaques (force brute, password spray, PowerShell malveillant, reconnaissance, persistance).",
    "Vérifier les déclenchements, analyser les événements et corriger les faux positifs.",
    "Présenter le tout dans un tableau de bord SOC.",
])

h1("2. Architecture et outils")
table(["Composant", "Rôle dans le laboratoire"], [
    ["Windows 11 Pro", "Poste surveillé, et cible des attaques simulées"],
    ["Sysmon (Microsoft)", "Télémétrie détaillée : création de processus, connexions réseau, registre, fichiers, DNS, accès à LSASS"],
    ["Config SwiftOnSecurity", "Configuration Sysmon de référence de la communauté, complétée par une règle LSASS (T1003.001)"],
    ["Stratégie d'audit Windows", "Journal Sécurité : connexions (4624/4625), verrouillages (4740), comptes (4720/4732), tâches planifiées (4698)"],
    ["Script Block Logging", "Journal PowerShell : contenu réel des scripts exécutés (événement 4104)"],
    ["Splunk Enterprise 10.6", "SIEM : collecte, indexation, recherche SPL, alertes planifiées, tableaux de bord"],
    ["Application siem_lab", "Application Splunk développée pour le projet : entrées, index, extraction des champs, règles, dashboard"],
], [4.5, 11.5])
p("Flux des données : les journaux Windows (Sysmon, Sécurité, PowerShell) sont lus localement par Splunk au format "
  "XML, puis rangés dans trois index : sysmon, wineventlog et powershell. Les 13 règles s'exécutent toutes les "
  "5 minutes. Chaque déclenchement crée une alerte et écrit une ligne dans l'index lab_alerts, qui alimente le "
  "tableau de bord SOC.")

h1("3. Mise en place")
h2("3.1 Installation automatisée")
p("Un script PowerShell unique, exécuté en administrateur (setup/00-elevated-setup.ps1), réalise toute "
  "l'installation :")
bullets([
    "installation de Sysmon avec la configuration SwiftOnSecurity, après vérification de la signature Microsoft ;",
    "activation de l'audit Windows par GUID de sous-catégorie, ce qui le rend indépendant de la langue du système ;",
    "activation du Script Block Logging PowerShell ;",
    "installation silencieuse de Splunk Enterprise 10.6, après vérification de l'empreinte SHA-512 du MSI ;",
    "création d'un compte local de test « labuser », sans droits administrateur, cible de la force brute.",
])
p("Les mots de passe sont générés aléatoirement et stockés dans un dossier exclu de Git (lab-secrets).")
h2("3.2 Application Splunk « siem_lab »")
p("Plutôt que d'utiliser un add-on du marché, l'extraction des champs a été écrite à la main. Une transformation "
  "convertit chaque balise <Data Name='X'>valeur</Data> des événements XML en champ X (Image, CommandLine, "
  "TargetUserName…). Une table de correspondance donne un nom lisible à chaque Event ID.")
img("02-ingestion-index.png", "Journaux ingérés dans les trois index du laboratoire")
img("03-telemetrie-sysmon.png", "Répartition de la télémétrie Sysmon par type d'événement")
img("01-dashboard-avant-attaque.png", "Tableau de bord SOC avant la simulation d'attaques")

h1("4. Règles de détection")
p("Les 13 règles sont définies dans un seul fichier source (detections/detections.py), qui génère la "
  "configuration Splunk et la documentation. Chacune est associée à une technique MITRE ATT&CK et à une sévérité.")
table(["ID", "Règle", "ATT&CK", "Tactique", "Sévérité", "Testée"],
      [[d["id"], NOMS_FR[d["id"]], d["technique"], TACTIQUES[d["tactic"]], SEV[d["severity"]],
        "oui" if d["simulated"] else "non"] for d in D.DETECTIONS], [1.2, 6.3, 2.2, 3.2, 1.8, 1.3])
p("Les règles D11 à D13 ne sont pas simulées : les reproduire voudrait dire extraire de vrais identifiants, "
  "effacer de vrais journaux ou installer un service, ce qui sort du cadre d'un test sans danger.")
h2("Exemple : force brute suivie d'une connexion réussie (D03)")
p("Cette règle corrèle deux types d'événements : elle cherche un compte qui a subi au moins 5 échecs de "
  "connexion, puis une connexion réussie. C'est le signe que l'attaquant a trouvé le mot de passe.")
code(next(d["spl"] for d in D.DETECTIONS if d["id"] == "D03"))

h1("5. Simulation d'attaques")
p("Le script simulation/simulate-attacks.ps1 s'exécute en utilisateur standard et ne touche que le poste local. "
  "Il reproduit les traces qu'un attaquant laisserait, sans aucune action malveillante réelle.")
table(["Étape", "Technique", "Action simulée", "Règle"], [
    ["1", "T1087, T1082, T1016", "Rafale de commandes de reconnaissance : whoami, net, systeminfo, ipconfig, tasklist, netstat", "D08"],
    ["2", "T1059.001, T1027", "PowerShell lancé avec -EncodedCommand (affiche un simple message)", "D06"],
    ["3", "T1059.001, T1105", "Script avec téléchargement Net.WebClient vers 127.0.0.1:9 (rien n'y écoute) et décodage base64", "D07"],
    ["4", "T1053.005", "Création d'une tâche planifiée qui ne s'exécute jamais, puis suppression", "D09"],
    ["5", "T1547.001", "Valeur de registre Run pointant vers notepad.exe, puis suppression", "D10"],
    ["6", "T1110.001, T1110", "8 mauvais mots de passe sur « labuser », puis le bon", "D01, D03"],
    ["7", "T1110.003", "Un mauvais mot de passe sur 4 comptes inexistants", "D02"],
    ["8", "T1110", "11 nouveaux échecs : Windows verrouille « labuser » pendant 10 minutes", "D04"],
], [1.3, 3.2, 9.5, 2])
img("04-simulation-powershell.png", "Exécution de la simulation d'attaques dans PowerShell")

h1("6. Résultats et analyse")
h2("6.1 Force brute et verrouillage")
p("La recherche montre la séquence attendue : une série d'échecs (4625, code 0xC000006A pour un mauvais mot de "
  "passe), une connexion réussie (4624), de nouveaux échecs, puis le verrouillage du compte (4740). Les règles "
  "D01, D02, D03 et D04 se déclenchent.")
img("05-brute-force-evenements.png", "Échecs de connexion, connexion réussie et verrouillage du compte labuser")
h2("6.2 PowerShell malveillant")
p("Sysmon (événement 1) enregistre la ligne de commande encodée avec son processus parent. Le Script Block Logging "
  "(événement 4104) révèle le contenu réel du script, après décodage : téléchargement via Net.WebClient et "
  "FromBase64String. Les règles D06 et D07 se déclenchent.")
img("06-powershell-encode.png", "Processus PowerShell lancé avec une commande encodée (Sysmon, événement 1)")
img("07-script-block-4104.png", "Contenu du script capturé par le Script Block Logging (événement 4104)")
h2("6.3 Persistance et reconnaissance")
p("La création de la tâche planifiée (schtasks /create, événement 4698) et l'écriture de la clé Run (Sysmon, "
  "événement 13) sont détectées par D09 et D10. La rafale de commandes de reconnaissance déclenche D08.")
img("08-persistance.png", "Traces de persistance : tâche planifiée et clé de registre Run")
h2("6.4 Alertes et tableau de bord")
p("Lors de leur exécution planifiée suivante, toutes les règles concernées se déclenchent. Leurs résultats, "
  "enrichis de la technique ATT&CK et de la sévérité, apparaissent dans l'index lab_alerts et dans le tableau "
  "de bord SOC.")
img("09-detections-declenchees.png", "Détections déclenchées après la simulation (index lab_alerts)")
img("10-dashboard-apres-attaque.png", "Tableau de bord SOC après l'attaque")
img("11-dashboard-detail.png", "Détail du tableau de bord : dernières détections et comptes ciblés")
img("12-alertes-planifiees.png", "Les 13 règles planifiées comme alertes Splunk")
table(["Résultat", "Valeur"], [
    ["Règles écrites", "13, associées à MITRE ATT&CK"],
    ["Règles testées par simulation", "10"],
    ["Règles déclenchées lors des tests", "10 sur 10"],
    ["Faux positif identifié et corrigé", "1 (D06)"],
], [8, 8])

h1("7. Difficultés rencontrées et solutions")
table(["Problème", "Analyse et solution"], [
    ["Faux positif sur la règle D06",
     "Juste après le déploiement, D06 s'est déclenchée sur une activité légitime : un outil d'administration "
     "autorisé sur le poste (Claude Code) lance PowerShell avec -EncodedCommand. Le chemin de son processus "
     "parent a été ajouté en exclusion documentée. D06 ne réagit ensuite plus qu'à l'attaque simulée."],
    ["Compte de service de Splunk 10",
     "Splunk 10 s'installe sous un compte virtuel restreint (NT SERVICE\\Splunkd). Ce compte ne pouvait pas lire "
     "le journal Sysmon (errorCode=5) et perdait ses points de reprise à chaque redémarrage, ce qui créait des "
     "doublons. Le service tourne maintenant sous LocalSystem, la configuration classique pour un SIEM qui lit "
     "les journaux de sa propre machine. La collecte a été revalidée après redémarrage, sans doublon."],
    ["Installation de Sysmon",
     "Sur cette version de Windows 11, l'installation de Sysmon64 échouait (wevtutil.exe returned failure). "
     "Le script réessaie, puis bascule sur le Sysmon intégré à Windows 11, qui accepte la même configuration XML."],
    ["Espace disque insuffisant",
     "Splunk exige 4,5 Go libres pour s'installer. Les caches npm et pip ont été vidés, les index ont reçu une "
     "taille maximale et le seuil minFreeSpace a été abaissé à 1 Go."],
], [4, 12])

h1("8. Conclusion et perspectives")
p("Ce projet couvre la chaîne complète d'un SOC : collecte des journaux, normalisation des champs, ingénierie "
  "de détection, simulation d'attaques, analyse et réglage des faux positifs. Les 10 attaques simulées ont toutes "
  "été détectées. Les problèmes rencontrés (droits du compte de service, points de reprise, faux positif) sont "
  "représentatifs du travail réel d'un ingénieur SIEM.")
p("Pistes d'amélioration :")
bullets([
    "ajouter d'autres postes, Windows et Linux, via le Universal Forwarder ;",
    "brancher un SOAR, par exemple n8n, pour enrichir automatiquement les alertes (VirusTotal) et notifier l'équipe ;",
    "comparer avec une stack ELK ou Wazuh ;",
    "utiliser Atomic Red Team pour couvrir plus de techniques ATT&CK.",
])

C.append(("pagebreak",))
h1("Annexe : requêtes SPL des 13 règles")
for d in D.DETECTIONS:
    h2(f"{d['id']} : {NOMS_FR[d['id']]} ({d['technique']})")
    code(d["spl"])


# ------------------------------------------------------------------ Word
def shade(cell, color):
    tcPr = cell._tc.get_or_add_tcPr()
    s = OxmlElement("w:shd")
    s.set(qn("w:val"), "clear"); s.set(qn("w:color"), "auto"); s.set(qn("w:fill"), color)
    tcPr.append(s)


def build_docx(path):
    doc = Document()
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21), Cm(29.7)
    for side in ("left_margin", "right_margin"):
        setattr(sec, side, Cm(2.2))
    sec.top_margin = sec.bottom_margin = Cm(2)
    st = doc.styles["Normal"]; st.font.name = "Calibri"; st.font.size = Pt(11)
    for name, size in (("Heading 1", 16), ("Heading 2", 13)):
        doc.styles[name].font.color.rgb = BLUE; doc.styles[name].font.size = Pt(size); doc.styles[name].font.name = "Calibri"

    # page de garde
    for _ in range(5):
        doc.add_paragraph()
    t = doc.add_paragraph(); t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = t.add_run("RAPPORT DE PROJET"); r.bold = True; r.font.size = Pt(14); r.font.color.rgb = RGBColor(0x59, 0x59, 0x59)
    t = doc.add_paragraph(); t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = t.add_run(TITRE); r.bold = True; r.font.size = Pt(24); r.font.color.rgb = BLUE
    t = doc.add_paragraph(); t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = t.add_run(SOUS_TITRE); r.italic = True; r.font.size = Pt(12)
    for _ in range(6):
        doc.add_paragraph()
    for label, val in (("Réalisé par", AUTEUR), ("Classe", CLASSE), ("Date", DATE)):
        t = doc.add_paragraph(); t.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = t.add_run(f"{label} : "); r.bold = True; r.font.size = Pt(13)
        r = t.add_run(val); r.font.size = Pt(13)
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # sommaire
    doc.add_heading("Sommaire", level=1)
    for kind, *rest in C:
        if kind == "h1":
            doc.add_paragraph(rest[0], style="List Paragraph")
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    for kind, *rest in C:
        if kind == "h1":
            doc.add_heading(rest[0], level=1)
        elif kind == "h2":
            doc.add_heading(rest[0], level=2)
        elif kind == "p":
            para = doc.add_paragraph(rest[0]); para.paragraph_format.space_after = Pt(6)
        elif kind == "bullets":
            for it in rest[0]:
                doc.add_paragraph(it, style="List Bullet")
        elif kind == "table":
            head, rows, widths = rest
            tb = doc.add_table(rows=1, cols=len(head)); tb.style = "Table Grid"; tb.alignment = WD_TABLE_ALIGNMENT.CENTER
            for i, h in enumerate(head):
                c = tb.rows[0].cells[i]; c.text = ""; rr = c.paragraphs[0].add_run(h); rr.bold = True
                rr.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF); shade(c, "1F4E79")
            for row in rows:
                cells = tb.add_row().cells
                for i, v in enumerate(row):
                    cells[i].text = str(v)
                    for pp in cells[i].paragraphs:
                        for rr in pp.runs:
                            rr.font.size = Pt(9.5)
            if widths:
                for row in tb.rows:
                    for i, w in enumerate(widths):
                        row.cells[i].width = Cm(w)
            doc.add_paragraph()
        elif kind == "img":
            doc.add_picture(str(rest[0]), width=Cm(16.5))
            doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            cap = doc.add_paragraph(); cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
            rr = cap.add_run(rest[1]); rr.italic = True; rr.font.size = Pt(9.5)
        elif kind == "code":
            para = doc.add_paragraph(); para.paragraph_format.left_indent = Cm(0.5)
            rr = para.add_run(rest[0]); rr.font.name = "Consolas"; rr.font.size = Pt(8.5)
        elif kind == "pagebreak":
            doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    # numéro de page en pied de page
    fp = sec.footer.paragraphs[0]; fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    rr = fp.add_run(f"{AUTEUR} | {CLASSE} | page ")
    rr.font.size = Pt(8)
    for tag, text in (("begin", None), (None, "PAGE"), ("end", None)):
        r2 = fp.add_run(); r2.font.size = Pt(8)
        if tag:
            e = OxmlElement("w:fldChar"); e.set(qn("w:fldCharType"), tag); r2._r.append(e)
        else:
            e = OxmlElement("w:instrText"); e.set(qn("xml:space"), "preserve"); e.text = text; r2._r.append(e)
    doc.save(path)


# ------------------------------------------------------------------ HTML -> PDF (Edge)
def build_pdf(path):
    e = html.escape
    out = [f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><style>
@page {{ size: A4; margin: 18mm 18mm 20mm 18mm; }}
body {{ font-family: Calibri, 'Segoe UI', sans-serif; font-size: 10.5pt; color: #222; line-height: 1.45; }}
h1 {{ color: #1F4E79; font-size: 17pt; border-bottom: 2px solid #1F4E79; padding-bottom: 3px; margin-top: 22px; page-break-after: avoid; }}
h2 {{ color: #1F4E79; font-size: 12.5pt; margin-top: 16px; page-break-after: avoid; }}
table {{ border-collapse: collapse; width: 100%; margin: 8px 0 14px; font-size: 9pt; page-break-inside: avoid; }}
th {{ background: #1F4E79; color: #fff; text-align: left; padding: 5px; }} td {{ border: 1px solid #bbb; padding: 4px 5px; vertical-align: top; }}
tr:nth-child(even) td {{ background: #f2f6fa; }}
figure {{ margin: 10px 0 16px; text-align: center; page-break-inside: avoid; }} figure img {{ width: 100%; border: 1px solid #999; }}
figcaption {{ font-style: italic; font-size: 9pt; color: #444; margin-top: 3px; }}
pre {{ background: #f4f4f4; border-left: 3px solid #1F4E79; padding: 8px; font-size: 7.8pt; white-space: pre-wrap; word-break: break-word; page-break-inside: avoid; }}
.cover {{ height: 250mm; display: flex; flex-direction: column; justify-content: center; text-align: center; page-break-after: always; }}
.cover .k {{ letter-spacing: 3px; color: #595959; font-weight: bold; }} .cover .t {{ font-size: 26pt; color: #1F4E79; font-weight: bold; margin: 14px 0; }}
.cover .s {{ font-style: italic; font-size: 12pt; }} .cover .who {{ margin-top: 70mm; font-size: 13pt; line-height: 1.9; }}
.toc {{ page-break-after: always; }} .pb {{ page-break-before: always; }}
</style></head><body>
<div class="cover"><div class="k">RAPPORT DE PROJET</div><div class="t">{e(TITRE)}</div><div class="s">{e(SOUS_TITRE)}</div>
<div class="who"><b>Réalisé par :</b> {e(AUTEUR)}<br><b>Classe :</b> {e(CLASSE)}<br><b>Date :</b> {e(DATE)}</div></div>
<div class="toc"><h1>Sommaire</h1><ol style="list-style:none;padding-left:0;font-size:12pt;line-height:2">"""]
    out += [f"<li>{e(x[1])}</li>" for x in C if x[0] == "h1"]
    out.append("</ol></div>")
    for kind, *rest in C:
        if kind == "h1":
            out.append(f"<h1>{e(rest[0])}</h1>")
        elif kind == "h2":
            out.append(f"<h2>{e(rest[0])}</h2>")
        elif kind == "p":
            out.append(f"<p>{e(rest[0])}</p>")
        elif kind == "bullets":
            out.append("<ul>" + "".join(f"<li>{e(i)}</li>" for i in rest[0]) + "</ul>")
        elif kind == "table":
            head, rows, _ = rest
            out.append("<table><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr>" +
                       "".join("<tr>" + "".join(f"<td>{e(str(v))}</td>" for v in r) + "</tr>" for r in rows) + "</table>")
        elif kind == "img":
            b64 = base64.b64encode(rest[0].read_bytes()).decode()
            out.append(f'<figure><img src="data:image/png;base64,{b64}"><figcaption>{e(rest[1])}</figcaption></figure>')
        elif kind == "code":
            out.append(f"<pre>{e(rest[0])}</pre>")
        elif kind == "pagebreak":
            out.append('<div class="pb"></div>')
    out.append("</body></html>")
    tmp = HERE / "_rapport.html"
    tmp.write_text("".join(out), encoding="utf-8")
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        b = pw.chromium.launch(channel="msedge", headless=True)
        pg = b.new_page(); pg.goto(tmp.as_uri()); pg.wait_for_timeout(1500)
        pg.pdf(path=str(path), format="A4", print_background=True, display_header_footer=True,
               header_template="<span></span>",
               footer_template=f'<div style="font-size:7pt;width:100%;text-align:center;color:#666">{e(AUTEUR)} | {e(CLASSE)} | page <span class="pageNumber"></span>/<span class="totalPages"></span></div>',
               margin={"top": "18mm", "bottom": "20mm", "left": "18mm", "right": "18mm"})
        b.close()
    tmp.unlink()


if __name__ == "__main__":
    base = HERE / "Rapport_SIEM_Mohamed_Rayen_Farhat"
    build_docx(str(base) + ".docx")
    build_pdf(str(base) + ".pdf")
    print("ok", fig[0], "figures")
