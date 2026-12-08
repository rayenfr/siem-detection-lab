"""Génère le guide d'étude complet et le guide de démonstration (PDF + TXT), en français.
Run: python docs/guide/build_guides.py
"""
import html
import pathlib
import textwrap

HERE = pathlib.Path(__file__).resolve().parent
E = html.escape
AUTEUR = "Mohamed Rayen Farhat | 5ème année Cybersécurité C, sous-groupe 1"

# =====================================================================================  SCHÉMAS (SVG)
def box(x, y, w, h, title, sub="", fill="#E8F0F8", stroke="#1F4E79"):
    s = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>'
    s += f'<text x="{x+w/2}" y="{y+(h/2 if not sub else h/2-6)}" text-anchor="middle" font-size="13" font-weight="bold" fill="#1F2937">{E(title)}</text>'
    if sub:
        for i, line in enumerate(sub.split("|")):
            s += f'<text x="{x+w/2}" y="{y+h/2+12+i*13}" text-anchor="middle" font-size="10.5" fill="#374151">{E(line)}</text>'
    return s


def arrow(x1, y1, x2, y2, label=""):
    s = f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#374151" stroke-width="1.8" marker-end="url(#a)"/>'
    if label:
        s += f'<text x="{(x1+x2)/2}" y="{(y1+y2)/2-6}" text-anchor="middle" font-size="10" fill="#B91C1C">{E(label)}</text>'
    return s


def svg(w, h, body):
    return (f'<svg viewBox="0 0 {w} {h}" width="100%" xmlns="http://www.w3.org/2000/svg" font-family="Segoe UI, Calibri, sans-serif">'
            '<defs><marker id="a" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto">'
            '<path d="M0,0 L10,4 L0,8 z" fill="#374151"/></marker></defs>' + body + "</svg>")


SCHEMA_ARCHI = svg(900, 430, "".join([
    '<rect x="5" y="5" width="890" height="420" rx="12" fill="none" stroke="#9CA3AF" stroke-dasharray="6 4"/>',
    '<text x="20" y="28" font-size="13" font-weight="bold" fill="#6B7280">Poste Windows 11 (une seule machine)</text>',
    box(30, 50, 210, 70, "Attaques simulées", "simulate-attacks.ps1", "#FDE2E2", "#B91C1C"),
    box(30, 160, 210, 60, "Sysmon", "processus, réseau, registre"),
    box(30, 235, 210, 60, "Journal Sécurité", "auditpol : 4624/4625/4740…"),
    box(30, 310, 210, 60, "Journal PowerShell", "Script Block Logging 4104"),
    arrow(135, 120, 135, 158, "laisse des traces"),
    box(330, 190, 190, 120, "Splunk : collecte", "entrées WinEventLog|format XML|(splunk-winevtlog)", "#E6F4EA", "#166534"),
    arrow(240, 190, 328, 220), arrow(240, 265, 328, 250), arrow(240, 340, 328, 285),
    box(570, 60, 150, 50, "index sysmon"), box(570, 125, 150, 50, "index wineventlog"), box(570, 190, 150, 50, "index powershell"),
    arrow(520, 230, 568, 90), arrow(520, 240, 568, 150), arrow(520, 250, 568, 215),
    box(560, 280, 170, 70, "13 règles SPL", "toutes les 5 min|MITRE ATT&CK", "#FFF4D6", "#92400E"),
    arrow(645, 240, 645, 278, "recherche"),
    box(560, 365, 170, 50, "index lab_alerts", "", "#FDE2E2", "#B91C1C"),
    arrow(645, 350, 645, 363, ""),
    box(760, 230, 120, 60, "Alertes", "Triggered Alerts", "#FDE2E2", "#B91C1C"),
    box(760, 330, 120, 70, "Dashboard", "SOC Overview", "#EDE9FE", "#5B21B6"),
    arrow(730, 300, 758, 262), arrow(730, 390, 758, 370),
]))

SCHEMA_PIPELINE = svg(900, 170, "".join([
    box(10, 50, 150, 70, "1. Générer", "l'OS écrit|un événement"),
    box(190, 50, 150, 70, "2. Collecter", "Splunk lit|le journal"),
    box(370, 50, 150, 70, "3. Indexer", "stockage +|horodatage"),
    box(550, 50, 150, 70, "4. Extraire", "champs : Image,|TargetUserName…"),
    box(730, 50, 160, 70, "5. Détecter", "SPL planifié →|alerte + dashboard", "#FDE2E2", "#B91C1C"),
    arrow(160, 85, 188, 85), arrow(340, 85, 368, 85), arrow(520, 85, 548, 85), arrow(700, 85, 728, 85),
    '<text x="450" y="160" text-anchor="middle" font-size="11" fill="#6B7280">Pipeline d\'un SIEM : de l\'événement brut à l\'alerte</text>',
]))

SCHEMA_BRUTE = svg(900, 250, "".join([
    box(20, 90, 160, 70, "Attaquant", "essaie des mots|de passe", "#FDE2E2", "#B91C1C"),
    box(240, 20, 190, 55, "8 x 4625", "échec (0xC000006A)"),
    box(240, 95, 190, 55, "1 x 4624", "connexion réussie", "#E6F4EA", "#166534"),
    box(240, 170, 190, 55, "11 x 4625 → 4740", "compte verrouillé", "#FFF4D6", "#92400E"),
    arrow(180, 110, 238, 48), arrow(180, 125, 238, 122), arrow(180, 140, 238, 196),
    box(500, 20, 180, 55, "D01 force brute", "≥5 échecs / compte"),
    box(500, 95, 180, 55, "D03 brute + succès", "échecs puis 4624", "#FDE2E2", "#B91C1C"),
    box(500, 170, 180, 55, "D04 verrouillage", "événement 4740"),
    arrow(430, 48, 498, 48), arrow(430, 122, 498, 122), arrow(430, 196, 498, 196),
    box(730, 95, 150, 55, "Alerte critique", "D03 = mot de passe|trouvé !", "#FDE2E2", "#B91C1C"),
    arrow(680, 122, 728, 122),
]))

SCHEMA_PS = svg(900, 210, "".join([
    box(20, 70, 190, 70, "powershell -enc", "SQBFAFgA… (base64)", "#FDE2E2", "#B91C1C"),
    box(280, 20, 230, 70, "Sysmon événement 1", "voit la LIGNE DE COMMANDE|(encodée, illisible)"),
    box(280, 120, 230, 70, "PowerShell 4104", "voit le SCRIPT DÉCODÉ|(DownloadString, base64…)"),
    arrow(210, 95, 278, 55), arrow(210, 115, 278, 155),
    box(580, 20, 150, 70, "D06", "-EncodedCommand|+ blob base64"),
    box(580, 120, 150, 70, "D07", "score de mots-clés|≥ 2 → alerte"),
    arrow(510, 55, 578, 55), arrow(510, 155, 578, 155),
    box(770, 70, 115, 70, "Défense en", "profondeur :|2 angles", "#EDE9FE", "#5B21B6"),
    arrow(730, 55, 768, 95), arrow(730, 155, 768, 115),
]))

SCHEMA_TUNING = svg(900, 150, "".join([
    box(10, 40, 160, 70, "Écrire la règle", "hypothèse|d'attaque"),
    box(200, 40, 160, 70, "Simuler", "attaque|contrôlée", "#FDE2E2", "#B91C1C"),
    box(390, 40, 160, 70, "Vérifier", "la règle|se déclenche ?"),
    box(580, 40, 160, 70, "Analyser bruit", "faux positifs ?", "#FFF4D6", "#92400E"),
    box(770, 40, 120, 70, "Ajuster", "exclusion|documentée", "#E6F4EA", "#166534"),
    arrow(170, 75, 198, 75), arrow(360, 75, 388, 75), arrow(550, 75, 578, 75), arrow(740, 75, 768, 75),
    '<path d="M830,110 C830,145 90,145 90,112" fill="none" stroke="#374151" stroke-width="1.5" stroke-dasharray="5 3" marker-end="url(#a)"/>',
]))

# =====================================================================================  CONTENU GUIDE
G = []  # (kind, payload)
def H1(t): G.append(("h1", t))
def H2(t): G.append(("h2", t))
def P(t): G.append(("p", t))
def L(*items): G.append(("ul", items))
def T(head, rows): G.append(("table", (head, rows)))
def S(svgcode, caption, ascii_art): G.append(("svg", (svgcode, caption, ascii_art)))
def K(t): G.append(("code", t))
def NOTE(t): G.append(("note", t))

H1("1. Le projet en une page")
P("Le projet construit un mini-SOC (Security Operations Center) sur un seul PC Windows 11. Le PC joue deux rôles à la fois : "
  "c'est la machine surveillée, et c'est aussi la cible des attaques simulées.")
L("Les capteurs (Sysmon et les journaux Windows) enregistrent tout ce qui se passe sur le PC.",
  "Le SIEM (Splunk) collecte ces journaux, les rend consultables et lance des règles de détection.",
  "Les règles (13 requêtes SPL) cherchent des comportements d'attaquant, associés à MITRE ATT&CK.",
  "La simulation reproduit 8 attaques sans danger pour prouver que les règles fonctionnent.",
  "Le dashboard donne la vue d'ensemble d'un analyste SOC.")
S(SCHEMA_ARCHI, "Schéma 1 : architecture du laboratoire", r"""
 [Attaques simulées] --traces--> [Sysmon] [Journal Sécurité] [Journal PowerShell]
                                       \           |            /
                                        v          v           v
                                     [ Splunk : collecte des journaux (XML) ]
                                        |          |           |
                                 index sysmon  wineventlog  powershell
                                        \          |           /
                                         [ 13 règles SPL / 5 min ]
                                                   |
                                  [index lab_alerts] -> [Alertes] + [Dashboard SOC]""")
NOTE("À retenir pour l'oral : « J'ai construit la chaîne complète d'un SOC : collecte, normalisation, détection, simulation, "
     "analyse et réglage des faux positifs. »")

H1("2. Les notions de base")
H2("2.1 Qu'est-ce qu'un SIEM ?")
P("SIEM signifie Security Information and Event Management. C'est un logiciel qui centralise les journaux (logs) de "
  "nombreuses sources, les indexe pour qu'on puisse les rechercher très vite, les corrèle entre eux et déclenche des alertes. "
  "Sans SIEM, un analyste devrait ouvrir l'Observateur d'événements de chaque machine, une par une.")
S(SCHEMA_PIPELINE, "Schéma 2 : le pipeline d'un SIEM", r"""
 [1 Générer] -> [2 Collecter] -> [3 Indexer] -> [4 Extraire les champs] -> [5 Détecter / Alerter]""")
H2("2.2 Journal, événement, Event ID")
P("Windows écrit ses événements dans des journaux (Sécurité, Système, Application…). Chaque événement porte un numéro, "
  "l'Event ID, qui dit ce qui s'est passé. Par exemple 4625 = échec de connexion. L'événement contient aussi des champs : "
  "qui, quand, quel processus, quelle adresse IP.")
H2("2.3 MITRE ATT&CK")
P("ATT&CK est le catalogue mondial des techniques d'attaque, organisé par tactiques (l'objectif de l'attaquant : accès aux "
  "identifiants, persistance, exécution…) et par techniques (le moyen : T1110 force brute, T1059.001 PowerShell…). "
  "Associer chaque règle à ATT&CK permet de mesurer la couverture et de parler le même langage que les autres équipes de sécurité.")
H2("2.4 SPL")
P("SPL (Search Processing Language) est le langage de recherche de Splunk. Une requête est une chaîne de commandes reliées "
  "par « | », comme les pipes Linux : on filtre d'abord (index=…, EventCode=…), puis on transforme (eval, stats, where, table).")

H1("3. Les outils utilisés, leur rôle et leur utilité")
T(["Outil", "Ce que c'est", "Pourquoi on l'utilise ici"], [
    ["Windows 11", "Le système surveillé", "C'est l'OS le plus attaqué en entreprise ; ses journaux sont la base de la détection"],
    ["Sysmon", "Capteur gratuit de Microsoft (Sysinternals)", "Journaux natifs trop pauvres : Sysmon ajoute ligne de commande, hash, parent, réseau, registre"],
    ["Config SwiftOnSecurity", "Fichier XML de règles Sysmon de la communauté", "Garde le signal utile et filtre le bruit ; j'y ai ajouté une règle LSASS (vol d'identifiants)"],
    ["auditpol", "Commande Windows de stratégie d'audit", "Sans elle, Windows n'enregistre pas les échecs de connexion ni les créations de tâches"],
    ["Script Block Logging", "Option de journalisation PowerShell", "Enregistre le script réellement exécuté, même s'il était encodé ou obfusqué"],
    ["Splunk Enterprise 10.6", "Le SIEM", "Leader du marché, demandé dans les offres SOC ; essai 60 jours puis licence Free"],
    ["Application siem_lab", "Ma propre application Splunk", "Regroupe entrées, index, extraction des champs, règles et dashboard : tout est versionné"],
    ["PowerShell", "Langage de script Windows", "Automatise l'installation et la simulation, ce qui rend le lab reproductible"],
    ["Python", "Langage de script", "Génère les règles, interroge l'API REST de Splunk, prend les captures"],
    ["Git / GitHub", "Gestion de versions / hébergement", "Historique du projet et vitrine publique pour le CV"],
])

H1("4. Les étapes du projet, une par une")
H2("Étape 1 : vérifier la machine")
P("Avant d'installer quoi que ce soit, j'ai vérifié les droits administrateur, la RAM, l'espace disque et les outils déjà présents.")
NOTE("Utilité : le disque C: n'avait que 6,5 Go libres alors que Splunk en exige 4,5. Sans ce contrôle, l'installation aurait "
     "échoué sans explication claire (c'est d'ailleurs arrivé une fois : erreur MSI 1603, disque plein).")
H2("Étape 2 : installer Sysmon")
K(r"Sysmon64.exe -accepteula -i sysmonconfig.xml")
P("Sysmon s'installe comme service avec un pilote noyau. Il écrit dans le journal Microsoft-Windows-Sysmon/Operational. "
  "Les principaux événements utilisés : 1 = création de processus, 3 = connexion réseau, 10 = accès à un processus (LSASS), "
  "13 = valeur de registre modifiée, 22 = requête DNS.")
NOTE("Logique : la signature Microsoft du binaire est vérifiée avant l'installation (on n'installe pas un pilote noyau "
     "non vérifié). Sur ce Windows, la version téléchargée a échoué, et le script a basculé sur le Sysmon intégré à Windows 11.")
H2("Étape 3 : activer l'audit Windows")
K(r'auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable')
P("J'utilise les GUID des sous-catégories plutôt que leurs noms, parce que les noms changent avec la langue du système (le PC "
  "est en français). Sous-catégories activées : Ouverture de session, Verrouillage de compte, Gestion des comptes, Groupes de "
  "sécurité, Autres accès aux objets (tâches planifiées), Création de processus (avec la ligne de commande).")
H2("Étape 4 : activer le Script Block Logging")
K(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging  EnableScriptBlockLogging = 1")
P("Utilité : un attaquant cache souvent son script dans une commande -EncodedCommand. Le moteur PowerShell doit décoder le "
  "script pour l'exécuter, et c'est le texte décodé qui est enregistré (événement 4104).")
H2("Étape 5 : installer Splunk")
P("Installation silencieuse du MSI, après vérification de son empreinte SHA-512, avec un mot de passe administrateur généré "
  "aléatoirement et rangé dans lab-secrets (jamais publié). Ensuite, le service est passé sous LocalSystem (voir partie 7).")
H2("Étape 6 : créer l'application Splunk siem_lab")
T(["Fichier", "Rôle"], [
    ["inputs.conf", "Quels journaux lire : Sysmon, Sécurité (liste blanche d'Event ID), Système, PowerShell ; format XML"],
    ["indexes.conf", "Quatre index de taille limitée : sysmon, wineventlog, powershell, lab_alerts"],
    ["props.conf / transforms.conf", "Extraction des champs : chaque <Data Name='X'>valeur</Data> devient le champ X"],
    ["lab_event_names.csv", "Table de correspondance : Event ID vers nom lisible (4625 = « Failed logon »)"],
    ["savedsearches.conf", "Les 13 règles planifiées (générées par detections.py)"],
    ["soc_overview.xml", "Le tableau de bord SOC"],
])
NOTE("Pourquoi des index séparés ? Chercher dans un petit index est plus rapide, on peut donner des droits différents et "
     "une durée de conservation différente par source.")
H2("Étape 7 : écrire les règles de détection")
P("Les règles sont décrites une seule fois dans detections/detections.py : nom, technique ATT&CK, sévérité, requête SPL. "
  "Le script génère la configuration Splunk et la documentation, donc les deux ne peuvent pas diverger. C'est l'approche "
  "« Detection as Code ».")
H2("Étape 8 : simuler les attaques")
P("simulate-attacks.ps1 tourne sans droits admin et ne touche que le PC. Chaque action est réversible (tâche et clé de "
  "registre supprimées, compte de test déverrouillé automatiquement après 10 minutes).")
H2("Étape 9 : vérifier, analyser, ajuster")
S(SCHEMA_TUNING, "Schéma 3 : le cycle d'ingénierie de détection", r"""
 [Écrire la règle] -> [Simuler] -> [Vérifier] -> [Analyser le bruit] -> [Ajuster]
        ^-------------------------------------------------------------------'""")

H1("5. Les 13 règles expliquées")
T(["ID", "Ce qu'elle détecte", "Logique", "Pourquoi c'est important"], [
    ["D01", "Force brute (T1110.001)", "≥ 5 événements 4625 sur le même compte en 10 min", "Premier signe d'un attaquant qui devine un mot de passe"],
    ["D02", "Password spray (T1110.003)", "Une même source échoue sur ≥ 3 comptes différents", "Contourne le verrouillage : un seul essai par compte"],
    ["D03", "Force brute réussie (T1110)", "≥ 5 échecs puis un 4624 sur le même compte", "Corrélation : l'attaquant est entré, sévérité critique"],
    ["D04", "Compte verrouillé (T1110)", "Événement 4740", "Confirme une attaque en cours ou un utilisateur bloqué"],
    ["D05", "Compte créé / ajouté à un groupe (T1136.001)", "4720 ou 4732", "Persistance classique : se créer un compte admin"],
    ["D06", "PowerShell encodé (T1059.001)", "Regex sur -enc / -EncodedCommand + base64 (Sysmon 1)", "Technique d'obfuscation très utilisée par les malwares"],
    ["D07", "Script block suspect (T1059.001)", "Score de mots-clés dans 4104 (DownloadString, FromBase64String…) ≥ 2", "Voit le vrai code, même encodé"],
    ["D08", "Rafale de découverte (T1087)", "≥ 4 outils de reconnaissance différents en 5 min", "Un humain normal n'enchaîne pas whoami, net, systeminfo…"],
    ["D09", "Tâche planifiée (T1053.005)", "schtasks /create (Sysmon 1) ou 4698", "Persistance : relancer le malware au démarrage"],
    ["D10", "Clé Run (T1547.001)", "Sysmon 13 sur …\\CurrentVersion\\Run", "Persistance la plus courante sous Windows"],
    ["D11", "Accès LSASS (T1003.001)", "Sysmon 10 vers lsass.exe avec droits de lecture mémoire", "Vol de mots de passe (Mimikatz)"],
    ["D12", "Journal effacé (T1070.001)", "1102 ou 104", "L'attaquant efface ses traces"],
    ["D13", "Nouveau service (T1543.003)", "7045", "Persistance et exécution à distance (PsExec)"],
])
H2("Exemple détaillé : D03, la corrélation")
K("""index=wineventlog (EventCode=4625 OR (EventCode=4624 LogonType IN (2,3,7,10,11)))
| eval user=lower(TargetUserName)                       <- normalise la casse du nom
| where NOT like(user, "%$")                            <- ignore les comptes machine (finissent par $)
| eval fail_time=if(EventCode=4625,_time,null()), ok_time=if(EventCode=4624,_time,null())
| stats count(fail_time) as failures count(ok_time) as successes
        min(fail_time) as first_failure max(ok_time) as last_success by ComputerName user
| where failures>=5 AND successes>=1 AND last_success>first_failure   <- succès APRÈS les échecs""")
S(SCHEMA_BRUTE, "Schéma 4 : force brute, de l'attaque aux alertes", r"""
 Attaquant -> 8 x 4625 (échec) ---------> D01 force brute
           -> 1 x 4624 (succès) --------> D03 brute + succès -> ALERTE CRITIQUE
           -> 11 x 4625 -> 4740 --------> D04 verrouillage""")
H2("Exemple détaillé : D06 + D07, la défense en profondeur")
S(SCHEMA_PS, "Schéma 5 : deux capteurs complémentaires sur PowerShell", r"""
 powershell -enc SQBFAFgA...  -> Sysmon 1 (ligne de commande) -> D06
                              -> PowerShell 4104 (script décodé) -> D07""")
P("Si l'attaquant contourne une règle (par exemple en n'utilisant pas -enc), l'autre peut encore le voir. C'est le principe "
  "de défense en profondeur.")

H1("6. La simulation d'attaques expliquée")
T(["Étape", "Ce que fait le script", "Ce que ferait un vrai attaquant", "Règle"], [
    ["1", "whoami, net, systeminfo, ipconfig, tasklist, netstat", "Reconnaissance après la compromission", "D08"],
    ["2", "PowerShell -EncodedCommand qui affiche un message", "Lance un chargeur de malware encodé", "D06"],
    ["3", "DownloadString vers 127.0.0.1:9 (rien n'écoute) + base64", "Télécharge et exécute un payload", "D07"],
    ["4", "Crée une tâche planifiée qui ne s'exécute jamais, puis la supprime", "Persistance au démarrage", "D09"],
    ["5", "Clé Run vers notepad.exe, puis suppression", "Persistance à l'ouverture de session", "D10"],
    ["6", "8 mauvais mots de passe sur labuser, puis le bon", "Force brute réussie", "D01, D03"],
    ["7", "1 mauvais mot de passe sur 4 comptes inexistants", "Password spray", "D02"],
    ["8", "11 échecs de plus, et Windows verrouille labuser", "Force brute bruyante", "D04"],
])
NOTE("Pourquoi c'est sûr : aucune vraie charge malveillante, aucune connexion vers Internet, uniquement un compte de test "
     "sans droits, et toutes les modifications sont annulées.")

H1("7. Problèmes rencontrés : la partie qui impressionne le jury")
T(["Problème", "Comment je l'ai diagnostiqué", "Solution", "Ce que ça montre"], [
    ["Erreur MSI 1603", "Lecture du journal MSI : « Disk full, required 4.5 GB »", "Vidage des caches npm/pip, index plafonnés, minFreeSpace à 1 Go", "Lire les logs avant de deviner"],
    ["Sysmon ne s'installe pas", "Message « wevtutil.exe returned failure »", "Nouvel essai, puis bascule sur le Sysmon intégré à Windows 11", "Prévoir un plan B"],
    ["Pas de données Sysmon dans Splunk", "_internal : « errorCode=5 » (accès refusé)", "Service Splunk passé sous LocalSystem", "Comprendre les comptes de service"],
    ["Doublons après redémarrage", "Comptage _indextime : relecture depuis le début", "LocalSystem et checkpoints conservés ; revalidé après redémarrage", "Toujours tester la résilience"],
    ["Faux positif D06", "Parent du processus = outil d'administration légitime", "Exclusion documentée sur le chemin du parent", "Le réglage fait partie du métier"],
])

H1("8. Questions probables du jury, avec réponses")
for q, r in [
    ("Pourquoi Sysmon alors que Windows a déjà des journaux ?", "Le journal natif ne donne ni les hash, ni le processus parent de façon fiable, ni les connexions réseau par processus, ni le registre. Sysmon comble ces trous."),
    ("Qu'est-ce qu'un faux positif ?", "Une alerte déclenchée par une activité légitime. Trop de faux positifs fatiguent les analystes, qui finissent par rater les vrais incidents (alert fatigue)."),
    ("Pourquoi une fenêtre de 10 minutes toutes les 5 minutes ?", "Le chevauchement évite de rater un événement indexé en retard ; la suppression de 15 minutes évite les doublons d'alertes."),
    ("Comment passer à une vraie entreprise ?", "Installer le Universal Forwarder sur chaque poste, centraliser vers un indexeur, ajouter un SOAR pour la réponse automatique."),
    ("Pourquoi Splunk plutôt qu'ELK ?", "Splunk est le plus demandé dans les offres SOC et son SPL est très puissant ; ELK est gratuit et open source. Les concepts (index, champs, règles) sont les mêmes."),
    ("Pourquoi ne pas simuler LSASS ?", "Lire la mémoire de LSASS, c'est extraire de vrais mots de passe : c'est dangereux et Defender le bloque. La règle existe, mais la tester demande une VM isolée."),
]:
    G.append(("qa", (q, r)))

H1("9. Glossaire")
T(["Terme", "Définition"], [
    ["SOC", "Security Operations Center : l'équipe qui surveille et répond aux incidents"],
    ["SIEM", "Plateforme qui centralise les journaux et génère des alertes"],
    ["SOAR", "Plateforme qui automatise la réponse aux alertes"],
    ["Index", "Base de stockage de Splunk"],
    ["Sourcetype", "Format d'une source de données (ici XmlWinEventLog)"],
    ["Corrélation", "Relier plusieurs événements pour détecter un scénario (échecs + succès)"],
    ["LOLBin", "Living Off the Land Binary : outil Windows légitime détourné (schtasks, certutil…)"],
    ["Persistance", "Moyen de survivre à un redémarrage (tâche, clé Run, service)"],
    ["Obfuscation", "Rendre du code illisible (base64, XOR) pour échapper à la détection"],
    ["LSASS", "Processus Windows qui garde les identifiants en mémoire"],
])

# =====================================================================================  GUIDE DÉMO
DEMO = [
    ("Avant la présentation (5 minutes avant)", [
        "Allume le PC et attends 2 minutes que les services démarrent.",
        "Ouvre Chrome ou Edge et tape l'adresse : http://localhost:8000",
        "Identifiant : admin. Mot de passe : ouvre le fichier C:\\Users\\rayen\\tp n8n\\siem-detection-lab\\lab-secrets\\splunk-admin.txt, copie-le et colle-le. Clique sur « Se connecter ».",
        "Si une fenêtre « Splunk AI Assistant » ou « Nouveautés » s'affiche, clique sur la croix (X) en haut à droite.",
        "Vérifie que Splunk fonctionne : en haut à droite, l'icône de santé doit être une coche verte.",
        "Ouvre l'Explorateur de fichiers sur C:\\Users\\rayen\\tp n8n\\siem-detection-lab (tu en auras besoin à l'étape 4).",
    ]),
    ("Étape 1 : présenter l'application (1 minute)", [
        "Clique sur le menu « Apps » (en haut à gauche), puis sur « SIEM Detection Lab ».",
        "Le tableau de bord « SOC Overview - Windows Threat Detection » s'ouvre.",
        "Clique sur la liste « Intervalle de temps » et choisis « Dernières 24 heures ».",
        "Dis : « Voici mon tableau de bord SOC. Il affiche les détections déclenchées, les échecs de connexion, les PowerShell encodés et le volume d'événements collectés. »",
    ]),
    ("Étape 2 : montrer les données collectées (1 minute)", [
        "Dans le menu de gauche, clique sur « Recherche ».",
        "Dans la barre de recherche, tape : index IN (sysmon, wineventlog, powershell) | stats count by index",
        "Appuie sur Entrée. Trois lignes apparaissent : un index par source.",
        "Puis tape : index=sysmon | stats count by event_name | sort - count",
        "Dis : « Sysmon m'envoie les créations de processus, les connexions réseau, les fichiers, le DNS et le registre. »",
    ]),
    ("Étape 3 : montrer les règles (1 minute)", [
        "Dans le menu de gauche, clique sur « Detections ». La liste des 13 règles « LAB - D01 » à « LAB - D13 » s'affiche.",
        "Clique sur « LAB - D03 Brute force followed by successful logon » pour montrer la requête SPL.",
        "Explique la logique : au moins 5 échecs, puis une réussite sur le même compte, ce qui veut dire que le mot de passe a été trouvé.",
    ]),
    ("Étape 4 : lancer l'attaque en direct (1 minute)", [
        "Dans l'Explorateur, ouvre le dossier « simulation ».",
        "Fais un clic droit dans un espace vide du dossier, puis « Ouvrir dans le Terminal ».",
        "Tape : powershell -ExecutionPolicy Bypass -File .\\simulate-attacks.ps1 puis appuie sur Entrée.",
        "Les 8 étapes s'affichent en bleu en 25 secondes environ. Commente-les pendant qu'elles défilent.",
        "Note l'heure affichée : les alertes apparaîtront à la prochaine tranche de 5 minutes (par exemple 14h05 ou 14h10).",
    ]),
    ("Étape 5 : montrer les événements bruts tout de suite (2 minutes)", [
        "Retourne dans Splunk, Recherche, Intervalle de temps : « 15 dernières minutes ».",
        "Force brute : tape index=wineventlog TargetUserName=labuser (EventCode=4625 OR EventCode=4624 OR EventCode=4740) | table _time EventCode TargetUserName",
        "Montre la séquence : des 4625 (échecs), un 4624 (succès), puis un 4740 (verrouillage).",
        "PowerShell : tape index=powershell EventCode=4104 ScriptBlockText=\"*Net.WebClient*\" | table _time ScriptBlockText",
        "Dis : « La commande était encodée, mais le Script Block Logging me montre le vrai code. »",
    ]),
    ("Étape 6 : montrer les alertes (après la tranche de 5 minutes)", [
        "Dans le menu de gauche, clique sur « Triggered alerts » : les alertes LAB - D0x apparaissent.",
        "Ou tape : index=lab_alerts earliest=-15m | stats count by detection_id detection mitre_technique severity",
        "Reviens sur « SOC Overview » : les compteurs et le tableau « Latest detections » sont mis à jour.",
        "Conclus : « 10 règles testées, 10 déclenchées, une fausse alerte corrigée. »",
    ]),
    ("En cas de problème", [
        "La page localhost:8000 ne s'ouvre pas : ouvre « Services » dans Windows, trouve « Splunkd » et clique sur « Démarrer ». Attends une minute.",
        "Aucune alerte : vérifie que la tranche de 5 minutes est passée, puis relance la recherche index=lab_alerts.",
        "Le compte labuser est verrouillé (simulation lancée deux fois de suite) : attends 10 minutes avant de relancer, c'est normal.",
        "Pour montrer quelque chose immédiatement, ouvre le dashboard sur « Dernières 24 heures » : les détections des tests précédents y sont déjà.",
    ]),
]

# =====================================================================================  RENDU
CSS = """@page{size:A4;margin:16mm 16mm 18mm 16mm}body{font-family:Calibri,'Segoe UI',sans-serif;font-size:10.5pt;color:#1f2937;line-height:1.5}
h1{color:#1F4E79;font-size:17pt;border-bottom:2px solid #1F4E79;padding-bottom:3px;margin-top:20px;page-break-after:avoid}
h2{color:#1F4E79;font-size:12.5pt;margin:14px 0 4px;page-break-after:avoid}
table{border-collapse:collapse;width:100%;margin:8px 0 12px;font-size:9pt;page-break-inside:avoid}th{background:#1F4E79;color:#fff;text-align:left;padding:5px}
td{border:1px solid #c7ccd4;padding:4px 5px;vertical-align:top}tr:nth-child(even) td{background:#f3f6fa}
pre{background:#0f172a;color:#e2e8f0;padding:9px;border-radius:5px;font-size:8.3pt;white-space:pre-wrap;page-break-inside:avoid}
.note{background:#FFF8E6;border-left:4px solid #D97706;padding:7px 10px;margin:8px 0;page-break-inside:avoid}
figure{margin:10px 0 14px;page-break-inside:avoid;text-align:center}figcaption{font-style:italic;font-size:9pt;color:#4b5563}
.cover{height:255mm;display:flex;flex-direction:column;justify-content:center;text-align:center;page-break-after:always}
.cover .t{font-size:27pt;color:#1F4E79;font-weight:bold}.cover .s{font-size:13pt;color:#4b5563;margin-top:10px}.cover .w{margin-top:60mm;font-size:12pt}
.qa{margin:8px 0;page-break-inside:avoid}.qa b{color:#1F4E79}
ol.steps{padding-left:22px}ol.steps li{margin:5px 0}.box{border:1px solid #c7ccd4;border-radius:6px;padding:6px 12px;margin:10px 0;page-break-inside:avoid}
.chk{display:inline-block;width:11px;height:11px;border:1.5px solid #1F4E79;margin-right:6px;vertical-align:-1px}"""


def to_pdf(html_text, out_pdf):
    from playwright.sync_api import sync_playwright
    tmp = out_pdf.with_suffix(".html")
    tmp.write_text(html_text, encoding="utf-8")
    with sync_playwright() as pw:
        b = pw.chromium.launch(channel="msedge", headless=True)
        pg = b.new_page(); pg.goto(tmp.as_uri()); pg.wait_for_timeout(1000)
        pg.pdf(path=str(out_pdf), format="A4", print_background=True, display_header_footer=True, header_template="<span></span>",
               footer_template=f'<div style="font-size:7pt;width:100%;text-align:center;color:#888">{E(AUTEUR)} | page <span class="pageNumber"></span>/<span class="totalPages"></span></div>',
               margin={"top": "16mm", "bottom": "18mm", "left": "16mm", "right": "16mm"})
        b.close()
    tmp.unlink()


def guide_html():
    o = [f"<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'><style>{CSS}</style></head><body>",
         "<div class='cover'><div class='t'>Guide complet du projet SIEM</div><div class='s'>Splunk + Sysmon sous Windows 11 : étapes, outils, logique et utilité de chaque élément</div>",
         f"<div class='w'>{E(AUTEUR)}</div></div><h1>Sommaire</h1><ol>"]
    o += [f"<li>{E(x[1][3:])}</li>" for x in G if x[0] == "h1"]
    o.append("</ol><p>Le guide de démonstration clic par clic est un document séparé : Guide_Demonstration.pdf.</p>")
    for k, v in G:
        if k == "h1": o.append(f"<h1>{E(v)}</h1>")
        elif k == "h2": o.append(f"<h2>{E(v)}</h2>")
        elif k == "p": o.append(f"<p>{E(v)}</p>")
        elif k == "ul": o.append("<ul>" + "".join(f"<li>{E(i)}</li>" for i in v) + "</ul>")
        elif k == "table":
            h, rows = v
            o.append("<table><tr>" + "".join(f"<th>{E(x)}</th>" for x in h) + "</tr>" + "".join("<tr>" + "".join(f"<td>{E(c)}</td>" for c in r) + "</tr>" for r in rows) + "</table>")
        elif k == "svg": o.append(f"<figure>{v[0]}<figcaption>{E(v[1])}</figcaption></figure>")
        elif k == "code": o.append(f"<pre>{E(v)}</pre>")
        elif k == "note": o.append(f"<div class='note'>{E(v)}</div>")
        elif k == "qa": o.append(f"<div class='qa'><b>Q : {E(v[0])}</b><br>R : {E(v[1])}</div>")
    o.append("</body></html>")
    return "".join(o)


def demo_html():
    o = [f"<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'><style>{CSS}</style></head><body>",
         "<h1 style='margin-top:0'>Guide de démonstration clic par clic</h1>",
         f"<p><b>{E(AUTEUR)}</b> | Durée : 7 à 10 minutes | Coche chaque case pendant la répétition.</p>"]
    for title, steps in DEMO:
        o.append(f"<div class='box'><h2>{E(title)}</h2><ol class='steps'>" + "".join(f"<li><span class='chk'></span>{E(s)}</li>" for s in steps) + "</ol></div>")
    o.append("</body></html>")
    return "".join(o)


def wrap(t, ind=""):
    return "\n".join(textwrap.fill(t, 100, initial_indent=ind, subsequent_indent=ind + "  ") for _ in [0])


def guide_txt():
    o = ["GUIDE COMPLET DU PROJET SIEM (Splunk + Sysmon sous Windows 11)", AUTEUR, "=" * 100, ""]
    for k, v in G:
        if k == "h1": o += ["", "=" * 100, v.upper(), "=" * 100]
        elif k == "h2": o += ["", v, "-" * len(v)]
        elif k == "p": o.append(wrap(v))
        elif k == "ul": o += [wrap(i, "  - ") for i in v]
        elif k == "table":
            h, rows = v
            for r in rows:
                o.append(wrap(" | ".join(f"{a}: {b}" for a, b in zip(h, r)), "  * "))
        elif k == "svg": o += ["", f"  [{v[1]}]", v[2], ""]
        elif k == "code": o += ["", textwrap.indent(v, "    "), ""]
        elif k == "note": o.append(wrap("NOTE : " + v, "  > "))
        elif k == "qa": o += [wrap("Q : " + v[0], "  "), wrap("R : " + v[1], "  "), ""]
    o += ["", "=" * 100, "GUIDE DE DÉMONSTRATION : voir Guide_Demonstration.txt"]
    return "\n".join(o) + "\n"


def demo_txt():
    o = ["GUIDE DE DÉMONSTRATION CLIC PAR CLIC", AUTEUR, "Durée : 7 à 10 minutes", "=" * 100]
    for title, steps in DEMO:
        o += ["", title.upper(), "-" * len(title)]
        o += [wrap(f"[ ] {i}. {s}", "  ") for i, s in enumerate(steps, 1)]
    return "\n".join(o) + "\n"


if __name__ == "__main__":
    to_pdf(guide_html(), HERE / "Guide_Complet_SIEM.pdf")
    to_pdf(demo_html(), HERE / "Guide_Demonstration.pdf")
    (HERE / "Guide_Complet_SIEM.txt").write_text(guide_txt(), encoding="utf-8")
    (HERE / "Guide_Demonstration.txt").write_text(demo_txt(), encoding="utf-8")
    print("ok")
