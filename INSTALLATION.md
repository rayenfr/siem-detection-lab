# Guide d'installation clic par clic

Ce guide permet de remonter le laboratoire SIEM (Splunk + Sysmon) sur un PC Windows, puis de tout désinstaller proprement.
Compte environ **45 minutes**, dont la plus grande partie en téléchargement.

> **Pour garder ton PC en bonne santé :** le lab installe un vrai SIEM qui tourne en permanence (environ 1 à 2 Go de RAM).
> Installe-le seulement quand tu en as besoin, puis supprime-le avec la [partie 7](#7-tout-désinstaller-proprement).
> L'idéal est une machine virtuelle Windows (VirtualBox, Hyper-V ou VMware) : tu peux la jeter après la démo.

---

## 1. Ce qu'il te faut

| Élément | Minimum |
|---|---|
| Système | Windows 10 ou 11, 64 bits |
| Mémoire | 8 Go de RAM |
| Disque | 15 Go libres sur C: (installateur 1,2 Go, Splunk 4 à 5 Go, journaux) |
| Droits | Un compte administrateur sur le PC |
| Internet | Seulement pour les téléchargements |
| Compte | Un compte gratuit sur splunk.com (obligatoire pour télécharger Splunk) |

Python n'est **pas** nécessaire. Il sert seulement à l'outil optionnel `tools/splunk_search.py`.

---

## 2. Télécharger le projet

1. Ouvre https://github.com/rayenfr/siem-detection-lab
2. Clique sur le bouton vert **Code**, puis sur **Download ZIP**.
3. Ouvre ton dossier **Téléchargements**, fais un clic droit sur `siem-detection-lab-main.zip`, puis **Extraire tout...**
4. Dans le champ de destination, tape `C:\SIEM` et clique sur **Extraire**.
5. Tu obtiens le dossier `C:\SIEM\siem-detection-lab-main`. Renomme-le en `siem-detection-lab` (clic droit, **Renommer**).

> Ne déplace plus ce dossier après l'installation : Splunk lit son application directement dedans.

Dans la suite, **le dossier du projet** désigne `C:\SIEM\siem-detection-lab`.

---

## 3. Télécharger Sysmon et Splunk

### 3.1 Sysmon (gratuit, Microsoft)

1. Ouvre https://learn.microsoft.com/sysinternals/downloads/sysmon
2. Clique sur **Download Sysmon** : le fichier `Sysmon.zip` est téléchargé.
3. Dans le dossier du projet, crée le dossier `_downloads`, puis dedans le dossier `sysmon`.
4. Fais un clic droit sur `Sysmon.zip`, **Extraire tout...**, choisis `C:\SIEM\siem-detection-lab\_downloads\sysmon`, puis **Extraire**.
5. Vérifie que le fichier `_downloads\sysmon\Sysmon64.exe` existe.

### 3.2 Splunk Enterprise (essai gratuit de 60 jours)

1. Ouvre https://www.splunk.com/en_us/download/splunk-enterprise.html et connecte-toi (ou crée un compte gratuit).
2. Choisis l'onglet **Windows**, puis clique sur **Download Now** à côté du fichier **.msi**.
3. Dans `_downloads`, crée le dossier `splunk`.
4. Déplace le fichier téléchargé (par exemple `splunk-10.x.x-xxxx-windows-x64.msi`) dans `_downloads\splunk`, puis renomme-le exactement `splunk.msi`.

Résultat attendu :

```
C:\SIEM\siem-detection-lab\
├── _downloads\
│   ├── sysmon\Sysmon64.exe
│   └── splunk\splunk.msi
├── setup\
├── splunk-app\
└── ...
```

> Le dossier `_downloads` n'est jamais publié sur GitHub (il est dans `.gitignore`).

---

## 4. Installer le lab (une seule fois, environ 10 minutes)

1. Clique sur **Démarrer**, tape `PowerShell`.
2. Sur **Windows PowerShell**, clique sur **Exécuter en tant qu'administrateur**, puis sur **Oui** dans la fenêtre de contrôle (UAC).
3. Tape ces commandes une par une, en appuyant sur **Entrée** après chacune :

```powershell
cd C:\SIEM\siem-detection-lab
```

```powershell
Get-ChildItem -Recurse | Unblock-File
```

```powershell
powershell -ExecutionPolicy Bypass -File .\setup\00-elevated-setup.ps1
```

La deuxième commande retire le marquage « fichier venu d'Internet » ajouté par le ZIP.

Le script affiche 5 étapes en bleu :

| Étape | Ce qu'elle fait | Pourquoi |
|---|---|---|
| [1/5] Sysmon | Installe Sysmon avec la configuration du projet (vérifie d'abord la signature Microsoft) | Voir les processus, le réseau, le registre |
| [2/5] Audit policy | Active l'audit des connexions, des comptes, des tâches et des processus | Sinon Windows n'enregistre pas les échecs de connexion |
| [3/5] Script Block Logging | Active l'événement PowerShell 4104 | Voir le vrai code des scripts encodés |
| [4/5] Splunk | Installe Splunk sans fenêtre (vérifie la signature Splunk), branche l'application `siem_lab` et démarre le service | Le SIEM lui-même |
| [5/5] labuser | Crée un compte de test **sans droits admin** | Cible de la force brute simulée |

4. Attends le message vert **Done. Splunk: http://localhost:8000**, puis appuie sur **Entrée** pour fermer.

Les mots de passe générés sont dans le dossier `lab-secrets` du projet :
- `lab-secrets\splunk-admin.txt` : mot de passe du compte Splunk **admin**.
- `lab-secrets\labuser.txt` : mot de passe du compte de test.

> Ne publie jamais le dossier `lab-secrets` (il est exclu de GitHub par `.gitignore`).

---

## 5. Vérifier que tout marche

1. Ouvre ton navigateur sur **http://localhost:8000**
2. Identifiant : `admin`. Mot de passe : ouvre `lab-secrets\splunk-admin.txt` avec le Bloc-notes, copie-le et colle-le. Clique sur **Se connecter**.
3. Ferme les éventuelles fenêtres de bienvenue (croix en haut à droite).
4. Clique sur **Apps** (en haut à gauche), puis sur **SIEM Detection Lab** : le dashboard **SOC Overview** s'ouvre.
5. Clique sur **Recherche**, tape la requête ci-dessous, puis appuie sur **Entrée** :

```
index IN (sysmon, wineventlog, powershell) | stats count by index
```

Tu dois voir trois lignes. Si un index manque, attends 2 minutes et relance la recherche.

---

## 6. Lancer la simulation d'attaques

1. Ouvre une fenêtre **PowerShell normale** (pas en administrateur).
2. Tape :

```powershell
cd C:\SIEM\siem-detection-lab
```

```powershell
powershell -ExecutionPolicy Bypass -File .\simulation\simulate-attacks.ps1
```

3. Les 8 étapes défilent en environ 25 secondes. Rien n'est dangereux : aucune connexion à Internet, et tout ce qui est créé est supprimé à la fin.
4. Attends la prochaine tranche de 5 minutes (par exemple 14h05, 14h10...), puis dans Splunk clique sur **Triggered alerts**, ou lance :

```
index=lab_alerts earliest=-15m | stats count by detection_id detection mitre_technique severity
```

> Le compte `labuser` se verrouille à la fin de la simulation (c'est voulu). Attends **10 minutes** avant de la relancer.
> Si ton Windows n'a pas de seuil de verrouillage, la détection D04 ne se déclenche pas. Tu peux régler le seuil avec `net accounts /lockoutthreshold:10` en administrateur.

Pour une démonstration guidée, utilise [docs/guide/Guide_Demonstration.pdf](docs/guide/Guide_Demonstration.pdf).

---

## 7. Tout désinstaller proprement

À faire après ta démo, pour rendre au PC ses ressources.

1. Ouvre **PowerShell en tant qu'administrateur** (comme à l'étape 4).
2. Tape :

```powershell
cd C:\SIEM\siem-detection-lab
```

```powershell
powershell -ExecutionPolicy Bypass -File .\setup\99-uninstall.ps1
```

Le script supprime :
- Splunk Enterprise et toutes ses données ;
- Sysmon ;
- le compte de test `labuser` ;
- les réglages d'audit et de journalisation PowerShell ajoutés par le lab ;
- le dossier `lab-secrets`.

3. Attends le message vert **Done.**, puis ferme PowerShell.
4. Supprime le dossier `C:\SIEM` (clic droit, **Supprimer**), puis vide la **Corbeille**.
5. Optionnel : si `C:\Program Files\Splunk` existe encore, supprime-le aussi.
6. Redémarre le PC.

---

## 8. Problèmes fréquents

| Problème | Solution |
|---|---|
| `Splunk installer not found` | Le fichier doit s'appeler exactement `_downloads\splunk\splunk.msi` |
| `Sysmon64.exe not found` | Extrais `Sysmon.zip` dans `_downloads\sysmon` (pas dans un sous-dossier en plus) |
| Erreur MSI `1603` | Disque plein : libère au moins 15 Go sur C:, puis relance l'installation |
| La page localhost:8000 ne s'ouvre pas | Ouvre **Services**, trouve **Splunkd**, clic droit, **Démarrer**. Attends une minute |
| Aucune alerte après la simulation | Attends la tranche de 5 minutes suivante. Les alertes planifiées demandent la licence d'essai (60 jours) : la licence Free les désactive |
| « l'exécution de scripts est désactivée » | Utilise bien `powershell -ExecutionPolicy Bypass -File ...` comme indiqué |
