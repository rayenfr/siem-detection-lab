// Présentation PowerPoint du projet SIEM (français).
// Build : node build_deck.js  (pptxgenjs requis) puis python add_animations.py
const pptxgen = require("pptxgenjs");
const path = require("path");

const CAP = path.join(__dirname, "..", "rapport", "captures");
const OUT = path.join(__dirname, "Presentation_SIEM_Mohamed_Rayen_Farhat.pptx");

const COL = {
  bg: "0B1220", card: "131D31", line: "24324F", text: "E8EDF5", muted: "93A3BC",
  cyan: "22D3EE", red: "F43F5E", amber: "F59E0B", green: "34D399", violet: "A78BFA", code: "060B16",
};
const FONT = "Segoe UI";
const W = 13.333;

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE";
pres.author = "Mohamed Rayen Farhat";
pres.title = "SIEM Log Monitoring et Threat Detection";
pres.theme = { headFontFace: FONT, bodyFontFace: FONT };

pres.defineSlideMaster({
  title: "CONTENU",
  background: { color: COL.bg },
  objects: [
    { text: { text: "Mohamed Rayen Farhat  ·  Projet SIEM Splunk + Sysmon", options: { x: 0.6, y: 7.0, w: 8, h: 0.3, fontFace: FONT, fontSize: 10, color: COL.muted, margin: 0 } } },
  ],
  slideNumber: { x: 12.2, y: 7.0, w: 0.55, h: 0.3, fontFace: FONT, fontSize: 10, color: COL.muted, align: "right" },
});
pres.defineSlideMaster({ title: "COUVERTURE", background: { color: COL.bg } });

// ---------- helpers
const T = (s, text, o) => s.addText(text, { fontFace: FONT, color: COL.text, isTextBox: true, margin: 0, valign: "top", ...o });
const card = (s, x, y, w, h, name, fill = COL.card) =>
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, rectRadius: 0.12, fill: { color: fill }, line: { color: COL.line, width: 1 }, objectName: name });
const dot = (s, x, y, d, color, label, name, fs = 16) =>
  s.addText(label, { shape: pres.shapes.OVAL, x, y, w: d, h: d, fill: { color }, color: COL.bg, bold: true, fontFace: FONT, fontSize: fs, align: "center", valign: "middle", margin: 0, objectName: name });
const header = (s, kicker, title) => {
  T(s, kicker, { x: 0.6, y: 0.38, w: 12, h: 0.3, fontSize: 12, bold: true, color: COL.cyan, charSpacing: 3 });
  T(s, title, { x: 0.6, y: 0.68, w: 12.1, h: 0.75, fontSize: 30, bold: true });
};
const arrowR = (s, x, y, w, name, color = COL.muted) =>
  s.addShape(pres.shapes.LINE, { x, y, w, h: 0, line: { color, width: 2, endArrowType: "triangle" }, objectName: name });
const img = (s, file, x, y, w, name) =>
  s.addImage({ path: path.join(CAP, file), x, y, w, h: (w * 9) / 16, objectName: name, shadow: { type: "outer", color: "000000", opacity: 0.5, blur: 8, offset: 3, angle: 90 } });
const add = (master) => pres.addSlide({ masterName: master });

// =====================================================================  1. Couverture
{
  const s = add("COUVERTURE");
  T(s, "PROJET CYBERSÉCURITÉ  ·  5ème ANNÉE", { x: 0.7, y: 1.0, w: 6, h: 0.35, fontSize: 13, bold: true, color: COL.cyan, charSpacing: 3, objectName: "anim-1-kicker" });
  T(s, "Surveiller les journaux et détecter les attaques avec un SIEM", { x: 0.7, y: 1.5, w: 5.9, h: 2.4, fontSize: 36, bold: true, objectName: "anim-1-title" });
  T(s, "Splunk Enterprise + Sysmon sous Windows 11\n13 détections MITRE ATT&CK, testées par simulation", { x: 0.7, y: 4.0, w: 5.9, h: 0.9, fontSize: 16, color: COL.muted, objectName: "anim-2-sub" });
  card(s, 0.7, 5.35, 5.6, 1.25, "anim-3-card");
  T(s, [{ text: "Mohamed Rayen Farhat", options: { bold: true, fontSize: 18, breakLine: true } }, { text: "5ème année Cybersécurité C  ·  sous-groupe 1", options: { fontSize: 14, color: COL.muted } }],
    { x: 0.95, y: 5.55, w: 5.2, h: 0.9, objectName: "anim-3-name" });
  img(s, "10-dashboard-apres-attaque.png", 6.95, 1.55, 5.75, "anim-4-shot");
  T(s, "Mon tableau de bord SOC après l'attaque simulée (capture réelle)", { x: 6.95, y: 4.9, w: 5.75, h: 0.35, fontSize: 11, color: COL.muted, italic: true, objectName: "anim-4-cap" });
  s.addNotes("Bonjour. Je vais vous présenter mon projet : un mini SOC construit sur mon PC. L'idée est simple : collecter les journaux de Windows, détecter les comportements d'attaquant avec Splunk, puis prouver que ça marche en simulant de vraies techniques d'attaque.");
}

// =====================================================================  2. Pourquoi
{
  const s = add("CONTENU");
  header(s, "LE PROBLÈME", "Une attaque laisse toujours des traces");
  T(s, "Le défi n'est pas d'avoir des journaux, c'est de les voir à temps.", { x: 0.6, y: 1.9, w: 4.9, h: 1.6, fontSize: 26, bold: true, color: COL.cyan, objectName: "anim-1-quote" });
  T(s, "Un PC Windows écrit des milliers d'événements par heure. Sans outil, un analyste devrait les lire un par un, machine par machine.", { x: 0.6, y: 3.7, w: 4.9, h: 1.5, fontSize: 16, color: COL.muted, objectName: "anim-1-txt" });
  const items = [
    ["1", "Collecter", "Centraliser les journaux de Windows (processus, connexions, PowerShell) dans un SIEM.", COL.cyan],
    ["2", "Détecter", "Écrire des règles qui reconnaissent les comportements d'attaquant, alignées sur MITRE ATT&CK.", COL.amber],
    ["3", "Prouver", "Simuler les attaques sans danger et vérifier que chaque règle se déclenche.", COL.red],
  ];
  items.forEach(([n, t, d, c], i) => {
    const y = 1.75 + i * 1.65;
    card(s, 6.1, y, 6.6, 1.4, `anim-${i + 2}-card`);
    dot(s, 6.35, y + 0.35, 0.7, c, n, `anim-${i + 2}-dot`, 20);
    T(s, t, { x: 7.3, y: y + 0.18, w: 5.2, h: 0.4, fontSize: 19, bold: true, objectName: `anim-${i + 2}-t` });
    T(s, d, { x: 7.3, y: y + 0.6, w: 5.2, h: 0.72, fontSize: 14, color: COL.muted, objectName: `anim-${i + 2}-d` });
  });
  s.addNotes("Le problème : les traces existent, mais elles sont noyées dans le volume. Mon projet répond en trois temps : collecter, détecter, et surtout prouver par la simulation que la détection fonctionne.");
}

// =====================================================================  3. Architecture
{
  const s = add("CONTENU");
  header(s, "ARCHITECTURE", "Un mini SOC complet sur un seul PC");
  const src = [["Sysmon", "processus, réseau, registre"], ["Journal Sécurité", "connexions, comptes, tâches"], ["PowerShell 4104", "script décodé"]];
  src.forEach(([t, d], i) => {
    const y = 1.85 + i * 1.5;
    card(s, 0.6, y, 2.9, 1.15, "anim-1-src" + i);
    T(s, t, { x: 0.8, y: y + 0.17, w: 2.6, h: 0.4, fontSize: 17, bold: true, objectName: "anim-1-st" + i });
    T(s, d, { x: 0.8, y: y + 0.6, w: 2.6, h: 0.4, fontSize: 13, color: COL.muted, objectName: "anim-1-sd" + i });
    arrowR(s, 3.6, y + 0.58, 0.75, "anim-2-ar" + i);
  });
  card(s, 4.45, 1.85, 2.6, 4.15, "anim-2-splunk", "0E3B47");
  T(s, "Splunk", { x: 4.45, y: 2.9, w: 2.6, h: 0.6, fontSize: 26, bold: true, align: "center", color: COL.cyan, objectName: "anim-2-spt" });
  T(s, "collecte les journaux en XML et extrait les champs", { x: 4.65, y: 3.55, w: 2.2, h: 1.0, fontSize: 14, align: "center", color: COL.text, objectName: "anim-2-spd" });
  ["sysmon", "wineventlog", "powershell"].forEach((ix, i) => {
    const y = 2.1 + i * 1.25;
    arrowR(s, 7.12, y + 0.35, 0.5, "anim-3-ai" + i);
    card(s, 7.7, y, 2.0, 0.7, "anim-3-ix" + i);
    T(s, "index " + ix, { x: 7.7, y: y + 0.17, w: 2.0, h: 0.38, fontSize: 13, bold: true, align: "center", objectName: "anim-3-ixt" + i });
  });
  card(s, 10.15, 1.85, 2.6, 1.6, "anim-4-rules", "3A2A0A");
  T(s, [{ text: "13 règles SPL", options: { bold: true, fontSize: 18, color: COL.amber, breakLine: true } }, { text: "lancées toutes les 5 minutes", options: { fontSize: 13, color: COL.text } }],
    { x: 10.3, y: 2.12, w: 2.3, h: 1.1, align: "center", objectName: "anim-4-rt" });
  arrowR(s, 9.78, 2.65, 0.3, "anim-4-ar");
  card(s, 10.15, 3.85, 2.6, 0.95, "anim-5-alert", "3B1220");
  T(s, "Alertes", { x: 10.15, y: 4.1, w: 2.6, h: 0.45, fontSize: 18, bold: true, color: COL.red, align: "center", objectName: "anim-5-at" });
  card(s, 10.15, 5.05, 2.6, 0.95, "anim-5-dash", "251B45");
  T(s, "Dashboard SOC", { x: 10.15, y: 5.3, w: 2.6, h: 0.45, fontSize: 18, bold: true, color: COL.violet, align: "center", objectName: "anim-5-dt" });
  T(s, "Le même PC est à la fois la machine surveillée et la cible des attaques simulées.", { x: 0.6, y: 6.35, w: 12.1, h: 0.4, fontSize: 14, italic: true, color: COL.muted, objectName: "anim-6-foot" });
  s.addNotes("De gauche à droite : trois capteurs Windows, Splunk qui collecte et range les données dans trois index, puis treize règles qui tournent toutes les cinq minutes et produisent des alertes et un tableau de bord.");
}

// =====================================================================  4. Outils
{
  const s = add("CONTENU");
  header(s, "LES OUTILS", "Chaque outil a un rôle précis");
  const tools = [
    ["SYS", "Sysmon (Microsoft)", "Capteur gratuit : ligne de commande, processus parent, hash, connexions réseau, registre, accès à LSASS.", COL.cyan],
    ["LOG", "Audit Windows + PowerShell", "Active l'enregistrement des connexions, des comptes, des tâches, et du code PowerShell réellement exécuté.", COL.amber],
    ["SPL", "Splunk Enterprise 10.6", "Le SIEM : collecte, index, langage de recherche SPL, alertes planifiées et dashboard.", COL.green],
    ["</>", "PowerShell et Python", "Installation reproductible, simulation d'attaques, règles écrites une fois en code (detection as code).", COL.violet],
  ];
  tools.forEach(([tag, t, d, c], i) => {
    const x = 0.6 + (i % 2) * 6.15, y = 1.75 + Math.floor(i / 2) * 2.45;
    card(s, x, y, 5.95, 2.15, `anim-${i + 1}-c`);
    dot(s, x + 0.3, y + 0.35, 0.95, c, tag, `anim-${i + 1}-dot`, 15);
    T(s, t, { x: x + 1.5, y: y + 0.3, w: 4.25, h: 0.45, fontSize: 18, bold: true, objectName: `anim-${i + 1}-t` });
    T(s, d, { x: x + 1.5, y: y + 0.85, w: 4.25, h: 1.15, fontSize: 14, color: COL.muted, objectName: `anim-${i + 1}-d` });
  });
  s.addNotes("Sysmon donne la visibilité fine, l'audit Windows active les bons journaux, Splunk centralise et détecte, et l'automatisation rend tout le laboratoire reproductible en une commande.");
}

// =====================================================================  5. Pipeline
{
  const s = add("CONTENU");
  header(s, "LA LOGIQUE", "De l'événement brut à l'alerte en 5 étapes");
  const st = [["Générer", "Windows écrit un événement"], ["Collecter", "Splunk lit le journal"], ["Indexer", "stockage et horodatage"], ["Extraire", "chaque champ devient cherchable"], ["Détecter", "une règle SPL lève l'alerte"]];
  st.forEach(([t, d], i) => {
    const x = 0.6 + i * 2.5;
    const last = i === 4;
    card(s, x, 1.95, 2.2, 2.4, `anim-${i + 1}-c`, last ? "3B1220" : COL.card);
    dot(s, x + 0.75, 2.2, 0.7, last ? COL.red : COL.cyan, String(i + 1), `anim-${i + 1}-n`, 20);
    T(s, t, { x, y: 3.05, w: 2.2, h: 0.45, fontSize: 18, bold: true, align: "center", objectName: `anim-${i + 1}-t` });
    T(s, d, { x: x + 0.15, y: 3.5, w: 1.9, h: 0.75, fontSize: 13, color: COL.muted, align: "center", objectName: `anim-${i + 1}-d` });
    if (i < 4) arrowR(s, x + 2.23, 3.15, 0.24, `anim-${i + 2}-a`);
  });
  card(s, 0.6, 4.85, 12.1, 1.55, "anim-6-ex", COL.code);
  T(s, "EXEMPLE CONCRET", { x: 0.9, y: 5.0, w: 4, h: 0.3, fontSize: 12, bold: true, color: COL.cyan, charSpacing: 2, objectName: "anim-6-exk" });
  T(s, "Mauvais mot de passe  →  événement 4625  →  index wineventlog  →  champ TargetUserName = labuser  →  5 échecs en 10 min  →  alerte D01 « force brute »",
    { x: 0.9, y: 5.4, w: 11.5, h: 0.85, fontSize: 16, objectName: "anim-6-ext" });
  s.addNotes("C'est le pipeline de tout SIEM. L'étape clé est l'extraction des champs : sans elle on ne peut pas compter les échecs par utilisateur. Exemple : un mauvais mot de passe produit un 4625 ; cinq en dix minutes déclenchent D01.");
}

// =====================================================================  6. 13 détections
{
  const s = add("CONTENU");
  header(s, "LES DÉTECTIONS", "13 règles alignées sur MITRE ATT&CK");
  const tac = [
    ["Accès aux identifiants", COL.red, ["D01 Force brute", "D02 Password spray", "D03 Brute force réussie", "D04 Compte verrouillé", "D11 Accès à LSASS"]],
    ["Exécution", COL.amber, ["D06 PowerShell encodé", "D07 Script suspect (4104)"]],
    ["Persistance", COL.violet, ["D05 Compte créé ou promu", "D09 Tâche planifiée", "D10 Clé de registre Run", "D13 Nouveau service"]],
    ["Découverte", COL.cyan, ["D08 Rafale de reconnaissance"]],
    ["Évasion", COL.green, ["D12 Journal effacé"]],
  ];
  tac.forEach(([t, c, rules], i) => {
    const x = 0.6 + i * 2.45;
    card(s, x, 1.75, 2.3, 3.85, `anim-${i + 1}-c`);
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: x + 0.15, y: 1.9, w: 2.0, h: 0.75, rectRadius: 0.08, fill: { color: c }, line: { color: c }, objectName: `anim-${i + 1}-h` });
    T(s, t, { x: x + 0.15, y: 1.9, w: 2.0, h: 0.75, fontSize: 13, bold: true, color: COL.bg, align: "center", valign: "middle", objectName: `anim-${i + 1}-ht` });
    T(s, rules.map((r, k) => ({ text: r, options: { breakLine: k < rules.length - 1 } })), { x: x + 0.2, y: 2.85, w: 1.95, h: 3.3, fontSize: 14, paraSpaceAfter: 9, objectName: `anim-${i + 1}-r` });
  });
  T(s, "Chaque règle porte sa technique ATT&CK, sa sévérité, et s'exécute toutes les 5 minutes sur les 10 dernières minutes.", { x: 0.6, y: 5.9, w: 12.1, h: 0.4, fontSize: 14, italic: true, color: COL.muted, objectName: "anim-6-foot" });
  s.addNotes("Les treize règles couvrent cinq tactiques ATT&CK. Le chevauchement de dix minutes toutes les cinq minutes évite de rater un événement indexé en retard, et une suppression de quinze minutes évite les doublons.");
}

// =====================================================================  7. Zoom D03
{
  const s = add("CONTENU");
  header(s, "ZOOM SUR UNE RÈGLE", "La corrélation : quand l'attaquant réussit");
  T(s, "Ce que voit Splunk sur le compte labuser", { x: 0.6, y: 1.75, w: 6, h: 0.4, fontSize: 16, bold: true, color: COL.muted, objectName: "anim-1-l" });
  for (let k = 0; k < 8; k++) {
    s.addText("4625", { shape: pres.shapes.ROUNDED_RECTANGLE, rectRadius: 0.06, x: 0.6 + (k % 4) * 0.82, y: 2.35 + Math.floor(k / 4) * 0.62, w: 0.72, h: 0.5, fill: { color: "4A1626" }, line: { color: COL.red, width: 1 }, color: COL.red, fontFace: FONT, fontSize: 13, bold: true, align: "center", valign: "middle", margin: 0, objectName: "anim-2-f" + k });
  }
  T(s, "8 échecs", { x: 0.6, y: 3.65, w: 3.2, h: 0.35, fontSize: 14, color: COL.muted, align: "center", objectName: "anim-2-fl" });
  arrowR(s, 3.95, 2.85, 0.45, "anim-3-a1");
  s.addText("4624", { shape: pres.shapes.ROUNDED_RECTANGLE, rectRadius: 0.06, x: 4.5, y: 2.6, w: 1.0, h: 0.5, fill: { color: "0F3B2E" }, line: { color: COL.green, width: 1 }, color: COL.green, fontFace: FONT, fontSize: 14, bold: true, align: "center", valign: "middle", margin: 0, objectName: "anim-3-ok" });
  T(s, "1 succès", { x: 4.3, y: 3.2, w: 1.4, h: 0.35, fontSize: 14, color: COL.muted, align: "center", objectName: "anim-3-okl" });
  s.addText("ALERTE CRITIQUE : D03\nmot de passe trouvé", { shape: pres.shapes.ROUNDED_RECTANGLE, rectRadius: 0.1, x: 0.6, y: 4.35, w: 4.9, h: 1.1, fill: { color: COL.red }, line: { color: COL.red }, color: "FFFFFF", fontFace: FONT, fontSize: 18, bold: true, align: "center", valign: "middle", objectName: "anim-4-alert" });
  T(s, "Un échec isolé, c'est du bruit. Cinq échecs puis un succès sur le même compte, c'est un mot de passe deviné.", { x: 0.6, y: 5.65, w: 4.9, h: 0.9, fontSize: 14, color: COL.muted, objectName: "anim-4-txt" });
  card(s, 6.1, 1.75, 6.6, 4.8, "anim-5-code", COL.code);
  T(s, "REQUÊTE SPL (simplifiée)", { x: 6.4, y: 1.95, w: 5, h: 0.3, fontSize: 12, bold: true, color: COL.cyan, charSpacing: 2, objectName: "anim-5-ck" });
  const code = [
    ["index=wineventlog", COL.cyan], ["  (EventCode=4625 OR EventCode=4624)", COL.text], ["| eval user=lower(TargetUserName)", COL.text],
    ["| stats count(échecs) as failures", COL.text], ["        count(succès) as successes", COL.text], ["        by ComputerName user", COL.text],
    ["| where failures>=5 AND successes>=1", COL.amber], ["    AND last_success > first_failure", COL.amber],
  ];
  T(s, code.map(([l, c], k) => ({ text: l, options: { color: c, breakLine: k < code.length - 1 } })), { x: 6.4, y: 2.45, w: 6.1, h: 3.0, fontFace: "Consolas", fontSize: 15, paraSpaceAfter: 3, objectName: "anim-5-c" });
  T(s, "La dernière condition vérifie que le succès arrive APRÈS les échecs.", { x: 6.4, y: 5.65, w: 6.1, h: 0.7, fontSize: 14, color: COL.muted, objectName: "anim-6-n" });
  s.addNotes("C'est ma règle préférée car c'est une vraie corrélation. Une règle simple verrait seulement des échecs. Celle-ci relie échecs et succès sur le même compte et vérifie l'ordre dans le temps : le mot de passe a été trouvé, sévérité critique.");
}

// =====================================================================  8. Simulation
{
  const s = add("CONTENU");
  header(s, "LA PREUVE", "8 attaques simulées en 25 secondes, sans danger");
  img(s, "04-simulation-powershell.png", 0.6, 1.8, 6.4, "anim-1-shot");
  T(s, "Le script tourne sans droits admin, ne contacte pas Internet et annule toutes ses modifications.", { x: 0.6, y: 5.55, w: 6.4, h: 0.8, fontSize: 14, italic: true, color: COL.muted, objectName: "anim-1-cap" });
  const steps = [
    ["Reconnaissance : whoami, net, systeminfo", "D08"], ["PowerShell encodé en base64", "D06"], ["Téléchargement suspect (DownloadString)", "D07"],
    ["Tâche planifiée de persistance", "D09"], ["Clé de registre Run", "D10"], ["8 mauvais mots de passe puis le bon", "D01 D03"],
    ["Password spray sur 4 comptes", "D02"], ["Verrouillage du compte de test", "D04"],
  ];
  steps.forEach(([t, r], i) => {
    const y = 1.8 + i * 0.6;
    const grp = 2 + Math.floor(i / 2);
    dot(s, 7.4, y + 0.06, 0.4, COL.cyan, String(i + 1), `anim-${grp}-n${i}`, 12);
    T(s, t, { x: 7.95, y: y + 0.08, w: 3.75, h: 0.38, fontSize: 14, objectName: `anim-${grp}-t${i}` });
    T(s, r, { x: 11.75, y: y + 0.08, w: 0.95, h: 0.38, fontSize: 13, bold: true, color: COL.amber, align: "right", objectName: `anim-${grp}-r${i}` });
  });
  s.addNotes("Pour prouver que les règles marchent, je rejoue huit techniques réelles de façon contrôlée. Chaque étape vise une règle. Rien n'est dangereux : compte de test sans droits, aucune connexion externe, tout est annulé à la fin.");
}

// =====================================================================  9. Résultats
{
  const s = add("CONTENU");
  header(s, "RÉSULTATS", "Toutes les attaques simulées ont été détectées");
  const stats = [["10/10", "détections simulées déclenchées", COL.green], ["13", "règles MITRE ATT&CK", COL.cyan], ["≈ 5 min", "entre l'attaque et l'alerte", COL.amber], ["1", "faux positif trouvé et corrigé", COL.red]];
  stats.forEach(([v, l, c], i) => {
    const x = 0.6 + i * 3.08;
    card(s, x, 1.7, 2.85, 1.55, `anim-${i + 1}-c`);
    T(s, v, { x, y: 1.8, w: 2.85, h: 0.85, fontSize: 38, bold: true, color: c, align: "center", objectName: `anim-${i + 1}-v` });
    T(s, l, { x: x + 0.15, y: 2.65, w: 2.55, h: 0.5, fontSize: 13, color: COL.muted, align: "center", objectName: `anim-${i + 1}-l` });
  });
  img(s, "09-detections-declenchees.png", 0.6, 3.5, 5.9, "anim-5-shot");
  const pts = [
    "Les alertes sont aussi enregistrées dans un index dédié (lab_alerts), ce qui garde un historique consultable.",
    "D11, D12 et D13 ne sont pas simulées : lire LSASS ou effacer un journal sur mon propre PC serait dangereux.",
    "Le faux positif venait d'un outil d'administration légitime : exclusion ciblée et documentée.",
  ];
  T(s, pts.map((p, k) => ({ text: p, options: { bullet: true, breakLine: k < pts.length - 1 } })), { x: 6.95, y: 3.55, w: 5.75, h: 3.2, fontSize: 15, paraSpaceAfter: 12, objectName: "anim-6-pts" });
  s.addNotes("Résultat : dix règles testées, dix déclenchées. Les trois autres existent mais demandent une machine virtuelle isolée pour être testées sans risque. J'ai aussi trouvé et corrigé un faux positif, ce qui fait partie du vrai travail d'un analyste.");
}

// =====================================================================  10. Dashboard
{
  const s = add("CONTENU");
  header(s, "LE DASHBOARD", "La vue de l'analyste SOC");
  img(s, "11-dashboard-detail.png", 0.6, 1.65, 8.9, "anim-1-shot");
  const co = [["Détections par sévérité", "critique, haute, moyenne : on traite d'abord le plus grave", COL.red], ["Échecs de connexion", "pics de force brute visibles d'un coup d'œil", COL.amber], ["Dernières alertes", "avec la technique ATT&CK et la machine concernée", COL.cyan]];
  co.forEach(([t, d, c], i) => {
    const y = 1.65 + i * 1.7;
    card(s, 9.85, y, 2.85, 1.5, `anim-${i + 2}-c`);
    dot(s, 10.05, y + 0.22, 0.28, c, "", `anim-${i + 2}-d`);
    T(s, t, { x: 10.45, y: y + 0.15, w: 2.15, h: 0.45, fontSize: 14, bold: true, objectName: `anim-${i + 2}-t` });
    T(s, d, { x: 10.05, y: y + 0.62, w: 2.5, h: 0.8, fontSize: 12, color: COL.muted, objectName: `anim-${i + 2}-x` });
  });
  s.addNotes("Le tableau de bord résume tout : les détections par sévérité, les échecs de connexion dans le temps et les dernières alertes avec leur technique ATT&CK. C'est ce que regarde un analyste en arrivant le matin.");
}

// =====================================================================  11. Problèmes résolus
{
  const s = add("CONTENU");
  header(s, "DIFFICULTÉS", "Les problèmes réels que j'ai résolus");
  const rows = [
    ["Disque plein : installation de Splunk en échec (MSI 1603)", "Lecture du journal d'installation, caches vidés, taille des index plafonnée"],
    ["Sysmon refuse de s'installer (erreur wevtutil)", "Bascule automatique sur le Sysmon intégré à Windows 11"],
    ["Splunk ne peut pas lire le journal Sysmon (errorCode=5)", "Service Splunk passé sous le compte LocalSystem, revalidé après redémarrage"],
    ["Fausse alerte « PowerShell encodé »", "Exclusion ciblée sur le processus parent légitime, documentée"],
  ];
  T(s, "PROBLÈME", { x: 0.6, y: 1.65, w: 5, h: 0.3, fontSize: 12, bold: true, color: COL.red, charSpacing: 2, objectName: "anim-1-h1" });
  T(s, "SOLUTION", { x: 7.0, y: 1.65, w: 5, h: 0.3, fontSize: 12, bold: true, color: COL.green, charSpacing: 2, objectName: "anim-1-h2" });
  rows.forEach(([p, r], i) => {
    const y = 2.1 + i * 1.08;
    card(s, 0.6, y, 5.75, 0.88, `anim-${i + 2}-p`, "2A1220");
    T(s, p, { x: 0.85, y: y + 0.12, w: 5.3, h: 0.66, fontSize: 14, valign: "middle", objectName: `anim-${i + 2}-pt` });
    arrowR(s, 6.42, y + 0.44, 0.5, `anim-${i + 2}-a`, COL.muted);
    card(s, 7.0, y, 5.7, 0.88, `anim-${i + 2}-s`, "0F2A24");
    T(s, r, { x: 7.25, y: y + 0.12, w: 5.25, h: 0.66, fontSize: 14, valign: "middle", objectName: `anim-${i + 2}-st` });
  });
  T(s, "Ma méthode : lire les journaux avant de deviner, corriger, puis revalider.", { x: 0.6, y: 6.45, w: 12.1, h: 0.4, fontSize: 15, bold: true, color: COL.cyan, objectName: "anim-6-m" });
  s.addNotes("Le projet ne s'est pas fait sans obstacles. À chaque fois, j'ai lu les journaux pour trouver la vraie cause au lieu de deviner. Par exemple, l'erreur errorCode=5 m'a montré que le compte de service de Splunk n'avait pas le droit de lire Sysmon.");
}

// =====================================================================  12. Conclusion
{
  const s = add("COUVERTURE");
  T(s, "CONCLUSION", { x: 0.7, y: 0.6, w: 6, h: 0.35, fontSize: 13, bold: true, color: COL.cyan, charSpacing: 3 });
  T(s, "Une chaîne SOC complète, de la collecte à l'alerte", { x: 0.7, y: 0.95, w: 12, h: 0.8, fontSize: 32, bold: true });
  card(s, 0.7, 2.0, 5.85, 3.6, "anim-1-c");
  T(s, "Ce que j'ai appris", { x: 1.0, y: 2.2, w: 5.3, h: 0.45, fontSize: 19, bold: true, color: COL.green, objectName: "anim-1-t" });
  const learn = ["Configurer la télémétrie Windows (Sysmon, audit)", "Écrire et corréler des règles en SPL", "Associer chaque détection à MITRE ATT&CK", "Tester par simulation et réduire le bruit"];
  T(s, learn.map((p, k) => ({ text: p, options: { bullet: true, breakLine: k < learn.length - 1 } })), { x: 1.0, y: 2.8, w: 5.3, h: 2.6, fontSize: 16, paraSpaceAfter: 10, objectName: "anim-1-l" });
  card(s, 6.8, 2.0, 5.85, 3.6, "anim-2-c");
  T(s, "Et ensuite ?", { x: 7.1, y: 2.2, w: 5.3, h: 0.45, fontSize: 19, bold: true, color: COL.amber, objectName: "anim-2-t" });
  const next = ["Universal Forwarder pour surveiller plusieurs postes", "SOAR pour répondre automatiquement aux alertes", "Machine virtuelle isolée pour tester D11 à D13"];
  T(s, next.map((p, k) => ({ text: p, options: { bullet: true, breakLine: k < next.length - 1 } })), { x: 7.1, y: 2.8, w: 5.3, h: 2.6, fontSize: 16, paraSpaceAfter: 10, objectName: "anim-2-l" });
  T(s, [{ text: "Code et documentation : ", options: { color: COL.muted } }, { text: "github.com/rayenfr/siem-detection-lab", options: { color: COL.cyan, bold: true, hyperlink: { url: "https://github.com/rayenfr/siem-detection-lab" } } }],
    { x: 0.7, y: 5.95, w: 8, h: 0.4, fontSize: 16, objectName: "anim-3-gh" });
  T(s, "Merci. Des questions ?", { x: 0.7, y: 6.45, w: 8, h: 0.6, fontSize: 24, bold: true, objectName: "anim-4-thx" });
  s.addNotes("Pour conclure : j'ai construit toute la chaîne d'un SOC et je l'ai validée par des attaques simulées. La suite logique serait de passer à plusieurs postes et d'automatiser la réponse. Tout le projet est sur mon GitHub. Merci, je suis prêt pour vos questions.");
}

pres.writeFile({ fileName: OUT }).then(() => console.log("written " + OUT));
