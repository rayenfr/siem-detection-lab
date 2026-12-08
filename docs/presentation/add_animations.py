"""Ajoute transitions et animations d'entrée au .pptx généré par build_deck.js.
Les formes nommées anim-<étape>-<x> apparaissent en fondu, étape par étape, automatiquement
(« après la précédente »). Usage : python add_animations.py deck.pptx
"""
import re
import sys
import zipfile
import shutil
import pathlib

deck = pathlib.Path(sys.argv[1])
tmp = deck.with_suffix(".tmp.pptx")
TRANS = ['<p:transition spd="med"><p:fade/></p:transition>',
         '<p:transition spd="med"><p:push dir="u"/></p:transition>']


def effect(ids, spid, delay, first, is_line):
    # first effect of a step: afterEffect ; others in the same step: withEffect
    node = "afterEffect" if first else "withEffect"
    if is_line:  # wipe from left for arrows
        preset, sub, filt = 22, 8, "wipe(left)"
    else:
        preset, sub, filt = 10, 0, "fade"
    a, b, c = next(ids), next(ids), next(ids)
    return (f'<p:par><p:cTn id="{a}" presetID="{preset}" presetClass="entr" presetSubtype="{sub}" fill="hold" nodeType="{node}">'
            f'<p:stCondLst><p:cond delay="0"/></p:stCondLst><p:childTnLst>'
            f'<p:set><p:cBhvr><p:cTn id="{b}" dur="1" fill="hold"><p:stCondLst><p:cond delay="0"/></p:stCondLst></p:cTn>'
            f'<p:tgtEl><p:spTgt spid="{spid}"/></p:tgtEl><p:attrNameLst><p:attrName>style.visibility</p:attrName></p:attrNameLst></p:cBhvr>'
            f'<p:to><p:strVal val="visible"/></p:to></p:set>'
            f'<p:animEffect transition="in" filter="{filt}"><p:cBhvr><p:cTn id="{c}" dur="450"/><p:tgtEl><p:spTgt spid="{spid}"/></p:tgtEl></p:cBhvr></p:animEffect>'
            f'</p:childTnLst></p:cTn></p:par>')


def timing(shapes):
    steps = {}
    for spid, step, kind in shapes:
        steps.setdefault(step, []).append((spid, kind))
    counter = iter(range(4, 10000))
    groups, t = [], 0
    for step in sorted(steps):
        inner = "".join(effect(counter, spid, 0, k == 0, kind == "line") for k, (spid, kind) in enumerate(steps[step]))
        gid = next(counter)
        groups.append(f'<p:par><p:cTn id="{gid}" fill="hold"><p:stCondLst><p:cond delay="{t}"/></p:stCondLst><p:childTnLst>{inner}</p:childTnLst></p:cTn></p:par>')
        t += 450
    bld = "".join(f'<p:bldP spid="{spid}" grpId="0" animBg="1"/>' for spid, _, kind in shapes if kind == "sp")
    return ('<p:timing><p:tnLst><p:par><p:cTn id="1" dur="indefinite" restart="never" nodeType="tmRoot"><p:childTnLst>'
            '<p:seq concurrent="1" nextAc="seek"><p:cTn id="2" dur="indefinite" nodeType="mainSeq"><p:childTnLst>'
            '<p:par><p:cTn id="3" fill="hold"><p:stCondLst><p:cond delay="indefinite"/><p:cond evt="onBegin" delay="0"><p:tn val="2"/></p:cond></p:stCondLst>'
            f'<p:childTnLst>{"".join(groups)}</p:childTnLst></p:cTn></p:par>'
            '</p:childTnLst></p:cTn><p:prevCondLst><p:cond evt="onPrev" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:prevCondLst>'
            '<p:nextCondLst><p:cond evt="onNext" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:nextCondLst></p:seq>'
            f'</p:childTnLst></p:cTn></p:par></p:tnLst>{"<p:bldLst>" + bld + "</p:bldLst>" if bld else ""}</p:timing>')


SHAPE_RE = re.compile(r'<p:(sp|pic|cxnSp)>.*?<p:cNvPr id="(\d+)" name="anim-(\d+)-[^"]*"', re.S)

with zipfile.ZipFile(deck) as zin, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
    for item in zin.infolist():
        if item.filename.endswith("/"):
            continue  # pas d'entrées de dossier dans le zip
        data = zin.read(item.filename)
        m = re.match(r"ppt/slides/slide(\d+)\.xml$", item.filename)
        if m:
            n = int(m.group(1))
            xml = data.decode("utf-8")
            shapes = []
            # iterate shape by shape so names map to the right element type
            for blk in re.finditer(r'<p:(sp|pic|cxnSp)>(.*?)</p:\1>', xml, re.S):
                nm = re.search(r'<p:cNvPr id="(\d+)" name="anim-(\d+)-[^"]*"', blk.group(2))
                if nm:
                    kind = blk.group(1)
                    if kind == "sp" and "<a:prstGeom prst=\"line\"" in blk.group(2):
                        kind = "line"
                    shapes.append((nm.group(1), int(nm.group(2)), kind))
            extra = TRANS[n % 2] + (timing(shapes) if shapes else "")
            if "<p:extLst>" in xml.split("</p:clrMapOvr>")[-1] if "</p:clrMapOvr>" in xml else False:
                raise SystemExit("unexpected extLst")
            xml = xml.replace("</p:sld>", extra + "</p:sld>")
            data = xml.encode("utf-8")
            print(f"slide{n}: {len(shapes)} animated shapes, {len(set(s[1] for s in shapes))} steps")
        zout.writestr(item, data)
shutil.move(tmp, deck)
