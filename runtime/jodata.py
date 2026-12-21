#!/usr/bin/env python3
"""JoData v0.1: lokale schreibgeschützte Inhaltsinventur, Vorschläge, Hash-Vergleich."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess

HOME = Path.home()
EXISTING_CATALOG = HOME / ".local/share/dateiorganisation/Katalog.sqlite3"
REPORT_DIR = Path(__file__).resolve().parent / "berichte"
LOCAL_OCR_DATA = Path(__file__).resolve().parent / "werkzeuge/tesseract-deu/tessdata"
IGNORED = {".git", ".venv", "node_modules", "__pycache__", "$RECYCLE.BIN",
           ".Trash-1000", "System Volume Information"}
PDF = {".pdf"}
IMAGE = {".png", ".jpg", ".jpeg", ".webp", ".tif", ".tiff"}
VIDEO = {".mp4", ".mkv", ".mov", ".avi", ".webm"}
AUDIO = {".mp3", ".flac", ".wav", ".m4a", ".ogg", ".opus"}
TEXT = {".txt", ".md", ".csv", ".xml", ".json", ".qxf", ".qxw"}
RULES = (("Rechnungen", r"\b(?:rechnung|invoice|umsatzsteuer)\b"),
         ("Haus_Energie", r"\b(?:wärmepumpe|heizung|photovoltaik|solar)\b"),
         ("JoStage_JoLight", r"\b(?:jostage|jolight|dmx|qlc\+)\b"),
         ("3D_Druck", r"\b(?:slicer|3d.druck|openscad|freecad)\b"))

def command(argv, timeout=9):
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           check=True, timeout=timeout)
        return p.stdout[:8192].decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""

def tesseract_argv(source):
    """Lokales Deutsch/Englisch, falls geprüfte Trainingsdaten vorhanden.
    Sonst vollständig kompatibler englischer Fallback.
    """
    data = LOCAL_OCR_DATA
    if all((data / (name + ".traineddata")).is_file() for name in ("deu", "eng")):
        return ["tesseract", str(source), "stdout", "--tessdata-dir",
                str(data), "-l", "deu+eng"]
    return ["tesseract", str(source), "stdout", "-l", "eng"]

def ocr_frame(argv):
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           check=True, timeout=12)
        if not p.stdout or len(p.stdout) > 12 * 1024 * 1024:
            return ""
        text = subprocess.run(tesseract_argv("stdin"),
                              input=p.stdout, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=12)
        return text.stdout[:8192].decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""

def kind(path):
    e = path.suffix.lower()
    if e in PDF: return "PDF"
    if e in IMAGE: return "Bild"
    if e in VIDEO: return "Video"
    if e in AUDIO: return "Audio"
    if e in TEXT: return "Text"
    return "Sonstige"

def content(path, typ):
    if path.stat().st_size > 24 * 1024 * 1024:
        return "", "Inhalt wegen Größe noch nicht geprüft"
    if typ == "PDF":
        text = command(["pdftotext", "-f", "1", "-l", "3", str(path), "-"])
        if text.strip():
            return text, "PDF-Text (erste 3 Seiten)"
        text = ocr_frame(["pdftoppm", "-f", "1", "-l", "1", "-singlefile",
                          "-scale-to", "900", "-png", str(path)])
        return text, "Scan-PDF OCR (erste Seite; Deutsch/Englisch lokal, falls vorhanden)"
    if typ == "Bild":
        from PIL import Image
        try:
            with Image.open(path) as im:
                if im.width * im.height > 40_000_000:
                    return "", "Pixelgrenze"
            return command(tesseract_argv(path)), "Lokale Deutsch/Englisch-Bild-OCR; keine Szenenerkennung"
        except (OSError, ValueError):
            return "", "Bild nicht lesbar"
    if typ in ("Audio", "Video"):
        text = command(["ffprobe", "-v", "error", "-show_entries",
                        "format_tags=artist,album,title,comment",
                        "-of", "default=nw=1:nk=1", str(path)])
        if typ == "Video":
            frame_text = ocr_frame(["ffmpeg", "-hide_banner", "-loglevel", "error",
                                    "-ss", "1", "-i", str(path), "-frames:v", "1",
                                    "-vf", "scale=800:-2", "-f", "image2pipe",
                                    "-vcodec", "png", "pipe:1"])
            return (text + " " + frame_text), "Video-Tags + OCR eines Einzelbilds; keine Szenenerkennung"
        return text, "Audio-Metadaten; keine Spracherkennung"
    if typ == "Text":
        try:
            with path.open("rb") as f:
                return f.read(8192).decode("utf-8", "replace"), "Textprobe"
        except OSError:
            return "", "Text nicht lesbar"
    return "", "Dateityp nicht analysiert"

def suggestion(typ, name, text):
    hay = name + " " + text
    matches = [label for label, regex in RULES if re.search(regex, hay, re.I)]
    if len(matches) == 1:
        return matches[0], "Vorschlag, nicht freigegeben"
    if len(matches) > 1:
        return "Mehrdeutig", "Manuelle Prüfung"
    return {"PDF":"Dokumente", "Bild":"Bilder", "Video":"Videos",
            "Audio":"Musik", "Text":"Texte"}.get(typ, "Andere"), "Manuelle Prüfung"

def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def paths(root, count):
    root = Path(root).absolute()
    if root.is_symlink() or not root.is_dir() or root in (Path("/"), HOME, HOME.parent):
        raise ValueError("Zu großer oder fehlender Scanordner")
    n = 0
    for folder, subdirs, files in os.walk(root, followlinks=False):
        subdirs[:] = sorted(x for x in subdirs if x not in IGNORED and
                            not (Path(folder) / x).is_symlink())
        for name in sorted(files):
            file = Path(folder) / name
            if file.is_symlink() or not file.is_file():
                continue
            yield file
            n += 1
            if n >= count: return

def analyze(root, count, inspect, hash_limit):
    rows, hashes = [], defaultdict(list)
    catalog = None
    try:
        if EXISTING_CATALOG.is_file():
            catalog = sqlite3.connect("file:"+str(EXISTING_CATALOG)+"?mode=ro", uri=True)
        for file in paths(root, count):
            try:
                a = file.stat()
                typ = kind(file)
                words, source = content(file, typ) if inspect else ("", "Inhaltsprüfung ausgeschaltet")
                label, status = suggestion(typ, file.name, words)
                hash_value = sha256(file) if a.st_size <= hash_limit * 1024*1024 else None
                b = file.stat()
                if (a.st_ino, a.st_size, a.st_mtime_ns) != (b.st_ino, b.st_size, b.st_mtime_ns):
                    raise RuntimeError("Datei während Scan geändert")
                row = {"path":str(file), "bytes":a.st_size, "type":typ, "suggestion":label,
                       "status":status, "proof":source, "sha256":hash_value,
                       "duplicate_candidates":[]}
                if hash_value:
                    hashes[hash_value].append(len(rows))
                    if catalog:
                        for previous,status in catalog.execute(
                            "SELECT path,status FROM files WHERE sha256=? AND path<>? LIMIT 4",
                            (hash_value,str(file))):
                            row["duplicate_candidates"].append(
                                {"path":previous,"proof":"historische Katalogdaten, noch nicht frisch verifiziert",
                                 "status":status})
                rows.append(row)
            except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
                rows.append({"path":str(file),"status":"Fehler","reason":type(exc).__name__})
        for entries in hashes.values():
            for i in entries:
                rows[i]["duplicate_candidates"].extend(
                    {"path":rows[j]["path"],"proof":"gleicher frisch berechneter SHA-256"}
                    for j in entries if j != i)
    finally:
        if catalog: catalog.close()
    return rows

def write_report(root, rows, inspected):
    REPORT_DIR.mkdir(mode=0o700, exist_ok=True)
    result = {"created":datetime.now(timezone.utc).isoformat(),
              "policy":"READ_ONLY_NO_MOVE_NO_COPY_NO_DELETE",
              "source":str(root),"content_inspected":inspected, "entries":rows}
    json_target = REPORT_DIR / "letzter_scan.json"
    temp = REPORT_DIR / "letzter_scan.json.tmp"
    temp.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf8")
    os.chmod(temp,0o600)
    os.replace(temp,json_target)
    table = "".join("<tr><td>"+html.escape(x.get("path",""))+"</td><td>"+
                    html.escape(x.get("type",""))+"</td><td>"+
                    html.escape(x.get("suggestion",""))+"</td><td>"+
                    html.escape(x.get("status",""))+"</td><td>"+
                    str(len(x.get("duplicate_candidates",[])))+"</td></tr>" for x in rows)
    page = ("<!doctype html><meta charset='utf-8'><title>JoData</title>"
            "<style>body{font:15px system-ui;margin:2em}table{border-collapse:collapse;width:100%}"
            "td,th{text-align:left;padding:.6em;border-bottom:1px solid #aaa;word-break:break-all}</style>"
            "<h1>JoData – Prüfbericht</h1><p>Nur lesender Scan. "
            "Vorschläge sind keine Umzugsfreigabe.</p><table>"
            "<tr><th>Pfad</th><th>Typ</th><th>Vorschlag</th><th>Status</th>"
            "<th>Duplikat-Kandidaten</th></tr>"+table+"</table>")
    html_target = REPORT_DIR / "letzter_scan.html"
    temp = REPORT_DIR / "letzter_scan.html.tmp"
    temp.write_text(page,encoding="utf8")
    os.chmod(temp,0o600)
    os.replace(temp,html_target)
    print(json.dumps({"dateien":len(rows),
                      "kandidaten":sum(bool(x.get("duplicate_candidates")) for x in rows),
                      "typen":dict(Counter(x.get("type","Fehler") for x in rows)),
                      "bericht":str(html_target),"datenbewegungen":0},ensure_ascii=False))

def main():
    from jodata_core.site_config import local as _site_config
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",default=_site_config()["worker"]["intake"])
    parser.add_argument("--limit",type=int,default=20)
    parser.add_argument("--content",action="store_true")
    parser.add_argument("--hash-mib",type=int,default=32)
    args=parser.parse_args()
    if not 1 <= args.limit <= 1000 or not 0 <= args.hash_mib <= 128:
        parser.error("Limit: 1..1000 Dateien, Hash: 0..128 MiB")
    write_report(args.root,analyze(args.root,args.limit,args.content,args.hash_mib),args.content)

if __name__=="__main__":
    main()
