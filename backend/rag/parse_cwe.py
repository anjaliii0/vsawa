"""
STEP 2 — Run ONCE to download and parse the MITRE CWE database.

Usage (from backend/ folder, venv active):
    python rag/parse_cwe.py

Output:
    rag/cwe_chunks.json   ← one entry per CWE, ready to load into ChromaDB
"""

import os, io, json, zipfile, requests
from lxml import etree

CWE_URL  = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
OUT_FILE = os.path.join(os.path.dirname(__file__), "cwe_chunks.json")
NS       = {"cwe": "http://cwe.mitre.org/cwe-7"}


def _text(el):
    if el is None: return ""
    parts = [el.text.strip()] if el.text else []
    for child in el:
        parts.append(_text(child))
        if child.tail: parts.append(child.tail.strip())
    return " ".join(p for p in parts if p)


def _mitigations(w):
    out = []
    for m in w.findall(".//cwe:Mitigation", NS):
        phases = ", ".join(_text(p) for p in m.findall("cwe:Phase", NS))
        desc   = _text(m.find("cwe:Description", NS))
        if desc:
            out.append(f"[{phases}] {desc}" if phases else desc)
    return out


def _consequences(w):
    out = []
    for c in w.findall(".//cwe:Consequence", NS):
        scope  = ", ".join(_text(s) for s in c.findall("cwe:Scope", NS))
        impact = ", ".join(_text(i) for i in c.findall("cwe:Impact", NS))
        if impact:
            out.append(f"Scope: {scope} | Impact: {impact}")
    return out


def run():
    print("Downloading MITRE CWE XML …")
    r = requests.get(CWE_URL, timeout=60)
    r.raise_for_status()
    print(f"  {len(r.content)//1024} KB downloaded")

    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        xml_name = [n for n in zf.namelist() if n.endswith(".xml")][0]
        xml_bytes = zf.read(xml_name)

    root       = etree.fromstring(xml_bytes)
    weaknesses = root.findall(".//cwe:Weakness", NS)
    print(f"  {len(weaknesses)} CWE weakness entries found")

    chunks = []
    for w in weaknesses:
        if w.get("Status") in ("Deprecated", "Obsolete"):
            continue

        cwe_id = f"CWE-{w.get('ID', '')}"
        name   = w.get("Name", "")
        desc   = _text(w.find("cwe:Description", NS))
        ext    = _text(w.find("cwe:Extended_Description", NS))
        cons   = _consequences(w)
        mits   = _mitigations(w)

        if not desc and not mits:
            continue

        # Build the text that will be stored in ChromaDB and retrieved into the prompt
        parts = [f"CWE ID: {cwe_id}", f"Name: {name}"]
        if desc: parts.append(f"Description: {desc}")
        if ext:  parts.append(f"Details: {ext}")
        if cons: parts.append("Common Consequences:\n" + "\n".join(f"  - {c}" for c in cons))
        if mits: parts.append("Potential Mitigations:\n" + "\n".join(f"  - {m}" for m in mits))

        chunks.append({
            "cwe_id": cwe_id,   # used as ChromaDB document ID
            "name":   name,     # stored as metadata
            "text":   "\n".join(parts),  # stored as the document content
        })

    with open(OUT_FILE, "w", encoding="utf-8") as f:
        json.dump(chunks, f, indent=2, ensure_ascii=False)

    print(f"  Saved {len(chunks)} chunks → {OUT_FILE}")
    print("\nDone. Now run: python rag/build_index.py")


if __name__ == "__main__":
    run()
