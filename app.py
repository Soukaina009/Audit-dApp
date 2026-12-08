"""Audit intelligent de la durabilité : extraire, vérifier, classer, tracer.
Lancement : streamlit run app.py"""
import bisect, hashlib, io, json, os, re, time, unicodedata
from datetime import datetime
from pathlib import Path
import pandas as pd
import streamlit as st

try:
    import pdfplumber
except ImportError:
    pdfplumber = None

LEDGER = Path("registre_empreintes.json")
IND = {  # indicateur : (code GRI, mots-clés)
    "Eau": ("GRI 303-5", r"\beau\b|m3/t|m³/t"),
    "Énergie": ("GRI 302-1", r"énergi|energi|kwh|gwh|combustible"),
    "CO₂": ("GRI 305-1/305-2", r"co2|co₂|gaz à effet de serre|\bges\b|carbone"),
    "Accidents": ("GRI 403-9", r"accident|fréquence|gravité|jours d.arrêt"),
}
CIBLE = {  # expressions précises : un chiffre n'est retenu que s'il est collé à l'une d'elles
    "Eau": r"consommation d.eau|consommation en eau|eau industrielle|[ée]conomie d.eau|m3/t|m³/t",
    "Énergie": r"consommation (?:d.)?[ée]nerg[ée]tique|consommation d.[ée]nergie|consommation de combustibles?|kwh/t",
    "CO₂": r"empreinte carbone|[ée]missions? (?:de )?(?:co2|co₂|ges|gaz [àa] effet de serre)|\bges\b|bilan carbone|intensité carbone|kgco2e",
    "Accidents": r"taux de fr[ée]quence|taux de gravit[ée]|accidents? du travail|jours d.arr[êe]t",
}
EXCL = r"formation|jours/homme|recrutement|actionnaire|fournisseurs? locaux"
CUE = r"baisse|r[ée]duction|r[ée]duit|diminu|[ée]conomie|recul|hausse|augmentation|gain|\bvs\b|contre|entre|depuis|\d+ ans|taux de"
VAL = re.compile(r"(?<![\w.,])([−\-–+]?\s?\d{1,3}(?:[ \u202f\u00a0]\d{3})*(?:[.,]\d+)?)\s?(%|kg ?CO2e/t|m3/t|m³/t|kWh/t|GWh|MWh|tCO2e|jours?)", re.I)
PERIM = ["raffinerie", "betterave", "canne", "groupe", "sucrerie", "zaio", "sunabel", "suta", "surac", "doukkala"]
ST = {"ok": ("🟢", "Concordant"), "warn": ("🟠", "À justifier"), "ko": ("🔴", "Contradiction"), "na": ("⚪", "Non vérifiable")}
H = lambda s: hashlib.sha256(s.encode("utf-8")).hexdigest()

# ---------- sources par lien (PDF ou page web) ----------
from html.parser import HTMLParser
from urllib.parse import urlparse, urljoin, unquote
import ipaddress, socket

class _Texte(HTMLParser):
    """Extrait le texte visible d'une page web (sans scripts ni styles)."""
    def __init__(self):
        super().__init__(); self.out, self.skip = [], 0
    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "noscript", "svg", "head"):
            self.skip += 1
        elif tag in ("p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4", "table"):
            self.out.append("\n")
    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript", "svg", "head") and self.skip:
            self.skip -= 1
    def handle_data(self, d):
        if not self.skip:
            self.out.append(d)

def html_vers_texte(html):
    p = _Texte(); p.feed(html)
    return re.sub(r"\n\s*\n+", "\n", re.sub(r"[ \t\u00a0]+", " ", "".join(p.out))).strip()

def hote_public(hote):
    """Refuse les adresses locales ou privées (sécurité : l'appli ne doit pas atteindre le réseau interne)."""
    try:
        return all(ipaddress.ip_address(a[4][0]).is_global for a in socket.getaddrinfo(hote, None))
    except Exception:
        return False

def telecharger(url, max_mo=40):
    """Télécharge un lien http(s). Retourne (nom, octets_du_fichier, type, url_finale). Lève ValueError avec un message clair."""
    import requests
    url = url.strip()
    for _ in range(5):  # redirections suivies à la main, chaque étape revérifiée
        u = urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("lien non valide (il doit commencer par http:// ou https://)")
        if not hote_public(u.hostname):
            raise ValueError("adresse refusée (réseau local ou privé)")
        r = requests.get(url, stream=True, timeout=20, allow_redirects=False, headers={"User-Agent": "Mozilla/5.0 (audit-durabilite)"})
        if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
            url = urljoin(url, r.headers["Location"]); continue
        break
    else:
        raise ValueError("trop de redirections")
    if r.status_code != 200:
        raise ValueError(f"le site a répondu {r.status_code}")
    data, limite = b"", max_mo * 1_000_000
    for bloc in r.iter_content(65536):
        data += bloc
        if len(data) > limite:
            raise ValueError(f"fichier trop lourd (plus de {max_mo} Mo)")
    u = urlparse(url)
    fin = unquote(u.path.rstrip("/").split("/")[-1]) or "page"
    if data[:5] == b"%PDF-":
        nom = fin if fin.lower().endswith(".pdf") else fin + ".pdf"
        return f"{u.hostname} · {nom}", data, "PDF", url
    try:
        texte = data.decode("utf-8")
    except UnicodeDecodeError:
        texte = data.decode(r.apparent_encoding or "latin-1", "ignore")
    if "html" in r.headers.get("Content-Type", "").lower() or texte.lstrip()[:1] == "<":
        texte = html_vers_texte(texte)
    if len(texte.strip()) < 50:
        raise ValueError("aucun texte lisible trouvé (page vide, ou PDF scanné / protégé)")
    return f"{u.hostname} · {fin}", texte.encode("utf-8"), "Texte", url

# ---------- traçabilité : empreintes chaînées ----------
def lire_registre():
    return json.loads(LEDGER.read_text("utf-8")) if LEDGER.exists() else []

def enregistrer(nom, sha):
    r = lire_registre()
    if any(e["nom"] == nom for e in r):
        return  # déjà connu : un écart d'empreinte sera signalé « modifié »
    prev = r[-1]["chaine"] if r else "origine"
    r.append({"nom": nom, "sha": sha, "date": datetime.now().isoformat(timespec="seconds"),
              "prev": prev, "chaine": H(prev + nom + sha)})
    LEDGER.write_text(json.dumps(r, ensure_ascii=False, indent=1), "utf-8")

def anomalies_registre():
    prev, out = "origine", []
    for i, e in enumerate(lire_registre(), 1):
        if e["prev"] != prev or e["chaine"] != H(prev + e["nom"] + e["sha"]):
            out.append(f"Maillon {i} ({e['nom']}) : chaîne rompue")
        prev = e["chaine"]
    return out

# ---------- extraction ----------
def periode(c):
    for pat, fmt in [(r"(20\d{2})\s*(?:à|et|→|->|-|–)\s*(20\d{2})", "{0}→{1}"), (r"depuis\s+(20\d{2})", "depuis {0}"),
                     (r"(\d{1,2})\s+ans", "{0} ans"), (r"\b(20\d{2})\b", "{0}")]:
        m = re.search(pat, c, re.I)
        if m:
            return fmt.format(*m.groups())
    return ""

def extraire_page(nom, p, texte):
    t, out, vus = re.sub(r"\s+", " ", texte), [], set()
    cuts = [0] + [x.end() for x in re.finditer(r"[.;!?]\s|\s•\s", t)] + [len(t)]
    for m in VAL.finditer(t):
        i = bisect.bisect_right(cuts, m.start())
        sa, sb = max(cuts[i - 1], m.start() - 220), min(cuts[i], m.end() + 220)  # phrase du chiffre
        best = None
        for k, kw in CIBLE.items():
            for mm in re.finditer(kw, t[sa:sb], re.I):
                s0, e0 = mm.start() + sa, mm.end() + sa
                d = max(s0 - m.end(), m.start() - e0, 0)  # écart en caractères entre le chiffre et l'expression
                if d <= 70 and (best is None or d < best[0]):
                    best = (d, k)
        if not best:
            continue
        ex = [max(x.start() + sa - m.end(), m.start() - (x.end() + sa), 0) for x in re.finditer(EXCL, t[sa:sb], re.I)]  # même phrase seulement
        if ex and min(ex) < best[0]:
            continue
        raw = re.sub(r"[ \u202f\u00a0]", "", m.group(1)).replace(",", ".").replace("−", "-").replace("–", "-")
        try:
            num = float(raw)
        except ValueError:
            continue
        u = m.group(2).replace(" ", "")
        if (nom, p, best[1], num, u) in vus:
            continue
        vus.add((nom, p, best[1], num, u))
        near = t[sa:sb]
        per = periode(t[m.end(): m.end() + 80]) or periode(t[max(sa, m.start() - 70): m.start()]) or periode(near)
        peri = "+".join(x for x in PERIM if x in near.lower())
        bruit = len(re.findall(r"\d+[.,]?\d*", t[max(0, m.start() - 60): m.end() + 60])) > 7  # tableau ou infographie
        conf = .5 + (.2 if best[0] <= 40 else .1) + (.15 if per else 0) + (.1 if re.search(CUE, near, re.I) else 0) + (.1 if u != "%" else 0) - (.15 if bruit else 0)
        out.append(dict(fichier=nom, page=p, indicateur=best[1], valeur=m.group(1).strip() + " " + u, num=num, unite=u,
                        periode=per, perimetre=peri, methode=bool(re.search(r"iso|ghg|méthod|calcul|norme|facteur", near, re.I)),
                        lecture="Règle", confiance=max(.1, min(.95, conf)), contexte=t[max(0, m.start() - 110): m.end() + 110], verifie=False))
    return out

MODES = {"Règles seules (gratuit)": "regles", "IA ciblée, citations vérifiées": "ia", "Règles + IA en secours": "mixte"}
SYS = ("Tu aides un auditeur de durabilité. Extrais d'une page de rapport UNIQUEMENT les chiffres relatifs à : Eau (consommation d'eau), "
       "Énergie (consommation d'énergie), CO₂ (émissions de GES, empreinte carbone, intensité carbone), Accidents (taux de fréquence, taux de gravité, "
       "nombre d'accidents, jours d'arrêt). Ignore tout le reste (finance, formation, effectifs, gouvernance, agriculteurs, production). "
       "N'invente rien et ne calcule rien. Réponds uniquement par un tableau JSON, [] s'il n'y a rien : "
       '[{"indicateur":"Eau|Énergie|CO₂|Accidents","valeur":nombre (négatif pour une baisse),"unite":"%|m3/t|kgCO2e/t|jours",'
       '"periode":"ex. 2016→2022, 10 ans, 2024","perimetre":"ex. raffinerie, sucreries de betterave, Groupe",'
       '"citation":"copie EXACTE du texte de la page (200 caractères max) qui contient le chiffre"}]')
norm = lambda x: re.sub(r"[^a-z0-9]+", "", unicodedata.normalize("NFKD", str(x).lower()).encode("ascii", "ignore").decode())

def cle_defaut():
    try:
        return os.getenv("ANTHROPIC_API_KEY") or st.secrets.get("ANTHROPIC_API_KEY", "")
    except Exception:
        return ""

def ia_appel(texte, cle, modele):  # seul point d'accès réseau (facile à simuler dans les tests)
    import anthropic
    r = anthropic.Anthropic(api_key=cle).messages.create(model=modele, max_tokens=1500, system=SYS, messages=[{"role": "user", "content": texte[:9000]}])
    return r.content[0].text

def ia_page(nom, p, texte, cle, modele):
    """Lecture par IA d'une page. Un chiffre n'est gardé que si sa citation figure dans la page ET contient le nombre."""
    s, k = st.session_state, H(modele + texte)
    if k not in s.cache_ia:  # une page déjà lue n'est jamais refacturée
        try:
            s.cache_ia[k] = ia_appel(texte, cle, modele)
        except Exception as e:
            s.erreurs_ia.append(str(e)[:150]); return []
    try:
        data = json.loads(re.search(r"\[.*\]", s.cache_ia[k], re.S).group(0))
    except Exception:
        return []
    ref, out = norm(texte), []
    for d in data:
        c = str(d.get("citation", ""))
        try:
            num = float(str(d.get("valeur")).replace("−", "-").replace(",", ".").replace(" ", ""))
        except ValueError:
            s.rejets_ia += 1; continue
        nombres = {round(float(x.replace(",", ".")), 3) for x in re.findall(r"\d+(?:[.,]\d+)?", c)}
        if d.get("indicateur") not in IND or len(norm(c)) < 20 or norm(c) not in ref or round(abs(num), 3) not in nombres:
            s.rejets_ia += 1; continue
        u = str(d.get("unite", "")).replace(" ", "")
        out.append(dict(fichier=nom, page=p, indicateur=d["indicateur"], valeur=f"{d.get('valeur')} {u}".strip(), num=num, unite=u,
                        periode=str(d.get("periode", "")), perimetre="+".join(x for x in PERIM if x in (c + str(d.get("perimetre", ""))).lower()),
                        methode=bool(re.search(r"iso|ghg|méthod|calcul|norme|facteur", c, re.I)), lecture="IA (citation vérifiée)",
                        confiance=.9, contexte=c, verifie=False))
    return out

def tables_md(tables):
    return "\n".join(" | ".join((c or "").replace("\n", " ") for c in row) for tb in tables for row in tb)

def extraire_tableaux(nom, p, tables):
    """Lecture déterministe des tableaux : ligne = indicateur, colonnes = années."""
    out, an = [], r"\s*20\d{2}\s*"
    for tb in tables:
        head = next((r for r in tb if sum(bool(re.fullmatch(an, c or "")) for c in r) >= 2), None)
        if head is None:
            continue
        for r in tb:
            lab = next((c for c in r if c and c.strip()), "")
            ind = next((k for k, kw in CIBLE.items() if re.search(kw, lab, re.I)), None)
            if r is head or not ind:
                continue
            u = (re.search(r"\(([^)]+)\)", lab) or re.search(r"\ben ([\w/³%]+)", lab) or [None, ""])[1].replace(" ", "")
            for c, h in zip(r, head):
                if re.fullmatch(an, h or "") and c and re.fullmatch(r"\s*[−\-–+]?\d[\d\s]*(?:[.,]\d+)?\s*", c):
                    num = float(re.sub(r"\s", "", c).replace(",", ".").replace("−", "-").replace("–", "-"))
                    out.append(dict(fichier=nom, page=p, indicateur=ind, valeur=f"{c.strip()} {u}".strip(), num=num, unite=u, periode=h.strip(),
                                    perimetre="+".join(x for x in PERIM if x in lab.lower()), methode=False, lecture="Tableau", confiance=.9,
                                    contexte=lab.replace("\n", " "), verifie=False))
    return out

def cibles(pages, n):
    """Pages à envoyer à l'IA : celles qui contiennent les expressions des indicateurs (les plus riches d'abord)."""
    sc = []
    for i, (p, txt, tb) in enumerate(pages):
        k = sum(len(re.findall(kw, txt, re.I)) for kw in CIBLE.values())
        if k:
            sc.append((k + (3 if tb else 0), i))
    return [pages[i] for _, i in sorted(sorted(sc, reverse=True)[:n], key=lambda x: x[1])]

@st.cache_data(show_spinner=False, max_entries=20)
def nb_pages(sha, _data):
    """Nombre de pages d'un PDF (lecture de la structure seulement, très rapide)."""
    try:
        import pypdfium2
        return len(pypdfium2.PdfDocument(_data))
    except Exception:
        try:
            with pdfplumber.open(io.BytesIO(_data)) as pdf:
                return len(pdf.pages)
        except Exception:
            return None

@st.cache_data(show_spinner=False, max_entries=6)
def pages_pdf(sha, _data, debut, fin):
    with pdfplumber.open(io.BytesIO(_data)) as pdf:
        n, out = len(pdf.pages), []
        for i in range(max(1, debut), (min(n, fin) if fin else n) + 1):
            pg = pdf.pages[i - 1]
            txt = pg.extract_text() or ""
            tb = []
            # lecture des tableaux (lente) seulement si la page parle d'un indicateur ET contient au moins 2 années
            if len(re.findall(r"\b20\d{2}\b", txt)) >= 2 and any(re.search(kw, txt, re.I) for kw in CIBLE.values()):
                try:
                    tb = pg.extract_tables()
                except Exception:
                    tb = []
            out.append((i, txt, tb))
            pg.flush_cache()  # libère la mémoire de la page
        return out

def motifs_valeur(valeur):
    """Motifs de recherche du chiffre, du plus précis au plus souple (espaces, signe − / -, virgule / point)."""
    v = str(valeur).strip()
    m = re.match(r"\s*([-−–+]?\s*[\d][\d \u202f\u00a0.,]*\d|[-−–+]?\d)\s*(.*)$", v)
    if not m:
        return [re.escape(v)] if v else []
    nb, unite = m.group(1), re.sub(r"\s+", "", m.group(2))
    sep = r"[\s\u202f\u00a0]*"
    corps = ""
    for ch in re.sub(r"[\s\u202f\u00a0]+", " ", nb):
        if ch in "-−–":
            corps += "[-−–]"
        elif ch in ".,":
            corps += "[.,]"
        elif ch == " ":
            corps += sep
        else:
            corps += re.escape(ch)
    u = sep.join(re.escape(c) for c in unite)
    seul = r"(?<![\d.,])" + corps + r"(?![\d])"
    motifs = []
    if unite:
        motifs.append(r"(?<![\d.,])" + corps + sep + u)
    motifs.append(seul)
    motifs.append(re.sub(r"^\[-−–\]", "", corps))  # sans le signe
    return motifs


@st.cache_data(show_spinner=False, max_entries=12)
def image_page(sha, _data, page, valeur):
    """Image de la page du PDF, avec le chiffre repéré surligné en jaune."""
    with pdfplumber.open(io.BytesIO(_data)) as pdf:
        pg = pdf.pages[int(page) - 1]
        im = pg.to_image(resolution=110)
        trouve = False
        for pat in motifs_valeur(valeur):
            try:
                rects = pg.search(pat, regex=True)
            except Exception:
                rects = []
            if rects:
                im.draw_rects(rects, fill=(255, 230, 0, 110), stroke=(255, 140, 0, 255), stroke_width=2)
                trouve = True
                break
        buf = io.BytesIO()
        (im.annotated if trouve else im.original).save(buf, format="PNG")
        return buf.getvalue(), trouve


def poser_verifie(i, val):
    st.session_state.records[i]["verifie"] = bool(val)
    st.session_state[f"v{i}"] = bool(val)


def _v(x):
    try:
        return tuple(int(n) for n in x.split(".")[:2])
    except ValueError:
        return (0, 0)
VER = _v(st.__version__)
_dlg = getattr(st, "dialog", None) or getattr(st, "experimental_dialog", None)


def afficher_page(i):
    r = st.session_state.records[i]
    f = st.session_state.files.get(r["fichier"])
    st.markdown(f"**{r['fichier']} — page {r['page']}** · {r['indicateur']} : `{r['valeur']}`")
    st.caption(r.get("contexte", ""))
    if not f or f["kind"] != "PDF" or not str(r["page"]).isdigit():
        st.info("Aperçu indisponible (fichier texte ou page inconnue)." + (f" Source : {f['url']}" if f and f.get("url") else ""))
    else:
        try:
            png, trouve = image_page(f["sha"], f["data"], r["page"], r["valeur"])
            st.image(png, width="stretch")
            if not trouve:
                st.caption("Chiffre non repéré automatiquement sur l’image : cherchez-le dans la page.")
        except Exception as e:
            st.warning(f"Aperçu impossible : {e}")
    if r.get("verifie"):
        if st.button("Retirer « vérifié »", on_click=poser_verifie, args=(i, False)):
            st.rerun()
    elif st.button("✔ Marquer comme vérifié", type="primary", on_click=poser_verifie, args=(i, True)):
        st.rerun()


if _dlg:
    afficher_page = _dlg("Page source", width="large")(afficher_page)


def lancer(opts, barre):
    for k in [k for k in st.session_state if re.fullmatch(r"v\d+", str(k))]:
        del st.session_state[k]  # cases « Vérifié » : repartir des nouvelles lignes
    s, t0, mode = st.session_state, time.time(), opts["mode"]
    if not s.files:
        return
    if mode != "regles" and not opts["cle"]:
        mode = "regles"  # pas de clé : règles seules
    recs = []  # uniquement les chiffres lus dans les fichiers déposés
    s.rejets_ia, s.erreurs_ia = 0, []
    for i, (nom, f) in enumerate(s.files.items(), 1):
        pages = pages_pdf(f["sha"], f["data"], opts["debut"], opts["fin"]) if f["kind"] == "PDF" else [("texte", f["data"].decode("utf-8", "ignore"), [])]
        if mode == "ia":
            for p, txt, tb in cibles(pages, opts["max_ia"]):
                recs += ia_page(nom, p, txt + "\n" + tables_md(tb), opts["cle"], opts["modele"])
        else:
            n_ia = 0
            for p, txt, tb in pages:
                r = extraire_page(nom, p, txt) + extraire_tableaux(nom, p, tb)
                if not r and mode == "mixte" and n_ia < opts["max_ia"] and any(re.search(k, txt, re.I) for k in CIBLE.values()):
                    r, n_ia = ia_page(nom, p, txt + "\n" + tables_md(tb), opts["cle"], opts["modele"]), n_ia + 1
                recs += r
        barre.progress(i / len(s.files))
    for i, r in enumerate(recs, 1):
        r["id"], r["page"] = i, str(r["page"])
    s.records, s.t_extract = recs, time.time() - t0

# ---------- contrôles et alertes ----------
def alertes(df):
    A = []
    for ind, (code, _) in IND.items():
        g = df[df.indicateur == ind] if len(df) else df
        if not len(g):
            A.append(("na", ind, "Aucun chiffre trouvé", "Non publié, ou non extrait : à vérifier dans les pages sources.")); continue
        comp = False
        for (u, per, pe), x in g[g.periode != ""].groupby(["unite", "periode", "perimetre"]):
            vals = sorted(set(x.num.round(2)))
            src = " ; ".join(f"{r.valeur} ({r.fichier}, p. {r.page})" for r in x.itertuples())
            if len(vals) > 1:
                comp = True
                A.append(("ko", ind, f"Valeurs différentes pour la même période ({per})", f"Même indicateur, unité et périmètre apparent : {src}."))
            elif x.fichier.nunique() > 1:
                comp = True
                A.append(("ok", ind, f"Valeur concordante ({per})", f"Reprise à l’identique : {src}."))
        inc = g[(g.periode == "") | (g.perimetre == "") | (~g.methode)]
        if len(inc):
            A.append(("warn", ind, f"{len(inc)} chiffre(s) sur {len(g)} à compléter", "Période, périmètre ou méthode non repérés près du chiffre (complétude GRI)."))
        if not comp:
            A.append(("na", ind, "Aucune comparaison possible", "Pas de second chiffre comparable : demander la donnée à l’entreprise."))
    return sorted(A, key=lambda a: ["ko", "warn", "na", "ok"].index(a[0]))

def df_records():
    return pd.DataFrame(st.session_state.records) if st.session_state.records else pd.DataFrame(
        columns=["id", "fichier", "page", "indicateur", "valeur", "num", "unite", "periode", "perimetre", "methode", "lecture", "confiance", "contexte", "verifie"])

def df_utiles():
    d = df_records()
    return d[d.confiance >= st.session_state.seuil] if len(d) else d

# ---------- présentation (palette claire de la maquette ; aucune fonction modifiée) ----------
CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap');
:root {--fond:#FAF6F3; --carte:#FFFFFF; --trait:#EEDDD8; --texte:#3F322E; --doux:#78645B; --rose:#EDB1AC; --rose-clair:#F8E6E3; --mauve:#8A736B;}
html, body, .stApp, .stApp p, .stApp label, .stApp li, .stApp button, .stApp input, .stApp textarea, .stApp h1, .stApp h2, .stApp h3, .stApp h4, [data-testid="stMarkdownContainer"] {font-family: 'Plus Jakarta Sans', system-ui, -apple-system, 'Segoe UI', sans-serif;}
[data-testid="stIconMaterial"], .material-symbols-rounded, .material-symbols-outlined, [class*="material-symbols"] {font-family: 'Material Symbols Rounded', 'Material Symbols Outlined' !important; font-feature-settings: 'liga'; letter-spacing: normal; text-transform: none;}
.stApp, [data-testid="stAppViewContainer"] {background: var(--fond); color: var(--texte);}
[data-testid="stHeader"] {background: transparent;}
[data-testid="stSidebar"] {background: #F3EAE6; border-right: 1px solid var(--trait);}
.block-container {max-width: 1180px; padding-top: 4.2rem !important; padding-bottom: 5rem;}
h1, h2, h3, h4, [data-testid="stHeading"] h2, [data-testid="stHeading"] h3 {font-family: 'Plus Jakarta Sans', system-ui, sans-serif !important; color: var(--texte); letter-spacing: -0.01em;}
h3 {font-size: 1.3rem !important; font-weight: 700 !important; margin-top: 1.2rem;}
p, label, li, [data-testid="stMarkdownContainer"] {color: var(--texte);}
[data-testid="stCaptionContainer"], .stCaption {color: var(--doux) !important;}

/* bandeau du haut */
.haut {display: flex; align-items: center; justify-content: space-between; margin-bottom: 1.6rem;}
.marque {display: flex; align-items: center; gap: .8rem;}
.logo {display: flex; align-items: flex-end; gap: 4px; height: 34px;}
.logo i {display: block; width: 11px; border-radius: 6px; background: var(--rose);}
.logo i:nth-child(1) {height: 26px; background: #F3D3CF;} .logo i:nth-child(2) {height: 34px;} .logo i:nth-child(3) {height: 17px; background: var(--mauve);}
.marque b {display: block; font-size: 1.05rem; font-weight: 800; line-height: 1.15;}
.marque span {font-size: .85rem; color: var(--doux);}
.badge-haut {background: var(--rose-clair); color: var(--mauve); border: 1px solid var(--trait); border-radius: 999px; padding: .38rem .9rem; font-size: .72rem; font-weight: 800; letter-spacing: .08em; text-transform: uppercase;}
.sur-titre {font-size: .76rem; font-weight: 800; letter-spacing: .1em; text-transform: uppercase; color: var(--doux); margin: 0 0 .5rem 0;}
h1.hero {font-size: 2.9rem; line-height: 1.08; font-weight: 800; margin: 0 0 1rem 0; max-width: 760px; padding: 0;}
.chapeau {font-size: 1.08rem; line-height: 1.55; color: var(--doux); max-width: 760px; margin: 0 0 1.8rem 0;}

/* cartes */
[data-testid="stExpander"] {border: 1px solid var(--trait); border-radius: 16px; background: var(--carte);}
[data-testid="stVerticalBlockBorderWrapper"] {background: var(--carte); border: 1px solid var(--trait) !important; border-radius: 18px; box-shadow: 0 1px 2px rgba(63,50,46,.04);}
.pastille {display: inline-block; border-radius: 999px; padding: .28rem .85rem; font-size: .85rem; font-weight: 700; line-height: 1.2;}
.p-rapidite {background: var(--rose-clair); color: #8C4E49;}
.p-fiabilite {background: var(--rose); color: #4A2F2B;}
.p-ciblage {background: var(--mauve); color: #fff;}
.kpis {display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; margin: 0 0 1rem 0;}
.kpi {background: var(--carte); border: 1px solid var(--trait); border-radius: 20px; padding: 1.2rem 1.4rem 1.3rem 1.4rem; box-shadow: 0 1px 2px rgba(63,50,46,.04), 0 8px 24px rgba(63,50,46,.04); display: flex; flex-direction: column;}
.kpi-tete {display: flex; justify-content: space-between; align-items: center; gap: .6rem; margin-bottom: .8rem;}
.outil {font-size: .82rem; color: var(--doux); text-align: right;}
.kpi-val {font-size: 2.7rem; font-weight: 800; line-height: 1.1; margin: 0 !important; padding: 0;}
.kpi-unite {font-size: .95rem; font-weight: 600; color: var(--mauve); margin: .1rem 0 0 0 !important; padding: 0; min-height: 1.4em;}
.kpi-note {font-size: .9rem; line-height: 1.45; color: var(--doux); margin: .7rem 0 0 0 !important; padding: 0;}

/* les 4 étapes */
.etapes {display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin: 0 0 1.6rem 0;}
.etape {background: var(--carte); border: 1px solid var(--trait); border-radius: 18px; padding: 1rem 1.1rem; box-shadow: 0 1px 2px rgba(63,50,46,.04); display: flex; flex-direction: column;}
.etape.faite {border-color: #E3B9B4;}
.etape-titre {display: flex; align-items: center; gap: .55rem; font-size: 1.05rem; font-weight: 800; margin: 0 !important; padding: 0;}
.coche {display: inline-flex; flex: none; width: 20px; height: 20px; border-radius: 50%; background: var(--rose); color: #4A2F2B; font-size: .72rem; align-items: center; justify-content: center;}
.etape-outil {font-size: .84rem; color: var(--doux); margin: .3rem 0 0 0 !important; padding: 0; line-height: 1.4;}
.etape .bas {display: flex; justify-content: space-between; align-items: center; gap: .5rem; border-top: 1px dashed var(--trait); margin-top: auto; padding-top: .7rem; font-size: .84rem;}
.etape .bas b {font-weight: 800; text-align: right;}
.etape-corps {flex: 1; padding-bottom: .8rem;}
.mini {border-radius: 999px; padding: .15rem .65rem; font-size: .76rem; font-weight: 700; white-space: nowrap;}

/* onglets en pastilles */
[data-baseweb="tab-list"] {gap: .4rem !important; background: transparent !important;}
[data-baseweb="tab-highlight"], [data-baseweb="tab-border"] {display: none !important; height: 0 !important; background: transparent !important;}
button[role="tab"] {border-radius: 999px !important; padding: .55rem 1.15rem !important; background: transparent !important; border: 1px solid transparent !important; font-weight: 600 !important; color: var(--doux) !important; height: auto !important;}
button[role="tab"][aria-selected="true"] {background: var(--rose-clair) !important; border-color: var(--trait) !important; color: var(--texte) !important; font-weight: 800 !important;}
[data-testid="stTabs"] [role="tabpanel"] {padding-top: 1.3rem;}

/* boutons et champs */
.stButton > button, .stDownloadButton > button {border-radius: 12px; padding: .5rem 1.2rem; font-weight: 700; border: 1px solid var(--trait); background: var(--carte); color: var(--texte);}
.stButton > button:hover, .stDownloadButton > button:hover {border-color: var(--rose); color: var(--texte);}
button[kind="primary"], .stButton > button[kind="primary"] {background: var(--rose) !important; color: #3F322E !important; border: 0 !important;}
button[kind="tertiary"] {border: 0 !important; background: transparent !important; color: #B5473F !important; text-decoration: underline;}
input, textarea, [data-baseweb="select"] > div, [data-baseweb="input"] {background-color: #fff !important; color: var(--texte) !important;}
[data-testid="stFileUploaderDropzone"] {background: var(--rose-clair); border: 1px dashed #E3B9B4; border-radius: 16px;}

/* statuts et alertes */
.pill {display: inline-block; border-radius: 999px; padding: .22rem .8rem; font-size: .82rem; font-weight: 800;}
.pill-ok {background: #E2EFE5; color: #3E7A55;} .pill-warn {background: #FBEBCF; color: #92620F;}
.pill-ko {background: #F9DAD6; color: #B5473F;} .pill-na {background: #ECE7E4; color: #6B605B;}
.rang {display: inline-flex; width: 28px; height: 28px; border-radius: 9px; background: var(--rose); color: #4A2F2B; font-weight: 800; align-items: center; justify-content: center; margin-right: .6rem; font-size: .9rem;}
.alerte-ind {font-weight: 700; color: var(--doux); margin-left: .5rem;}
.th {font-size: .74rem; letter-spacing: .08em; text-transform: uppercase; font-weight: 800; color: var(--doux);}
[data-testid="stSidebar"] h2 {font-size: 1.2rem !important; font-weight: 800 !important;}
@media (max-width: 900px) {.etapes {grid-template-columns: repeat(2, 1fr);} h1.hero {font-size: 2.1rem;}}
</style>
"""

def bandeau():
    st.markdown(CSS + """
<div class="haut"><div class="marque"><div class="logo"><i></i><i></i><i></i></div>
<div><b>Audit intelligent</b><span>Durabilité</span></div></div>
<span class="badge-haut">Aide à l’audit</span></div>
""", unsafe_allow_html=True)

# ---------- interface ----------
def entete(A):
    s, df = st.session_state, df_utiles()
    rouges = [a for a in A if a[0] == "ko"]
    conf = sum(1 for a in rouges if s.decisions.get(a[1] + a[2]) == "confirmée")
    nb_ver = int(df.verifie.sum()) if len(df) else 0
    cartes = [
        ("p-rapidite", "Rapidité", "pdfplumber", f"{s.t_extract:.1f} s" if s.t_extract is not None else "–", "pour extraire les chiffres" if s.t_extract is not None else "pas encore d’extraction",
         f"Contre {s.manuel} min de relecture manuelle (durée simulée)."),
        ("p-fiabilite", "Fiabilité", "page source + empreintes", f"{int(100 * df.page.notna().mean())} %" if len(df) else "–", "des chiffres reliés à leur page",
         f"{nb_ver} chiffre(s) vérifié(s) par l’auditeur sur {len(df)}."),
        ("p-ciblage", "Ciblage", "alertes classées", f"{conf} / {len(rouges)}" if rouges else "–", "alertes rouges confirmées" if rouges else "pas d’alerte rouge",
         "Les alertes rouges, puis orange, sont à ouvrir en premier."),
    ]
    h = "".join(f'<div class="kpi"><div class="kpi-tete"><span class="pastille {cls}">{lab}</span><span class="outil">{outil}</span></div>'
                f'<p class="kpi-val">{val}</p><p class="kpi-unite">{unite}</p><p class="kpi-note">{note}</p></div>'
                for cls, lab, outil, val, unite, note in cartes)
    st.markdown(f'<div class="kpis">{h}</div>', unsafe_allow_html=True)

def etapes(A):
    s, df = st.session_state, df_utiles()
    rouges = [a for a in A if a[0] == "ko"]
    reg = lire_registre()
    cases = [
        ("1. Extraire", "pdfplumber · règles (IA en option)", "rapidité", "p-rapidite", f"{len(df)} chiffres", bool(s.records)),
        ("2. Comparer", "Python (pandas) · sources et années", "fiabilité", "p-fiabilite", f"{len(A)} contrôles", bool(s.records)),
        ("3. Classer", "Statuts vert, orange, rouge", "ciblage", "p-ciblage", f"{len(rouges)} rouge(s)", bool(s.records)),
        ("4. Tracer", "Empreintes SHA-256 chaînées", "fiabilité", "p-fiabilite", f"{len(reg)} fichier(s)", bool(reg)),
    ]
    h = "".join(f'<div class="etape{" faite" if ok else ""}"><div class="etape-corps"><p class="etape-titre">{n}{"<span class=coche>✓</span>" if ok else ""}</p>'
                f'<p class="etape-outil">{o}</p></div><div class="bas"><span class="mini {c}">{ob.capitalize()}</span><b>{m}</b></div></div>'
                for n, o, ob, c, m, ok in cases)
    st.markdown(f'<div class="etapes">{h}</div>', unsafe_allow_html=True)

def onglet_depot():
    s = st.session_state
    st.subheader("Déposer les rapports")
    st.caption("Rapports annuels, communiqués, articles : plus il y a de sources, plus la comparaison est utile.")
    up = st.file_uploader("PDF, TXT ou CSV", type=["pdf", "txt", "csv"], accept_multiple_files=True, key=f"up{s.up_key}")
    if up:
        for f in up:
            data = f.getvalue()
            s.files[f.name] = {"data": data, "sha": hashlib.sha256(data).hexdigest(), "kind": "PDF" if f.name.lower().endswith(".pdf") else "Texte"}
            enregistrer(f.name, s.files[f.name]["sha"])
        s.up_key += 1; st.rerun()
    with st.expander("Coller un texte (communiqué, article…)"):
        n, t_ = st.text_input("Nom du document"), st.text_area("Texte")
        if st.button("Ajouter le texte") and t_.strip():
            nom = n.strip() or "Texte collé"
            s.files[nom] = {"data": t_.encode("utf-8"), "sha": H(t_), "kind": "Texte"}; enregistrer(nom, H(t_)); st.rerun()
    total_pages = 0
    for nom, f in list(s.files.items()):
        a, b = st.columns([6, 1])
        npdf = nb_pages(f["sha"], f["data"]) if f["kind"] == "PDF" else None
        total_pages += npdf or 0
        nchif = sum(1 for r in s.records if r["fichier"] == nom)
        det = f" · {npdf} pages" if npdf else ""
        det += f" · {nchif} chiffre(s) détecté(s)" if nchif else ""
        a.write(f"📄 **{nom}** · {f['kind']}{det} · {len(f['data']) / 1e6:.1f} Mo" + (f" · [lien]({f['url']})" if f.get("url") else ""))
        if b.button("Supprimer", key="del" + nom):
            del s.files[nom]; s.records = [r for r in s.records if r["fichier"] != nom]; st.rerun()
    if total_pages:
        st.caption(f"{len(s.files)} document(s) · {total_pages} pages au total à parcourir.")
    if not s.files and not s.records:
        st.info("Rien à analyser pour l’instant. Déposez un rapport (PDF) ou collez un communiqué pour commencer."); return
    if pdfplumber is None:
        st.error("pdfplumber n’est pas installé : pip install pdfplumber"); return
    c1, c2 = st.columns(2)
    debut, fin = c1.number_input("Première page (PDF)", 1, 9999, 1), c2.number_input("Dernière page (0 = toutes)", 0, 9999, 0)
    if s.mode != "regles" and not s.cle:
        st.warning("Aucune clé API : l’extraction se fera par règles seules. Ajoutez une clé dans la barre latérale pour la méthode IA.")
    if s.rejets_ia or s.erreurs_ia:
        st.caption(f"IA : {s.rejets_ia} lecture(s) rejetée(s) (citation introuvable ou nombre absent de la citation). " + (f"Erreurs : {s.erreurs_ia[:2]}" if s.erreurs_ia else ""))
    if s.files and st.button("Extraire les chiffres", type="primary"):
        barre = st.progress(0.0, "Extraction en cours…")
        lancer(dict(debut=int(debut), fin=int(fin), mode=s.mode, cle=s.cle, modele=s.modele, max_ia=s.max_ia), barre)
        barre.empty(); st.rerun()
    df = df_records()
    if len(df):
        c1, c2 = st.columns([3, 2])
        choix = c1.multiselect("Indicateurs affichés", list(IND), default=list(IND))
        avec_p = c2.checkbox("Seulement les chiffres avec période")
        vue = df[(df.confiance >= s.seuil) & df.indicateur.isin(choix) & ((df.periode != "") | (not avec_p))]
        st.caption(f"{len(vue)} chiffre(s) affiché(s) sur {len(df)} détectés (seuil {s.seuil:.0%}, réglable à gauche). Après contrôle de la page source, cliquez sur « Marquer comme vérifié ».")
        st.caption("Cochez « Vérifié » après contrôle. Cliquez sur le numéro de page en bleu pour ouvrir la page du document (chiffre surligné).")
        par = 15
        ids = list(vue.index)
        npg = max(1, -(-len(ids) // par))
        pg = st.number_input("Page du tableau", 1, npg, 1, key="pg_tab") if npg > 1 else 1
        L = [0.8, 1.2, 1.6, 1.3, 3, 1.2, 1.4, 1.6]
        for col, h in zip(st.columns(L), ["Vérifié", "Indicateur", "Valeur", "Période", "Fichier", "Page", "Lecture", "Confiance"]):
            col.markdown(f'<span class="th">{h}</span>', unsafe_allow_html=True)
        for i in ids[(pg - 1) * par: pg * par]:
            r = s.records[i]
            c = st.columns(L, vertical_alignment="center") if VER >= (1, 36) else st.columns(L)
            c[0].checkbox("Vérifié", value=bool(r["verifie"]), key=f"v{i}", label_visibility="collapsed",
                          on_change=lambda i=i: s.records[i].update(verifie=bool(s[f"v{i}"])))
            c[1].write(r["indicateur"]); c[2].write(r["valeur"]); c[3].write(r["periode"] or "–"); c[4].write(r["fichier"])
            if c[5].button(f":blue[p. {r['page']}]" if VER >= (1, 46) else f"p. {r['page']}", key=f"p{i}", type="tertiary" if VER >= (1, 46) else "secondary", help="Ouvrir la page du document"):
                afficher_page(i)
            c[6].write(r["lecture"]); c[7].write(f"{r['confiance']:.0%}")
    reference()

def comparer(r, df):
    """Part des valeurs de référence (relevées à la main) retrouvées par l'extraction, par année de rapport."""
    r = r[r.fichier.astype(str).str.match(r"20\d\d")].copy()
    an = lambda n: (re.search(r"20\d\d", n) or [""])[0]
    df = df.assign(an=df.fichier.map(an))
    r["trouve"] = [bool(((df.an == str(a)) & (df.num.abs().round(3) == round(abs(float(v)), 3))).any()) for a, v in zip(r.fichier, r.valeur)]
    return r

def _annees(p):
    return set(re.findall(r"20\d{2}", str(p)))

def _court(nom):
    return re.sub(r"\.pdf$", "", re.sub(r"^Rapport-?[A-Za-z]*-?", "", str(nom)), flags=re.I) or str(nom)

def comparer_externe(ext, df):
    """Pour chaque chiffre de la source externe : retrouvé (même indicateur, même valeur) dans les rapports déposés ?
    On compare aussi la période, pour repérer les coïncidences de chiffres qui ne parlent pas de la même chose."""
    rows = []
    for r in ext:
        m = df[(df.indicateur == r["indicateur"]) & (df.num.abs().round(3) == round(abs(r["num"]), 3))] if len(df) else df
        if not len(m):
            rows.append({"Indicateur": r["indicateur"], "Valeur (source externe)": r["valeur"], "Période": r["periode"] or "–",
                         "Résultat": "❌ Absente des rapports", "Où": "–"}); continue
        ya = _annees(r["periode"])
        def cat(per):
            yb = _annees(per)
            if not ya or not yb:
                return 1 if (str(per) and str(per) == str(r["periode"])) else 2  # 1 = même période, 2 = non précisée
            return 1 if ya & yb else 3  # 3 = période différente
        cats = [cat(x.periode) for x in m.itertuples()]
        best = 1 if 1 in cats else (2 if 2 in cats else 3)  # meilleur cas : même > non précisée > différente
        lib = {1: "✅ Retrouvée, même période", 2: "❓ Retrouvée, période non précisée", 3: "⚠️ Retrouvée, période différente"}[best]
        par = {}
        for x, c in zip(m.itertuples(), cats):
            if c == best:
                par.setdefault(_court(x.fichier), []).append(str(x.page))
        ou = " ; ".join(f"{f} : p. {', '.join(sorted(set(ps), key=lambda z: (not z.isdigit(), int(z) if z.isdigit() else 0)))}" for f, ps in par.items())
        rows.append({"Indicateur": r["indicateur"], "Valeur (source externe)": r["valeur"], "Période": r["periode"] or "–",
                     "Résultat": lib, "Où": ou})
    return pd.DataFrame(rows)

def reference():
    s = st.session_state
    with st.expander("Tester l’extraction : comparer à une référence"):
        t_csv, t_lien = st.tabs(["Fichier CSV de référence", "Source externe par lien"])
        with t_csv:
            ref = st.file_uploader("Fichier de référence (CSV : fichier, indicateur, valeur)", type=["csv"], key="ref")
            if ref and s.records:
                r = comparer(pd.read_csv(ref), df_records())
                st.metric("Valeurs de référence retrouvées", f"{int(r.trouve.sum())} / {len(r)}")
                st.dataframe(r[~r.trouve], width="stretch", hide_index=True)
                st.caption("Les valeurs manquantes montrent où les règles échouent : c’est là que l’IA ou l’auditeur interviennent.")
        with t_lien:
            lien = st.text_input("Lien d’un PDF ou d’une page web (rapport, article, communiqué)", key="lien_ref",
                                 placeholder="https://exemple.com/rapport.pdf  ou  lien d’un article")
            if st.button("Comparer avec les rapports déposés") and lien.strip():
                try:
                    with st.spinner("Téléchargement et lecture de la source…"):
                        nom, data, kind, finale = telecharger(lien)
                        pages = pages_pdf(hashlib.sha256(data).hexdigest(), data, 1, 0) if kind == "PDF" else [("texte", data.decode("utf-8", "ignore"), [])]
                        ext = []
                        for p, txt, tb in pages:
                            ext += extraire_page(nom, p, txt) + extraire_tableaux(nom, p, tb)
                    s.ext = dict(nom=nom, url=finale, recs=[x for x in ext if x["confiance"] >= s.seuil])
                except Exception as e:
                    s.ext = None; st.error(f"Lien non utilisable : {str(e)[:200]}")
            if s.ext:
                st.markdown(f"**Source externe :** [{s.ext['nom']}]({s.ext['url']})")
                if not s.records:
                    st.info("Extrayez d’abord les rapports déposés (bouton « Extraire les chiffres »), puis comparez.")
                elif not s.ext["recs"]:
                    st.warning("Aucun chiffre des indicateurs suivis trouvé dans cette source (essayez un autre lien, ou baissez le seuil de confiance).")
                else:
                    res = comparer_externe(s.ext["recs"], df_records())
                    ok = int(res.Résultat.str.startswith("✅").sum())
                    c1, c2 = st.columns(2)
                    c1.metric("Retrouvés avec la même période", f"{ok} / {len(res)}")
                    c2.metric("Retrouvés (toutes périodes)", f"{int(res.Résultat.str.contains('Retrouvée').sum())} / {len(res)}")
                    st.dataframe(res, width="stretch", hide_index=True)
                    st.caption("✅ **Même chiffre et même période** : confirmation probable.")
                    st.caption("⚠️ **Période différente** : même chiffre mais pour une autre année, coïncidence possible.")
                    st.caption("❓ **Période non précisée** : même chiffre mais une période manque, ouvrir la page source.")
                    st.caption("❌ **Absente** : ne veut pas dire erreur (autre période, autre périmètre, arrondi). C’est à l’auditeur de trancher.")

def onglet_coherence(A):
    s, df = st.session_state, df_utiles()
    ind = st.selectbox("Indicateur", list(IND), format_func=lambda k: f"{k} · {IND[k][0]}")
    g = df[df.indicateur == ind]
    st.subheader("Valeurs publiées")
    if len(g):
        v = g[["valeur", "periode", "fichier", "page", "perimetre", "methode"]].copy()
        v["Complétude GRI"] = ["✓ unité " + ("✓ période" if p else "✗ période") + (" ✓ périmètre" if q else " ✗ périmètre") + (" ✓ méthode" if m else " ✗ méthode")
                               for p, q, m in zip(g.periode, g.perimetre, g.methode)]
        st.dataframe(v[["valeur", "periode", "fichier", "page", "Complétude GRI"]], width="stretch", hide_index=True)
    else:
        st.info("Extrayez d’abord les chiffres (onglet 1).")
    st.subheader("Contrôles")
    for a in [a for a in A if a[1] == ind]:
        st.markdown(f"{ST[a[0]][0]} **{a[2]}** : {a[3]}")

def onglet_alertes(A):
    s = st.session_state
    st.subheader("À contrôler en premier")
    for i, (sta, ind, t, w) in enumerate(A):
        k = ind + t
        with st.container(border=True):
            st.markdown(f'<span class="rang">{i + 1}</span><span class="pill pill-{sta}">{ST[sta][1]}</span><span class="alerte-ind">{ind}</span>', unsafe_allow_html=True)
            st.markdown(f"**{t}**"); st.caption(w)
            if sta != "ok":
                c = st.columns([1, 1.2, 1, 3])
                for col, lab in zip(c, ["confirmée", "justifiée", "écartée"]):
                    if col.button(lab.capitalize(), key=f"{i}{lab}"):
                        s.decisions[k] = lab; st.rerun()
                if k in s.decisions:
                    c[3].write(f"Décision : **{s.decisions[k]}**")
                if s.decisions.get(k) == "justifiée":
                    s.justifs[k] = st.text_area("Justification de l’auditeur", s.justifs.get(k, ""), key=f"just{i}",
                                                placeholder="Ex. : l’écart vient d’un périmètre différent (site vs groupe), confirmé par l’entreprise le …")
                    if not s.justifs[k].strip():
                        st.caption("⚠ Écrivez la justification pour qu’elle soit conservée dans l’export.")

def onglet_trace():
    s, reg = st.session_state, lire_registre()
    st.subheader("Registre des empreintes (SHA-256 chaînées)")
    st.caption("Chaque fichier reçoit une empreinte liée à la précédente. Fichier enregistré puis modifié = « modifié ».")
    rows = []
    for e in reg:
        cur = s.files.get(e["nom"], {}).get("sha")
        rows.append({"Fichier": e["nom"], "Date": e["date"], "Empreinte": e["sha"][:16] + "…", "Chaîne": e["chaine"][:16] + "…",
                     "État": "absent de l’espace de travail" if cur is None else ("inchangé" if cur == e["sha"] else "modifié depuis l’enregistrement")})
    if rows:
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    if st.button("Vérifier l’intégrité du registre"):
        an = anomalies_registre()
        st.success("Chaîne intacte.") if not an else [st.error(x) for x in an]
    if st.checkbox("Je veux réinitialiser le registre") and st.button("Réinitialiser"):
        LEDGER.unlink(missing_ok=True); st.rerun()

def main():
    st.set_page_config(page_title="Audit intelligent de la durabilité", page_icon="🌿", layout="wide", initial_sidebar_state="expanded")
    s = st.session_state
    for k, v in dict(files={}, records=[], decisions={}, justifs={}, vu=None, ext=None, t_extract=None, up_key=0, cache_ia={}, erreurs_ia=[], rejets_ia=0).items():
        s.setdefault(k, v)
    s.records = [r for r in s.records if not str(r.get("lecture", "")).startswith("Relevé")]  # ancien relevé : supprimé
    with st.sidebar:
        st.header("Réglages")
        s.mode = MODES[st.radio("Méthode d’extraction", list(MODES))]
        s.seuil = st.slider("Seuil de confiance", 0.0, 0.95, 0.7, 0.05, help="Les chiffres en dessous de ce seuil ne sont pas affichés.")
        s.manuel = st.number_input("Durée de relecture manuelle simulée (min)", 1, 2000, 120,
                                   help="Hypothèse de simulation : temps qu’il faudrait pour relire à la main les mêmes rapports. Sert de comparaison pour la rapidité.")
        with st.expander("Options IA"):
            s.cle = st.text_input("Clé API Anthropic", cle_defaut(), type="password")
            s.modele = st.text_input("Modèle", os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-5"))
            s.max_ia = st.slider("Pages envoyées à l’IA (par fichier)", 1, 60, 25)
        st.caption("L’outil prépare et cible l’audit : la décision finale revient à l’auditeur.")
    bandeau()
    A = alertes(df_utiles())
    entete(A)
    etapes(A)
    t1, t2, t3, t4 = st.tabs(["1. Dépôt et extraction", "2. Cohérence", "3. Classement et alertes", "4. Traçabilité"])
    with t1: onglet_depot()
    with t2: onglet_coherence(A)
    with t3: onglet_alertes(A)
    with t4: onglet_trace()
    if s.records:
        out = df_records().drop(columns=["perimetre"]).assign(decisions=json.dumps(s.decisions, ensure_ascii=False), justifications=json.dumps(s.justifs, ensure_ascii=False))
        st.sidebar.download_button("Exporter le dossier (CSV)", out.to_csv(index=False).encode("utf-8-sig"), "dossier_audit.csv", "text/csv")

if __name__ == "__main__":
    main()