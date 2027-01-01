"""Sauvegarde chiffrée et versionnée de vos dossiers sur un disque externe.

Principe
- Un « dépôt » est créé sur le disque : dossier SaintLambert-Sauvegarde\\ à sa racine.
- Chaque sauvegarde crée un « instantané » : la liste des fichiers à cette date. Un fichier qui n'a pas changé
  n'est pas recopié (dédoublonnage par contenu) : seule la première sauvegarde est longue.
- Tout est chiffré en AES-256-GCM avant d'arriver sur le disque : contenu des fichiers, mais aussi leurs noms
  et la liste des dossiers. Sans le mot de passe, le disque ne révèle rien (ni noms, ni empreintes).
- Le mot de passe protège une clé aléatoire de 256 bits (dérivation scrypt). Sur ce PC, cette clé est aussi gardée
  protégée par Windows (DPAPI, liée à votre session) : les sauvegardes automatiques n'ont pas besoin du mot de
  passe. Pour restaurer sur un autre PC, le mot de passe suffit.
- Rétention : un instantané par jour pendant 14 jours, un par semaine pendant 8 semaines, un par mois pendant
  12 mois. Les fichiers qui ne servent plus à aucun instantané sont ensuite effacés du disque.
- Rien n'est jamais réécrit : un objet déjà présent n'est pas modifié. Débranchez le disque après la sauvegarde :
  un rançongiciel ne peut pas chiffrer un disque qui n'est pas branché.

Format sur le disque
  SaintLambert-Sauvegarde\\depot.json            paramètres (sel, scrypt, clé enveloppée) — rien de secret en clair
  SaintLambert-Sauvegarde\\objets\\ab\\abcd….slb   contenu d'un fichier (nom = HMAC de son empreinte)
  SaintLambert-Sauvegarde\\instantanes\\2027-01-01_21-30-00.slb   liste des fichiers (JSON compressé, chiffré)
  Chaque .slb : « SLB1 » + drapeaux, puis des blocs de 4 Mo [longueur][nonce][chiffré+étiquette], le numéro du
  bloc et un drapeau « dernier bloc » étant authentifiés (un fichier tronqué ou réordonné est détecté).
"""
from __future__ import annotations

import base64
import fnmatch
import gzip
import hashlib
import hmac
import json
import os
import stat
import struct
import threading
import time
import uuid
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Iterator

from .config import APP_DIR, read_json, write_json
from .paths import IS_WINDOWS

REPO_DIR = "SaintLambert-Sauvegarde"
REPO_FILE = "depot.json"
OBJ_DIR = "objets"
SNAP_DIR = "instantanes"
TMP_DIR = "temp"
MAGIC = b"SLB1"
FLAG_ZLIB = 1
CHUNK = 4 * 1024 * 1024
KDF = {"name": "scrypt", "n": 2 ** 15, "r": 8, "p": 1}
MIN_PASSWORD = 10
KEYS_FILE = APP_DIR / "backup_keys.json"
STATE_FILE = APP_DIR / "backup_state.json"
SNAP_FMT = "%Y-%m-%d_%H-%M-%S"

# Fichiers déjà compressés : inutile de les recompresser
COMPRESSED_EXT = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".avif", ".mp4", ".mkv", ".mov", ".avi",
                  ".webm", ".mp3", ".m4a", ".aac", ".ogg", ".opus", ".flac", ".zip", ".7z", ".rar", ".gz", ".bz2",
                  ".xz", ".zst", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".pdf", ".epub", ".jar",
                  ".apk", ".msi", ".cab", ".iso", ".3mf"}
DEFAULT_EXCLUDES = ["node_modules", "__pycache__", ".venv", "venv", ".tox", ".cache", ".pytest_cache",
                    "Thumbs.db", "desktop.ini", "~$*", "*.tmp", "*.part", "*.crdownload"]

FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000


class BackupError(Exception):
    pass


class WrongPassword(BackupError):
    pass


class Cancelled(BackupError):
    pass


# ================================================================ chiffrement
def _aes(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key)


def _kdf(password: str, salt: bytes, p: dict) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=p["n"], r=p["r"], p=p["p"], dklen=32,
                          maxmem=256 * p["n"] * p["r"] + 2 ** 20)


def _subkey(master: bytes, label: bytes) -> bytes:
    return hmac.new(master, b"saint-lambert/" + label, hashlib.sha256).digest()


def encrypt_stream(src, dst, key: bytes, compress: bool, on_plain: Callable[[bytes], None] | None = None) -> int:
    """Chiffre src (fichier binaire) vers dst. Retourne le nombre d'octets écrits."""
    aes = _aes(key)
    flags = FLAG_ZLIB if compress else 0
    head = MAGIC + bytes([flags])
    dst.write(head)
    written = len(head)
    idx = 0
    buf = src.read(CHUNK)
    while True:
        nxt = src.read(CHUNK) if buf else b""
        last = not nxt
        if on_plain:
            on_plain(buf)
        data = zlib.compress(buf, 3) if compress else buf
        nonce = os.urandom(12)
        ct = aes.encrypt(nonce, data, head + struct.pack(">QB", idx, 1 if last else 0))
        dst.write(struct.pack(">I", len(ct)) + nonce + ct)
        written += 4 + 12 + len(ct)
        if last:
            return written
        buf, idx = nxt, idx + 1


def decrypt_stream(src, key: bytes) -> Iterator[bytes]:
    """Déchiffre un flux .slb bloc par bloc. Lève BackupError si le fichier est abîmé ou tronqué."""
    from cryptography.exceptions import InvalidTag
    aes = _aes(key)
    head = src.read(5)
    if len(head) != 5 or head[:4] != MAGIC:
        raise BackupError("Fichier de sauvegarde illisible (en-tête)")
    compressed = bool(head[4] & FLAG_ZLIB)
    idx = 0
    while True:
        n = src.read(4)
        if len(n) != 4:
            raise BackupError("Fichier de sauvegarde tronqué")
        size = struct.unpack(">I", n)[0]
        nonce, ct = src.read(12), src.read(size)
        if len(nonce) != 12 or len(ct) != size:
            raise BackupError("Fichier de sauvegarde tronqué")
        for last in (0, 1):
            try:
                data = aes.decrypt(nonce, ct, head + struct.pack(">QB", idx, last))
                break
            except InvalidTag:
                data = None
        if data is None:
            raise BackupError("Fichier de sauvegarde abîmé ou modifié (authentification refusée)")
        yield zlib.decompress(data) if compressed else data
        if last:
            if src.read(1):
                raise BackupError("Données en trop après la fin du fichier")
            return
        idx += 1


def encrypt_bytes(data: bytes, key: bytes) -> bytes:
    import io
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(data), out, key, compress=False)
    return out.getvalue()


def decrypt_bytes(blob: bytes, key: bytes) -> bytes:
    import io
    return b"".join(decrypt_stream(io.BytesIO(blob), key))


# ================================================================ clé gardée sur ce PC (DPAPI)
def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]
    buf = ctypes.create_string_buffer(data, len(data))
    inp, out = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), BLOB()
    crypt32, k32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(inp), None if not protect else "Saint-Lambert", None, None, None, 0x1, ctypes.byref(out))
    if not ok:
        raise BackupError("Protection Windows (DPAPI) indisponible")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        k32.LocalFree(out.pbData)


def save_local_key(repo_id: str, key: bytes) -> None:
    blob = _dpapi(key, True) if IS_WINDOWS else b"TEST" + key
    keys = read_json(KEYS_FILE, {})
    keys[repo_id] = base64.b64encode(blob).decode()
    write_json(KEYS_FILE, keys)


def load_local_key(repo_id: str) -> bytes | None:
    v = read_json(KEYS_FILE, {}).get(repo_id)
    if not v:
        return None
    try:
        blob = base64.b64decode(v)
        return _dpapi(blob, False) if IS_WINDOWS else blob[4:]
    except Exception:
        return None


def forget_local_key(repo_id: str) -> None:
    keys = read_json(KEYS_FILE, {})
    if keys.pop(repo_id, None) is not None:
        write_json(KEYS_FILE, keys)


# ================================================================ dépôt
@dataclass
class Repo:
    root: Path               # …\SaintLambert-Sauvegarde
    id: str
    master: bytes

    @property
    def enc_key(self) -> bytes:
        return _subkey(self.master, b"contenu")

    @property
    def id_key(self) -> bytes:
        return _subkey(self.master, b"noms")

    def obj_name(self, sha256_hex: str) -> str:
        return hmac.new(self.id_key, bytes.fromhex(sha256_hex), hashlib.sha256).hexdigest()

    def obj_path(self, sha256_hex: str) -> Path:
        n = self.obj_name(sha256_hex)
        return self.root / OBJ_DIR / n[:2] / f"{n}.slb"


def repo_root(dest: str | Path) -> Path:
    p = Path(dest)
    return p if p.name == REPO_DIR else p / REPO_DIR


def repo_info(dest: str | Path) -> dict | None:
    """Lit depot.json sans mot de passe (identifiant, date de création). None si pas de dépôt."""
    d = read_json(repo_root(dest) / REPO_FILE, None)
    return d if isinstance(d, dict) and d.get("format") == 1 and d.get("id") else None


def check_password(pw: str) -> str:
    """Message d'erreur si le mot de passe est trop faible, sinon chaîne vide."""
    if len(pw) < MIN_PASSWORD:
        return f"Au moins {MIN_PASSWORD} caractères (une phrase de passe est idéale)."
    if len(set(pw)) < 5:
        return "Trop répétitif."
    return ""


def init_repo(dest: str | Path, password: str) -> Repo:
    err = check_password(password)
    if err:
        raise BackupError(err)
    root = repo_root(dest)
    if (root / REPO_FILE).exists():
        raise BackupError("Une sauvegarde Saint-Lambert existe déjà sur ce disque.")
    for sub in (OBJ_DIR, SNAP_DIR, TMP_DIR):
        (root / sub).mkdir(parents=True, exist_ok=True)
    master = os.urandom(32)
    salt = os.urandom(16)
    wrap = _kdf(password, salt, KDF)
    nonce = os.urandom(12)
    rid = uuid.uuid4().hex
    info = {"format": 1, "id": rid, "created": datetime.now().isoformat(timespec="seconds"),
            "kdf": {**KDF, "salt": base64.b64encode(salt).decode()},
            "key": base64.b64encode(nonce + _aes(wrap).encrypt(nonce, master, rid.encode())).decode(),
            "info": "Sauvegarde chiffrée Saint-Lambert (AES-256-GCM). Sans le mot de passe, rien n'est lisible."}
    write_json(root / REPO_FILE, info)
    (root / "LISEZMOI.txt").write_text(
        "Ce dossier contient une sauvegarde CHIFFRÉE créée par Saint-Lambert.\r\n"
        "Pour restaurer : installez Saint-Lambert, ouvrez Réglages > Sauvegarde, choisissez ce disque et\r\n"
        "entrez le mot de passe de la sauvegarde.\r\n"
        "Ne modifiez et ne supprimez aucun fichier ici : la sauvegarde deviendrait inutilisable.\r\n",
        encoding="utf-8")
    return Repo(root, rid, master)


def open_repo(dest: str | Path, password: str | None = None, master: bytes | None = None) -> Repo:
    root = repo_root(dest)
    info = repo_info(root)
    if not info:
        raise BackupError("Aucune sauvegarde Saint-Lambert sur ce disque.")
    rid = info["id"]
    if master is None and password is None:
        master = load_local_key(rid)
        if master is None:
            raise WrongPassword("Mot de passe nécessaire pour ouvrir cette sauvegarde.")
    if master is None:
        k = info["kdf"]
        wrap = _kdf(password or "", base64.b64decode(k["salt"]), k)
        blob = base64.b64decode(info["key"])
        from cryptography.exceptions import InvalidTag
        try:
            master = _aes(wrap).decrypt(blob[:12], blob[12:], rid.encode())
        except InvalidTag:
            raise WrongPassword("Mot de passe incorrect.") from None
    for sub in (OBJ_DIR, SNAP_DIR, TMP_DIR):
        (root / sub).mkdir(parents=True, exist_ok=True)
    return Repo(root, rid, master)


def change_password(repo: Repo, new_password: str) -> None:
    err = check_password(new_password)
    if err:
        raise BackupError(err)
    f = repo.root / REPO_FILE
    info = read_json(f, {})
    salt, nonce = os.urandom(16), os.urandom(12)
    wrap = _kdf(new_password, salt, KDF)
    info["kdf"] = {**KDF, "salt": base64.b64encode(salt).decode()}
    info["key"] = base64.b64encode(nonce + _aes(wrap).encrypt(nonce, repo.master, repo.id.encode())).decode()
    write_json(f, info)


# ================================================================ parcours des dossiers
@dataclass
class Progress:
    files_total: int = 0
    files_done: int = 0
    bytes_new: int = 0
    current: str = ""
    phase: str = ""


def source_labels(sources: list[str]) -> dict[str, str]:
    """Nom court (unique) de chaque dossier sauvegardé : Documents, Images, Images (2)…"""
    out: dict[str, str] = {}
    for s in sources:
        base = [x for x in s.replace("\\", "/").split("/") if x][-1:] or ["Disque"]
        base = base[0].rstrip(":") or "Disque"
        name, i = base, 2
        while name in out.values():
            name, i = f"{base} ({i})", i + 1
        out[s] = name
    return out


def _excluded(name: str, patterns: list[str]) -> bool:
    low = name.lower()
    return any(fnmatch.fnmatch(low, p.lower()) for p in patterns)


def _is_link_dir(path: str, st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    isj = getattr(os.path, "isjunction", None)
    return bool(isj and isj(path))


def scan(sources: list[str], excludes: list[str], skip_under: Path | None = None
         ) -> tuple[list[tuple[str, str, os.stat_result]], list[tuple[str, str]]]:
    """Retourne (fichiers [(clé, chemin, stat)], ignorés [(chemin, raison)]).
    La clé est « Libellé/sous/dossier/fichier » (séparateur /)."""
    files, skipped = [], []
    skip = str(skip_under).lower().rstrip("\\/") if skip_under else None
    for src, label in source_labels(sources).items():
        if not os.path.isdir(src):
            skipped.append((src, "dossier introuvable"))
            continue
        stack = [(src, label)]
        while stack:
            d, key = stack.pop()
            if skip and (d.lower().rstrip("\\/") == skip or d.lower().startswith(skip + os.sep)):
                continue
            try:
                entries = list(os.scandir(d))
            except OSError as e:
                skipped.append((d, f"dossier illisible ({e.strerror or e})"))
                continue
            for e in entries:
                if _excluded(e.name, excludes):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError as ex:
                    skipped.append((e.path, f"illisible ({ex.strerror or ex})"))
                    continue
                if stat.S_ISDIR(st.st_mode) or (e.is_dir(follow_symlinks=True) and not stat.S_ISREG(st.st_mode)):
                    if _is_link_dir(e.path, st):
                        continue            # lien / jonction : évite les boucles et les doublons
                    stack.append((e.path, f"{key}/{e.name}"))
                elif stat.S_ISREG(st.st_mode):
                    attrs = getattr(st, "st_file_attributes", 0)
                    if attrs & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS):
                        skipped.append((e.path, "uniquement dans le cloud (non téléchargé sur ce PC)"))
                        continue
                    files.append((f"{key}/{e.name}", e.path, st))
    files.sort(key=lambda x: x[0])
    return files, skipped


# ================================================================ instantanés
@dataclass
class SnapshotInfo:
    name: str
    date: datetime
    files: int = 0
    size: int = 0


def _snap_date(name: str) -> datetime | None:
    try:
        return datetime.strptime(name, SNAP_FMT)
    except ValueError:
        return None


def list_snapshots(repo: Repo, with_details: bool = False) -> list[SnapshotInfo]:
    out = []
    for p in sorted((repo.root / SNAP_DIR).glob("*.slb")):
        d = _snap_date(p.stem)
        if not d:
            continue
        info = SnapshotInfo(p.stem, d)
        if with_details:
            try:
                s = load_snapshot(repo, p.stem)
                info.files = len(s["files"])
                info.size = sum(f["s"] for f in s["files"].values())
            except BackupError:
                info.files = -1
        out.append(info)
    return out


def load_snapshot(repo: Repo, name: str) -> dict:
    p = repo.root / SNAP_DIR / f"{name}.slb"
    try:
        raw = decrypt_bytes(p.read_bytes(), repo.enc_key)
        return json.loads(gzip.decompress(raw).decode("utf-8"))
    except (OSError, ValueError) as e:
        raise BackupError(f"Instantané {name} illisible : {e}") from None


def _write_snapshot(repo: Repo, name: str, data: dict) -> None:
    blob = encrypt_bytes(gzip.compress(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), 6),
                         repo.enc_key)
    tmp = repo.root / TMP_DIR / f"{name}.snap.part"
    with open(tmp, "wb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, repo.root / SNAP_DIR / f"{name}.slb")


# ================================================================ sauvegarde
@dataclass
class BackupResult:
    snapshot: str = ""
    files: int = 0
    total_size: int = 0
    new_files: int = 0
    new_bytes: int = 0          # octets écrits sur le disque (chiffrés, compressés)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)
    duration: float = 0.0
    pruned_snapshots: int = 0
    pruned_objects: int = 0


def _store_file(repo: Repo, path: str) -> tuple[str, int]:
    """Chiffre un fichier dans le dépôt (en un seul passage). Retourne (empreinte SHA-256, octets écrits ; 0 si
    le contenu était déjà sauvegardé)."""
    h = hashlib.sha256()
    tmp = repo.root / TMP_DIR / f"{uuid.uuid4().hex}.part"
    compress = Path(path).suffix.lower() not in COMPRESSED_EXT
    try:
        with open(path, "rb") as src, open(tmp, "wb") as dst:
            n = encrypt_stream(src, dst, repo.enc_key, compress, h.update)
            dst.flush()
            os.fsync(dst.fileno())
        digest = h.hexdigest()
        final = repo.obj_path(digest)
        if final.exists():
            tmp.unlink(missing_ok=True)
            return digest, 0
        final.parent.mkdir(parents=True, exist_ok=True)
        os.replace(tmp, final)
        return digest, n
    finally:
        tmp.unlink(missing_ok=True)


def run_backup(repo: Repo, sources: list[str], excludes: list[str] | None = None,
               progress: Callable[[Progress], None] | None = None, stop: threading.Event | None = None,
               now: datetime | None = None, prune_after: bool = True, keep: dict | None = None) -> BackupResult:
    t0 = time.time()
    res = BackupResult()
    prog = Progress(phase="Recherche des fichiers…")
    if progress:
        progress(prog)
    files, res.skipped = scan(sources, excludes if excludes is not None else DEFAULT_EXCLUDES, repo.root)
    # Empreintes connues : fichier inchangé (même taille, même date) = pas besoin de le relire
    previous: dict = {}
    snaps = list_snapshots(repo)
    if snaps:
        try:
            previous = load_snapshot(repo, snaps[-1].name)["files"]
        except BackupError:
            previous = {}
    prog.files_total, prog.phase = len(files), "Sauvegarde"
    entries: dict[str, dict] = {}
    last_tick = 0.0
    for key, path, st in files:
        if stop is not None and stop.is_set():
            raise Cancelled("Sauvegarde interrompue : rien n'a été enregistré pour cette fois.")
        mtime = int(st.st_mtime)
        old = previous.get(key)
        digest = None
        if old and old["s"] == st.st_size and old["m"] == mtime and repo.obj_path(old["h"]).exists():
            digest = old["h"]
        else:
            prog.current = path
            try:
                digest, written = _store_file(repo, path)
            except OSError as e:
                if e.errno == 28 or getattr(e, "winerror", 0) in (39, 112):
                    raise BackupError("Le disque de sauvegarde est plein : libérez de la place ou utilisez un disque "
                                      "plus grand. Les versions précédentes sont intactes.") from None
                if not os.path.exists(repo.root / REPO_FILE):
                    raise BackupError("Le disque de sauvegarde a été débranché pendant la sauvegarde. Les versions "
                                      "précédentes sont intactes.") from None
                res.errors.append((path, "fichier ouvert par un autre programme" if getattr(e, "winerror", 0) == 32
                                   else f"{e.strerror or e}"))
                continue
            if written:
                res.new_files += 1
                res.new_bytes += written
                prog.bytes_new = res.new_bytes
        entries[key] = {"h": digest, "s": st.st_size, "m": mtime}
        res.total_size += st.st_size
        prog.files_done += 1
        if progress and time.time() - last_tick > 0.3:
            last_tick = time.time()
            progress(prog)
    now = now or datetime.now()
    name = now.strftime(SNAP_FMT)
    while (repo.root / SNAP_DIR / f"{name}.slb").exists():
        now += timedelta(seconds=1)
        name = now.strftime(SNAP_FMT)
    _write_snapshot(repo, name, {"version": 1, "date": now.isoformat(timespec="seconds"),
                                 "computer": os.environ.get("COMPUTERNAME", ""),
                                 "sources": source_labels(sources), "files": entries})
    res.snapshot, res.files = name, len(entries)
    if prune_after:
        prog.phase, prog.current = "Nettoyage des anciennes versions…", ""
        if progress:
            progress(prog)
        res.pruned_snapshots, res.pruned_objects = prune(repo, keep or {}, now)
    res.duration = time.time() - t0
    prog.phase = "Terminé"
    if progress:
        progress(prog)
    return res


# ================================================================ rétention
def plan_retention(dates: list[datetime], now: datetime, daily: int = 14, weekly: int = 8,
                   monthly: int = 12) -> set[datetime]:
    """Instantanés à garder : le plus récent de chaque jour (14 derniers jours), de chaque semaine (8 dernières),
    de chaque mois (12 derniers), et toujours le tout dernier."""
    keep: set[datetime] = set()
    if not dates:
        return keep
    ds = sorted(dates, reverse=True)
    keep.add(ds[0])
    for span, bucket in ((daily, lambda d: d.date()),
                         (weekly, lambda d: tuple(d.isocalendar())[:2]),
                         (monthly, lambda d: (d.year, d.month))):
        seen = []
        for d in ds:
            b = bucket(d)
            if b in seen:
                continue
            if len(seen) >= span:
                break
            seen.append(b)
            keep.add(d)
    # Les instantanés datés dans le futur (horloge déréglée) sont gardés par prudence
    keep.update(d for d in ds if d > now)
    return keep


def prune(repo: Repo, keep: dict | None = None, now: datetime | None = None) -> tuple[int, int]:
    """Supprime les instantanés hors rétention puis les objets que plus aucun instantané n'utilise.
    Par sécurité, ne supprime aucun objet si un seul instantané est illisible."""
    keep = keep or {}
    now = now or datetime.now()
    snaps = list_snapshots(repo)
    kept = plan_retention([s.date for s in snaps], now, keep.get("daily", 14), keep.get("weekly", 8),
                          keep.get("monthly", 12))
    removed = 0
    for s in snaps:
        if s.date not in kept:
            (repo.root / SNAP_DIR / f"{s.name}.slb").unlink(missing_ok=True)
            removed += 1
    used: set[str] = set()
    for s in list_snapshots(repo):
        try:
            used.update(repo.obj_name(f["h"]) for f in load_snapshot(repo, s.name)["files"].values())
        except BackupError:
            return removed, 0
    objects = 0
    for p in (repo.root / OBJ_DIR).glob("*/*.slb"):
        if p.stem not in used:
            p.unlink(missing_ok=True)
            objects += 1
    for p in (repo.root / TMP_DIR).glob("*.part"):      # restes d'une sauvegarde interrompue
        p.unlink(missing_ok=True)
    return removed, objects


# ================================================================ restauration et vérification
def restore(repo: Repo, name: str, target: str | Path, keys: list[str] | None = None,
            progress: Callable[[Progress], None] | None = None, stop: threading.Event | None = None
            ) -> tuple[int, list[tuple[str, str]]]:
    """Restaure les fichiers choisis (clés ou préfixes de dossier ; None = tout) dans `target`, en recréant les
    sous-dossiers. N'écrase jamais un fichier existant : ajoute « (restauré) » au nom."""
    snap = load_snapshot(repo, name)
    files = snap["files"]
    if keys:
        pref = [k.rstrip("/") for k in keys]
        chosen = {k: v for k, v in files.items() if any(k == p or k.startswith(p + "/") for p in pref)}
    else:
        chosen = files
    target = Path(target)
    prog = Progress(files_total=len(chosen), phase="Restauration")
    errors: list[tuple[str, str]] = []
    done = 0
    for key, meta in sorted(chosen.items()):
        if stop is not None and stop.is_set():
            raise Cancelled("Restauration interrompue.")
        parts = [p for p in key.split("/") if p not in ("", ".", "..")]
        dest = target.joinpath(*parts)
        if dest.exists():
            dest = dest.with_name(f"{dest.stem} (restauré){dest.suffix}")
        prog.current = str(dest)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            h = hashlib.sha256()
            tmp = dest.with_name(dest.name + ".restauration")
            with open(repo.obj_path(meta["h"]), "rb") as src, open(tmp, "wb") as out:
                for block in decrypt_stream(src, repo.enc_key):
                    h.update(block)
                    out.write(block)
            if h.hexdigest() != meta["h"]:
                tmp.unlink(missing_ok=True)
                raise BackupError("contenu différent de l'original")
            os.replace(tmp, dest)
            try:
                os.utime(dest, (meta["m"], meta["m"]))
            except OSError:
                pass
            done += 1
        except PermissionError:
            errors.append((key, "écriture refusée (l'anti-rançongiciel de Defender protège peut-être ce dossier : "
                                "choisissez un autre dossier)"))
        except (OSError, BackupError) as e:
            errors.append((key, str(e) if isinstance(e, BackupError) else (e.strerror or str(e))))
        prog.files_done += 1
        if progress:
            progress(prog)
    return done, errors


def verify(repo: Repo, name: str | None = None, full: bool = True,
           progress: Callable[[Progress], None] | None = None, stop: threading.Event | None = None
           ) -> tuple[int, list[tuple[str, str]]]:
    """Vérifie un instantané (le dernier par défaut). full=True : déchiffre tout et contrôle les empreintes ;
    sinon vérifie seulement que chaque objet est présent."""
    snaps = list_snapshots(repo)
    if not snaps:
        raise BackupError("Aucune sauvegarde à vérifier.")
    snap = load_snapshot(repo, name or snaps[-1].name)
    by_hash: dict[str, str] = {}
    for key, meta in snap["files"].items():
        by_hash.setdefault(meta["h"], key)
    prog = Progress(files_total=len(by_hash), phase="Vérification")
    bad: list[tuple[str, str]] = []
    for digest, key in by_hash.items():
        if stop is not None and stop.is_set():
            raise Cancelled("Vérification interrompue.")
        p = repo.obj_path(digest)
        prog.current = key
        if not p.exists():
            bad.append((key, "absent du disque"))
        elif full:
            try:
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    for block in decrypt_stream(f, repo.enc_key):
                        h.update(block)
                if h.hexdigest() != digest:
                    bad.append((key, "contenu altéré"))
            except (OSError, BackupError) as e:
                bad.append((key, str(e)))
        prog.files_done += 1
        if progress:
            progress(prog)
    return len(by_hash), bad


def disk_usage(repo: Repo) -> tuple[int, int]:
    """(octets occupés par la sauvegarde, octets libres sur le disque)."""
    used = sum(p.stat().st_size for p in (repo.root / OBJ_DIR).glob("*/*.slb"))
    used += sum(p.stat().st_size for p in (repo.root / SNAP_DIR).glob("*.slb"))
    try:
        import shutil
        free = shutil.disk_usage(repo.root).free
    except OSError:
        free = 0
    return used, free


# ================================================================ état (dernière sauvegarde) et disque
def _known_folder(guid: str) -> str | None:
    """Vrai emplacement d'un dossier Windows (Documents déplacé sur D:, redirigé vers OneDrive…)."""
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("a", wintypes.DWORD), ("b", wintypes.WORD), ("c", wintypes.WORD), ("d", ctypes.c_ubyte * 8)]
    u = uuid.UUID(guid)
    g = GUID(u.fields[0], u.fields[1], u.fields[2], (ctypes.c_ubyte * 8)(*u.bytes[8:]))
    out = ctypes.c_wchar_p()
    if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(g), 0, None, ctypes.byref(out)) != 0:
        return None
    try:
        return out.value
    finally:
        ctypes.windll.ole32.CoTaskMemFree(out)


KNOWN_FOLDERS = (("Documents", "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"),
                 ("Pictures", "{33E28130-4E1E-4676-835A-98395C3BC3BB}"),
                 ("Desktop", "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}"))


def default_sources() -> list[str]:
    """Documents, Images et Bureau (à leur emplacement réel)."""
    home = Path.home()
    out = []
    for name, guid in KNOWN_FOLDERS:
        p = None
        if IS_WINDOWS:
            try:
                p = _known_folder(guid)
            except Exception:
                p = None
        out.append(str(p or home / name))
    return [p for p in out if os.path.isdir(p)]


def load_state() -> dict:
    return read_json(STATE_FILE, {})


def save_result(res: BackupResult, drive: str = "") -> None:
    st = load_state()
    st.update({"last": time.time(), "snapshot": res.snapshot, "files": res.files, "size": res.total_size,
               "new_files": res.new_files, "new_bytes": res.new_bytes, "errors": len(res.errors),
               "skipped": len(res.skipped), "duration": round(res.duration), "drive": drive})
    write_json(STATE_FILE, st)


def find_repo_drive(repo_id: str) -> str | None:
    """Lettre du disque (« E: ») qui porte le dépôt, s'il est branché."""
    if not repo_id:
        return None
    if IS_WINDOWS:
        from .usb_watch import drives
        candidates = [f"{l}:\\" for l, t in drives().items() if t in (2, 3) and l != "C"]
    else:
        candidates = []
    for root in candidates:
        info = repo_info(root)
        if info and info.get("id") == repo_id:
            return root[:2]
    return None


def drive_root(drive: str) -> str:
    """« E: » → « E:\\ » (un chemin complet est laissé tel quel)."""
    return drive + "\\" if len(drive) == 2 and drive.endswith(":") else drive


def days_since_last() -> float | None:
    last = load_state().get("last")
    return (time.time() - last) / 86400 if last else None


def human_size(n: float) -> str:
    for unit in ("octets", "Ko", "Mo", "Go", "To"):
        if n < 1024 or unit == "To":
            return f"{n:.0f} {unit}" if unit == "octets" else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1024
    return str(n)


# ================================================================ une seule sauvegarde à la fois (barre des tâches / fenêtre)
LOCK_FILE = APP_DIR / ".backup.lock"


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if IS_WINDOWS:
        import ctypes
        from ctypes import wintypes
        ctypes.windll.kernel32.OpenProcess.restype = wintypes.HANDLE
        h = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)      # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        code = ctypes.c_ulong()
        ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
        ctypes.windll.kernel32.CloseHandle(h)
        return code.value == 259                                          # STILL_ACTIVE
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


class BusyLock:
    """Verrou entre processus ; un verrou laissé par un processus disparu est repris."""

    def __enter__(self):
        APP_DIR.mkdir(parents=True, exist_ok=True)
        for _ in range(2):
            try:
                fd = os.open(LOCK_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, str(os.getpid()).encode())
                os.close(fd)
                return self
            except FileExistsError:
                try:
                    pid = int(LOCK_FILE.read_text() or 0)
                except (OSError, ValueError):
                    pid = 0
                if _pid_alive(pid):
                    raise BackupError("Une sauvegarde est déjà en cours.") from None
                LOCK_FILE.unlink(missing_ok=True)
        raise BackupError("Une sauvegarde est déjà en cours.")

    def __exit__(self, *exc):
        LOCK_FILE.unlink(missing_ok=True)


def is_busy() -> bool:
    try:
        return _pid_alive(int(LOCK_FILE.read_text() or 0))
    except (OSError, ValueError):
        return False


def run_job(cfg: dict, drive: str | None = None, progress: Callable[[Progress], None] | None = None,
            stop: threading.Event | None = None) -> tuple[BackupResult, str]:
    """La sauvegarde complète telle que la lancent la barre des tâches et la fenêtre : trouve le disque, ouvre le
    dépôt avec la clé gardée sur ce PC, sauvegarde, nettoie, enregistre l'état et le journal."""
    rid = cfg.get("backup_repo_id") or ""
    if not rid:
        raise BackupError("Aucun disque de sauvegarde choisi (Réglages > Sauvegarde).")
    drive = drive or find_repo_drive(rid)
    if not drive:
        raise BackupError("Le disque de sauvegarde n'est pas branché.")
    sources = cfg.get("backup_sources") or default_sources()
    with BusyLock():
        repo = open_repo(drive_root(drive))
        if repo.id != rid:
            raise BackupError("Ce disque contient une autre sauvegarde.")
        res = run_backup(repo, sources, cfg.get("backup_excludes", DEFAULT_EXCLUDES), progress, stop,
                         keep=cfg.get("backup_keep") or {})
    save_result(res, drive)
    try:
        from . import journal
        journal.record("sauvegarde", f"Sauvegarde sur {drive} : {res.files} fichiers", files=res.files,
                       size=res.total_size, new_files=res.new_files, new_bytes=res.new_bytes,
                       errors=len(res.errors), duration=round(res.duration), ok=True)
    except Exception:
        pass
    return res, drive


def summary(res: BackupResult) -> str:
    """Une phrase pour la notification et la fenêtre."""
    dur = f"{res.duration:.0f} s" if res.duration < 90 else f"{res.duration / 60:.0f} min"
    new = (f"{res.new_files} fichier{'s' if res.new_files > 1 else ''} nouveau{'x' if res.new_files > 1 else ''} "
           f"ou modifié{'s' if res.new_files > 1 else ''}") if res.new_files else "aucun changement"
    txt = f"{res.files} fichiers ({human_size(res.total_size)}), {new}, en {dur}."
    if res.errors:
        txt += f" {len(res.errors)} fichier{'s' if len(res.errors) > 1 else ''} non sauvegardé{'s' if len(res.errors) > 1 else ''} (ouvert{'s' if len(res.errors) > 1 else ''} par un autre programme ?)."
    return txt
