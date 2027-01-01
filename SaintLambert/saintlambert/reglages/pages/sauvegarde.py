"""Page « Sauvegarde » : disque externe, mot de passe, dossiers, sauvegarde, vérification et restauration."""
from __future__ import annotations

import os
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from ... import APP_NAME, backup, config
from ... import widgets as W
from ...widgets import AMBER, BORDER, CARD, GREEN, MUTED, RED, TEXT, Card, button, font
from ..commun import open_path


class SauvegardePage:
    # ================================================================ construction
    def _page_backup(self):
        outer, body = self._page("Sauvegarde",
                                 "Une copie chiffrée et versionnée de vos dossiers sur un disque externe. C'est la "
                                 "vraie parade contre les rançongiciels, les pannes de disque et les fausses "
                                 "manipulations : vous pouvez récupérer un fichier tel qu'il était hier, la semaine "
                                 "dernière ou il y a six mois.")
        self.bk_busy = False
        self.bk_stop: threading.Event | None = None
        self.bk_prog: backup.Progress | None = None
        self.bk_snaps: list[backup.SnapshotInfo] = []

        # --- état
        c = Card(body)
        head = tk.Frame(c, bg=CARD)
        self.bk_head = tk.Label(head, text="", font=font(14, True), bg=CARD, fg=MUTED, anchor="w")
        self.bk_head.pack(side="left")
        self.btn_bk_run = button(head, "Sauvegarder maintenant", self._bk_run, "primary")
        self.btn_bk_run.pack(side="right")
        self.btn_bk_stop = button(head, "Arrêter", self._bk_cancel)
        c.add_widget(head, pady=(14, 2))
        self.bk_sub = tk.Label(c, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left")
        c.add_widget(self.bk_sub, pady=(0, 6))
        self.bk_bar = ttk.Progressbar(c, mode="determinate", maximum=100)
        self.bk_msg = tk.Label(c, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left")
        c.add_widget(self.bk_bar, pady=(2, 2))
        c.add_widget(self.bk_msg, pady=(0, 14))
        self.bk_bar.grid_remove()
        self._pack_card(c)

        # --- disque
        c = Card(body, "Disque de sauvegarde",
                 "Un disque USB externe, branché seulement le temps de la sauvegarde. Saint-Lambert y crée le dossier "
                 "« SaintLambert-Sauvegarde ». Le disque peut servir à autre chose : rien d'autre n'est touché.")
        self.bk_disk = tk.Label(c, text="", font=font(9), bg=CARD, fg=TEXT, anchor="w", justify="left")
        c.add_widget(self.bk_disk, pady=(8, 6))
        bb = tk.Frame(c, bg=CARD)
        button(bb, "Choisir le disque…", self._bk_choose).pack(side="left")
        button(bb, "Changer le mot de passe…", self._bk_change_password).pack(side="left", padx=6)
        c.add_widget(bb, pady=(0, 14))
        self._pack_card(c)

        # --- dossiers
        c = Card(body, "Dossiers sauvegardés",
                 "Par défaut : Documents, Images et Bureau. Ajoutez vos dossiers de projets, vos courriels archivés…")
        row = tk.Frame(c, bg=CARD)
        self.bk_src_lb = tk.Listbox(row, height=4, font=font(9), relief="flat", highlightthickness=1,
                                    highlightbackground=BORDER, activestyle="none")
        self.bk_src_lb.pack(side="left", fill="x", expand=True)
        fb = tk.Frame(row, bg=CARD)
        fb.pack(side="left", padx=(8, 0), anchor="n")
        button(fb, "Ajouter…", self._bk_add_source).pack(fill="x")
        button(fb, "Retirer", self._bk_remove_source).pack(fill="x", pady=(4, 0))
        c.add_widget(row, pady=(8, 8))
        tk.Label(c, text="Ignorer (noms de dossiers ou de fichiers, * accepté, séparés par des virgules)",
                 font=font(9, True), bg=CARD, fg=TEXT, anchor="w").grid(row=c._row, column=0, sticky="w", padx=16)
        c._row += 1
        er = tk.Frame(c, bg=CARD)
        self.bk_excl = tk.Entry(er, font=font(9), relief="flat", highlightthickness=1, highlightbackground=BORDER)
        self.bk_excl.pack(side="left", fill="x", expand=True, ipady=3)
        button(er, "Enregistrer", self._bk_save_excludes).pack(side="left", padx=(8, 0))
        c.add_widget(er, pady=(4, 14))
        self._pack_card(c)

        # --- automatique
        c = Card(body, "Automatique")
        self._cfg_toggle(c, "backup_auto", "Sauvegarder dès que le disque est branché",
                         "Si la dernière sauvegarde a plus de 20 heures. Une notification vous dit quand vous pouvez "
                         "débrancher le disque.")
        c.add_row("Rappel", "Une notification si aucune sauvegarde n'a été faite depuis ce nombre de jours.",
                  lambda p: self._bk_reminder_menu(p))
        self._pack_card(c)

        # --- versions
        c = Card(body, "Versions et restauration",
                 "Versions gardées : une par jour pendant 14 jours, une par semaine pendant 8 semaines, une par mois "
                 "pendant 12 mois. La restauration ne remplace jamais vos fichiers actuels : elle crée une copie.")
        frame, self.bk_tree = self._tree(c, [("date", "Date", 200, True), ("files", "Fichiers", 100, False),
                                             ("size", "Taille", 110, False)], height=6)
        c.add_widget(frame, pady=(8, 6))
        bb = tk.Frame(c, bg=CARD)
        button(bb, "Afficher les versions", self._bk_load_snaps).pack(side="left")
        button(bb, "Parcourir et restaurer…", self._bk_browse, "accent").pack(side="left", padx=6)
        button(bb, "Vérifier la sauvegarde", self._bk_verify).pack(side="left")
        c.add_widget(bb, pady=(0, 14))
        self._pack_card(c)

        c = Card(body, "Bon à savoir",
                 "• Le mot de passe ne peut pas être récupéré : gardez-le dans votre gestionnaire de mots de passe. "
                 "Sur ce PC, les sauvegardes automatiques s'en passent ; sur un autre PC, il est indispensable.\n"
                 "• Débranchez le disque après la sauvegarde : un rançongiciel ne peut pas chiffrer un disque absent.\n"
                 "• Tout est chiffré (AES-256) : contenu, noms des fichiers et des dossiers. Un disque perdu ou volé "
                 "ne révèle rien.\n"
                 "• Un fichier qui ne change pas n'est copié qu'une fois : seule la première sauvegarde est longue.")
        c.add_widget(tk.Frame(c, bg=CARD, height=4))
        self._pack_card(c)
        self._bk_render_sources()
        self._bk_refresh()
        return outer

    def _bk_reminder_menu(self, parent):
        values = {"Jamais": 0, "3 jours": 3, "7 jours": 7, "14 jours": 14, "30 jours": 30}
        cur = next((k for k, v in values.items() if v == self.cfg.get("backup_reminder_days", 7)), "7 jours")
        var = tk.StringVar(value=cur)
        om = tk.OptionMenu(parent, var, *values, command=lambda v: self._save_cfg("backup_reminder_days", values[v],
                                                                                 "Rappel de sauvegarde"))
        om.configure(font=font(9), relief="flat", bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        return om

    # ================================================================ état
    def load_backup(self):
        self._bk_refresh()

    def _bk_sources(self) -> list[str]:
        return list(self.cfg.get("backup_sources") or backup.default_sources())

    def _bk_render_sources(self):
        self.bk_src_lb.delete(0, "end")
        for s in self._bk_sources():
            self.bk_src_lb.insert("end", s)
        self.bk_excl.delete(0, "end")
        self.bk_excl.insert(0, ", ".join(self.cfg.get("backup_excludes", backup.DEFAULT_EXCLUDES)))

    def _bk_refresh(self):
        self.cfg = config.load()
        st = backup.load_state()
        days = backup.days_since_last()
        rid = self.cfg.get("backup_repo_id")
        if not rid:
            self.bk_head.configure(text="Pas encore de sauvegarde", fg=AMBER)
            self.bk_sub.configure(text="Branchez un disque USB externe, puis « Choisir le disque… » ci-dessous.",
                                  fg=MUTED)
            self.bk_disk.configure(text="Aucun disque choisi.", fg=MUTED)
            self.btn_bk_run.configure(state="disabled")
            return
        if days is None:
            self.bk_head.configure(text="Aucune sauvegarde pour l'instant", fg=AMBER)
        else:
            when = time.strftime("%d/%m/%Y à %H:%M", time.localtime(st["last"]))
            color = GREEN if days <= 7 else AMBER if days <= 14 else RED
            ago = "aujourd'hui" if days < 1 else "hier" if days < 2 else f"il y a {int(days)} jours"
            self.bk_head.configure(text=f"Dernière sauvegarde {ago}", fg=color)
            self.bk_sub.configure(text=f"Le {when} · {st.get('files', 0)} fichiers, "
                                       f"{backup.human_size(st.get('size', 0))}"
                                  + (f" · {st['errors']} fichier(s) non sauvegardé(s)" if st.get("errors") else ""),
                                  fg=MUTED)
        drive = backup.find_repo_drive(rid)
        if drive:
            try:
                used, free = backup.disk_usage(backup.Repo(backup.repo_root(backup.drive_root(drive)), rid, b""))
                extra = f" · sauvegarde : {backup.human_size(used)} · libre : {backup.human_size(free)}"
            except OSError:
                extra = ""
            from ...usb_watch import volume_label
            label = (volume_label(drive[0]) if len(drive) == 2 else "") or "Disque"
            self.bk_disk.configure(text=f"« {label} » ({drive}) — branché{extra}", fg=GREEN)
            self.btn_bk_run.configure(state="disabled" if self.bk_busy else "normal")
        else:
            self.bk_disk.configure(text="Disque de sauvegarde non branché. Branchez-le pour sauvegarder ou restaurer.",
                                   fg=MUTED)
            self.btn_bk_run.configure(state="disabled")
        if backup.is_busy() and not self.bk_busy:
            self.bk_msg.configure(text="Une sauvegarde automatique est en cours (barre des tâches)…", fg=MUTED)

    # ================================================================ dossiers
    def _bk_save_sources(self, sources: list[str]):
        self._save_cfg("backup_sources", sources, "Dossiers sauvegardés")
        self._bk_render_sources()

    def _bk_add_source(self):
        d = filedialog.askdirectory(parent=self.root, title="Dossier à sauvegarder")
        if not d:
            return
        d = os.path.normpath(d)
        src = self._bk_sources()
        if any(os.path.normcase(d) == os.path.normcase(s) for s in src):
            return
        if any(os.path.normcase(d).startswith(os.path.normcase(s).rstrip("\\/") + os.sep) for s in src):
            messagebox.showinfo(APP_NAME, "Ce dossier est déjà sauvegardé (il est dans un dossier de la liste).",
                                parent=self.root)
            return
        self._bk_save_sources(src + [d])

    def _bk_remove_source(self):
        sel = self.bk_src_lb.curselection()
        if not sel:
            return
        src = self._bk_sources()
        del src[sel[0]]
        self._bk_save_sources(src)

    def _bk_save_excludes(self):
        items = [x.strip() for x in self.bk_excl.get().split(",") if x.strip()]
        self._save_cfg("backup_excludes", items, "Exclusions de la sauvegarde")

    # ================================================================ disque et mot de passe
    def _bk_ask_password(self, title: str, prompt: str) -> str | None:
        return simpledialog.askstring(title, prompt, show="•", parent=self.root)

    def _bk_new_password(self) -> str | None:
        while True:
            pw = self._bk_ask_password("Mot de passe de la sauvegarde",
                                       f"Choisissez un mot de passe (au moins {backup.MIN_PASSWORD} caractères ; "
                                       "une phrase est idéale).\nIl ne pourra PAS être récupéré : notez-le dans votre "
                                       "gestionnaire de mots de passe.")
            if pw is None:
                return None
            err = backup.check_password(pw)
            if err:
                messagebox.showwarning(APP_NAME, err, parent=self.root)
                continue
            again = self._bk_ask_password("Mot de passe de la sauvegarde", "Retapez le mot de passe :")
            if again is None:
                return None
            if again != pw:
                messagebox.showwarning(APP_NAME, "Les deux mots de passe sont différents.", parent=self.root)
                continue
            return pw

    def _bk_choose(self):
        d = filedialog.askdirectory(parent=self.root, title="Choisissez le disque de sauvegarde (sa racine, ex. E:\\)")
        if not d:
            return
        root = Path(d)
        if root.name == backup.REPO_DIR:
            root = root.parent
        drive = os.path.splitdrive(str(root))[0].upper()
        if drive == os.environ.get("SystemDrive", "C:").upper() and not messagebox.askyesno(
                APP_NAME, "Ce dossier est sur le disque de Windows. Une sauvegarde sur le même disque ne protège ni "
                          "d'une panne, ni d'un rançongiciel.\n\nContinuer quand même ?", icon="warning",
                parent=self.root):
            return
        info = backup.repo_info(root)
        if info:
            pw = self._bk_ask_password("Sauvegarde existante",
                                       "Ce disque contient déjà une sauvegarde Saint-Lambert.\nEntrez son mot de passe :")
            if pw is None:
                return

            def work():
                return backup.open_repo(root, pw)
        else:
            if not messagebox.askyesno(APP_NAME, f"Créer la sauvegarde sur {root} ?\n\nSaint-Lambert y ajoutera le "
                                                 f"dossier « {backup.REPO_DIR} ».", parent=self.root):
                return
            pw = self._bk_new_password()
            if pw is None:
                return

            def work():
                return backup.init_repo(root, pw)

        def done(repo):
            backup.save_local_key(repo.id, repo.master)
            self.cfg = config.update(lambda c: (c.__setitem__("backup_repo_id", repo.id),
                                                c.get("backup_sources") or c.__setitem__("backup_sources",
                                                                                         backup.default_sources())))
            self._bk_render_sources()
            self._bk_refresh()
            self.set_status("Disque de sauvegarde enregistré", GREEN)
            if not info and messagebox.askyesno(APP_NAME, "Disque prêt. Lancer la première sauvegarde maintenant ?\n"
                                                          "(Elle peut être longue ; les suivantes sont rapides.)",
                                                parent=self.root):
                self._bk_run()
            elif info:
                self._bk_load_snaps()

        def err(e):
            messagebox.showerror(APP_NAME, str(e), parent=self.root)
        self.run_bg(work, done, err, "Ouverture de la sauvegarde…")

    def _bk_change_password(self):
        rid = self.cfg.get("backup_repo_id")
        drive = backup.find_repo_drive(rid) if rid else None
        if not drive:
            messagebox.showinfo(APP_NAME, "Branchez d'abord le disque de sauvegarde.", parent=self.root)
            return
        pw = self._bk_new_password()
        if pw is None:
            return

        def work():
            backup.change_password(backup.open_repo(backup.drive_root(drive)), pw)
        self.run_bg(work, lambda _: self.set_status("Mot de passe de la sauvegarde changé", GREEN),
                    lambda e: messagebox.showerror(APP_NAME, str(e), parent=self.root))

    # ================================================================ sauvegarde
    def _bk_start(self, label: str):
        self.bk_busy = True
        self.bk_stop = threading.Event()
        self.bk_prog = backup.Progress(phase=label)
        self.btn_bk_run.configure(state="disabled")
        self.btn_bk_stop.pack(side="right", padx=6)
        self.bk_bar.grid()
        self.bk_bar.configure(value=0)
        self._bk_tick()

    def _bk_end(self):
        self.bk_busy = False
        self.btn_bk_stop.pack_forget()
        self.bk_bar.grid_remove()
        self._bk_refresh()

    def _bk_tick(self):
        if not self.bk_busy:
            return
        p = self.bk_prog
        if p:
            if p.files_total:
                self.bk_bar.configure(value=100 * p.files_done / p.files_total)
            cur = p.current
            if len(cur) > 70:
                cur = "…" + cur[-68:]
            counts = f" {p.files_done} / {p.files_total} fichiers" if p.files_total else ""
            new = f" · {backup.human_size(p.bytes_new)} copiés" if p.bytes_new else ""
            self.bk_msg.configure(text=f"{p.phase}{counts}{new}\n{cur}", fg=MUTED)
        self.root.after(300, self._bk_tick)

    def _bk_progress(self, p: backup.Progress):
        self.bk_prog = backup.Progress(p.files_total, p.files_done, p.bytes_new, p.current, p.phase)

    def _bk_cancel(self):
        if self.bk_stop:
            self.bk_stop.set()
            self.bk_msg.configure(text="Arrêt en cours…", fg=MUTED)

    def _bk_run(self):
        if self.bk_busy:
            return
        self._bk_start("Préparation…")
        cfg = config.load()

        def done(r):
            res, drive = r
            self._bk_end()
            self.bk_msg.configure(text=f"Sauvegarde terminée : {backup.summary(res)}\n"
                                       f"Vous pouvez débrancher le disque ({drive}).",
                                  fg=AMBER if res.errors else GREEN)
            self.bk_snaps = []

        def err(e):
            self._bk_end()
            self.bk_msg.configure(text=str(e), fg=AMBER if isinstance(e, backup.Cancelled) else RED)
        self.run_bg(lambda: backup.run_job(cfg, progress=self._bk_progress, stop=self.bk_stop), done, err)

    # ================================================================ versions, vérification, restauration
    def _bk_repo(self) -> backup.Repo:
        rid = self.cfg.get("backup_repo_id")
        drive = backup.find_repo_drive(rid) if rid else None
        if not drive:
            raise backup.BackupError("Branchez d'abord le disque de sauvegarde.")
        return backup.open_repo(backup.drive_root(drive))

    def _bk_load_snaps(self):
        def done(snaps):
            self.bk_snaps = snaps
            self.bk_tree.delete(*self.bk_tree.get_children())
            for s in reversed(snaps):
                self.bk_tree.insert("", "end", iid=s.name, values=(
                    s.date.strftime("%d/%m/%Y à %H:%M"), "illisible" if s.files < 0 else s.files,
                    "" if s.files < 0 else backup.human_size(s.size)))
            self.set_status(f"{len(snaps)} version(s) sur le disque", GREEN)
        self.run_bg(lambda: backup.list_snapshots(self._bk_repo(), with_details=True), done,
                    lambda e: messagebox.showinfo(APP_NAME, str(e), parent=self.root), "Lecture des versions…")

    def _bk_verify(self):
        if self.bk_busy:
            return
        self._bk_start("Vérification")

        def work():
            return backup.verify(self._bk_repo(), progress=self._bk_progress, stop=self.bk_stop)

        def done(r):
            n, bad = r
            self._bk_end()
            if bad:
                self.bk_msg.configure(text=f"{len(bad)} fichier(s) abîmé(s) sur {n} : {bad[0][0]} ({bad[0][1]})… "
                                           "Le disque est peut-être en train de lâcher : faites une nouvelle "
                                           "sauvegarde sur un autre disque.", fg=RED)
            else:
                self.bk_msg.configure(text=f"Sauvegarde intacte : les {n} fichiers de la dernière version ont été "
                                           "relus et déchiffrés sans erreur.", fg=GREEN)

        def err(e):
            self._bk_end()
            self.bk_msg.configure(text=str(e), fg=RED)
        self.run_bg(work, done, err)

    def _bk_browse(self):
        sel = self.bk_tree.selection()
        if not sel:
            if not self.bk_snaps:
                messagebox.showinfo(APP_NAME, "Cliquez d'abord sur « Afficher les versions », puis choisissez une date.",
                                    parent=self.root)
                return
            sel = (self.bk_snaps[-1].name,)
        name = sel[0]

        def done(r):
            repo, snap = r
            self.set_status("")
            RestoreWindow(self, repo, name, snap)
        self.run_bg(lambda: (lambda repo: (repo, backup.load_snapshot(repo, name)))(self._bk_repo()), done,
                    lambda e: messagebox.showerror(APP_NAME, str(e), parent=self.root), "Lecture de la version…")


class RestoreWindow:
    """Fenêtre « Parcourir et restaurer » : l'arborescence d'une version, restauration de la sélection."""

    def __init__(self, app, repo: backup.Repo, name: str, snap: dict):
        self.app, self.repo, self.name, self.snap = app, repo, name, snap
        d = backup._snap_date(name)
        self.win = tk.Toplevel(app.root)
        self.win.title(f"Restaurer — version du {d.strftime('%d/%m/%Y à %H:%M') if d else name}")
        self.win.geometry(f"{W.px(760)}x{W.px(560)}")
        self.win.configure(bg=CARD)
        self.win.transient(app.root)
        tk.Label(self.win, text="Sélectionnez des fichiers ou des dossiers (Ctrl + clic pour en choisir plusieurs).",
                 font=font(9), bg=CARD, fg=MUTED, anchor="w").pack(fill="x", padx=14, pady=(12, 4))
        self.search = tk.Entry(self.win, font=font(9), relief="flat", highlightthickness=1, highlightbackground=BORDER)
        self.search.pack(fill="x", padx=14, pady=(0, 6), ipady=3)
        self.search.insert(0, "")
        self.search.bind("<Return>", lambda _e: self._fill())
        frame = tk.Frame(self.win, bg=CARD)
        frame.pack(fill="both", expand=True, padx=14)
        self.tree = ttk.Treeview(frame, columns=("size", "date"), style="SL.Treeview", selectmode="extended")
        self.tree.heading("#0", text="Nom", anchor="w")
        self.tree.heading("size", text="Taille", anchor="w")
        self.tree.heading("date", text="Modifié le", anchor="w")
        self.tree.column("#0", width=W.px(420), stretch=True)
        self.tree.column("size", width=W.px(90), stretch=False)
        self.tree.column("date", width=W.px(140), stretch=False)
        vsb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.msg = tk.Label(self.win, text="", font=font(9), bg=CARD, fg=MUTED, anchor="w", justify="left")
        self.msg.pack(fill="x", padx=14, pady=(6, 0))
        bb = tk.Frame(self.win, bg=CARD)
        bb.pack(fill="x", padx=14, pady=12)
        button(bb, "Restaurer la sélection…", lambda: self._restore(False), "primary").pack(side="left")
        button(bb, "Tout restaurer…", lambda: self._restore(True)).pack(side="left", padx=6)
        button(bb, "Fermer", self.win.destroy).pack(side="right")
        self._fill()

    def _fill(self):
        self.tree.delete(*self.tree.get_children())
        q = self.search.get().strip().lower()
        files = self.snap.get("files", {})
        keys = sorted(k for k in files if q in k.lower()) if q else sorted(files)
        dirs: dict[str, str] = {"": ""}
        sizes: dict[str, int] = {}
        for k in keys:
            parts = k.split("/")
            for i in range(1, len(parts)):
                sizes["/".join(parts[:i])] = sizes.get("/".join(parts[:i]), 0) + files[k]["s"]
        for k in keys[:20000]:
            parts = k.split("/")
            for i in range(1, len(parts)):
                dk = "/".join(parts[:i])
                if dk not in dirs:
                    dirs[dk] = self.tree.insert(dirs["/".join(parts[:i - 1])], "end", iid="d:" + dk,
                                                text=f"📁 {parts[i - 1]}", open=bool(q) or i == 1,
                                                values=(backup.human_size(sizes.get(dk, 0)), ""))
            meta = files[k]
            self.tree.insert(dirs["/".join(parts[:-1])], "end", iid="f:" + k, text=parts[-1],
                             values=(backup.human_size(meta["s"]), time.strftime("%d/%m/%Y %H:%M",
                                                                                 time.localtime(meta["m"]))))
        n = len(keys)
        self.msg.configure(text=(f"{n} fichier(s)" + (f" contenant « {q} »" if q else "") + ". "
                                 "Tapez un nom puis Entrée pour chercher.") if n <= 20000
                           else f"{n} fichiers : seuls les 20 000 premiers sont affichés ; utilisez la recherche.")

    def _restore(self, everything: bool):
        keys = None
        if not everything:
            sel = self.tree.selection()
            if not sel:
                messagebox.showinfo(APP_NAME, "Sélectionnez d'abord des fichiers ou des dossiers.", parent=self.win)
                return
            keys = [s[2:] for s in sel]
        d = backup._snap_date(self.name)
        default = Path.home() / "Desktop"
        target = filedialog.askdirectory(parent=self.win, initialdir=str(default if default.is_dir() else Path.home()),
                                         title="Où mettre les fichiers restaurés ?")
        if not target:
            return
        target = Path(target) / f"Restauration du {d.strftime('%d-%m-%Y %Hh%M') if d else self.name}"
        self.msg.configure(text="Restauration en cours…", fg=MUTED)

        def done(r):
            n, errs = r
            if errs:
                self.msg.configure(text=f"{n} fichier(s) restauré(s), {len(errs)} erreur(s) : {errs[0][0]} "
                                        f"({errs[0][1]})", fg=AMBER)
            else:
                self.msg.configure(text=f"{n} fichier(s) restauré(s) dans « {target} ».", fg=GREEN)
            self.app.set_status("Restauration terminée", GREEN)
            open_path(target)

        def progress(p):
            self.app.bk_prog = backup.Progress(p.files_total, p.files_done, 0, p.current, "Restauration")
        self.app.run_bg(lambda: backup.restore(self.repo, self.name, target, keys, progress), done,
                        lambda e: self.msg.configure(text=str(e), fg=RED), "Restauration…")
