#!/usr/bin/env python3
"""
SafeGate app - the point-and-click installer and manager.

Double-click it (no terminal needed):
  * First run  -> a short wizard: welcome, choose a password, choose how strict
                  to be, install, done.
  * Afterwards -> a dashboard: status, open the control panel, remove.

Run with arguments (for example `SafeGate.exe run`) it behaves like the
command-line program in safegate.py. The background service uses that mode.
"""

import ctypes
import json
import os
import queue
import sys
import threading
import urllib.request
import webbrowser

import safegate as sg

# --- look & feel (matches safegatedigital.com) ------------------------------
NIGHT, INDIGO = "#0B1230", "#1B2A63"
GOLD, GOLD_HOVER = "#F2B544", "#E0A02C"
BG, CARD, LINE = "#F4F5F2", "#FFFFFF", "#D5D8DE"
INK, MUTED = "#151B3B", "#525A7A"
OK, WARN, BAD = "#1E7F55", "#9A6410", "#B3392C"
SITE = "joshjohn27.github.io/safegate"
SITE_URL = sg.SITE_URL


def font(size, bold=False):
    return ("Segoe UI", size, "bold") if bold else ("Segoe UI", size)


# --- Windows helpers ---------------------------------------------------------
def relaunch_as_admin():
    """Show the Windows 'Do you want to allow this app...' prompt and restart."""
    exe = sys.executable
    params = "" if sg.FROZEN else f'"{os.path.abspath(__file__)}"'
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1) > 32


def make_dpi_aware():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


# --- the app -------------------------------------------------------------------
MANAGE = False


def run_gui():
    import tkinter as tk
    from tkinter import messagebox, simpledialog, ttk

    if sg.SYSTEM == "Windows":
        make_dpi_aware()
        if sg.is_installed() and not MANAGE:
            sg.open_app_window()               # already installed: just open the app
            return
        if not sg.is_admin():
            if relaunch_as_admin():
                return
            root = tk.Tk()
            root.withdraw()
            messagebox.showerror("SafeGate",
                                 "SafeGate needs administrator permission to protect this computer.\n"
                                 "Please open it again and choose Yes.")
            return

    class App:
        STEPS = 4          # welcome, password, strictness, install
        hard = None

        def __init__(self, root):
            self.root = root
            self.q = queue.Queue()
            self.poll_job = None
            self.password = ""
            self.level = tk.StringVar(value="balanced")
            self.ack = tk.BooleanVar(value=False)
            self.hard = tk.BooleanVar(value=True)
            self.covered, self.other = sg.detect_browsers()

            root.title(f"SafeGate Setup {sg.VERSION}" if not sg.is_installed() else "SafeGate")
            root.geometry("540x820")
            root.minsize(520, 800)
            root.configure(bg=BG)

            header = tk.Frame(root, bg=NIGHT, height=92)
            header.pack(fill="x")
            header.pack_propagate(False)
            logo = tk.Canvas(header, width=44, height=52, bg=NIGHT, highlightthickness=0)
            logo.pack(side="left", padx=(26, 12), pady=18)
            logo.create_arc(4, 4, 40, 40, start=0, extent=180, style="arc", outline=GOLD, width=3)
            logo.create_line(4, 22, 4, 48, fill=GOLD, width=3)
            logo.create_line(40, 22, 40, 48, fill=GOLD, width=3)
            for x in (14, 22, 30):
                logo.create_line(x, 14 if x == 22 else 20, x, 48, fill=GOLD, width=2)
            logo.create_line(4, 48, 40, 48, fill=GOLD, width=3)
            titles = tk.Frame(header, bg=NIGHT)
            titles.pack(side="left", pady=18)
            tk.Label(titles, text="SafeGate", fg="white", bg=NIGHT, font=font(21, True)).pack(anchor="w")
            tk.Label(titles, text="Freedom is worth guarding", fg="#AEB9D6", bg=NIGHT,
                     font=font(10)).pack(anchor="w")

            self.body = tk.Frame(root, bg=BG)
            self.body.pack(fill="both", expand=True, padx=28, pady=(20, 22))
            self.drain()
            self.show_dashboard() if sg.is_installed() else self.show_welcome()

        # ---- small widgets ----------------------------------------------------
        def clear(self):
            if self.poll_job:
                self.root.after_cancel(self.poll_job)
                self.poll_job = None
            for w in self.body.winfo_children():
                w.destroy()

        def label(self, parent, text, size=10, bold=False, color=MUTED, **kw):
            return tk.Label(parent, text=text, font=font(size, bold), fg=color, bg=kw.pop("bg", BG),
                            anchor="w", justify="left", wraplength=kw.pop("wrap", 470), **kw)

        def button(self, parent, text, command, primary=False):
            b = tk.Button(parent, text=text, command=command, cursor="hand2", relief="flat",
                          font=font(11, True), padx=18, pady=10, bd=0,
                          bg=GOLD if primary else CARD, fg=NIGHT if primary else INK,
                          activebackground=GOLD_HOVER if primary else LINE, activeforeground=NIGHT,
                          highlightthickness=0 if primary else 1, highlightbackground=LINE)
            return b

        def entry(self, parent, caption):
            self.label(parent, caption, 10, True, INK).pack(fill="x", pady=(10, 3))
            e = tk.Entry(parent, show="*", font=font(12), relief="flat", bg=CARD, fg=INK,
                         highlightthickness=1, highlightbackground=LINE, highlightcolor=INDIGO,
                         insertbackground=INK)
            e.pack(fill="x", ipady=8)
            return e

        def step_label(self, n):
            row = tk.Frame(self.body, bg=BG)
            row.pack(fill="x")
            c = tk.Canvas(row, width=self.STEPS * 22, height=14, bg=BG, highlightthickness=0)
            c.pack(side="left")
            for i in range(self.STEPS):
                c.create_oval(2 + i * 22, 2, 12 + i * 22, 12, fill=GOLD if i < n else LINE, outline="")
            tk.Label(row, text=f"Step {n} of {self.STEPS}", fg=MUTED, bg=BG, font=font(9, True)
                     ).pack(side="left", padx=8)

        def scene(self, parent, sunrise=True):
            """A small picture of the gate at dawn, drawn in code."""
            c = tk.Canvas(parent, width=484, height=120, bg=NIGHT, highlightthickness=0)
            for i in range(0, 120, 2):                     # night sky fading to dawn
                t = i / 120
                col = "#%02x%02x%02x" % (int(11 + 70 * t), int(18 + 50 * t), int(48 + 30 * t))
                c.create_rectangle(0, i, 484, i + 2, fill=col, outline="")
            c.create_oval(222, 52, 262, 92, fill=GOLD, outline="")
            c.create_oval(232, 62, 252, 82, fill="#F8CC78", outline="")
            c.create_rectangle(0, 92, 484, 120, fill="#10183E", outline="")
            c.create_arc(192, 36, 292, 136, start=0, extent=180, style="chord", fill="#1B2A63", outline=GOLD, width=2)
            c.create_rectangle(192, 86, 292, 120, fill="#1B2A63", outline=GOLD, width=2)
            c.create_arc(206, 56, 278, 128, start=0, extent=180, style="chord", fill="#F8CC78", outline="")
            for x in range(206, 280, 12):
                c.create_line(x, 56, x, 120, fill=INDIGO, width=2)
            for x in range(8, 170, 18):
                c.create_rectangle(x, 84, x + 10, 92, fill="#10183E", outline="")
            for x in range(306, 480, 18):
                c.create_rectangle(x, 84, x + 10, 92, fill="#10183E", outline="")
            return c

        def nav(self, back=None, next_text="Next", next_cmd=None):
            """Back / Next buttons pinned to the bottom of the page."""
            row = tk.Frame(self.body, bg=BG)
            row.pack(side="bottom", fill="x", pady=(12, 0))
            if back:
                self.button(row, "Back", back).pack(side="left")
            self.next_btn = self.button(row, next_text, next_cmd, primary=True)
            self.next_btn.pack(side="right")
            return row

        # ---- step 1: welcome ----------------------------------------------------
        def show_welcome(self):
            self.clear()
            b = self.body
            self.step_label(1)
            self.label(b, "Let's guard the gate", 20, True, INK).pack(fill="x", pady=(4, 6))
            self.scene(b).pack(pady=(0, 10))
            self.label(b, "SafeGate helps anyone who wants freedom from adult content. Setup takes about a minute.",
                       11).pack(fill="x", pady=(0, 8))
            for head, text in (
                ("Blocks adult websites",
                 "In every browser and app, from the moment Windows starts."),
                ("Needs a password to change",
                 "It works best when someone you trust, like a friend, pastor or spouse, chooses it."),
                ("Can hide every picture",
                 "Strict mode hides pictures in Chrome, Edge and Brave."),
            ):
                row = tk.Frame(b, bg=BG)
                row.pack(fill="x", pady=7)
                tk.Label(row, text="✓", fg=OK, bg=BG, font=font(15, True), width=2,
                         anchor="n").pack(side="left", anchor="n")
                col = tk.Frame(row, bg=BG)
                col.pack(side="left", fill="x")
                self.label(col, head, 11, True, INK, wrap=430).pack(fill="x")
                self.label(col, text, 10, False, MUTED, wrap=430).pack(fill="x")
            self.label(b, "Free. No account. No tracking.", 10).pack(fill="x", pady=(8, 0))
            self.nav(next_text="Get started", next_cmd=self.show_password)

        # ---- step 2: password -----------------------------------------------------
        def show_password(self):
            self.clear()
            b = self.body
            self.step_label(2)
            self.label(b, "Choose a password", 20, True, INK).pack(fill="x", pady=(4, 6))
            self.label(b, "This password is needed to change or remove SafeGate. It works best if a "
                          "person you trust types it in and keeps it, so you can't undo your own "
                          "protection in a weak moment.", 11).pack(fill="x")
            self.pw1 = self.entry(b, "Password (8 or more characters)")
            self.pw2 = self.entry(b, "Type it again")
            self.pw1.insert(0, self.password)
            self.pw2.insert(0, self.password)
            self.show_var = tk.BooleanVar(value=False)
            tk.Checkbutton(b, text="Show password", variable=self.show_var, bg=BG, fg=MUTED,
                           activebackground=BG, font=font(9), command=self.toggle_show
                           ).pack(anchor="w", pady=(8, 0))
            self.err = self.label(b, "", 10, False, BAD)
            self.err.pack(fill="x", pady=(6, 0))
            self.pw1.focus_set()
            self.nav(back=self.show_welcome, next_cmd=self.password_next)
            self.root.bind("<Return>", lambda e: self.password_next())

        def toggle_show(self):
            ch = "" if self.show_var.get() else "*"
            self.pw1.config(show=ch)
            self.pw2.config(show=ch)

        def password_next(self):
            p1, p2 = self.pw1.get(), self.pw2.get()
            if len(p1) < 8:
                return self.err.config(text="Please use at least 8 characters.")
            if p1 != p2:
                return self.err.config(text="The two passwords don't match.")
            self.root.unbind("<Return>")
            self.password = p1
            self.show_level()

        # ---- step 3: strictness ---------------------------------------------------
        def option(self, parent, value, title, desc, extra=None):
            frame = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=LINE)
            frame.pack(fill="x", pady=5)
            inner = tk.Frame(frame, bg=CARD)
            inner.pack(fill="x", padx=12, pady=10)
            tk.Radiobutton(inner, text=title, variable=self.level, value=value, bg=CARD, fg=INK,
                           activebackground=CARD, selectcolor=CARD, font=font(11, True),
                           anchor="w", cursor="hand2", highlightthickness=0, bd=0).pack(fill="x")
            d = self.label(inner, desc, 10, False, MUTED, bg=CARD, wrap=440)
            d.pack(fill="x", padx=(24, 0))
            d.bind("<Button-1>", lambda e: self.level.set(value))
            if extra:
                self.label(inner, extra, 9, False, WARN, bg=CARD, wrap=440).pack(fill="x", padx=(24, 0), pady=(4, 0))

        def show_level(self):
            self.clear()
            b = self.body
            self.step_label(3)
            self.label(b, "How strict should it be?", 20, True, INK).pack(fill="x", pady=(4, 6))
            self.label(b, "You can change this later in SafeGate (it asks for your password).",
                       11).pack(fill="x", pady=(0, 8))

            notes = []
            if sg.images_supported():
                if self.covered:
                    notes.append("Found on this computer: " + ", ".join(self.covered) + ".")
                if "Microsoft Edge" in self.covered:
                    notes.append("Edge may ignore the picture settings if you are signed in to it with a "
                                 "Microsoft account. Chrome or Brave work best.")
                if self.other:
                    notes.append(", ".join(self.other) + " can't be controlled this way. "
                                 "For picture protection, use Chrome or Brave instead.")
            extra = "\n".join(notes) if notes else None
            self.option(b, "balanced", "Balanced (recommended)",
                        "Blocks adult sites and image search (Google Images and similar). "
                        "Thumbnails and website icons still show.")
            self.option(b, "strict", "Strict",
                        "Blocks adult sites and hides every picture in Chrome, Edge and Brave. "
                        "Websites look plain.")
            self.option(b, "standard", "Standard",
                        "Blocks adult sites and turns on SafeSearch. Pictures load normally.")
            if extra and sg.images_supported():
                self.label(b, extra, 9, False, WARN, wrap=470).pack(fill="x", pady=(4, 0))
            if not sg.images_supported():
                self.level.set("standard")

            if sg.SYSTEM == "Windows":
                tk.Checkbutton(b, variable=self.hard, bg=BG, activebackground=BG, anchor="w", justify="left",
                               wraplength=440, fg=INK, font=font(10, True),
                               text="Make SafeGate hard to remove. Only the password can remove it."
                               ).pack(anchor="w", pady=(10, 0))
            tk.Checkbutton(b, variable=self.ack, bg=BG, activebackground=BG, anchor="w", justify="left",
                           wraplength=440, fg=MUTED, font=font(9),
                           text="I understand that no filter is perfect, and that someone who "
                                "really wants to can still get around it."
                           ).pack(anchor="w", pady=(8, 0))
            self.err = self.label(b, "", 10, False, BAD)
            self.err.pack(fill="x", pady=(6, 0))
            self.nav(back=self.show_password, next_text="Install SafeGate", next_cmd=self.start_install)

        # ---- step 4: install --------------------------------------------------------
        def start_install(self):
            if not self.ack.get():
                return self.err.config(text="Please tick the box to continue.")
            self.clear()
            b = self.body
            self.step_label(4)
            self.label(b, "Installing SafeGate", 20, True, INK).pack(fill="x", pady=(4, 6))
            self.label(b, "Please keep this window open. This can take a minute while the list of "
                          "blocked sites downloads.", 11).pack(fill="x")
            self.progress = ttk.Progressbar(b, mode="indeterminate")
            self.progress.pack(fill="x", pady=(22, 8))
            self.progress.start(12)
            self.status = self.label(b, "Starting...", 10, False, MUTED)
            self.status.pack(fill="x")

            strict = self.level.get() == "strict"
            search = self.level.get() in ("balanced", "strict") and sg.images_supported()
            pw = self.password
            hard = bool(self.hard.get()) and sg.SYSTEM == "Windows"

            existed = sg.is_installed()

            def work():
                try:
                    ok = sg.install_everything(pw, log=lambda m: self.q.put(("log", m)),
                                               block_images=strict, hard_to_remove=hard,
                                               image_search=search)
                    self.q.put(("done", (ok, strict or search)))
                except Exception as e:                   # undo a half-finished install
                    try:
                        details = sg.diagnose_install()     # look BEFORE cleaning up
                    except Exception:
                        details = ""
                    if not existed:                      # never touch an install that was already there
                        try:
                            sg.uninstall_everything(log=lambda m: None)
                        except Exception:
                            pass
                    msg = str(e) if isinstance(e, sg.SafeGateError) else f"Unexpected problem: {e}"
                    if not isinstance(e, sg.SafeGateError) and details:
                        msg += "\n\nDetails (please copy this and send it to the person helping you):\n" + details[:1200]
                    self.q.put(("error", msg))

            threading.Thread(target=work, daemon=True).start()

        def drain(self):
            """Runs on the main thread: handles messages sent by background threads."""
            try:
                while True:
                    kind, val = self.q.get_nowait()
                    if kind == "log":
                        if hasattr(self, "status") and self.status.winfo_exists():
                            self.status.config(text=val.strip())
                    elif kind == "done":
                        self.show_done(*val)
                    elif kind == "error":
                        messagebox.showerror("Couldn't install SafeGate", val)
                        self.show_level()
                    elif kind == "call":
                        val()
            except queue.Empty:
                pass
            self.root.after(100, self.drain)

        # ---- done ---------------------------------------------------------------------
        def show_done(self, ok, strict):
            self.clear()
            b = self.body
            if ok:
                self.label(b, "SafeGate is on", 22, True, OK).pack(fill="x", pady=(8, 4))
                self.label(b, "This computer is now protected, and SafeGate will start by itself "
                              "whenever Windows does.", 11).pack(fill="x", pady=(0, 14))
            else:
                self.label(b, "Almost there", 22, True, WARN).pack(fill="x", pady=(8, 4))
                self.label(b, "SafeGate is installed but hasn't answered yet. Give it a minute, or "
                              "restart the computer.", 11).pack(fill="x", pady=(0, 14))
            steps = []
            if strict and sg.images_supported():
                steps.append(("Restart your web browser.",
                              "Close every Chrome, Edge and Brave window and open it again so hiding "
                              "pictures starts. The browser may say it is \"managed by your "
                              "organization\". That is SafeGate."))
            steps.append(("Share the password with someone you trust.",
                          "Or write it down and keep it somewhere you won't look."))
            steps.append(("Open SafeGate from the icon on your desktop or Start menu.",
                          "Pause the filter, allow a website or see what was blocked. It asks for your "
                          "password."))
            for head, text in steps:
                row = tk.Frame(b, bg=BG)
                row.pack(fill="x", pady=6)
                tk.Label(row, text="•", fg=GOLD_HOVER, bg=BG, font=font(16, True), width=2,
                         anchor="n").pack(side="left", anchor="n")
                col = tk.Frame(row, bg=BG)
                col.pack(side="left", fill="x")
                self.label(col, head, 11, True, INK, wrap=430).pack(fill="x")
                self.label(col, text, 10, False, MUTED, wrap=430).pack(fill="x")
            row = tk.Frame(b, bg=BG)
            row.pack(side="bottom", fill="x", pady=(12, 0))
            self.button(row, "Open SafeGate", self.open_panel, primary=True).pack(side="right")
            self.button(row, "Finish", self.show_dashboard).pack(side="right", padx=(0, 10))
            if strict and sg.images_supported():
                self.button(row, "Close my browsers now", self.close_browsers).pack(side="left")

        # ---- dashboard -----------------------------------------------------------------
        def show_dashboard(self):
            self.clear()
            b = self.body
            card = tk.Frame(b, bg=CARD, highlightthickness=1, highlightbackground=LINE)
            card.pack(fill="x")
            inner = tk.Frame(card, bg=CARD)
            inner.pack(fill="x", padx=18, pady=16)
            self.label(inner, "Protection", 10, True, MUTED, bg=CARD).pack(fill="x")
            self.state_lbl = self.label(inner, "Checking...", 22, True, MUTED, bg=CARD)
            self.state_lbl.pack(fill="x")
            self.detail_lbl = self.label(inner, "", 10, False, MUTED, bg=CARD)
            self.detail_lbl.pack(fill="x", pady=(2, 0))
            self.images_lbl = self.label(inner, "", 10, True, INK, bg=CARD)
            self.images_lbl.pack(fill="x", pady=(8, 0))

            self.label(b, "To pause, add a trusted website, hide pictures or see what was blocked, "
                          "open SafeGate. It only needs your password.",
                       10).pack(fill="x", pady=(16, 12))
            self.button(b, "Open SafeGate", self.open_panel, primary=True).pack(fill="x", pady=3)
            self.button(b, "Share feedback", self.feedback).pack(fill="x", pady=3)
            self.button(b, "Remove SafeGate...", self.uninstall).pack(fill="x", pady=3)
            self.label(b, f"Version {sg.VERSION}   -   {SITE}", 9).pack(side="bottom", fill="x")
            self.poll_status()

        def poll_status(self):
            if not (hasattr(self, "state_lbl") and self.state_lbl.winfo_exists()):
                return                      # dashboard was closed
            try:
                url = f"http://127.0.0.1:{sg.WEB_PORT}/api/status"
                req = urllib.request.Request(url, headers={"Host": f"127.0.0.1:{sg.WEB_PORT}"})
                with urllib.request.urlopen(req, timeout=0.7) as r:
                    st = json.loads(r.read())
                state = st["state"]
                if state == "active":
                    self.state_lbl.config(text="Protected", fg=OK)
                    self.detail_lbl.config(text=f"{st['blocklist_size']:,} adult sites are on the blocked list.")
                elif state == "paused":
                    self.state_lbl.config(text="Paused", fg=WARN)
                    self.detail_lbl.config(text=f"Back on automatically in about {st['minutes_left']} min.")
                else:
                    self.state_lbl.config(text="Turned off", fg=BAD)
                    self.detail_lbl.config(text="Open SafeGate to turn it back on.")
                if st.get("hard_to_remove"):
                    self.detail_lbl.config(text=self.detail_lbl.cget("text") + "  Only the password can remove SafeGate.")
                if st.get("images_supported"):
                    bad = [c["browser"] for c in st.get("image_check", []) if not c["ok"]]
                    if st.get("images"):
                        self.images_lbl.config(
                            text="Pictures: hidden" if not bad else "Pictures: not working in " + ", ".join(bad),
                            fg=INK if not bad else BAD)
                    else:
                        self.images_lbl.config(text="Pictures: shown normally", fg=INK)
                else:
                    self.images_lbl.config(text="")
            except Exception:
                self.state_lbl.config(text="Starting...", fg=MUTED)
                self.detail_lbl.config(text="If this lasts more than a minute, restart your computer.")
            self.poll_job = self.root.after(4000, self.poll_status)

        def close_browsers(self):
            if messagebox.askyesno("Close browsers",
                                   "This closes Chrome, Edge and Brave right now. Unsaved work in them "
                                   "will be lost. Continue?"):
                sg.close_browsers()

        def feedback(self):
            webbrowser.open(SITE_URL + "#feedback")

        def open_panel(self):
            sg.open_app_window()

        def uninstall(self):
            pw = simpledialog.askstring("Remove SafeGate", "Enter your SafeGate password:",
                                        show="*", parent=self.root)
            if pw is None:
                return
            locked = bool(sg.load_config().get("tamper_protection"))
            if not locked:
                with sg._cfg_lock:
                    ok, err = sg.verify_password(sg.load_config(), pw)
                if not ok:
                    return messagebox.showerror("Remove SafeGate", err)
            if not messagebox.askyesno("Remove SafeGate",
                                       "Remove SafeGate and stop filtering this computer?"):
                return

            def work():
                try:
                    if locked:
                        ok, err = sg.request_uninstall(pw)
                        if not ok:
                            raise sg.SafeGateError(err)
                    else:
                        sg.uninstall_everything(log=lambda m: None)
                    self.q.put(("call", self.after_uninstall))
                except Exception as e:
                    self.q.put(("call", lambda m=str(e): messagebox.showerror("Remove SafeGate", m)))
            threading.Thread(target=work, daemon=True).start()

        def after_uninstall(self):
            messagebox.showinfo("SafeGate removed",
                                "SafeGate has been removed and your internet settings restored.")
            self.root.destroy()

    root = tk.Tk()

    def on_error(exc, val, tb):          # never leave a blank screen: say what happened and log it
        import traceback
        text = "".join(traceback.format_exception(exc, val, tb))
        sg._log_problem("Window error:\n" + text)
        messagebox.showerror("SafeGate hit a problem",
                             "Something went wrong in this window. Please send the last lines of "
                             "C:\\ProgramData\\SafeGate\\problems.log to the person helping you.\n\n"
                             + str(val)[:300])
    root.report_callback_exception = on_error
    run_gui.app = App(root)       # kept so tests can drive the window
    root.mainloop()


if __name__ == "__main__":
    if len(sys.argv) > 1:
        if sys.argv[1] == "manage":
            MANAGE = True
            run_gui()      # opened from "Apps & features" -> Uninstall
        else:
            sg.main()      # command-line mode (also used by the background service)
    else:
        run_gui()
