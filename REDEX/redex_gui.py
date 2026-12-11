#!/usr/bin/env python3
"""
RedEx — simple GTK3 Lua injector GUI.

Write the Lua script in the box on the left, use "Inject" to inject the loader
into the game, and "Execute" to send/run the bytecode in the game.

  ./redex_gui.py

Shortcuts:  Ctrl+Enter = Execute,  Ctrl+I = Inject
"""

import os
import subprocess
import threading
import time

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("Pango", "1.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

DIR = os.path.dirname(os.path.abspath(__file__))
INJECT_SH = os.path.join(DIR, "redex_inject.sh")

SCRIPT_FILE = "/tmp/bytecode.lua"
PATH_OVERRIDE = "/tmp/redex_bytecode.txt"
LOG_FILE = "/tmp/bytecode_loader.log"

# Executor writefile/readfile base.  Mirrors loader/fileio.cpp: the
# REDEX_WORKSPACE environment variable wins, otherwise $HOME/.redex/workspace.
WORKSPACE = os.environ.get("REDEX_WORKSPACE") or os.path.join(
    os.path.expanduser("~"), ".redex", "workspace"
)
OUT_FILE = os.path.join(WORKSPACE, "redex_gui_out.txt")

PLACEHOLDER = """-- Write / paste your Lua script here, run it with Ctrl+Enter.
-- With "Capture output" enabled the script runs inside pcall; print/warn/error
-- messages are written to the log below. Large obfuscated scripts work too.

local t = {}
for i = 1, 10 do t[i] = i * i end
print("hello", #t)
"""

# Wrapper that runs the script inside pcall and collects its output.
# IMPORTANT: the pcall function must be vararg -- otherwise a top-level "..."
# in an obfuscated chunk produces a syntax error.
CAPTURE_PREFIX = """--== RedEx GUI runner (capture) ==================================--
local __g_out, __g_n = {}, 0
local function __g_add(s)
    if __g_n < 500 then
        __g_n = __g_n + 1
        __g_out[__g_n] = tostring(s)
    end
end
local __g_print, __g_warn = print, warn
print = function(...)
    local t = {}
    for i = 1, select("#", ...) do t[i] = tostring((select(i, ...))) end
    __g_add(table.concat(t, "\\t"))
    return __g_print(...)
end
warn = function(...)
    local t = {}
    for i = 1, select("#", ...) do t[i] = tostring((select(i, ...))) end
    __g_add("[warn] " .. table.concat(t, "\\t"))
    return __g_warn(...)
end
local __g_conn
pcall(function()
    __g_conn = game:GetService("LogService").MessageOut:Connect(function(m, t)
        local s = tostring(m)
        -- FMOD/sound-channel spam is engine noise, not script output.
        if s:find("too many channels", 1, true)
           or s:find("Failed to load sound", 1, true)
           or s:find("Fmod failed", 1, true) then
            return
        end
        if t == Enum.MessageType.MessageError then
            __g_add("[err] " .. s)
        elseif t == Enum.MessageType.MessageWarning then
            __g_add("[warn] " .. s)
        end
    end)
end)
local __g_ok, __g_err = pcall(function(...)
"""

CAPTURE_SUFFIX = """
end)
task.delay(1.5, function()
    print, warn = __g_print, __g_warn
    if __g_conn then pcall(function() __g_conn:Disconnect() end) end
    local head = (__g_ok and "OK" or "ERROR") .. "\\n" .. tostring(__g_err or "")
    pcall(writefile, "redex_gui_out.txt",
          head .. "\\n----- output -----\\n" .. table.concat(__g_out, "\\n"))
end)
"""


def find_client_pid():
    """Find the live process that carries libroblox.so."""
    for entry in sorted(os.listdir("/proc"), key=lambda x: (not x.isdigit(), x)):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/maps" % entry, "r", errors="ignore") as fh:
                for line in fh:
                    if "libroblox.so" in line:
                        return entry
        except OSError:
            continue
    return None


def install_css():
    """Provide monospace fonts via CSS instead of the deprecated override_font."""
    css = Gtk.CssProvider()
    css.load_from_data(
        b"textview.mono       { font-family: monospace; font-size: 11px; }\n"
        b"textview.mono-small { font-family: monospace; font-size: 10px; }\n"
    )
    screen = Gdk.Screen.get_default()
    if screen is not None:
        Gtk.StyleContext.add_provider_for_screen(
            screen, css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )


class RedexGui(Gtk.Window):
    def __init__(self):
        super().__init__(title="RedEx — Lua Injector")
        self.set_default_size(900, 700)
        self.set_border_width(8)
        self.connect("destroy", Gtk.main_quit)
        self.connect("key-press-event", self.on_key)

        self.busy = False
        self.client_alive = False

        install_css()

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.add(root)

        root.pack_start(self.build_toolbar(), False, False, 0)

        # ---- script editor / log: vertical paned ----
        paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        paned.set_position(340)
        root.pack_start(paned, True, True, 0)
        paned.pack1(self.build_script_area(), True, False)
        paned.pack2(self.build_log_area(), True, False)

        root.pack_start(self.build_buttons(), False, False, 0)

        self.status = Gtk.Label(label="ready")
        self.status.set_xalign(0.0)
        root.pack_start(self.status, False, False, 0)

        self.refresh_pid()
        self.append_log("RedEx GUI ready.\n", "dim")

    # ------------------------------------------------------------------ UI
    def build_toolbar(self):
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)

        bar.pack_start(Gtk.Label(label="PID:"), False, False, 0)
        self.pid_entry = Gtk.Entry()
        self.pid_entry.set_width_chars(10)
        self.pid_entry.set_tooltip_text("PID of the Roblox/RedShed client")
        bar.pack_start(self.pid_entry, False, False, 0)

        refresh = Gtk.Button(label="Refresh")
        refresh.set_tooltip_text("Find the PID automatically")
        refresh.connect("clicked", lambda *_: self.refresh_pid())
        bar.pack_start(refresh, False, False, 0)

        self.state_label = Gtk.Label()
        bar.pack_start(self.state_label, False, False, 6)

        spacer = Gtk.Box()
        bar.pack_start(spacer, True, True, 0)

        bar.pack_start(Gtk.Label(label="Method:"), False, False, 0)
        self.method = Gtk.ComboBoxText()
        self.method.append("p", "p — pcall trampoline (recommended)")
        self.method.append("t", "t — direct C task.spawn")
        self.method.append("d", "d — direct (no task.spawn)")
        self.method.set_active_id("p")
        self.method.set_tooltip_text(
            "p: the payload is handed to the engine's own task.spawn (it runs)\n"
            "t: calls task.spawn from C (does not schedule on this client)"
        )
        bar.pack_start(self.method, False, False, 0)

        self.chk_identity = Gtk.CheckButton(label="Identity 8")
        self.chk_identity.set_active(True)
        self.chk_identity.set_tooltip_text(
            "Checked: set the identity to 8 while the payload runs (TLS + chain fields).\n"
            "Unchecking creates /tmp/redex_noidentity.txt."
        )
        bar.pack_start(self.chk_identity, False, False, 0)

        self.chk_caps = Gtk.CheckButton(label="Capabilities (caps)")
        self.chk_caps.set_active(True)
        self.chk_caps.set_tooltip_text(
            "Checked: set the capability mask to ~0 (scriptctx + Proto+0x38).\n"
            "Unchecking creates /tmp/redex_nocaps.txt."
        )
        bar.pack_start(self.chk_caps, False, False, 0)

        self.chk_capture = Gtk.CheckButton(label="Capture output")
        self.chk_capture.set_active(True)
        self.chk_capture.set_tooltip_text(
            "Checked: the script runs inside pcall; print/warn/error output\n"
            "is written to the log below (a script error does not crash the client).\n"
            "Unchecked: runs the script raw, as-is."
        )
        bar.pack_start(self.chk_capture, False, False, 0)

        return bar

    def build_script_area(self):
        frame = Gtk.Frame(label="Script (Lua)")
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)

        self.script_view = Gtk.TextView()
        self.script_view.set_monospace(True)
        self.script_view.get_style_context().add_class("mono")
        self.script_view.set_wrap_mode(Gtk.WrapMode.NONE)
        self.script_view.get_buffer().set_text(PLACEHOLDER)
        self.script_view.set_tooltip_text("Run with Ctrl+Enter")

        scroll.add(self.script_view)
        frame.add(scroll)
        return frame

    def build_log_area(self):
        frame = Gtk.Frame(label="Log  (/tmp/bytecode_loader.log)")
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)

        self.log_view = Gtk.TextView()
        self.log_view.set_monospace(True)
        self.log_view.get_style_context().add_class("mono-small")
        self.log_view.set_editable(False)
        self.log_view.set_cursor_visible(False)
        self.log_view.set_wrap_mode(Gtk.WrapMode.NONE)

        self.log_buffer = self.log_view.get_buffer()
        self.tags = {
            "err": ("#c01c28", True),
            "warn": ("#a2700e", False),
            "ok": ("#1a7f37", False),
            "fault": ("#c01c28", True),
            "dim": ("#777777", False),
            "info": ("#1c4f9c", False),
        }

        scroll.add(self.log_view)
        frame.add(scroll)
        return frame

    def build_buttons(self):
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)

        self.btn_inject = Gtk.Button(label="Inject  (Ctrl+I)")
        self.btn_inject.set_tooltip_text(
            "Injects the loader into the game; the script is compiled and prepared (not run)"
        )
        self.btn_inject.connect("clicked", self.on_inject)
        box.pack_start(self.btn_inject, False, False, 0)

        self.btn_execute = Gtk.Button(label="Execute  (Ctrl+Enter)")
        self.btn_execute.set_tooltip_text(
            "Writes the script to /tmp/bytecode.lua, injects the loader and runs it"
        )
        self.btn_execute.connect("clicked", self.on_execute)
        box.pack_start(self.btn_execute, False, False, 0)

        btn_clear = Gtk.Button(label="Clear script")
        btn_clear.connect("clicked", lambda *_: self.script_view.get_buffer().set_text(""))
        box.pack_start(btn_clear, False, False, 0)

        spacer = Gtk.Box()
        box.pack_start(spacer, True, True, 0)

        btn_clearlog = Gtk.Button(label="Clear log")
        btn_clearlog.connect("clicked", lambda *_: self.log_buffer.set_text(""))
        box.pack_start(btn_clearlog, False, False, 0)

        return box

    # -------------------------------------------------------------- helpers
    def append_log(self, text, tag=None):
        end = self.log_buffer.get_end_iter()
        if tag and tag in self.tags:
            fg, bold = self.tags[tag]
            name = "t_" + tag
            if self.log_buffer.get_tag_table().lookup(name) is None:
                t = self.log_buffer.create_tag(name, foreground=fg)
                if bold:
                    t.set_property("weight", Pango.Weight.BOLD)
            self.log_buffer.insert_with_tags_by_name(end, text, name)
        else:
            self.log_buffer.insert(end, text)
        # auto-scroll
        mark = self.log_buffer.create_mark(None, self.log_buffer.get_end_iter(), False)
        self.log_view.scroll_mark_onscreen(mark)
        self.log_buffer.delete_mark(mark)

    def classify(self, line):
        low = line.lower()
        if "fault" in low:
            return "fault"
        if "[err]" in low or "error" in low or "failed" in low or "[!]" in low:
            return "err"
        if "[warn]" in low or "warn" in low:
            return "warn"
        if "ret=0" in low or "alive" in low or "restored" in low or "[+]" in low:
            return "ok"
        return None

    def set_busy(self, busy):
        self.busy = busy
        self.btn_inject.set_sensitive(not busy)
        self.btn_execute.set_sensitive(not busy)

    def refresh_pid(self):
        pid = find_client_pid()
        if pid:
            self.pid_entry.set_text(pid)
            self.client_alive = True
            self.state_label.set_markup('<span foreground="#1a7f37">● client found</span>')
            self.status.set_text("client PID = %s" % pid)
        else:
            self.pid_entry.set_text("")
            self.client_alive = False
            self.state_label.set_markup('<span foreground="#c01c28">● no client</span>')
            self.status.set_text("Roblox/RedShed client not found — start it first")
        return pid

    def get_script(self):
        buf = self.script_view.get_buffer()
        return buf.get_text(buf.get_start_iter(), buf.get_end_iter(), True)

    # -------------------------------------------------------------- actions
    def on_key(self, _widget, event):
        if event.state & Gdk.ModifierType.CONTROL_MASK:
            if event.keyval in (Gdk.KEY_Return, Gdk.KEY_KP_Enter):
                self.on_execute(None)
                return True
            if event.keyval in (Gdk.KEY_i, Gdk.KEY_I):
                self.on_inject(None)
                return True
        return False

    def on_inject(self, _btn):
        pid = self.pid_entry.get_text().strip() or self.refresh_pid()
        if not pid:
            self.status.set_text("No PID — is the client running?")
            return
        self.prepare_payload(pid)
        self.run_injector(pid, "load", "INJECT")

    def on_execute(self, _btn):
        pid = self.pid_entry.get_text().strip() or self.refresh_pid()
        if not pid:
            self.status.set_text("No PID — is the client running?")
            return
        src = self.get_script()
        if not src.strip():
            self.status.set_text("Script is empty")
            return
        self.prepare_payload(pid)
        self.run_injector(pid, "run", "EXECUTE")

    def prepare_payload(self, pid):
        """Write the script to /tmp and point the loader at exactly this file."""
        src = self.compose_payload()
        with open(SCRIPT_FILE, "w") as fh:
            fh.write(src)
        # /tmp/redex_bytecode.txt takes priority; a path ending in .lua is compiled as source
        with open(PATH_OVERRIDE, "w") as fh:
            fh.write(SCRIPT_FILE)
        self.sync_toggles()
        self.append_log(
            "\n===== %s ===== pid=%s  script=%d bytes%s\n"
            % (
                "payload ready",
                pid,
                len(src.encode()),
                " (capture)" if self.chk_capture.get_active() else " (raw)",
            ),
            "dim",
        )

    def compose_payload(self):
        """Build the file content to run (including the capture wrapper if needed)."""
        src = self.get_script()
        if not self.chk_capture.get_active():
            return src
        return CAPTURE_PREFIX + src + CAPTURE_SUFFIX

    @staticmethod
    def _set_flag(path, on, content=""):
        """Create/remove a /tmp/redex_* flag file (swallow errors)."""
        try:
            if on:
                with open(path, "w") as fh:
                    fh.write(content)
            else:
                os.remove(path)
        except FileNotFoundError:
            pass
        except OSError:
            pass

    def sync_toggles(self):
        """Apply the GUI choices to the /tmp files the loader reads."""
        method = self.method.get_active_id() or "p"
        # "d" = direct (no wrapper): the payload runs as part of the injection
        # job, i.e. on the thread that has identity 8.  'p' is still sent to the
        # loader, but /tmp/redex_nowrap.txt is created as well.
        nowrap = method == "d"
        self._set_flag("/tmp/redex_nowrap.txt", nowrap, "")
        self._set_flag("/tmp/redex_method.txt", True, (method if not nowrap else "p") + "\n")
        # Loader defaults: identity 8 + caps ON.  When off, write the opt-out
        # file; when on, remove the opt-out.
        identity_on = self.chk_identity.get_active()
        self._set_flag("/tmp/redex_noidentity.txt", not identity_on, "")
        self._set_flag("/tmp/redex_identity.txt", True, "8\n")
        caps_on = self.chk_caps.get_active()
        self._set_flag("/tmp/redex_nocaps.txt", not caps_on, "")

    def run_injector(self, pid, mode, label):
        self.set_busy(True)
        self.status.set_text("%s running..." % label)
        # Remove the output file left over from the previous run.
        capture = self.chk_capture.get_active() and mode == "run"
        if capture:
            try:
                os.remove(OUT_FILE)
            except OSError:
                pass
        threading.Thread(
            target=self._injector_worker,
            args=(pid, mode, label, capture),
            daemon=True,
        ).start()

    def _wait_output(self, timeout=10.0):
        """Wait for the output file written by the script; return its content or None."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if os.path.exists(OUT_FILE):
                time.sleep(0.2)  # let the write finish
                try:
                    with open(OUT_FILE, "r", errors="replace") as fh:
                        data = fh.read()
                except OSError:
                    data = ""
                try:
                    os.remove(OUT_FILE)
                except OSError:
                    pass
                return data
            time.sleep(0.15)
        return None

    def _injector_worker(self, pid, mode, label, capture):
        out = ""
        try:
            proc = subprocess.run(
                [INJECT_SH, pid, mode],
                capture_output=True,
                text=True,
                timeout=90,
            )
            out = (proc.stdout or "") + (proc.stderr or "")
        except subprocess.TimeoutExpired:
            out = "[!] injector timeout (90s)\n"
        except Exception as exc:  # noqa: BLE001
            out = "[!] %s\n" % exc

        captured = self._wait_output(10.0) if capture else None

        log = ""
        try:
            with open(LOG_FILE, "r", errors="ignore") as fh:
                log = fh.read()
        except OSError:
            pass

        alive = os.path.isdir("/proc/%s" % pid)
        GLib.idle_add(self._injector_done, label, pid, out, log, alive, capture, captured)

    def _injector_done(self, label, pid, out, log, alive, capture, captured):
        self.set_busy(False)

        if out.strip():
            for line in out.splitlines():
                self.append_log(line + "\n", self.classify(line))

        self.append_log("----- %s : %s -----\n" % (label, "loader log"), "info")
        for line in log.splitlines():
            self.append_log(line + "\n", self.classify(line))

        if capture:
            if captured is None:
                self.append_log(
                    "[!] could not capture script output (timeout / script still running)\n",
                    "warn",
                )
            else:
                self.append_log("----- script output -----\n", "info")
                for line in captured.splitlines():
                    if line.startswith("[err]") or line.startswith("ERROR"):
                        tag = "err"
                    elif line.startswith("[warn]"):
                        tag = "warn"
                    elif line.startswith("OK"):
                        tag = "ok"
                    else:
                        tag = None
                    self.append_log(line + "\n", tag)

        if alive:
            self.append_log("[+] client ALIVE (pid=%s)\n" % pid, "ok")
            self.status.set_text("%s finished — client alive" % label)
            self.state_label.set_markup('<span foreground="#1a7f37">● client found</span>')
        else:
            self.append_log("[-] client DEAD (pid=%s)\n" % pid, "fault")
            self.status.set_text("%s finished — client DEAD!" % label)
            self.state_label.set_markup('<span foreground="#c01c28">● no client</span>')
        return False


def main():
    if not os.path.exists(INJECT_SH):
        print("error: %s not found" % INJECT_SH)
        return 1
    win = RedexGui()
    win.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
