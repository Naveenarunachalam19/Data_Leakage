import time
import os
import shutil
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# OPTIONAL SYSTEM NOTIFICATION
try:
    from plyer import notification
    USE_PLYER = True
except:
    USE_PLYER = False

# TKINTER POPUP
import tkinter as tk

# CONFIGURATION
MONITORED_FOLDER = "monitored_folder"
LOG_FILE = "sdld_audit.log"

SENSITIVE_KEYWORDS = [
    "salary", "client", "pan", "aadhaar", "account", "confidential"
]

file_history = {}

# ---------- AUDIT LOG ----------
def write_log(filename, reason, decision):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a") as f:
        f.write(f"{timestamp} | {filename} | {reason} | {decision}\n")

# ---------- POPUP ----------
def allow_block_popup(filename, reason):
    decision = {"allow": False}

    def allow_action():
        decision["allow"] = True
        popup.destroy()

    def block_action():
        decision["allow"] = False
        popup.destroy()

    popup = tk.Tk()
    popup.title("⚠️ SDLD Alert")
    popup.geometry("440x220")
    popup.resizable(False, False)

    tk.Label(
        popup,
        text=(
            f"Sensitive data detected ({reason})\n\n"
            f"File: {filename}\n\n"
            "Choose an action:"
        ),
        wraplength=400,
        justify="center",
        font=("Arial", 11)
    ).pack(pady=25)

    btn = tk.Frame(popup)
    btn.pack(pady=10)

    tk.Button(btn, text="ALLOW", width=14, bg="green", fg="white",
              font=("Arial", 10, "bold"), command=allow_action).pack(side="left", padx=15)
    tk.Button(btn, text="BLOCK", width=14, bg="red", fg="white",
              font=("Arial", 10, "bold"), command=block_action).pack(side="right", padx=15)

    popup.mainloop()
    return decision["allow"]

# ---------- CONTENT SCAN ----------
def scan_file_content(path):
    try:
        with open(path, "r", errors="ignore") as f:
            text = f.read().lower()
            return any(k in text for k in SENSITIVE_KEYWORDS)
    except:
        return False

# ---------- DECISION ----------
def handle_decision(file_path, filename, reason):
    allow = allow_block_popup(filename, reason)

    if allow:
        decision = "ALLOWED"
        print(f"[ALLOWED] {filename}")
    else:
        decision = "BLOCKED"
        original = file_history.get(filename)
        if original:
            shutil.move(file_path, original)
            print(f"[BLOCKED] Rolled back {filename}")

    write_log(filename, reason, decision)

    if USE_PLYER:
        notification.notify(
            title="SDLD Decision",
            message=f"{filename} → {decision}",
            timeout=4
        )

# ---------- WATCHDOG ----------
class SDLDHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return

        path = event.src_path
        name = os.path.basename(path).lower()

        if name not in file_history:
            parent = os.path.abspath(os.path.join(path, "..", ".."))
            file_history[name] = os.path.join(parent, name)

        if any(k in name for k in SENSITIVE_KEYWORDS):
            handle_decision(path, name, "filename match")
            return

        if name.endswith((".txt", ".csv", ".log")) and scan_file_content(path):
            handle_decision(path, name, "content match")

# ---------- MAIN ----------
if __name__ == "__main__":
    print("🔐 Silent Data Leakage Detector (SDLD)")
    print("📁 Monitoring:", MONITORED_FOLDER)
    print("🧾 Logging to:", LOG_FILE)

    observer = Observer()
    observer.schedule(SDLDHandler(), path=MONITORED_FOLDER, recursive=True)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()

    observer.join()
