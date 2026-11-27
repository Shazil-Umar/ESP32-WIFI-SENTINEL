#!/usr/bin/env python3
import requests
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import time
import os
from datetime import datetime, timedelta

# Configuration
WEBHOOK_URL = "Your URL here" # Add your Discord webhook URL here
WATCH_DIR = "." #add directory if this script lives somewhere elses

class ScanHandler(FileSystemEventHandler):
    def __init__(self):
        self.last_uploaded = {}
        self.cooldown_seconds = 10  # Don't upload the same file twice within 10 seconds

    def process_event(self, event):
        if event.is_directory: return
        
        # Filter: Only scan files inside scan_ folders
        if not event.src_path.endswith((".csv", ".json", ".txt")): return
        if "scan_" not in event.src_path: return

        # DEBOUNCE LOGIC: Check if we uploaded this recently
        now = datetime.now()
        last_time = self.last_uploaded.get(event.src_path)
        
        if last_time and (now - last_time < timedelta(seconds=self.cooldown_seconds)):
            return # Skip upload (too soon)

        print(f"[⚡] Change detected: {event.src_path}")
        self.last_uploaded[event.src_path] = now
        
        # Wait slightly for file write to complete
        time.sleep(2)
        self.upload_file(event.src_path)

    def on_created(self, event):
        self.process_event(event)

    def on_modified(self, event):
        self.process_event(event)

    def upload_file(self, path):
        filename = os.path.basename(path)
        parent_dir = os.path.basename(os.path.dirname(path))

        try:
            with open(path, "rb") as f:
                # Add timestamp to Discord message so you know it's a new update
                timestamp = datetime.now().strftime("%H:%M:%S")
                
                requests.post(
                    WEBHOOK_URL,
                    files={"file": (filename, f)},
                    data={"content": f"📡 **Update Received** ({timestamp})\n📂 Session: `{parent_dir}`\n📄 File: `{filename}`"}
                )
            print(f"[✓] Uploaded updated {filename}")
        except Exception as e:
            print(f"[!] Upload Error: {e}")

if __name__ == "__main__":
    observer = Observer()
    observer.schedule(ScanHandler(), path=WATCH_DIR, recursive=True)
    observer.start()

    print("[*] Watching for new AND updated scan files...")
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()