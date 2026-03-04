import os
import shutil
import threading
import csv
import json
import time
import platform
import subprocess
import sqlite3
import socket
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog

# Config file for remembering window size, theme, and search history
CONFIG_FILE = "Azet_config.json"
DB_FILE = "Azet_index.db"

# ====================================================================
# NETWORK CLASSES (Restricted Client-Server Architecture)
# ====================================================================

def send_json(conn, obj):
    """Helper to send a JSON payload with a trailing newline."""
    data = json.dumps(obj) + "\n"
    conn.sendall(data.encode('utf-8'))

def recv_line(conn):
    """Read a single newline-delimited line from the socket."""
    buffer = b""
    while True:
        try:
            chunk = conn.recv(1)
            if not chunk:
                return None
            if chunk == b'\n':
                return buffer.decode('utf-8')
            buffer += chunk
        except Exception:
            return None

class ClientHandler(threading.Thread):
    def __init__(self, conn, addr, password):
        super().__init__(daemon=True)
        self.conn = conn
        self.addr = addr
        self.password = password
        self.authenticated = False
        
    def run(self):
        db_conn = None
        try:
            # Dedicated read-only thread connection to db
            db_conn = sqlite3.connect(DB_FILE, timeout=20.0)
            cursor = db_conn.cursor()
            
            while True:
                line = recv_line(self.conn)
                if not line:
                    break
                    
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                    
                action = payload.get("action")
                
                # State 1: Enforce Authentication
                if not self.authenticated:
                    if action == "auth":
                        if payload.get("password") == self.password:
                            self.authenticated = True
                            send_json(self.conn, {"status": "ok", "message": "Authenticated successfully"})
                        else:
                            send_json(self.conn, {"status": "error", "message": "Invalid password"})
                            break
                    else:
                        send_json(self.conn, {"status": "error", "message": "Authentication required"})
                        break
                # State 2: Authenticated
                else:
                    if action == "search":
                        query = payload.get("query", "")
                        cursor.execute("SELECT name, path, date, size FROM files WHERE name LIKE ? LIMIT 1000", (f"%{query}%",))
                        rows = cursor.fetchall()
                        results = [{"name": r[0], "path": r[1], "date": r[2], "size": r[3]} for r in rows]
                        send_json(self.conn, {"status": "ok", "results": results})
                        
                    elif action == "download":
                        path_req = payload.get("path", "")
                        
                        # SECURITY ENFORCEMENT 1: Ensure path exactly exists in the indexed DB. 
                        # Prohibits fetching un-indexed OS paths or doing path traversal.
                        cursor.execute("SELECT 1 FROM files WHERE path=?", (path_req,))
                        if not cursor.fetchone():
                            send_json(self.conn, {"status": "error", "message": "Access Denied: Path is not indexed."})
                            continue
                            
                        # SECURITY ENFORCEMENT 2: Check if file still exists on disk
                        if not os.path.exists(path_req):
                            send_json(self.conn, {"status": "error", "message": "File completely missing from host disk."})
                            continue
                            
                        try:
                            file_size = os.path.getsize(path_req)
                            send_json(self.conn, {"status": "ok", "file_size": file_size})
                            
                            # Stream raw binary bytes in chunks
                            with open(path_req, "rb") as f:
                                while True:
                                    chunk = f.read(4096)
                                    if not chunk:
                                        break
                                    self.conn.sendall(chunk)
                        except Exception as e:
                            print(f"Download stream error: {e}")
                            
        except Exception as e:
            print(f"Client disconnected incorrectly: {e}")
        finally:
            if db_conn:
                db_conn.close()
            self.conn.close()

class FileServerWorker(threading.Thread):
    def __init__(self, host, port, password, app_gui):
        super().__init__(daemon=True)
        self.host = host
        self.port = int(port)
        self.password = password
        self.app_gui = app_gui
        self.server_socket = None
        self.running = True

    def run(self):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(5)
            self.app_gui.update_status_safe(f"Server Host Listening on {self.host}:{self.port}")
            
            while self.running:
                self.server_socket.settimeout(1.0)
                try:
                    conn, addr = self.server_socket.accept()
                    if not self.running:
                        conn.close()
                        break
                    client_handler = ClientHandler(conn, addr, self.password)
                    client_handler.start()
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        print(f"Accept error: {e}")
        except Exception as e:
            self.app_gui.update_status_safe(f"Server Error: {e}")
        finally:
            if self.server_socket:
                self.server_socket.close()

    def stop(self):
        self.running = False

class FileClientWorker:
    def __init__(self, host, port, password):
        self.host = host
        self.port = int(port)
        self.password = password
        self.conn = None
        self.connected = False
        
    def connect(self):
        try:
            self.conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.conn.settimeout(5.0)
            self.conn.connect((self.host, self.port))
            self.conn.settimeout(None) # Remove timeout for big responses
            
            send_json(self.conn, {"action": "auth", "password": self.password})
            
            resp_line = recv_line(self.conn)
            if not resp_line:
                raise Exception("Server closed connection immediately.")
                
            resp = json.loads(resp_line)
            if resp.get("status") == "ok":
                self.connected = True
                return True, "Connected"
            else:
                return False, resp.get("message", "Auth failed")
        except Exception as e:
            if self.conn:
                self.conn.close()
            return False, str(e)
            
    def search(self, term):
        if not self.connected: 
            return None
        try:
            send_json(self.conn, {"action": "search", "query": term})
            resp_line = recv_line(self.conn)
            if not resp_line:
                self.connected = False
                return None
            resp = json.loads(resp_line)
            if resp.get("status") == "ok":
                return resp.get("results", [])
            return None
        except Exception as e:
            self.connected = False
            print(f"Search request failed: {e}")
            return None
            
    def disconnect(self):
        if self.conn:
            self.conn.close()
        self.connected = False


# ====================================================================
# MAIN APPLICATION GUI
# ====================================================================

class FileFinderPro(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("AZET")
        
        # Network Properties
        self.network_mode = "LOCAL" # Options: LOCAL, SERVER, CLIENT
        self.server_worker = None
        self.client_worker = None
        
        # Load user configurations (geometry, dark mode, history)
        self.config_data = {}
        self.load_config()
        self.geometry(self.config_data.get("geometry", "1000x600"))
        
        # UI State variables
        self.is_dark_mode = tk.BooleanVar(value=self.config_data.get("dark_mode", False))
        self.search_history = self.config_data.get("history", [])
        self.scan_all_var = tk.BooleanVar(value=True)
        self.search_var = tk.StringVar()
        
        # Search properties
        self.found_files = [] # Stores file info dictionaries
        
        # Background sync properties
        self.sync_thread = None
        self.stop_sync = threading.Event()
        self.is_syncing = False
        self.files_indexed = 0
        
        # Initialize SQLite database
        self.init_db()
        
        # Build UI
        self.create_menu()
        self.create_widgets()
        self.apply_theme()
        self.drives = self.get_drives()
        
        # Window events
        self.bind("<Configure>", self.on_resize)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        
        # Start background sync automatically
        self.start_sync()

    def get_drives(self):
        """Detect all available drives depending on the OS."""
        drives = []
        if platform.system() == "Windows":
            # Check A-Z drives
            for i in range(65, 91):
                drive = f"{chr(i)}:\\"
                if os.path.exists(drive):
                    drives.append(drive)
        else:
            # macOS & Linux start at root
            drives = ["/"]
        return drives

    def init_db(self):
        """Initializes the SQLite database schema."""
        self.conn = sqlite3.connect(DB_FILE, check_same_thread=False, timeout=20.0)
        self.cursor = self.conn.cursor()
        self.cursor.execute("PRAGMA journal_mode=WAL")
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS files (
                path TEXT PRIMARY KEY,
                name TEXT,
                date TEXT,
                size TEXT
            )
        """)
        # Create an index to make searching fast
        self.cursor.execute("CREATE INDEX IF NOT EXISTS idx_name ON files(name)")
        self.conn.commit()

        # Count initially indexed files
        self.cursor.execute("SELECT COUNT(*) FROM files")
        self.files_indexed = self.cursor.fetchone()[0]

    def load_config(self):
        """Load JSON configuration if it exists."""
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, 'r') as f:
                    self.config_data = json.load(f)
            except Exception as e:
                print(f"Warning: Could not load config file: {e}")

    def save_config(self):
        """Save settings on exit (geometry, history, theme)."""
        self.config_data["geometry"] = self.geometry()
        self.config_data["history"] = self.search_history
        self.config_data["dark_mode"] = self.is_dark_mode.get()
        try:
            with open(CONFIG_FILE, 'w') as f:
                json.dump(self.config_data, f)
        except Exception as e:
            print(f"Warning: Could not save config file: {e}")

    def on_resize(self, event):
        """Event fired on resize. Geometry is grabbed on close."""
        pass

    def on_close(self):
        """Clean up threads and save settings before exit."""
        self.stop_network()
        self.stop_sync.set()
        self.save_config()
        self.conn.close()
        self.destroy()

    def create_menu(self):
        """Create the main OS-style menu bar."""
        menubar = tk.Menu(self)
        
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Force Re-Sync System", command=self.restart_sync)
        file_menu.add_command(label="Export to CSV", command=self.export_csv)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.on_close)
        menubar.add_cascade(label="File", menu=file_menu)
        
        # Network Menu Injection
        network_menu = tk.Menu(menubar, tearoff=0)
        network_menu.add_command(label="Start Server Mode", command=self.prompt_start_server)
        network_menu.add_command(label="Connect to Server (Client Mode)", command=self.prompt_connect_client)
        network_menu.add_separator()
        network_menu.add_command(label="Disconnect / Stop Network", command=self.stop_network)
        menubar.add_cascade(label="Network", menu=network_menu)
        
        view_menu = tk.Menu(menubar, tearoff=0)
        view_menu.add_checkbutton(label="Dark Mode", variable=self.is_dark_mode, command=self.apply_theme)
        menubar.add_cascade(label="View", menu=view_menu)
        
        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="About", command=self.show_about)
        menubar.add_cascade(label="Help", menu=help_menu)
        
        self.config(menu=menubar)

    def apply_theme(self):
        """Apply modern ttk styles for light/dark modes."""
        style = ttk.Style(self)
        if self.is_dark_mode.get():
            self.configure(bg="#2b2b2b")
            style.theme_use('default')
            style.configure("TFrame", background="#2b2b2b")
            style.configure("TLabel", background="#2b2b2b", foreground="#e8e8e8")
            style.configure("Watermark.TLabel", background="#2b2b2b", foreground="#111111", font=("Segoe UI", 20, "bold"))
            style.configure("TButton", background="#4a4a4a", foreground="white")
            style.configure("TCheckbutton", background="#2b2b2b", foreground="#e8e8e8")
            
            # Treeview colors
            style.configure("Treeview", background="#3c3f41", foreground="#e8e8e8", fieldbackground="#3c3f41", rowheight=25)
            style.configure("Treeview.Heading", background="#4a4a4a", foreground="#e8e8e8")
            style.map("Treeview", background=[('selected', '#2f65ca')])
        else:
            self.configure(bg="SystemButtonFace")
            # Try to use a native OS theme
            themes = style.theme_names()
            if 'vista' in themes: style.theme_use('vista')
            elif 'clam' in themes: style.theme_use('clam')
            else: style.theme_use('default')
            
            style.configure("TFrame", background="SystemButtonFace")
            style.configure("TLabel", background="SystemButtonFace", foreground="black")
            style.configure("Watermark.TLabel", background="SystemButtonFace", foreground="#000000", font=("Segoe UI", 20, "bold"))
            style.configure("TButton", background="SystemButtonFace", foreground="black")
            style.configure("TCheckbutton", background="SystemButtonFace", foreground="black")
            
            # Treeview colors
            style.configure("Treeview", background="white", foreground="black", fieldbackground="white", rowheight=25)
            style.configure("Treeview.Heading", background="SystemButtonFace", foreground="black")
            style.map("Treeview", background=[('selected', '#0078D7')])

    def create_widgets(self):
        """Layout frames for the Top (Search), Middle (Results), and Bottom (Actions)."""
        # ================= Top Frame (Search Bar) =================
        top_frame = ttk.Frame(self, padding=10)
        top_frame.pack(fill=tk.X)
        
        lbl_search = ttk.Label(top_frame, text="Enter File Name (exact or partial):", font=("Segoe UI", 10, "bold"))
        lbl_search.pack(side=tk.LEFT, padx=(0, 10))
        
        self.search_entry = ttk.Combobox(top_frame, textvariable=self.search_var, values=self.search_history, width=40)
        self.search_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
        self.search_entry.bind('<Return>', lambda e: self.start_search())
        
        chk_scan_all = ttk.Checkbutton(top_frame, text="Search All Drives (DB Sync)", variable=self.scan_all_var)
        chk_scan_all.pack(side=tk.LEFT, padx=(0, 10))
        
        self.btn_search = ttk.Button(top_frame, text="Search", command=self.start_search)
        self.btn_search.pack(side=tk.LEFT)
        
        self.btn_clear = ttk.Button(top_frame, text="Clear Search", command=self.clear_search)
        self.btn_clear.pack(side=tk.LEFT, padx=(5, 0))
        
        # Watermark
        self.lbl_watermark = ttk.Label(top_frame, text="AZET", style="Watermark.TLabel")
        self.lbl_watermark.pack(side=tk.RIGHT, padx=20)
        
        # ================= Middle Frame (Treeview) =================
        results_frame = ttk.Frame(self, padding=(10, 0, 10, 10))
        results_frame.pack(fill=tk.BOTH, expand=True)

        columns = ("select", "name", "path", "date", "size")
        self.tree = ttk.Treeview(results_frame, columns=columns, show="headings")
        
        # Setup columns
        self.tree.heading("select", text="Select")
        self.tree.heading("name", text="File Name")
        self.tree.heading("path", text="Full File Path")
        self.tree.heading("date", text="Date & Time")
        self.tree.heading("size", text="Size")
        
        self.tree.column("select", width=60, stretch=False, anchor=tk.CENTER)
        self.tree.column("name", width=250, anchor=tk.W)
        self.tree.column("path", width=400, anchor=tk.W)
        self.tree.column("date", width=150, anchor=tk.CENTER)
        self.tree.column("size", width=100, stretch=False, anchor=tk.E)
        
        # Scrollbars
        yscroll = ttk.Scrollbar(results_frame, orient=tk.VERTICAL, command=self.tree.yview)
        xscroll = ttk.Scrollbar(results_frame, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscroll=yscroll.set, xscroll=xscroll.set)
        
        yscroll.pack(side=tk.RIGHT, fill=tk.Y)
        xscroll.pack(side=tk.BOTTOM, fill=tk.X)
        self.tree.pack(fill=tk.BOTH, expand=True)
        
        # Bindings for interaction
        self.tree.bind("<Double-1>", self.on_double_click)
        self.tree.bind("<Button-3>", self.show_context_menu)
        self.tree.bind("<ButtonRelease-1>", self.on_tree_click)
        
        # Context menu
        self.context_menu = tk.Menu(self, tearoff=0)
        self.context_menu.add_command(label="Open File / Download", command=self.open_selected_file)
        self.context_menu.add_command(label="Open Folder Location", command=self.open_folder_location)
        self.context_menu.add_command(label="Rename File", command=self.rename_single_file)
        self.context_menu.add_command(label="Delete File", command=self.delete_single_file)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="Copy Path", command=self.copy_path)
        
        # ================= Bottom Frame (Bulk Actions) =================
        action_frame = ttk.Frame(self, padding=10)
        action_frame.pack(fill=tk.X)
        
        self.btn_duplicates = ttk.Button(action_frame, text="🔍 Find Duplicates", command=self.find_duplicates)
        self.btn_duplicates.pack(side=tk.LEFT, padx=5)
        
        self.btn_download = ttk.Button(action_frame, text="📥 Download Selected", command=self.download_selected)
        self.btn_download.pack(side=tk.LEFT, padx=5)
        
        self.btn_delete_sel = ttk.Button(action_frame, text="Delete Selected", command=self.delete_selected)
        self.btn_delete_sel.pack(side=tk.LEFT, padx=5)
        
        self.btn_rename_sel = ttk.Button(action_frame, text="Rename Selected", command=self.rename_selected)
        self.btn_rename_sel.pack(side=tk.LEFT, padx=5)
        
        self.btn_move_sel = ttk.Button(action_frame, text="Move Selected", command=self.move_selected)
        self.btn_move_sel.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(action_frame, text="Export List to CSV", command=self.export_csv).pack(side=tk.RIGHT, padx=5)
        
        # ================= Status Bar =================
        status_frame = ttk.Frame(self)
        status_frame.pack(side=tk.BOTTOM, fill=tk.X)
        
        self.lbl_status = ttk.Label(status_frame, text="Ready", padding=2)
        self.lbl_status.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.lbl_stats = ttk.Label(status_frame, text="", padding=2)
        self.lbl_stats.pack(side=tk.RIGHT)
        
        self.sync_progress = ttk.Progressbar(status_frame, mode="indeterminate", length=150)

    def show_about(self):
        messagebox.showinfo("About AZET", "AZET - Universal File Search & Remote Client\nVersion 3.0 (Network Enabled)\nBuilt with Python & Tkinter.")

    # -------- NETWORK ACTION LOGIC --------
    def update_status_safe(self, msg):
        self.after(0, lambda: self.lbl_status.config(text=msg))

    def prompt_start_server(self):
        msg = ("🚨 SECURITY WARNING: Plaintext Transmission (No TLS)\n\n"
               "Network traffic (searches and files) is sent in plain text. "
               "DO NOT port-forward to the internet! Use on trusted LAN only.\n\n"
               "Are you sure you want to start a local server?")
        if not messagebox.askyesno("Security Warning", msg):
            return
            
        port = tk.simpledialog.askinteger("Start Server", "Enter port to listen on:", initialvalue=65432)
        if not port: return
        password = tk.simpledialog.askstring("Start Server", "Enter a secure server password:", show="*")
        if not password: return
        
        if self.server_worker:
            self.server_worker.stop()
            self.server_worker = None
            
        self.network_mode = "SERVER"
        self.server_worker = FileServerWorker("0.0.0.0", port, password, self)
        self.server_worker.start()
        
    def prompt_connect_client(self):
        msg = ("🚨 SECURITY WARNING: Plaintext Connections Only\n\n"
               "Ensure you trust the local network you are on. "
               "Proceed to connect to a remote server?")
        if not messagebox.askyesno("Security Warning", msg):
            return
            
        host = tk.simpledialog.askstring("Connect", "Enter server IP address:", initialvalue="127.0.0.1")
        if not host: return
        port = tk.simpledialog.askinteger("Connect", "Enter server port:", initialvalue=65432)
        if not port: return
        password = tk.simpledialog.askstring("Connect", "Enter server password:", show="*")
        if not password: return
        
        if self.client_worker:
            self.client_worker.disconnect()
            self.client_worker = None
            
        self.client_worker = FileClientWorker(host, port, password)
        self.lbl_status.config(text="Connecting to server...")
        self.update()
        
        success, response_msg = self.client_worker.connect()
        if success:
            self.network_mode = "CLIENT"
            self.lbl_status.config(text=f"Connected in Remote Mode to {host}:{port}")
            messagebox.showinfo("Connected", "Successfully authenticated to remote server!\nAll searches will now query the remote machine.")
            # Clear UI to prevent mixing local & remote results
            self.found_files.clear()
            self.tree.delete(*self.tree.get_children())
        else:
            self.lbl_status.config(text="Disconnected. Local Mode.")
            messagebox.showerror("Connection Failed", f"Could not connect:\n{response_msg}")
            
    def stop_network(self):
        if self.server_worker:
            self.server_worker.stop()
            self.server_worker = None
        if self.client_worker:
            self.client_worker.disconnect()
            self.client_worker = None
            
        self.network_mode = "LOCAL"
        self.lbl_status.config(text="Disconnected. Operating in Local Mode.")

    # -------- BACKGROUND SYNC LOGIC --------
    def restart_sync(self):
        if messagebox.askyesno("Confirm Sync", "This will wipe the current index and resync your system from scratch. Proceed?"):
            self.stop_sync.set()
            if self.sync_thread and self.sync_thread.is_alive():
                self.sync_thread.join(timeout=2)
            
            # Clear DB
            self.cursor.execute("DELETE FROM files")
            self.conn.commit()
            self.files_indexed = 0
            
            self.start_sync()

    def start_sync(self):
        if self.is_syncing:
            return
            
        self.stop_sync.clear()
        self.is_syncing = True
        self.sync_progress.pack(side=tk.RIGHT, padx=5)
        self.sync_progress.start()
        
        self.sync_thread = threading.Thread(target=self.sync_worker, daemon=True)
        self.sync_thread.start()
        self.after(1000, self.update_sync_status)

    def update_sync_status(self):
        if self.is_syncing:
            if not getattr(self, "search_active", False) and self.network_mode != "CLIENT":
                 self.lbl_status.config(text=f"Syncing system files to DB... Indexes: {self.files_indexed}")
            if self.sync_thread and self.sync_thread.is_alive():
                self.after(1000, self.update_sync_status)
            else:
                self.is_syncing = False
                self.sync_progress.stop()
                self.sync_progress.pack_forget()
                if not getattr(self, "search_active", False) and self.network_mode != "CLIENT":
                    self.lbl_status.config(text=f"System Sync Complete. Ready! (Total Indexed: {self.files_indexed})")
        else:
            self.sync_progress.stop()
            self.sync_progress.pack_forget()

    def sync_worker(self):
        local_conn = sqlite3.connect(DB_FILE, timeout=20.0)
        local_cursor = local_conn.cursor()
        batch = []
        batch_size = 500
        
        try:
            for drive in self.drives:
                if self.stop_sync.is_set(): break
                for root, dirs, files in os.walk(drive):
                    if self.stop_sync.is_set(): break
                    for file in files:
                        full_path = os.path.join(root, file)
                        try:
                            stat = os.stat(full_path)
                            mtime = datetime.fromtimestamp(stat.st_mtime).strftime("%d-%m-%Y %H:%M:%S")
                            size_kb = stat.st_size / 1024
                            size_str = f"{size_kb / 1024:.2f} MB" if size_kb > 1024 else f"{size_kb:.2f} KB"
                            
                            batch.append((full_path, file, mtime, size_str))
                            
                            if len(batch) >= batch_size:
                                local_cursor.executemany(
                                    "INSERT OR REPLACE INTO files (path, name, date, size) VALUES (?, ?, ?, ?)", 
                                    batch
                                )
                                local_conn.commit()
                                self.files_indexed += len(batch)
                                batch.clear()
                                time.sleep(0.01)
                        except (PermissionError, FileNotFoundError, OSError):
                            pass
                            
            if batch:
                local_cursor.executemany(
                    "INSERT OR REPLACE INTO files (path, name, date, size) VALUES (?, ?, ?, ?)", 
                    batch
                )
                local_conn.commit()
                self.files_indexed += len(batch)
                
        except Exception as e:
            print(f"Error during system sync: {e}")
        finally:
            self.is_syncing = False
            local_conn.close()

    # -------- SEARCH LOGIC --------
    def update_history(self, term):
        if term and term not in self.search_history:
            self.search_history.insert(0, term)
            self.search_history = self.search_history[:5]
            self.search_entry.config(values=self.search_history)

    def start_search(self):
        term = self.search_var.get().strip()
        if not term:
            messagebox.showwarning("Warning", "Please enter a file name to search.")
            return
            
        self.search_active = True
        self.update_history(term)
        self.found_files.clear()
        self.tree.delete(*self.tree.get_children())
        start_time = time.time()
        
        # REMOTE CLIENT SEARCH OVER SOCKET
        if self.network_mode == "CLIENT":
            self.lbl_status.config(text="Querying remote server...")
            self.update()
            
            results = self.client_worker.search(term)
            if results is None:
                messagebox.showerror("Network Error", "Lost connection to remote server.")
                self.stop_network()
                self.search_active = False
                return
                
            for r in results:
                f_info = {"name": r["name"], "path": r["path"], "date": r["date"], "size": r["size"], "selected": False}
                self.found_files.append(f_info)
                self.tree.insert("", "end", iid=str(len(self.found_files)-1), values=("☐", f_info["name"], f_info["path"], f_info["date"], f_info["size"]))
                
            elapsed = time.time() - start_time
            self.lbl_status.config(text=f"Remote search complete. Found {len(self.found_files)} remote files.")
            self.lbl_stats.config(text=f"Found: {len(self.found_files)} | Time: {elapsed:.2f}s")
            self.search_active = False
            return
            
        # DEFAULT LOCAL FAST SEARCH
        self.lbl_status.config(text="Querying database...")
        self.update() 
        
        try:
            query = f"%{term}%"
            self.cursor.execute("SELECT name, path, date, size FROM files WHERE name LIKE ? LIMIT 5000", (query,))
            rows = self.cursor.fetchall()
            
            for r in rows:
                f_info = {
                    "name": r[0],
                    "path": r[1],
                    "date": r[2],
                    "size": r[3],
                    "selected": False
                }
                self.found_files.append(f_info)
                self.tree.insert("", "end", iid=str(len(self.found_files)-1), values=("☐", f_info["name"], f_info["path"], f_info["date"], f_info["size"]))
                
            limit_msg = " (Showing first 5000 results)" if len(rows) == 5000 else ""
            elapsed = time.time() - start_time
            self.lbl_status.config(text=f"Search complete.{limit_msg} Found {len(self.found_files)} files.")
            self.lbl_stats.config(text=f"Indexed: {self.files_indexed} | Found: {len(self.found_files)} | Time: {elapsed:.2f}s")
            self.tree.tag_configure("duplicate", foreground="red")
            
        except Exception as e:
            messagebox.showerror("Search Error", f"An error occurred during search: {e}")
        finally:
            self.search_active = False

    def clear_search(self):
        """Clears the search textbox and results from the dashboard."""
        self.search_var.set("")
        self.found_files.clear()
        self.tree.delete(*self.tree.get_children())
        self.lbl_status.config(text="Search cleared. Ready.")
        self.lbl_stats.config(text="")

    def on_tree_click(self, event):
        region = self.tree.identify("region", event.x, event.y)
        if region == "cell":
            column = self.tree.identify_column(event.x)
            if column == "#1": 
                item_id = self.tree.identify_row(event.y)
                if item_id:
                    idx = int(item_id)
                    self.found_files[idx]["selected"] = not self.found_files[idx]["selected"]
                    new_char = "☑" if self.found_files[idx]["selected"] else "☐"
                    vals = list(self.tree.item(item_id, "values"))
                    vals[0] = new_char
                    self.tree.item(item_id, values=vals)

    def on_double_click(self, event):
        item = self.tree.selection()
        if item:
            idx = int(item[0])
            self.open_file_system(self.found_files[idx]["path"])

    def open_file_system(self, path):
        if self.network_mode == "CLIENT":
            return messagebox.showinfo("Notice", "Cannot natively open remote files. Check the box and use 'Download Selected'.")
            
        if not os.path.exists(path):
            messagebox.showerror("Error", "File no longer exists on disk.\nIt may have been moved or deleted since the last sync.")
            return
            
        try:
            if platform.system() == 'Windows':
                os.startfile(path)
            elif platform.system() == 'Darwin':
                subprocess.call(('open', path))
            else:
                subprocess.call(('xdg-open', path))
        except Exception as e:
            messagebox.showerror("Error", f"Could not open file:\n{e}")

    # -------- CONTEXT MENU ACTIONS --------
    def show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            
            # Disable harmful/impossible actions in Client mode
            state = tk.DISABLED if self.network_mode == "CLIENT" else tk.NORMAL
            self.context_menu.entryconfig("Open File / Download", state=state)
            self.context_menu.entryconfig("Open Folder Location", state=state)
            self.context_menu.entryconfig("Rename File", state=state)
            self.context_menu.entryconfig("Delete File", state=state)
            
            self.context_menu.post(event.x_root, event.y_root)

    def open_selected_file(self):
        self.on_double_click(None)

    def open_folder_location(self):
        item = self.tree.selection()
        if item:
            idx = int(item[0])
            path = self.found_files[idx]["path"]
            folder = os.path.dirname(path)
            self.open_file_system(folder)

    def copy_path(self):
        item = self.tree.selection()
        if item:
            path = self.found_files[int(item[0])]["path"]
            self.clipboard_clear()
            self.clipboard_append(path)

    def rename_single_file(self):
        item = self.tree.selection()
        if not item: return
        idx = int(item[0])
        old_path = self.found_files[idx]["path"]
        
        if not os.path.exists(old_path):
             return messagebox.showerror("Error", "File no longer exists on disk.")
             
        old_dir, old_name = os.path.split(old_path)
        new_name = tk.simpledialog.askstring("Rename File", "Enter new file name:", initialvalue=old_name)
        if new_name and new_name != old_name:
            new_path = os.path.join(old_dir, new_name)
            try:
                os.rename(old_path, new_path)
                self.found_files[idx]["path"] = new_path
                self.found_files[idx]["name"] = new_name
                vals = list(self.tree.item(item[0], "values"))
                vals[1], vals[2] = new_name, new_path
                self.tree.item(item[0], values=vals)
                
                self.cursor.execute("UPDATE files SET name=?, path=? WHERE path=?", (new_name, new_path, old_path))
                self.conn.commit()
                messagebox.showinfo("Success", "File renamed successfully.")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to rename:\n{e}")

    def delete_single_file(self):
        item = self.tree.selection()
        if not item: return
        idx = int(item[0])
        path = self.found_files[idx]["path"]
        
        if not os.path.exists(path):
            self.tree.delete(item[0])
            self.cursor.execute("DELETE FROM files WHERE path=?", (path,))
            self.conn.commit()
            return messagebox.showerror("Error", "File does not exist on disk. It was removed from your sync index.")
            
        if messagebox.askyesno("Confirm Delete", f"Are you sure you want to delete this file?\n\n{path}"):
            try:
                os.remove(path)
                self.tree.delete(item[0])
                self.found_files[idx]["selected"] = False
                
                self.cursor.execute("DELETE FROM files WHERE path=?", (path,))
                self.conn.commit()
                messagebox.showinfo("Success", "File deleted successfully.")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to delete:\n{e}")

    # -------- BULK ACTIONS --------
    def find_duplicates(self):
        if not self.found_files: return
        name_counts = {}
        for f in self.found_files:
            lname = f["name"].lower()
            name_counts[lname] = name_counts.get(lname, 0) + 1
            
        dupe_count = 0
        for i, f in enumerate(self.found_files):
            if name_counts[f["name"].lower()] > 1 and self.tree.exists(str(i)):
                self.tree.item(str(i), tags=("duplicate",))
                dupe_count += 1
                
        self.lbl_status.config(text=f"Found {dupe_count} duplicate files in current results (highlighted in red).")
        if dupe_count > 0:
            messagebox.showinfo("Duplicates Found", f"{dupe_count} files in your search branch share identical names. Check red rows.")
        else:
            messagebox.showinfo("No Duplicates", "No duplicate file names found in the current results.")

    def get_selected_items(self):
        return [(i, f) for i, f in enumerate(self.found_files) if f["selected"] and self.tree.exists(str(i))]

    def download_selected(self):
        selected = self.get_selected_items()
        if not selected:
            return messagebox.showinfo("Info", "No files selected. Click the checkbox column for the files you wish to download.")
            
        dest_dir = filedialog.askdirectory(title="Select Destination Folder")
        if not dest_dir: return
        
        # REMOTE NETWORK DOWNLOAD
        if self.network_mode == "CLIENT":
            success = 0
            for _, f in selected:
                remote_path = f["path"]
                local_dst = os.path.join(dest_dir, f["name"])
                try:
                    send_json(self.client_worker.conn, {"action": "download", "path": remote_path})
                    
                    resp_line = recv_line(self.client_worker.conn)
                    if not resp_line: continue
                    
                    resp = json.loads(resp_line)
                    if resp.get("status") != "ok":
                        print(f"Error downloading {remote_path}: {resp.get('message')}")
                        continue
                        
                    file_size = resp.get("file_size", 0)
                    received = 0
                    
                    # Receive exactly file_size bytes
                    with open(local_dst, "wb") as out_f:
                        while received < file_size:
                            chunk_size = min(4096, file_size - received)
                            chunk = self.client_worker.conn.recv(chunk_size)
                            if not chunk: break
                            out_f.write(chunk)
                            received += len(chunk)
                            
                    if received == file_size:
                        success += 1
                except Exception as e:
                    print(f"Network Download error: {e}")
                    
            messagebox.showinfo("Remote Download Complete", f"Successfully synced {success} out of {len(selected)} remote files to your folder.")
            return

        # DEFAULT LOCAL DOWNLOAD / COPY
        success = 0
        for _, f in selected:
            if os.path.exists(f["path"]):
                try:
                    shutil.copy2(f["path"], dest_dir)
                    success += 1
                except Exception as e:
                    print(f"Error copying {f['path']}: {e}")
                
        messagebox.showinfo("Download Complete", f"Successfully copied {success} out of {len(selected)} files.")

    def delete_selected(self):
        if self.network_mode == "CLIENT":
            return messagebox.showwarning("Permission Denied", "Bulk File Deletion is disabled in Remote Client Mode for safety.")
            
        selected = self.get_selected_items()
        if not selected: return messagebox.showinfo("Info", "No files selected.")
            
        if messagebox.askyesno("Confirm Bulk Delete", f"You are about to delete {len(selected)} selected files.\nThis action cannot be undone. Proceed?"):
            deleted = 0
            for idx, f in selected:
                try:
                    if os.path.exists(f["path"]):
                        os.remove(f["path"])
                    self.tree.delete(str(idx))
                    self.found_files[idx]["selected"] = False
                    
                    self.cursor.execute("DELETE FROM files WHERE path=?", (f["path"],))
                    deleted += 1
                except Exception as e:
                    print(f"Error deleting {f['path']}: {e}")
            
            self.conn.commit()
            messagebox.showinfo("Delete Complete", f"Deleted {deleted} files.")

    def move_selected(self):
        if self.network_mode == "CLIENT":
            return messagebox.showwarning("Permission Denied", "Moving files is disabled in Remote Client Mode.")
            
        selected = self.get_selected_items()
        if not selected: return messagebox.showinfo("Info", "No files selected.")
            
        dest_dir = filedialog.askdirectory(title="Select Destination Folder")
        if not dest_dir: return
            
        moved = 0
        for idx, f in selected:
            if not os.path.exists(f["path"]): continue
            try:
                new_path = os.path.join(dest_dir, f["name"])
                shutil.move(f["path"], dest_dir)
                old_path = f["path"]
                f["path"] = new_path
                
                vals = list(self.tree.item(str(idx), "values"))
                vals[2] = new_path
                self.tree.item(str(idx), values=vals)
                
                self.cursor.execute("UPDATE files SET path=? WHERE path=?", (new_path, old_path))
                moved += 1
            except Exception as e:
                print(f"Error moving {f['path']}: {e}")
                
        self.conn.commit()
        messagebox.showinfo("Move Complete", f"Moved {moved} files successfully.")

    def rename_selected(self):
        if self.network_mode == "CLIENT":
            return messagebox.showwarning("Permission Denied", "Bulk Renaming is disabled in Remote Client Mode.")
            
        selected = self.get_selected_items()
        if not selected: return messagebox.showinfo("Info", "No files selected.")
            
        prefix = tk.simpledialog.askstring("Bulk Rename", "Enter prefix to add (leave blank for none):")
        if prefix is None: return
        suffix = tk.simpledialog.askstring("Bulk Rename", "Enter suffix to add before extension (leave blank for none):")
        if suffix is None: return
        
        renamed = 0
        for idx, f in selected:
            old_path = f["path"]
            if not os.path.exists(old_path): continue
            
            old_dir, old_name = os.path.split(old_path)
            name_part, ext_part = os.path.splitext(old_name)
            
            new_name = f"{prefix}{name_part}{suffix}{ext_part}"
            if new_name != old_name:
                new_path = os.path.join(old_dir, new_name)
                try:
                    os.rename(old_path, new_path)
                    f["path"], f["name"] = new_path, new_name
                    
                    vals = list(self.tree.item(str(idx), "values"))
                    vals[1], vals[2] = new_name, new_path
                    self.tree.item(str(idx), values=vals)
                    
                    self.cursor.execute("UPDATE files SET name=?, path=? WHERE path=?", (new_name, new_path, old_path))
                    renamed += 1
                except Exception as e:
                    print(f"Error renaming {old_path}: {e}")
                    
        self.conn.commit()
        messagebox.showinfo("Rename Complete", f"Renamed {renamed} files successfully.")

    def export_csv(self):
        if not self.found_files: return messagebox.showinfo("Info", "There are no search results to export.")
        
        desktop = os.path.join(os.path.expanduser("~"), "Desktop")
        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv", 
            initialfile="results.csv",
            initialdir=desktop,
            title="Export to CSV",
            filetypes=[("CSV files", "*.csv")]
        )
        if not file_path: return
        
        try:
            with open(file_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(["File Name", "Full File Path", "Date & Time", "Size"])
                for child in self.tree.get_children():
                    vals = self.tree.item(child, "values")
                    writer.writerow([vals[1], vals[2], vals[3], vals[4]])
            messagebox.showinfo("Success", f"Data exported successfully to:\n{file_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export CSV:\n{e}")

if __name__ == "__main__":
    app = FileFinderPro()
    app.mainloop()
