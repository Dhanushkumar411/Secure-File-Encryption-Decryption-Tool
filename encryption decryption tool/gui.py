"""
Graphical User Interface (Tkinter / ttk) for Secure File Encryption & Decryption Tool
Features:
- Encrypt files using Authenticated Encryption (AES-256-GCM) with Password or Key File
- Decrypt files with authorized keys and real-time tamper detection
- Secure Key Management: generate, export, inspect, and password-protect 256-bit keys
- Password strength indicator and secure password generator
- Optional multi-pass secure file shredding
- Activity & Security Audit Log with timestamped verification records
- Multi-threaded background execution with responsive progress bar and cancel support
"""

import os
import sys
import threading
import time
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from typing import Optional

from crypto_engine import (
    AuthenticationError,
    CryptoEngine,
    CryptoEngineError,
    InvalidFileFormatError,
)
from key_manager import KeyManagementError, SecureKeyManager
from utils import (
    evaluate_password_strength,
    format_bytes,
    generate_secure_password,
    secure_shred_file,
)


class SecureCryptoApp:
    """Main application window and controller."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Secure File Encryption & Decryption Tool (AES-256-GCM)")
        self.root.geometry("820x680")
        self.root.minsize(760, 600)

        # Worker thread control
        self.active_thread: Optional[threading.Thread] = None
        self.stop_event = threading.Event()

        # Currently loaded key in memory (for key management / quick use)
        self.current_key: Optional[bytes] = None

        self._setup_styles()
        self._build_ui()
        self.log_message("Application initialized. Authenticated encryption ready (AES-256-GCM).", "INFO")

    def _setup_styles(self):
        """Configure modern ttk styles."""
        self.style = ttk.Style()
        try:
            self.style.theme_use("clam")
        except Exception:
            pass

        # Color palette
        self.colors = {
            "bg": "#f8fafc",
            "card_bg": "#ffffff",
            "primary": "#2563eb",
            "primary_hover": "#1d4ed8",
            "accent": "#0ea5e9",
            "success": "#16a34a",
            "danger": "#dc2626",
            "warning": "#d97706",
            "border": "#e2e8f0",
            "text": "#0f172a",
            "text_muted": "#64748b",
        }

        self.root.configure(bg=self.colors["bg"])

        # Configure general styles
        self.style.configure(".", background=self.colors["bg"], foreground=self.colors["text"], font=("Segoe UI", 10))
        self.style.configure("TFrame", background=self.colors["bg"])
        self.style.configure("Card.TFrame", background=self.colors["card_bg"], relief="flat")
        self.style.configure("TLabel", background=self.colors["bg"], foreground=self.colors["text"])
        self.style.configure("Card.TLabel", background=self.colors["card_bg"], foreground=self.colors["text"])
        self.style.configure("Header.TLabel", font=("Segoe UI", 14, "bold"), foreground=self.colors["text"])
        self.style.configure("SubHeader.TLabel", font=("Segoe UI", 10, "italic"), foreground=self.colors["text_muted"])
        self.style.configure("Title.TLabel", font=("Segoe UI", 16, "bold"), foreground=self.colors["primary"])

        # Notebook tabs styling
        self.style.configure("TNotebook", background=self.colors["bg"], borderwidth=0)
        self.style.configure(
            "TNotebook.Tab",
            font=("Segoe UI", 10, "bold"),
            padding=[16, 8],
            background="#e2e8f0",
            foreground=self.colors["text"]
        )
        self.style.map(
            "TNotebook.Tab",
            background=[("selected", self.colors["primary"])],
            foreground=[("selected", "#ffffff")]
        )

        # Buttons
        self.style.configure(
            "Primary.TButton",
            font=("Segoe UI", 10, "bold"),
            background=self.colors["primary"],
            foreground="#ffffff",
            padding=[12, 6]
        )
        self.style.map(
            "Primary.TButton",
            background=[("active", self.colors["primary_hover"])],
            foreground=[("active", "#ffffff")]
        )

        self.style.configure(
            "Success.TButton",
            font=("Segoe UI", 11, "bold"),
            background=self.colors["success"],
            foreground="#ffffff",
            padding=[16, 8]
        )
        self.style.map(
            "Success.TButton",
            background=[("active", "#15803d")],
            foreground=[("active", "#ffffff")]
        )

        self.style.configure(
            "Danger.TButton",
            font=("Segoe UI", 10, "bold"),
            background=self.colors["danger"],
            foreground="#ffffff",
            padding=[10, 4]
        )
        self.style.map(
            "Danger.TButton",
            background=[("active", "#b91c1c")],
            foreground=[("active", "#ffffff")]
        )

        # Progress bar
        self.style.configure(
            "TProgressbar",
            thickness=14,
            troughcolor="#e2e8f0",
            background=self.colors["primary"]
        )

    def _build_ui(self):
        """Builds the main window container with header, notebook tabs, and status."""
        main_container = ttk.Frame(self.root, padding="16")
        main_container.pack(fill=tk.BOTH, expand=True)

        # Header banner
        header_frame = ttk.Frame(main_container)
        header_frame.pack(fill=tk.X, pady=(0, 12))

        app_title = ttk.Label(
            header_frame,
            text="🛡️ Secure File Encryption & Decryption Tool",
            style="Title.TLabel"
        )
        app_title.pack(anchor="w")

        subtitle = ttk.Label(
            header_frame,
            text="Authenticated Encryption (AES-256-GCM) with OWASP PBKDF2 Key Derivation & Tamper Detection",
            style="SubHeader.TLabel"
        )
        subtitle.pack(anchor="w", pady=(2, 0))

        # Main Notebook (Tabs)
        self.notebook = ttk.Notebook(main_container)
        self.notebook.pack(fill=tk.BOTH, expand=True, pady=(6, 10))

        # Tab 1: Encrypt
        self.tab_encrypt = ttk.Frame(self.notebook, padding="14")
        self.notebook.add(self.tab_encrypt, text="  🔒 Encrypt File  ")
        self._build_encrypt_tab(self.tab_encrypt)

        # Tab 2: Decrypt
        self.tab_decrypt = ttk.Frame(self.notebook, padding="14")
        self.notebook.add(self.tab_decrypt, text="  🔓 Decrypt File  ")
        self._build_decrypt_tab(self.tab_decrypt)

        # Tab 3: Key Management
        self.tab_keys = ttk.Frame(self.notebook, padding="14")
        self.notebook.add(self.tab_keys, text="  🔑 Key Management  ")
        self._build_keys_tab(self.tab_keys)

        # Tab 4: Security & Audit Log
        self.tab_log = ttk.Frame(self.notebook, padding="14")
        self.notebook.add(self.tab_log, text="  📋 Security Log  ")
        self._build_log_tab(self.tab_log)

        # Global Bottom Status / Progress Section
        self.progress_frame = ttk.Frame(main_container, padding="6")
        self.progress_frame.pack(fill=tk.X, side=tk.BOTTOM)

        self.progress_var = tk.DoubleVar(value=0.0)
        self.progressbar = ttk.Progressbar(
            self.progress_frame,
            variable=self.progress_var,
            maximum=100.0,
            style="TProgressbar"
        )
        self.progressbar.pack(fill=tk.X, pady=(2, 4))

        status_row = ttk.Frame(self.progress_frame)
        status_row.pack(fill=tk.X)

        self.status_label = ttk.Label(status_row, text="Ready", font=("Segoe UI", 9))
        self.status_label.pack(side=tk.LEFT)

        self.btn_cancel = ttk.Button(
            status_row,
            text="Cancel",
            style="Danger.TButton",
            command=self._cancel_active_operation,
            state=tk.DISABLED
        )
        self.btn_cancel.pack(side=tk.RIGHT)

    # -------------------------------------------------------------------------
    # TAB 1: ENCRYPT
    # -------------------------------------------------------------------------
    def _build_encrypt_tab(self, parent: ttk.Frame):
        # File Selection Frame
        f_file = ttk.LabelFrame(parent, text=" 1. Select Source File ", padding="10")
        f_file.pack(fill=tk.X, pady=(0, 10))

        row1 = ttk.Frame(f_file)
        row1.pack(fill=tk.X)

        self.enc_src_entry = ttk.Entry(row1, font=("Segoe UI", 10))
        self.enc_src_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        btn_browse_src = ttk.Button(
            row1,
            text="Browse File...",
            style="Primary.TButton",
            command=self._browse_encrypt_src
        )
        btn_browse_src.pack(side=tk.RIGHT)

        self.enc_file_info_lbl = ttk.Label(
            f_file,
            text="No file selected.",
            foreground=self.colors["text_muted"],
            font=("Segoe UI", 9)
        )
        self.enc_file_info_lbl.pack(anchor="w", pady=(4, 0))

        # Key Mode Frame
        f_mode = ttk.LabelFrame(parent, text=" 2. Choose Key Protection Method ", padding="10")
        f_mode.pack(fill=tk.X, pady=(0, 10))

        self.enc_mode_var = tk.StringVar(value="password")

        mode_row = ttk.Frame(f_mode)
        mode_row.pack(fill=tk.X, pady=(0, 6))

        rb_pass = ttk.Radiobutton(
            mode_row,
            text="🔑 Password-Based (PBKDF2-HMAC-SHA256, 600,000 iterations)",
            variable=self.enc_mode_var,
            value="password",
            command=self._toggle_enc_mode
        )
        rb_pass.pack(side=tk.LEFT, padx=(0, 20))

        rb_keyfile = ttk.Radiobutton(
            mode_row,
            text="📁 256-Bit Key File (.key)",
            variable=self.enc_mode_var,
            value="keyfile",
            command=self._toggle_enc_mode
        )
        rb_keyfile.pack(side=tk.LEFT)

        # Dynamic Key Configuration Containers
        # 2A: Password Inputs
        self.enc_pass_frame = ttk.Frame(f_mode)
        self.enc_pass_frame.pack(fill=tk.X, pady=(4, 0))

        p_row1 = ttk.Frame(self.enc_pass_frame)
        p_row1.pack(fill=tk.X, pady=(2, 4))
        ttk.Label(p_row1, text="Encryption Password:", width=18).pack(side=tk.LEFT)
        self.enc_pass_entry = ttk.Entry(p_row1, show="●", font=("Segoe UI", 10))
        self.enc_pass_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        self.enc_pass_entry.bind("<KeyRelease>", self._on_enc_password_change)

        self.enc_pass_show_btn = ttk.Button(
            p_row1,
            text="👁 Show",
            width=8,
            command=lambda: self._toggle_password_visibility(self.enc_pass_entry, self.enc_pass_show_btn)
        )
        self.enc_pass_show_btn.pack(side=tk.RIGHT)

        p_row2 = ttk.Frame(self.enc_pass_frame)
        p_row2.pack(fill=tk.X, pady=(2, 4))
        ttk.Label(p_row2, text="Confirm Password:", width=18).pack(side=tk.LEFT)
        self.enc_pass_confirm_entry = ttk.Entry(p_row2, show="●", font=("Segoe UI", 10))
        self.enc_pass_confirm_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        btn_gen_pass = ttk.Button(
            p_row2,
            text="🎲 Generate",
            width=10,
            command=self._generate_and_fill_password
        )
        btn_gen_pass.pack(side=tk.RIGHT)

        # Password Strength Bar
        p_strength_row = ttk.Frame(self.enc_pass_frame)
        p_strength_row.pack(fill=tk.X, pady=(2, 0))
        ttk.Label(p_strength_row, text="Password Strength:", width=18).pack(side=tk.LEFT)
        self.strength_canvas = tk.Canvas(p_strength_row, height=8, bg="#e2e8f0", highlightthickness=0)
        self.strength_canvas.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        self.strength_label = ttk.Label(p_strength_row, text="Empty", width=12, font=("Segoe UI", 9, "bold"))
        self.strength_label.pack(side=tk.RIGHT)

        # 2B: Key File Inputs (initially hidden)
        self.enc_keyfile_frame = ttk.Frame(f_mode)
        k_row1 = ttk.Frame(self.enc_keyfile_frame)
        k_row1.pack(fill=tk.X, pady=(2, 4))
        ttk.Label(k_row1, text="Selected Key File:", width=18).pack(side=tk.LEFT)
        self.enc_key_entry = ttk.Entry(k_row1, font=("Segoe UI", 10))
        self.enc_key_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        btn_browse_key = ttk.Button(
            k_row1,
            text="Browse Key...",
            command=self._browse_encrypt_key
        )
        btn_browse_key.pack(side=tk.RIGHT)

        self.enc_key_info_lbl = ttk.Label(
            self.enc_keyfile_frame,
            text="No key file selected. You can create one in the Key Management tab.",
            foreground=self.colors["text_muted"],
            font=("Segoe UI", 9)
        )
        self.enc_key_info_lbl.pack(anchor="w")

        # Destination & Options Frame
        f_dest = ttk.LabelFrame(parent, text=" 3. Output & Options ", padding="10")
        f_dest.pack(fill=tk.X, pady=(0, 12))

        d_row1 = ttk.Frame(f_dest)
        d_row1.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(d_row1, text="Encrypted Destination:", width=18).pack(side=tk.LEFT)
        self.enc_dest_entry = ttk.Entry(d_row1, font=("Segoe UI", 10))
        self.enc_dest_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        btn_browse_dest = ttk.Button(
            d_row1,
            text="Browse Dest...",
            command=self._browse_encrypt_dest
        )
        btn_browse_dest.pack(side=tk.RIGHT)

        self.shred_original_var = tk.BooleanVar(value=False)
        cb_shred = ttk.Checkbutton(
            f_dest,
            text="🗑️ Securely shred (multi-pass overwrite) original file after successful encryption",
            variable=self.shred_original_var
        )
        cb_shred.pack(anchor="w")

        # Big Encrypt Button
        self.btn_run_encrypt = ttk.Button(
            parent,
            text="🔒 Encrypt File with Authenticated AES-256-GCM",
            style="Success.TButton",
            command=self._start_encryption
        )
        self.btn_run_encrypt.pack(fill=tk.X, ipady=4)

    def _toggle_enc_mode(self):
        mode = self.enc_mode_var.get()
        if mode == "password":
            self.enc_keyfile_frame.pack_forget()
            self.enc_pass_frame.pack(fill=tk.X, pady=(4, 0))
        else:
            self.enc_pass_frame.pack_forget()
            self.enc_keyfile_frame.pack(fill=tk.X, pady=(4, 0))

    def _on_enc_password_change(self, event=None):
        password = self.enc_pass_entry.get()
        score, label, color = evaluate_password_strength(password)
        self.strength_label.configure(text=label, foreground=color)

        # Draw meter on canvas
        self.strength_canvas.delete("all")
        width = self.strength_canvas.winfo_width()
        if width <= 1:
            width = 300
        fill_width = (score / 4.0) * width if score > 0 else 0
        self.strength_canvas.create_rectangle(0, 0, fill_width, 8, fill=color, outline="")

    def _generate_and_fill_password(self):
        new_pwd = generate_secure_password(length=22, include_symbols=True)
        self.enc_pass_entry.delete(0, tk.END)
        self.enc_pass_entry.insert(0, new_pwd)
        self.enc_pass_confirm_entry.delete(0, tk.END)
        self.enc_pass_confirm_entry.insert(0, new_pwd)
        self._on_enc_password_change()
        self.root.clipboard_clear()
        self.root.clipboard_append(new_pwd)
        messagebox.showinfo(
            "Password Generated",
            f"A strong 22-character password has been generated and copied to your clipboard!\n\nPassword: {new_pwd}\n\nPlease store it securely!"
        )

    def _browse_encrypt_src(self):
        path = filedialog.askopenfilename(title="Select File to Encrypt")
        if path:
            self.enc_src_entry.delete(0, tk.END)
            self.enc_src_entry.insert(0, path)
            size = os.path.getsize(path)
            self.enc_file_info_lbl.configure(
                text=f"File: {os.path.basename(path)}  |  Size: {format_bytes(size)}"
            )
            # Suggest destination: path + ".sfed"
            default_dest = path + ".sfed"
            self.enc_dest_entry.delete(0, tk.END)
            self.enc_dest_entry.insert(0, default_dest)

    def _browse_encrypt_key(self):
        path = filedialog.askopenfilename(
            title="Select 256-Bit Key File",
            filetypes=[("SFED Key Files", "*.key;*.sfedkey;*.json"), ("All Files", "*.*")]
        )
        if path:
            self._load_and_set_enc_key(path)

    def _load_and_set_enc_key(self, path: str):
        try:
            key, meta = SecureKeyManager.load_key_from_file(path)
            self.enc_key_entry.delete(0, tk.END)
            self.enc_key_entry.insert(0, path)
            fp = meta.get("fingerprint", SecureKeyManager.get_key_fingerprint(key))
            self.enc_key_info_lbl.configure(
                text=f"Loaded Key ID: {meta.get('key_id', 'RAW')}  |  Fingerprint: {fp[:23]}...",
                foreground=self.colors["success"]
            )
        except KeyManagementError as e:
            if "password-protected" in str(e):
                pwd = self._ask_key_password_dialog()
                if pwd:
                    try:
                        key, meta = SecureKeyManager.load_key_from_file(path, password=pwd)
                        self.enc_key_entry.delete(0, tk.END)
                        self.enc_key_entry.insert(0, path)
                        fp = meta.get("fingerprint", SecureKeyManager.get_key_fingerprint(key))
                        self.enc_key_info_lbl.configure(
                            text=f"Unlocked Key ID: {meta.get('key_id')}  |  Fingerprint: {fp[:23]}...",
                            foreground=self.colors["success"]
                        )
                    except Exception as err:
                        messagebox.showerror("Key Unlock Failed", str(err))
            else:
                messagebox.showerror("Error Loading Key File", str(e))

    def _browse_encrypt_dest(self):
        path = filedialog.asksaveasfilename(
            title="Select Encrypted File Destination",
            defaultextension=".sfed",
            filetypes=[("SFED Encrypted Files", "*.sfed"), ("All Files", "*.*")]
        )
        if path:
            self.enc_dest_entry.delete(0, tk.END)
            self.enc_dest_entry.insert(0, path)

    # -------------------------------------------------------------------------
    # TAB 2: DECRYPT
    # -------------------------------------------------------------------------
    def _build_decrypt_tab(self, parent: ttk.Frame):
        # File Selection Frame
        f_file = ttk.LabelFrame(parent, text=" 1. Select Encrypted File (.sfed) ", padding="10")
        f_file.pack(fill=tk.X, pady=(0, 10))

        row1 = ttk.Frame(f_file)
        row1.pack(fill=tk.X)

        self.dec_src_entry = ttk.Entry(row1, font=("Segoe UI", 10))
        self.dec_src_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        btn_browse_dec_src = ttk.Button(
            row1,
            text="Browse .sfed...",
            style="Primary.TButton",
            command=self._browse_decrypt_src
        )
        btn_browse_dec_src.pack(side=tk.RIGHT)

        # Header metadata card
        self.dec_meta_card = ttk.Frame(f_file, padding="6", style="Card.TFrame")
        self.dec_meta_card.pack(fill=tk.X, pady=(6, 0))

        self.dec_meta_lbl = ttk.Label(
            self.dec_meta_card,
            text="Select an encrypted file to inspect authenticated metadata.",
            foreground=self.colors["text_muted"],
            font=("Segoe UI", 9)
        )
        self.dec_meta_lbl.pack(anchor="w")

        # Decryption Key / Password Frame
        f_key = ttk.LabelFrame(parent, text=" 2. Authorized Key / Password ", padding="10")
        f_key.pack(fill=tk.X, pady=(0, 10))

        self.dec_mode_var = tk.StringVar(value="password")

        mode_row = ttk.Frame(f_key)
        mode_row.pack(fill=tk.X, pady=(0, 6))

        rb_dec_pass = ttk.Radiobutton(
            mode_row,
            text="🔑 Password",
            variable=self.dec_mode_var,
            value="password",
            command=self._toggle_dec_mode
        )
        rb_dec_pass.pack(side=tk.LEFT, padx=(0, 20))

        rb_dec_keyfile = ttk.Radiobutton(
            mode_row,
            text="📁 Key File (.key)",
            variable=self.dec_mode_var,
            value="keyfile",
            command=self._toggle_dec_mode
        )
        rb_dec_keyfile.pack(side=tk.LEFT)

        # Password Input for Decrypt
        self.dec_pass_frame = ttk.Frame(f_key)
        self.dec_pass_frame.pack(fill=tk.X, pady=(4, 0))

        dp_row = ttk.Frame(self.dec_pass_frame)
        dp_row.pack(fill=tk.X)
        ttk.Label(dp_row, text="Enter Password:", width=18).pack(side=tk.LEFT)
        self.dec_pass_entry = ttk.Entry(dp_row, show="●", font=("Segoe UI", 10))
        self.dec_pass_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        self.dec_pass_show_btn = ttk.Button(
            dp_row,
            text="👁 Show",
            width=8,
            command=lambda: self._toggle_password_visibility(self.dec_pass_entry, self.dec_pass_show_btn)
        )
        self.dec_pass_show_btn.pack(side=tk.RIGHT)

        # Key File Input for Decrypt
        self.dec_keyfile_frame = ttk.Frame(f_key)
        dk_row = ttk.Frame(self.dec_keyfile_frame)
        dk_row.pack(fill=tk.X)
        ttk.Label(dk_row, text="Select Key File:", width=18).pack(side=tk.LEFT)
        self.dec_key_entry = ttk.Entry(dk_row, font=("Segoe UI", 10))
        self.dec_key_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        btn_browse_dec_key = ttk.Button(
            dk_row,
            text="Browse Key...",
            command=self._browse_decrypt_key
        )
        btn_browse_dec_key.pack(side=tk.RIGHT)

        # Destination Frame
        f_dest = ttk.LabelFrame(parent, text=" 3. Decrypted Output Destination ", padding="10")
        f_dest.pack(fill=tk.X, pady=(0, 12))

        dd_row = ttk.Frame(f_dest)
        dd_row.pack(fill=tk.X)
        ttk.Label(dd_row, text="Save Plaintext To:", width=18).pack(side=tk.LEFT)
        self.dec_dest_entry = ttk.Entry(dd_row, font=("Segoe UI", 10))
        self.dec_dest_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        btn_browse_dec_dest = ttk.Button(
            dd_row,
            text="Browse Dest...",
            command=self._browse_decrypt_dest
        )
        btn_browse_dec_dest.pack(side=tk.RIGHT)

        # Big Decrypt Button
        self.btn_run_decrypt = ttk.Button(
            parent,
            text="🔓 Decrypt & Verify Authenticated Integrity",
            style="Primary.TButton",
            command=self._start_decryption
        )
        self.btn_run_decrypt.pack(fill=tk.X, ipady=4)

    def _toggle_dec_mode(self):
        mode = self.dec_mode_var.get()
        if mode == "password":
            self.dec_keyfile_frame.pack_forget()
            self.dec_pass_frame.pack(fill=tk.X, pady=(4, 0))
        else:
            self.dec_pass_frame.pack_forget()
            self.dec_keyfile_frame.pack(fill=tk.X, pady=(4, 0))

    def _browse_decrypt_src(self):
        path = filedialog.askopenfilename(
            title="Select Encrypted File to Decrypt",
            filetypes=[("SFED Encrypted Files", "*.sfed"), ("All Files", "*.*")]
        )
        if path:
            self.dec_src_entry.delete(0, tk.END)
            self.dec_src_entry.insert(0, path)

            # Safely inspect header to pre-populate details
            try:
                info = CryptoEngine.inspect_file(path)
                mode = info["mode"]
                orig_fn = info["original_filename"]
                p_size = format_bytes(info["total_plaintext_size"])
                e_size = format_bytes(info["file_size"])

                self.dec_meta_lbl.configure(
                    text=f"Original File: {orig_fn}  |  Plaintext Size: {p_size}  |  Encrypted Size: {e_size}  |  Mode: {mode.upper()}",
                    foreground=self.colors["primary"]
                )

                # Auto switch mode
                if mode == "password":
                    self.dec_mode_var.set("password")
                else:
                    self.dec_mode_var.set("keyfile")
                self._toggle_dec_mode()

                # Pre-populate destination path in the same directory
                src_dir = os.path.dirname(path)
                suggested_dest = os.path.join(src_dir, orig_fn)
                if suggested_dest == path:
                    suggested_dest += ".decrypted"
                self.dec_dest_entry.delete(0, tk.END)
                self.dec_dest_entry.insert(0, suggested_dest)

            except Exception as e:
                self.dec_meta_lbl.configure(
                    text=f"Could not read header: {str(e)}",
                    foreground=self.colors["danger"]
                )

    def _browse_decrypt_key(self):
        path = filedialog.askopenfilename(
            title="Select 256-Bit Authorized Key File",
            filetypes=[("SFED Key Files", "*.key;*.sfedkey;*.json"), ("All Files", "*.*")]
        )
        if path:
            self.dec_key_entry.delete(0, tk.END)
            self.dec_key_entry.insert(0, path)

    def _browse_decrypt_dest(self):
        path = filedialog.asksaveasfilename(
            title="Select Decrypted File Destination",
            filetypes=[("All Files", "*.*")]
        )
        if path:
            self.dec_dest_entry.delete(0, tk.END)
            self.dec_dest_entry.insert(0, path)

    # -------------------------------------------------------------------------
    # TAB 3: KEY MANAGEMENT
    # -------------------------------------------------------------------------
    def _build_keys_tab(self, parent: ttk.Frame):
        # 3A: Generate Key
        f_gen = ttk.LabelFrame(parent, text=" Generate New 256-Bit Cryptographic Master Key ", padding="10")
        f_gen.pack(fill=tk.X, pady=(0, 10))

        gen_row = ttk.Frame(f_gen)
        gen_row.pack(fill=tk.X, pady=(0, 8))

        btn_gen = ttk.Button(
            gen_row,
            text="✨ Generate 256-Bit Key",
            style="Primary.TButton",
            command=self._generate_new_key
        )
        btn_gen.pack(side=tk.LEFT, padx=(0, 10))

        ttk.Label(
            gen_row,
            text="Generates 32 cryptographically secure random bytes via secrets.token_bytes(32).",
            foreground=self.colors["text_muted"]
        ).pack(side=tk.LEFT)

        # Key details display
        f_details = ttk.Frame(f_gen)
        f_details.pack(fill=tk.X, pady=(4, 0))

        row_id = ttk.Frame(f_details)
        row_id.pack(fill=tk.X, pady=2)
        ttk.Label(row_id, text="Key ID (Short):", width=18, font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT)
        self.lbl_key_id = ttk.Label(row_id, text="None", font=("Consolas", 10))
        self.lbl_key_id.pack(side=tk.LEFT)

        row_fp = ttk.Frame(f_details)
        row_fp.pack(fill=tk.X, pady=2)
        ttk.Label(row_fp, text="SHA-256 Fingerprint:", width=18, font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT)
        self.lbl_key_fp = ttk.Label(row_fp, text="None", font=("Consolas", 9))
        self.lbl_key_fp.pack(side=tk.LEFT)

        row_b64 = ttk.Frame(f_details)
        row_b64.pack(fill=tk.X, pady=2)
        ttk.Label(row_b64, text="Base64 Key:", width=18, font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT)
        self.ent_key_b64 = ttk.Entry(row_b64, font=("Consolas", 9), state="readonly")
        self.ent_key_b64.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        btn_copy_b64 = ttk.Button(
            row_b64,
            text="📋 Copy",
            width=8,
            command=self._copy_b64_key
        )
        btn_copy_b64.pack(side=tk.RIGHT)

        # Save Key Options
        f_save = ttk.Frame(f_gen)
        f_save.pack(fill=tk.X, pady=(8, 0))

        self.protect_key_var = tk.BooleanVar(value=False)
        cb_protect = ttk.Checkbutton(
            f_save,
            text="🔒 Password-protect exported key file (AES-GCM wrap)",
            variable=self.protect_key_var,
            command=self._toggle_protect_key_entry
        )
        cb_protect.pack(anchor="w")

        self.key_protect_pass_frame = ttk.Frame(f_save)
        kpp_row = ttk.Frame(self.key_protect_pass_frame)
        kpp_row.pack(fill=tk.X, pady=(4, 6))
        ttk.Label(kpp_row, text="Unlock Password:", width=18).pack(side=tk.LEFT)
        self.ent_key_protect_pass = ttk.Entry(kpp_row, show="●", font=("Segoe UI", 10))
        self.ent_key_protect_pass.pack(side=tk.LEFT, fill=tk.X, expand=True)

        btn_save_key = ttk.Button(
            f_save,
            text="💾 Save Master Key to File (.key)",
            style="Success.TButton",
            command=self._save_key_file
        )
        btn_save_key.pack(anchor="w", pady=(6, 0))

        # 3B: Inspect Existing Key File
        f_inspect = ttk.LabelFrame(parent, text=" Inspect & Verify Existing Key File ", padding="10")
        f_inspect.pack(fill=tk.X, pady=(10, 0))

        insp_row = ttk.Frame(f_inspect)
        insp_row.pack(fill=tk.X, pady=(0, 6))

        btn_load_key = ttk.Button(
            insp_row,
            text="📂 Load & Validate Key File...",
            style="Primary.TButton",
            command=self._inspect_key_file
        )
        btn_load_key.pack(side=tk.LEFT, padx=(0, 10))

        self.lbl_inspect_status = ttk.Label(
            f_inspect,
            text="No key file loaded.",
            foreground=self.colors["text_muted"],
            font=("Segoe UI", 9)
        )
        self.lbl_inspect_status.pack(anchor="w")

    def _toggle_protect_key_entry(self):
        if self.protect_key_var.get():
            self.key_protect_pass_frame.pack(fill=tk.X)
        else:
            self.key_protect_pass_frame.pack_forget()

    def _generate_new_key(self):
        key = SecureKeyManager.generate_random_key()
        self.current_key = key
        short_id = SecureKeyManager.get_short_key_id(key)
        fp = SecureKeyManager.get_key_fingerprint(key)
        b64 = SecureKeyManager.key_to_base64(key)

        self.lbl_key_id.configure(text=short_id, foreground=self.colors["primary"])
        self.lbl_key_fp.configure(text=fp)
        self.ent_key_b64.configure(state="normal")
        self.ent_key_b64.delete(0, tk.END)
        self.ent_key_b64.insert(0, b64)
        self.ent_key_b64.configure(state="readonly")

        self.log_message(f"Generated new 256-bit key. ID: {short_id}, Fingerprint: {fp[:23]}...", "SUCCESS")

    def _copy_b64_key(self):
        val = self.ent_key_b64.get()
        if val:
            self.root.clipboard_clear()
            self.root.clipboard_append(val)
            messagebox.showinfo("Copied", "Base64 key string copied to clipboard!")

    def _save_key_file(self):
        if not self.current_key:
            messagebox.showwarning("No Key", "Please generate a key first.")
            return

        path = filedialog.asksaveasfilename(
            title="Save Key File",
            defaultextension=".key",
            filetypes=[("SFED Key Files", "*.key"), ("JSON Key Files", "*.json"), ("All Files", "*.*")]
        )
        if not path:
            return

        protect_pwd = None
        if self.protect_key_var.get():
            protect_pwd = self.ent_key_protect_pass.get()
            if not protect_pwd:
                messagebox.showerror("Password Required", "Please enter a password to protect the key file.")
                return

        try:
            meta = SecureKeyManager.save_key_to_file(
                self.current_key,
                path,
                description="Master Encryption Key",
                protect_password=protect_pwd
            )
            self.log_message(
                f"Saved key file: {os.path.basename(path)} (Encrypted: {meta['is_encrypted']})",
                "SUCCESS"
            )
            messagebox.showinfo(
                "Key Saved",
                f"Key successfully saved to:\n{path}\n\nFingerprint: {meta['fingerprint']}"
            )
        except Exception as e:
            messagebox.showerror("Save Error", str(e))

    def _inspect_key_file(self):
        path = filedialog.askopenfilename(
            title="Select Key File to Inspect",
            filetypes=[("SFED Key Files", "*.key;*.sfedkey;*.json"), ("All Files", "*.*")]
        )
        if not path:
            return

        try:
            key, meta = SecureKeyManager.load_key_from_file(path)
            self._display_inspected_key(path, key, meta)
        except KeyManagementError as e:
            if "password-protected" in str(e):
                pwd = self._ask_key_password_dialog()
                if pwd:
                    try:
                        key, meta = SecureKeyManager.load_key_from_file(path, password=pwd)
                        self._display_inspected_key(path, key, meta)
                    except Exception as err:
                        messagebox.showerror("Unlock Failed", str(err))
            else:
                messagebox.showerror("Invalid Key File", str(e))

    def _display_inspected_key(self, path: str, key: bytes, meta: dict):
        fp = meta.get("fingerprint", SecureKeyManager.get_key_fingerprint(key))
        kid = meta.get("key_id", SecureKeyManager.get_short_key_id(key))
        is_enc = meta.get("is_encrypted", False)
        fmt = meta.get("format", "JSON")

        info_text = (
            f"File: {os.path.basename(path)}\n"
            f"Format: {fmt}  |  Key ID: {kid}  |  Encrypted on disk: {'Yes' if is_enc else 'No'}\n"
            f"Fingerprint: {fp}\n"
            f"Status: VALID & AUTHORIZED 256-BIT KEY"
        )
        self.lbl_inspect_status.configure(text=info_text, foreground=self.colors["success"])
        self.current_key = key
        self.lbl_key_id.configure(text=kid, foreground=self.colors["primary"])
        self.lbl_key_fp.configure(text=fp)
        self.ent_key_b64.configure(state="normal")
        self.ent_key_b64.delete(0, tk.END)
        self.ent_key_b64.insert(0, SecureKeyManager.key_to_base64(key))
        self.ent_key_b64.configure(state="readonly")
        self.log_message(f"Inspected and validated key file: {os.path.basename(path)} (Key ID: {kid})", "INFO")

    def _ask_key_password_dialog(self) -> Optional[str]:
        """Prompts user for key unlock password."""
        dialog = tk.Toplevel(self.root)
        dialog.title("Unlock Protected Key File")
        dialog.geometry("380x150")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)

        ttk.Label(dialog, text="Enter password to unlock this protected key file:").pack(pady=(16, 8), padx=16, anchor="w")
        ent = ttk.Entry(dialog, show="●", font=("Segoe UI", 10))
        ent.pack(fill=tk.X, padx=16, pady=(0, 12))
        ent.focus()

        result = [None]

        def on_ok():
            result[0] = ent.get()
            dialog.destroy()

        def on_cancel():
            dialog.destroy()

        btn_row = ttk.Frame(dialog)
        btn_row.pack(fill=tk.X, padx=16)
        ttk.Button(btn_row, text="Unlock", style="Primary.TButton", command=on_ok).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(btn_row, text="Cancel", command=on_cancel).pack(side=tk.RIGHT)

        dialog.wait_window()
        return result[0]

    # -------------------------------------------------------------------------
    # TAB 4: AUDIT LOG
    # -------------------------------------------------------------------------
    def _build_log_tab(self, parent: ttk.Frame):
        btn_row = ttk.Frame(parent)
        btn_row.pack(fill=tk.X, pady=(0, 6))

        btn_clear = ttk.Button(btn_row, text="Clear Log", command=self._clear_log)
        btn_clear.pack(side=tk.LEFT, padx=(0, 8))

        btn_export = ttk.Button(btn_row, text="💾 Export Log...", command=self._export_log)
        btn_export.pack(side=tk.LEFT)

        self.log_text = ScrolledText(parent, wrap=tk.WORD, font=("Consolas", 9), bg="#ffffff")
        self.log_text.pack(fill=tk.BOTH, expand=True)

        # Configure color tags
        self.log_text.tag_config("INFO", foreground="#2563eb")
        self.log_text.tag_config("SUCCESS", foreground="#16a34a", font=("Consolas", 9, "bold"))
        self.log_text.tag_config("WARNING", foreground="#d97706")
        self.log_text.tag_config("ERROR", foreground="#dc2626", font=("Consolas", 9, "bold"))
        self.log_text.tag_config("TIME", foreground="#64748b")

    def log_message(self, message: str, level: str = "INFO"):
        """Thread-safe logging method."""
        def _append():
            timestamp = datetime.now().strftime("[%H:%M:%S]")
            self.log_text.insert(tk.END, f"{timestamp} ", "TIME")
            self.log_text.insert(tk.END, f"[{level}] ", level)
            self.log_text.insert(tk.END, f"{message}\n")
            self.log_text.see(tk.END)

        if threading.current_thread() is threading.main_thread():
            _append()
        else:
            self.root.after(0, _append)

    def _clear_log(self):
        self.log_text.delete("1.0", tk.END)

    def _export_log(self):
        path = filedialog.asksaveasfilename(
            title="Export Log File",
            defaultextension=".txt",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")]
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.log_text.get("1.0", tk.END))
            messagebox.showinfo("Exported", f"Log saved to {path}")

    # -------------------------------------------------------------------------
    # WORKER / THREADING & ACTIONS
    # -------------------------------------------------------------------------
    def _toggle_password_visibility(self, entry: ttk.Entry, btn: ttk.Button):
        if entry.cget("show") == "":
            entry.configure(show="●")
            btn.configure(text="👁 Show")
        else:
            entry.configure(show="")
            btn.configure(text="🔒 Hide")

    def _set_ui_busy(self, is_busy: bool, operation_name: str = ""):
        """Enables/disables UI controls during worker operations."""
        state = tk.DISABLED if is_busy else tk.NORMAL
        self.btn_run_encrypt.configure(state=state)
        self.btn_run_decrypt.configure(state=state)
        self.btn_cancel.configure(state=tk.NORMAL if is_busy else tk.DISABLED)

        if is_busy:
            self.progress_var.set(0.0)
            self.status_label.configure(text=f"{operation_name} in progress...")
        else:
            self.status_label.configure(text="Ready")

    def _update_progress(self, current: int, total: int):
        """Thread-safe progress updater."""
        def _apply():
            if total > 0:
                pct = (current / total) * 100.0
                self.progress_var.set(pct)
                self.status_label.configure(
                    text=f"Processing: {pct:.1f}% ({format_bytes(current)} / {format_bytes(total)})"
                )
            else:
                self.progress_var.set(100.0)
                self.status_label.configure(text="Processing complete.")

        self.root.after(0, _apply)

    def _cancel_active_operation(self):
        if self.active_thread and self.active_thread.is_alive():
            self.stop_event.set()
            self.status_label.configure(text="Cancelling operation...")
            self.log_message("Cancellation requested by user.", "WARNING")

    def _start_encryption(self):
        src = self.enc_src_entry.get().strip()
        dest = self.enc_dest_entry.get().strip()
        mode = self.enc_mode_var.get()
        shred = self.shred_original_var.get()

        if not src or not os.path.isfile(src):
            messagebox.showerror("Error", "Please select a valid source file to encrypt.")
            return

        if not dest:
            dest = src + ".sfed"
            self.enc_dest_entry.insert(0, dest)

        password = None
        key = None

        if mode == "password":
            p1 = self.enc_pass_entry.get()
            p2 = self.enc_pass_confirm_entry.get()
            if not p1:
                messagebox.showerror("Error", "Password cannot be empty.")
                return
            if p1 != p2:
                messagebox.showerror("Error", "Passwords do not match!")
                return
            password = p1
        else:
            key_path = self.enc_key_entry.get().strip()
            if not key_path or not os.path.isfile(key_path):
                messagebox.showerror("Error", "Please select an authorized key file.")
                return
            try:
                key, meta = SecureKeyManager.load_key_from_file(key_path)
            except KeyManagementError as e:
                if "password-protected" in str(e):
                    pwd = self._ask_key_password_dialog()
                    if not pwd:
                        return
                    try:
                        key, meta = SecureKeyManager.load_key_from_file(key_path, password=pwd)
                    except Exception as err:
                        messagebox.showerror("Key Unlock Failed", str(err))
                        return
                else:
                    messagebox.showerror("Key Error", str(e))
                    return

        if shred:
            confirm = messagebox.askyesno(
                "Confirm File Shredding",
                f"WARNING: The original file '{os.path.basename(src)}' will be permanently destroyed (overwritten multi-pass) after encryption!\n\nAre you sure you want to proceed?"
            )
            if not confirm:
                return

        self.stop_event.clear()
        self._set_ui_busy(True, "Encryption")
        self.log_message(f"Starting encryption for: {os.path.basename(src)} (Mode: {mode.upper()})", "INFO")

        def worker():
            t0 = time.time()
            try:
                res = CryptoEngine.encrypt_file(
                    source_path=src,
                    dest_path=dest,
                    password=password,
                    key=key,
                    progress_callback=self._update_progress,
                    stop_event=self.stop_event
                )
                elapsed = time.time() - t0

                if shred:
                    self.log_message(f"Securely shredding original file: {src}", "INFO")
                    shred_ok = secure_shred_file(src, passes=3)
                    if shred_ok:
                        self.log_message("Original file successfully shredded and deleted.", "SUCCESS")
                    else:
                        self.log_message("Warning: Original file shredding failed.", "WARNING")

                self.root.after(0, lambda: self._on_encryption_success(res, elapsed, shred))
            except Exception as e:
                self.root.after(0, lambda: self._on_crypto_failure("Encryption", e))
            finally:
                self.root.after(0, lambda: self._set_ui_busy(False))

        self.active_thread = threading.Thread(target=worker, daemon=True)
        self.active_thread.start()

    def _on_encryption_success(self, res: dict, elapsed: float, shredded: bool):
        self.progress_var.set(100.0)
        self.status_label.configure(text="Encryption completed successfully!")
        msg = (
            f"File encrypted successfully in {elapsed:.2f}s!\n\n"
            f"Original Size: {format_bytes(res['total_plaintext_size'])}\n"
            f"Encrypted Size: {format_bytes(res['encrypted_file_size'])}\n"
            f"Chunks Authenticated: {res['chunks_count']}\n"
            f"Saved to: {res['destination']}"
        )
        if shredded:
            msg += "\n\n⚠️ Original source file was securely shredded."

        self.log_message(
            f"Encrypted {os.path.basename(res['source'])} -> {os.path.basename(res['destination'])} ({res['chunks_count']} chunks) in {elapsed:.2f}s",
            "SUCCESS"
        )
        messagebox.showinfo("Encryption Successful", msg)

    def _start_decryption(self):
        src = self.dec_src_entry.get().strip()
        dest = self.dec_dest_entry.get().strip()
        mode = self.dec_mode_var.get()

        if not src or not os.path.isfile(src):
            messagebox.showerror("Error", "Please select a valid encrypted file (.sfed).")
            return

        if not dest:
            messagebox.showerror("Error", "Please specify a destination file path.")
            return

        password = None
        key = None

        if mode == "password":
            password = self.dec_pass_entry.get()
            if not password:
                messagebox.showerror("Error", "Please enter the decryption password.")
                return
        else:
            key_path = self.dec_key_entry.get().strip()
            if not key_path or not os.path.isfile(key_path):
                messagebox.showerror("Error", "Please select the authorized key file.")
                return
            try:
                key, meta = SecureKeyManager.load_key_from_file(key_path)
            except KeyManagementError as e:
                if "password-protected" in str(e):
                    pwd = self._ask_key_password_dialog()
                    if not pwd:
                        return
                    try:
                        key, meta = SecureKeyManager.load_key_from_file(key_path, password=pwd)
                    except Exception as err:
                        messagebox.showerror("Key Unlock Failed", str(err))
                        return
                else:
                    messagebox.showerror("Key Error", str(e))
                    return

        self.stop_event.clear()
        self._set_ui_busy(True, "Decryption")
        self.log_message(f"Starting decryption for: {os.path.basename(src)}", "INFO")

        def worker():
            t0 = time.time()
            try:
                res = CryptoEngine.decrypt_file(
                    source_path=src,
                    dest_path=dest,
                    password=password,
                    key=key,
                    progress_callback=self._update_progress,
                    stop_event=self.stop_event
                )
                elapsed = time.time() - t0
                self.root.after(0, lambda: self._on_decryption_success(res, elapsed))
            except AuthenticationError as e:
                self.root.after(0, lambda: self._on_auth_failure(e))
            except Exception as e:
                self.root.after(0, lambda: self._on_crypto_failure("Decryption", e))
            finally:
                self.root.after(0, lambda: self._set_ui_busy(False))

        self.active_thread = threading.Thread(target=worker, daemon=True)
        self.active_thread.start()

    def _on_decryption_success(self, res: dict, elapsed: float):
        self.progress_var.set(100.0)
        self.status_label.configure(text="Decryption & authentication successful!")
        msg = (
            f"File decrypted & verified successfully in {elapsed:.2f}s!\n\n"
            f"Original Filename: {res['original_filename']}\n"
            f"Decrypted Size: {format_bytes(res['total_plaintext_size'])}\n"
            f"Chunks Verified: {res['chunks_count']}\n"
            f"Saved to: {res['destination']}\n\n"
            "✓ All AES-256-GCM authentication tags verified. No tampering detected."
        )
        self.log_message(
            f"Decrypted {os.path.basename(res['source'])} -> {os.path.basename(res['destination'])} (Verified {res['chunks_count']} chunks) in {elapsed:.2f}s",
            "SUCCESS"
        )
        messagebox.showinfo("Decryption & Authentication Verified", msg)

    def _on_auth_failure(self, error: AuthenticationError):
        self.progress_var.set(0.0)
        self.status_label.configure(text="Authentication failed!")
        msg = (
            "🚨 AUTHENTICATION FAILED!\n\n"
            "Possible causes:\n"
            "1. Incorrect password or unauthorized key file.\n"
            "2. File has been tampered with, corrupted, or modified.\n"
            "3. Chunks were truncated, swapped, or altered in transit.\n\n"
            f"Technical Details: {str(error)}"
        )
        self.log_message(f"SECURITY ALERT: {str(error)}", "ERROR")
        messagebox.showerror("Authentication Failed", msg)

    def _on_crypto_failure(self, op: str, error: Exception):
        self.progress_var.set(0.0)
        self.status_label.configure(text=f"{op} failed.")
        self.log_message(f"{op} error: {str(error)}", "ERROR")
        messagebox.showerror(f"{op} Error", f"An error occurred during {op.lower()}:\n\n{str(error)}")
