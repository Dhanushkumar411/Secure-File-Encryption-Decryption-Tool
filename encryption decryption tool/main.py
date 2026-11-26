"""
Secure File Encryption and Decryption Tool
Main entry point for launching the GUI application.
"""

import sys
import tkinter as tk
from tkinter import messagebox

try:
    from gui import SecureCryptoApp
except ImportError as e:
    print(f"Error importing modules: {e}")
    sys.exit(1)


def main():
    root = tk.Tk()
    app = SecureCryptoApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
