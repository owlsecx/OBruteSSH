from __future__ import annotations
import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox, simpledialog
import os, json, csv, socket, time, threading, ipaddress, hashlib, queue, re, html as html_mod
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, List, Dict, Tuple, Set
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import paramiko
    HAVE_PARAMIKO = True
except ImportError:
    HAVE_PARAMIKO = False
    paramiko = None
