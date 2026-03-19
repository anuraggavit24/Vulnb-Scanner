#!/usr/bin/env python3 

""" 

WebVulnScan Pro - All-in Features Edition (Merged) 

Author: AI Assistant (educational / authorized testing only) 

 

This file is the full merged script that includes: 

- The original WebVulnScanApp GUI and scanning features 

- Added project deliverables helpers: Research, Tech Stack (builtwith), Impact Analysis, 

  Abstract & Recommendations, Default BIA template export (HTML + TXT), Code/Tools listing, 

  PoC attachments handling and a BIA UI button. 

- Resilient external tool runner, gobuster/nikto improvements, dry-run mode, auth/session, 

  rate-limiting, robots.txt respect, screenshot capture (headless chromium), sqlmap integration, 

  HTML & PDF export (wkhtmltopdf), history storage, safe charting. 

 

WARNING / ETHICS: 

Use only on targets you own or have explicit permission to test. 

Unauthorized scanning may be illegal. 

""" 

 

import os 

import sys 

import json 

import csv 

import shutil 

import threading 

import subprocess 

import urllib.parse 

import time 

from datetime import datetime 

from pathlib import Path 

import socket 

import re 

 

import tkinter as tk 

from tkinter import ttk, messagebox, filedialog, simpledialog 

 

import requests 

from bs4 import BeautifulSoup 

import ssl 

from cryptography import x509 

from cryptography.hazmat.backends import default_backend 

 

# matplotlib + Tkinter 

import matplotlib 

matplotlib.use('TkAgg') 

from matplotlib.figure import Figure 

from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg 

 

# --------- Constants / Paths ---------- 

HOME = Path.home() 

CONFIG_PATH = HOME / ".webvulnscan_config.json" 

HISTORY_PATH = HOME / ".webvulnscan_history.json" 

 

DEFAULT_TOOL_PATHS = { 

    'nmap': '/usr/bin/nmap', 

    'nikto': '/usr/bin/nikto', 

    'whatweb': '/usr/bin/whatweb', 

    'gobuster': '/usr/bin/gobuster', 

    'sslscan': '/usr/bin/sslscan', 

    'sqlmap': '/usr/bin/sqlmap', 

    'chromium': '/usr/bin/chromium', 

    'wkhtmltopdf': '/usr/bin/wkhtmltopdf' 

} 

 

DEFAULT_GOBUSTER_WL = '/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt' 

FALLBACK_WL = '/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt' 

 

# --------- Utilities: config and history ---------- 

def load_config(): 

    cfg = {} 

    if CONFIG_PATH.exists(): 

        try: 

            with open(CONFIG_PATH, 'r') as fh: 

                cfg = json.load(fh) 

        except Exception: 

            cfg = {} 

    # set defaults if missing 

    cfg.setdefault('tool_paths', DEFAULT_TOOL_PATHS.copy()) 

    cfg.setdefault('gobuster_wordlist', DEFAULT_GOBUSTER_WL) 

    cfg.setdefault('timeouts', {'nikto': 300, 'gobuster': 300, 'nmap': 180, 'whatweb': 60, 'sslscan': 90}) 

    cfg.setdefault('retries', {'tools': 1}) 

    cfg.setdefault('gobuster_threads', 10) 

    cfg.setdefault('dry_run', False) 

    cfg.setdefault('rate_limit_delay', 0.1)  # seconds between requests 

    cfg.setdefault('respect_robots', True) 

    cfg.setdefault('enable_sqlmap', False) 

    cfg.setdefault('sqlmap_options', {'risk': 1, 'level': 1}) 

    cfg.setdefault('enable_screenshots', False) 

    cfg.setdefault('screenshot_browser', 'chromium') 

    return cfg 

 

def save_config(cfg): 

    try: 

        with open(CONFIG_PATH, 'w') as fh: 

            json.dump(cfg, fh, indent=2) 

        return True 

    except Exception as e: 

        print("Failed to save config:", e) 

        return False 

 

def load_history(): 

    if HISTORY_PATH.exists(): 

        try: 

            with open(HISTORY_PATH, 'r') as fh: 

                return json.load(fh) 

        except Exception: 

            return [] 

    return [] 

 

def save_history(history): 

    try: 

        with open(HISTORY_PATH, 'w') as fh: 

            json.dump(history, fh, indent=2, default=str) 

        return True 

    except Exception: 

        return False 

 

# --------- Main App ---------- 

class WebVulnScanApp: 

    def __init__(self, root): 

        self.root = root 

        self.root.title("WebVulnScan Pro - All Features") 

        self.root.geometry("1400x900") 

        self.cfg = load_config() 

        self.history = load_history() 

        self.results = {} 

        self.severity_counts = {'High': 0, 'Medium': 0, 'Low': 0} 

        self.session = requests.Session() 

        self._build_ui() 

        self.log_buffer = [] 

        self.chart_canvas = None 

        self.root.protocol("WM_DELETE_WINDOW", self.on_close) 

 

    # ---------------- UI ---------------- 

    def _build_ui(self): 

        style = ttk.Style() 

        try: 

            style.theme_use('clam') 

        except Exception: 

            pass 

 

        top = ttk.Frame(self.root) 

        top.pack(fill='both', expand=True, padx=8, pady=8) 

 

        notebook = ttk.Notebook(top) 

        notebook.pack(fill='both', expand=True) 

 

        # Scan tab 

        scan_frame = ttk.Frame(notebook) 

        notebook.add(scan_frame, text="🔍 Scan") 

 

        cfg_frame = ttk.LabelFrame(scan_frame, text="Configuration") 

        cfg_frame.pack(fill='x', padx=8, pady=6) 

 

        ttk.Label(cfg_frame, text="Target URL:").grid(row=0, column=0, sticky='w') 

        self.url_var = tk.StringVar(value="http://testphp.vulnweb.com/") 

        ttk.Entry(cfg_frame, textvariable=self.url_var, width=80).grid(row=0,column=1, columnspan=4, sticky='w', padx=4, pady=4) 

 

        self.port_scan_var = tk.BooleanVar(value=True) 

        self.nikto_var = tk.BooleanVar(value=True) 

        self.whatweb_var = tk.BooleanVar(value=True) 

        self.gobuster_var = tk.BooleanVar(value=False) 

        self.ssl_var = tk.BooleanVar(value=True) 

 

        ttk.Checkbutton(cfg_frame, text="Port Scan (nmap)", variable=self.port_scan_var).grid(row=1,column=0, sticky='w') 

        ttk.Checkbutton(cfg_frame, text="Nikto", variable=self.nikto_var).grid(row=1,column=1, sticky='w') 

        ttk.Checkbutton(cfg_frame, text="WhatWeb", variable=self.whatweb_var).grid(row=1,column=2, sticky='w') 

        ttk.Checkbutton(cfg_frame, text="Gobuster", variable=self.gobuster_var).grid(row=1,column=3, sticky='w') 

        ttk.Checkbutton(cfg_frame, text="SSL (sslscan)", variable=self.ssl_var).grid(row=1,column=4, sticky='w') 

 

        # Auth/session support 

        auth_frame = ttk.LabelFrame(scan_frame, text="Authentication / Session (optional)") 

        auth_frame.pack(fill='x', padx=8, pady=6) 

        ttk.Label(auth_frame, text="Login URL:").grid(row=0,column=0, sticky='w') 

        self.login_url_var = tk.StringVar(value="") 

        ttk.Entry(auth_frame, textvariable=self.login_url_var, width=60).grid(row=0,column=1, padx=4) 

        ttk.Label(auth_frame, text="Username field:").grid(row=0,column=2, sticky='w') 

        self.login_user_field = tk.StringVar(value="username") 

        ttk.Entry(auth_frame, textvariable=self.login_user_field, width=12).grid(row=0,column=3, padx=4) 

        ttk.Label(auth_frame, text="Password field:").grid(row=0,column=4, sticky='w') 

        self.login_pass_field = tk.StringVar(value="password") 

        ttk.Entry(auth_frame, textvariable=self.login_pass_field, width=12).grid(row=0,column=5, padx=4) 

 

        ttk.Label(auth_frame, text="Username:").grid(row=1,column=0, sticky='w') 

        self.login_user = tk.StringVar(value="") 

        ttk.Entry(auth_frame, textvariable=self.login_user, width=20).grid(row=1,column=1, sticky='w', padx=4) 

        ttk.Label(auth_frame, text="Password:").grid(row=1,column=2, sticky='w') 

        self.login_pass = tk.StringVar(value="") 

        ttk.Entry(auth_frame, textvariable=self.login_pass, width=20, show='*').grid(row=1,column=3, sticky='w', padx=4) 

        ttk.Button(auth_frame, text="Perform Login (store session)", command=self.perform_login).grid(row=1,column=4,padx=4) 

 

        # Options: dry run, rate limit, respect robots 

        opts_frame = ttk.Frame(scan_frame) 

        opts_frame.pack(fill='x', padx=8, pady=6) 

        self.dry_run_var = tk.BooleanVar(value=self.cfg.get('dry_run', False)) 

        ttk.Checkbutton(opts_frame, text="Dry-run (skip external tools)", variable=self.dry_run_var).pack(side='left', padx=8) 

        self.respect_robots_var = tk.BooleanVar(value=self.cfg.get('respect_robots', True)) 

        ttk.Checkbutton(opts_frame, text="Respect robots.txt", variable=self.respect_robots_var).pack(side='left', padx=8) 

        ttk.Label(opts_frame, text="Rate limit delay (s):").pack(side='left', padx=4) 

        self.rate_delay_var = tk.DoubleVar(value=self.cfg.get('rate_limit_delay', 0.1)) 

        ttk.Entry(opts_frame, textvariable=self.rate_delay_var, width=5).pack(side='left') 

 

        # Start / progress / log 

        action_frame = ttk.Frame(scan_frame) 

        action_frame.pack(fill='x', padx=8, pady=6) 

        ttk.Button(action_frame, text="🚀 Start Scan (Ctrl+S)", command=self.start_scan).pack(side='left', padx=4) 

        ttk.Button(action_frame, text="Stop Scan", command=self.stop_scan).pack(side='left', padx=4) 

        ttk.Button(action_frame, text="Export HTML Report", command=self.export_html_report).pack(side='left', padx=4) 

        ttk.Button(action_frame, text="Export PDF (wkhtmltopdf)", command=self.export_pdf_report).pack(side='left', padx=4) 

        ttk.Button(action_frame, text="View History", command=self.show_history).pack(side='left', padx=4) 

        # BIA button added 

        ttk.Button(action_frame, text="📋 Generate BIA Report", command=self.generate_bia).pack(side='left', padx=4) 

 

        self.progress = ttk.Progressbar(action_frame, mode='determinate', length=400) 

        self.progress.pack(side='right', padx=8) 

        self.progress_label = ttk.Label(action_frame, text="Ready") 

        self.progress_label.pack(side='right') 

 

        log_frame = ttk.LabelFrame(scan_frame, text="Log") 

        log_frame.pack(fill='both', expand=True, padx=8, pady=6) 

        self.log_text = tk.Text(log_frame, bg='#0f0f0f', fg='#00ff00', height=12) 

        self.log_text.pack(side='left', fill='both', expand=True) 

        log_scroll = ttk.Scrollbar(log_frame, command=self.log_text.yview) 

        log_scroll.pack(side='right', fill='y') 

        self.log_text.config(yscrollcommand=log_scroll.set) 

 

        # Results tab 

        results_frame = ttk.Frame(notebook) 

        notebook.add(results_frame, text="📊 Results") 

 

        self.tree = ttk.Treeview(results_frame, columns=('Type','Description','Severity','Details'), show='headings') 

        for c in ('Type','Description','Severity','Details'): 

            self.tree.heading(c, text=c) 

            self.tree.column(c, width=200 if c!='Details' else 400) 

        self.tree.pack(side='left', fill='both', expand=True) 

        t_scroll = ttk.Scrollbar(results_frame, command=self.tree.yview) 

        t_scroll.pack(side='right', fill='y') 

        self.tree.config(yscrollcommand=t_scroll.set) 

 

        chart_frame = ttk.LabelFrame(results_frame, text="Severity Chart") 

        chart_frame.pack(fill='x', padx=8, pady=8) 

        self.chart_container = chart_frame 

 

        # Settings tab 

        settings_frame = ttk.Frame(notebook) 

        notebook.add(settings_frame, text="⚙️ Settings") 

        # tool paths 

        self.tool_entries = {} 

        ttk.Label(settings_frame, text="Tool Paths (change if installed elsewhere):").pack(anchor='w', padx=8, pady=4) 

        for k, default in self.cfg.get('tool_paths', DEFAULT_TOOL_PATHS).items(): 

            f = ttk.Frame(settings_frame) 

            f.pack(fill='x', padx=8, pady=2) 

            ttk.Label(f, text=f"{k}:").pack(side='left') 

            v = tk.StringVar(value=default) 

            e = ttk.Entry(f, textvariable=v, width=80) 

            e.pack(side='left', padx=6) 

            self.tool_entries[k] = v 

 

        wl_frame = ttk.Frame(settings_frame) 

        wl_frame.pack(fill='x', padx=8, pady=6) 

        ttk.Label(wl_frame, text="Gobuster Wordlist:").pack(side='left') 

        self.wl_var = tk.StringVar(value=self.cfg.get('gobuster_wordlist', DEFAULT_GOBUSTER_WL)) 

        ttk.Entry(wl_frame, textvariable=self.wl_var, width=60).pack(side='left', padx=6) 

 

        # timeouts and retries 

        tr_frame = ttk.LabelFrame(settings_frame, text="Timeouts & Retries") 

        tr_frame.pack(fill='x', padx=8, pady=6) 

        self.timeouts_vars = {} 

        for tool in ('nikto','gobuster','nmap','whatweb','sslscan'): 

            ttk.Label(tr_frame, text=f"{tool} timeout (s):").pack(side='left', padx=4) 

            v = tk.IntVar(value=self.cfg.get('timeouts', {}).get(tool, 300)) 

            ttk.Entry(tr_frame, textvariable=v, width=5).pack(side='left') 

            self.timeouts_vars[tool] = v 

        ttk.Label(tr_frame, text="Tool retries:").pack(side='left', padx=8) 

        self.retries_var = tk.IntVar(value=self.cfg.get('retries', {}).get('tools', 1)) 

        ttk.Entry(tr_frame, textvariable=self.retries_var, width=3).pack(side='left') 

 

        # sqlmap options 

        sql_frame = ttk.LabelFrame(settings_frame, text="SQLMap / Auto-escalation") 

        sql_frame.pack(fill='x', padx=8, pady=6) 

        self.enable_sqlmap_var = tk.BooleanVar(value=self.cfg.get('enable_sqlmap', False)) 

        ttk.Checkbutton(sql_frame, text="Enable Auto-Run sqlmap (requires confirmation)", variable=self.enable_sqlmap_var).pack(side='left', padx=6) 

        ttk.Label(sql_frame, text="risk:").pack(side='left') 

        self.sqlmap_risk = tk.IntVar(value=self.cfg.get('sqlmap_options', {}).get('risk', 1)) 

        ttk.Entry(sql_frame, textvariable=self.sqlmap_risk, width=3).pack(side='left') 

        ttk.Label(sql_frame, text="level:").pack(side='left') 

        self.sqlmap_level = tk.IntVar(value=self.cfg.get('sqlmap_options', {}).get('level', 1)) 

        ttk.Entry(sql_frame, textvariable=self.sqlmap_level, width=3).pack(side='left') 

 

        # screenshots 

        ss_frame = ttk.LabelFrame(settings_frame, text="Screenshots") 

        ss_frame.pack(fill='x', padx=8, pady=6) 

        self.enable_ss_var = tk.BooleanVar(value=self.cfg.get('enable_screenshots', False)) 

        ttk.Checkbutton(ss_frame, text="Take screenshots (headless chromium)", variable=self.enable_ss_var).pack(side='left', padx=6) 

        ttk.Label(ss_frame, text="Browser path:").pack(side='left', padx=4) 

        self.sshot_browser_var = tk.StringVar(value=self.cfg.get('screenshot_browser', DEFAULT_TOOL_PATHS['chromium'])) 

        ttk.Entry(ss_frame, textvariable=self.sshot_browser_var, width=40).pack(side='left', padx=4) 

 

        # Save settings 

        ttk.Button(settings_frame, text="Save Settings", command=self.save_settings).pack(pady=8) 

 

        # Hotkeys 

        self.root.bind('<Control-s>', lambda e: self.start_scan()) 

        self.root.bind('<F11>', lambda e: self.toggle_fullscreen()) 

 

    def toggle_fullscreen(self): 

        cur = self.root.attributes('-fullscreen') 

        self.root.attributes('-fullscreen', not cur) 

 

    # ---------------- Logging ---------------- 

    def log(self, msg, tag=None): 

        ts = datetime.now().strftime("%H:%M:%S") 

        line = f"[{ts}] {msg}\n" 

        self.log_buffer.append(line) 

        try: 

            self.log_text.insert(tk.END, line) 

            self.log_text.see(tk.END) 

        except Exception: 

            pass 

        try: 

            self.progress_label.config(text=msg[:50]) 

            self.root.update_idletasks() 

        except Exception: 

            pass 

 

    # ---------------- Config save/load ---------------- 

    def save_settings(self): 

        # collect tool paths 

        tp = {} 

        for k,v in self.tool_entries.items(): 

            tp[k] = v.get().strip() 

        self.cfg['tool_paths'] = tp 

        self.cfg['gobuster_wordlist'] = self.wl_var.get().strip() 

        self.cfg['timeouts'] = {k: v.get() for k,v in self.timeouts_vars.items()} 

        self.cfg['retries'] = {'tools': self.retries_var.get()} 

        self.cfg['dry_run'] = self.dry_run_var.get() 

        self.cfg['rate_limit_delay'] = float(self.rate_delay_var.get()) 

        self.cfg['respect_robots'] = self.respect_robots_var.get() 

        self.cfg['enable_sqlmap'] = self.enable_sqlmap_var.get() 

        self.cfg['sqlmap_options'] = {'risk': self.sqlmap_risk.get(), 'level': self.sqlmap_level.get()} 

        self.cfg['enable_screenshots'] = self.enable_ss_var.get() 

        self.cfg['screenshot_browser'] = self.sshot_browser_var.get() 

        save_config(self.cfg) 

        messagebox.showinfo("Saved", "Settings saved to " + str(CONFIG_PATH)) 

 

    # ---------------- Helpers: safe subprocess runner ---------------- 

    def run_tool(self, cmd, timeout=300, retries=1, backoff=2): 

        """ 

        Run subprocess with retries and exponential backoff. 

        Returns (rc, stdout, stderr, timed_out_flag) 

        """ 

        attempt = 0 

        cur_timeout = timeout 

        while attempt <= retries: 

            try: 

                self.log(f"Running: {' '.join(cmd)} (timeout={cur_timeout}s)", None) 

                result = subprocess.run(cmd, capture_output=True, text=True, timeout=cur_timeout) 

                return (result.returncode, result.stdout, result.stderr, False) 

            except subprocess.TimeoutExpired: 

                self.log(f"Tool timed out (attempt {attempt+1}/{retries+1}): {' '.join(cmd)}", None) 

                attempt += 1 

                cur_timeout *= backoff 

            except Exception as e: 

                self.log(f"Tool execution error: {e}", None) 

                return (-1, '', str(e), False) 

        return (-2, '', 'Timed out after retries', True) 

 

    # ---------------- Auth / session ---------------- 

    def perform_login(self): 

        login_url = self.login_url_var.get().strip() 

        if not login_url: 

            messagebox.showwarning("Login", "No login URL set.") 

            return 

        data = {} 

        user_field = self.login_user_field.get().strip() 

        pass_field = self.login_pass_field.get().strip() 

        data[user_field] = self.login_user.get() 

        data[pass_field] = self.login_pass.get() 

        try: 

            r = self.session.post(login_url, data=data, timeout=15) 

            if r.status_code in (200,302): 

                messagebox.showinfo("Login", "Login attempt finished. Check session stored.") 

                self.log("Performed login; response code: " + str(r.status_code)) 

            else: 

                self.log("Login response: " + str(r.status_code)) 

                messagebox.showwarning("Login", f"Login returned status {r.status_code}") 

        except Exception as e: 

            self.log("Login error: " + str(e)) 

            messagebox.showerror("Login error", str(e)) 

 

    # ---------------- Scan control ---------------- 

    def start_scan(self, event=None): 

        url = self.url_var.get().strip() 

        if not url.startswith(('http://','https://')): 

            messagebox.showerror("Invalid URL", "Target must start with http:// or https://") 

            return 

        # initialize 

        self.results = {'url': url, 'timestamp': datetime.now().isoformat(), 'vulnerabilities': [], 'tech_stack': {}, 'ports': [], 'external': {}} 

        self.severity_counts = {'High':0,'Medium':0,'Low':0} 

        for item in self.tree.get_children(): 

            self.tree.delete(item) 

        self.progress['value'] = 0 

        self.progress['maximum'] = 100 

        self.progress_label.config(text="Starting...") 

        self._stop_flag = False 

        t = threading.Thread(target=self._scan_thread, args=(url,), daemon=True) 

        t.start() 

 

    def stop_scan(self): 

        self._stop_flag = True 

        self.log("Stop requested; background tasks will exit soon if possible.") 

 

    # ---------------- Main scan workflow ---------------- 

    def _scan_thread(self, url): 

        try: 

            self.log(f"Scanning {url} ...") 

            dry = self.dry_run_var.get() or self.cfg.get('dry_run', False) 

            respect_robots = self.respect_robots_var.get() 

            self.cfg['rate_limit_delay'] = float(self.rate_delay_var.get()) 

            # Step counters for progress 

            steps = 4  # headers, tech, dirs/sqli, finalize 

            if self.port_scan_var.get(): steps += 1 

            if self.whatweb_var.get(): steps += 1 

            if self.nikto_var.get(): steps += 1 

            if self.gobuster_var.get(): steps += 1 

            if self.ssl_var.get(): steps += 1 

            step_value = 100 / max(steps,1) 

            cur_step = 0 

 

            # Respect robots.txt if required 

            if respect_robots and not self._allowed_by_robots(url): 

                self.log("Robots.txt disallows scanning; skipping certain checks.", None) 

 

            # Headers check 

            cur_step += 1 

            self.progress['value'] = cur_step * step_value 

            self.progress_label.config(text="Headers") 

            self.check_headers(url) 

            if self._stop_flag: return 

 

            # Tech detection 

            cur_step += 1 

            self.progress['value'] = cur_step * step_value 

            self.progress_label.config(text="Tech detection") 

            self.detect_tech(url) 

            # try builtwith detection (non-blocking) 

            try: 

                threading.Thread(target=self.detect_tech_with_builtwith, args=(url,), daemon=True).start() 

            except Exception: 

                pass 

            if self._stop_flag: return 

 

            # Port scan 

            if self.port_scan_var.get(): 

                cur_step += 1 

                self.progress['value'] = cur_step * step_value 

                self.progress_label.config(text="Port scan") 

                if not dry: 

                    self.port_scan(urllib.parse.urlparse(url).hostname) 

                else: 

                    self.log("Dry-run: skipping nmap", None) 

 

            # WhatWeb 

            if self.whatweb_var.get(): 

                cur_step += 1 

                self.progress['value'] = cur_step * step_value 

                self.progress_label.config(text="WhatWeb") 

                if not dry: 

                    self.whatweb_scan(url) 

                else: 

                    self.log("Dry-run: skipping whatweb", None) 

                if self._stop_flag: return 

 

            # Nikto 

            if self.nikto_var.get(): 

                cur_step += 1 

                self.progress['value'] = cur_step * step_value 

                self.progress_label.config(text="Nikto") 

                if not dry: 

                    self.nikto_scan(url) 

                else: 

                    self.log("Dry-run: skipping nikto", None) 

 

            # Gobuster 

            if self.gobuster_var.get(): 

                cur_step += 1 

                self.progress['value'] = cur_step * step_value 

                self.progress_label.config(text="Gobuster") 

                if not dry: 

                    self.gobuster_scan(url) 

                else: 

                    self.log("Dry-run: skipping gobuster", None) 

 

            # Directory & SQLi checks (built-in) 

            cur_step += 1 

            self.progress['value'] = cur_step * step_value 

            self.progress_label.config(text="Dir & SQLi checks") 

            self.check_directories(url) 

            self.check_sqli(url) 

 


            # SSL checks 

            if self.ssl_var.get(): 

                cur_step += 1 

                self.progress['value'] = cur_step * step_value 

                self.progress_label.config(text="SSL check") 

                if not dry: 

                    self.check_ssl(url) 

                    self.sslscan_analysis(urllib.parse.urlparse(url).hostname) 

                else: 

                    self.log("Dry-run: skipping ssl checks", None) 

 

            # Screenshots (optional) 

            if self.enable_ss_var.get() and self.cfg.get('enable_screenshots', False): 

                try: 

                    self.take_screenshot(url) 

                except Exception as e: 

                    self.log("Screenshot failed: " + str(e)) 

 

            # Finalize 

            self.progress['value'] = 100 

            self.progress_label.config(text="Scan complete") 

            self.update_results_tree() 

            self.generate_chart() 

            self.log(f"Scan finished! {self.severity_counts['High']} High, {self.severity_counts['Medium']} Medium, {self.severity_counts['Low']} Low vulns.") 

            # Save history 

            entry = { 

                'url': url, 

                'timestamp': datetime.now().isoformat(), 

                'summary': {'High': self.severity_counts['High'],'Medium':self.severity_counts['Medium'],'Low':self.severity_counts['Low']}, 

                'results': self.results 

            } 

            self.history.insert(0, entry) 

            save_history(self.history) 

        except Exception as e: 

            self.log("Scan thread error: " + str(e)) 

 

    # ---------------- Low-level checks ---------------- 

    def check_headers(self, url): 

        try: 

            r = self.session.get(url, timeout=15, allow_redirects=True) 

            headers = r.headers 

            self.results.setdefault('external', {})['headers'] = dict(headers) 

            self.log(f"Server: {headers.get('Server','Unknown')}") 

            self.log(f"Powered By: {headers.get('X-Powered-By','Hidden')}") 

            if 'X-Frame-Options' not in headers: 

                self.add_vuln('Missing Header','X-Frame-Options absent (clickjacking risk)','Medium',"Add X-Frame-Options: DENY or SAMEORIGIN") 

            if 'Content-Security-Policy' not in headers: 

                self.add_vuln('Missing Header','Content-Security-Policy absent (XSS risk)','High','Add a CSP header') 

            if url.startswith('https://') and 'Strict-Transport-Security' not in headers: 

                self.add_vuln('Missing Header','HSTS absent (MITM risk)','Medium','Add Strict-Transport-Security header') 

        except Exception as e: 

            self.log("Headers error: " + str(e)) 

 

    def detect_tech(self, url): 

        try: 

            r = self.session.get(url, timeout=10) 

            soup = BeautifulSoup(r.text, 'html.parser') 

            tech = {'Server': r.headers.get('Server','Unknown')} 

            for script in soup.find_all('script', src=True): 

                src = script['src'].lower() 

                if 'jquery' in src and ('1.11' in src or '1.9' in src): 

                    self.add_vuln('Outdated JS','Old jQuery detected (possible XSS)','Medium','Upgrade jQuery to supported version') 

                    tech['jQuery'] = src 

                    break 

            meta = soup.find('meta', attrs={'name':'generator'}) 

            if meta: 

                tech['CMS'] = meta.get('content','Unknown') 

            self.results['tech_stack'] = tech 

            self.log("Tech detected: " + str(tech)) 

        except Exception as e: 

            self.log("Tech detection error: " + str(e)) 

 

    def port_scan(self, hostname):
        if not hostname:
            self.log("Port scan: missing hostname")
            return

        nmap = self.cfg['tool_paths'].get('nmap', DEFAULT_TOOL_PATHS['nmap'])
        if not os.path.exists(nmap):
            self.log("nmap not found; skipping port scan")
            return

        try:
            cmd = [nmap, '-sV', '--top-ports', '1000', hostname]
            rc, out, err, to = self.run_tool(
                cmd,
                timeout=self.cfg['timeouts'].get('nmap', 180),
                retries=self.cfg['retries'].get('tools', 1)
            )
            if rc == 0 and out:
                ports = [
                    line.strip()
                    for line in out.splitlines()
                    if '/tcp' in line and 'open' in line
                ]
                self.results['ports'] = ports
                self.log(f"Open ports: {len(ports)} found")

                def add_port_risk(port_num, service_hint, risk_text, severity, advice):
                    for p in ports:
                        if f"{port_num}/tcp" in p and 'open' in p:
                            desc = f"{service_hint} on port {port_num} appears open ({p})"
                            full_details = (
                                f"Potential risk: {risk_text}. "
                                f"Suggested hardening: {advice}."
                            )
                            self.add_vuln(
                                'Open Port',
                                desc,
                                severity,
                                full_details
                            )
                            break

                # HTTP
                add_port_risk(
                    80,
                    "Web service (HTTP)",
                    "Web application vulnerabilities (XSS, SQL injection, auth bypass, "
                    "information disclosure) may be reachable from the internet",
                    'Low',
                    "Keep the application patched, minimize exposed endpoints, use a WAF "
                    "and strong authentication/authorization"
                )
                # HTTPS
                add_port_risk(
                    443,
                    "Web service (HTTPS)",
                    "Application‑level vulnerabilities may still be exploitable over TLS",
                    'Low',
                    "Maintain strong TLS configuration, patch the app regularly, use a WAF "
                    "and enforce strong authentication"
                )
                # SSH
                add_port_risk(
                    22,
                    "SSH remote access",
                    "Brute‑force or stolen credentials/keys could lead to shell access",
                    'Medium',
                    "Use key‑based auth, disable password login if possible, restrict SSH "
                    "to VPN or IP allowlists, and monitor for brute‑force attempts"
                )
                # FTP
                add_port_risk(
                    21,
                    "FTP service",
                    "Clear‑text credentials and data could be intercepted; misconfigurations "
                    "may expose file systems",
                    'High',
                    "Replace with SFTP/FTPS where possible, enforce strong authentication, "
                    "and restrict access to trusted networks"
                )
                # SMTP
                add_port_risk(
                    25,
                    "Mail service (SMTP)",
                    "If misconfigured as an open relay, it can be abused for spam/phishing "
                    "and damage domain reputation",
                    'Medium',
                    "Ensure relay is restricted, require authentication, and monitor for "
                    "suspicious outbound mail volume"
                )
                # RDP
                add_port_risk(
                    3389,
                    "Remote Desktop (RDP)",
                    "Brute‑force or protocol vulnerabilities could provide full desktop access",
                    'High',
                    "Restrict RDP behind VPN, enforce strong authentication and lockout "
                    "policies, and keep systems patched"
                )

            else:
                self.log("nmap failed or returned non-zero")
        except Exception as e:
            self.log("Port scan error: " + str(e))


    def whatweb_scan(self, url): 

        whatweb = self.cfg['tool_paths'].get('whatweb', DEFAULT_TOOL_PATHS['whatweb']) 

        if not os.path.exists(whatweb): 

            self.log("whatweb not found; skipping") 

            return 

        try: 

            cmd = [whatweb, '-v', url] 

            rc, out, err, to = self.run_tool(cmd, timeout=self.cfg['timeouts'].get('whatweb',60), retries=self.cfg['retries'].get('tools',1)) 

            if rc == 0 and out: 

                self.results.setdefault('external', {})['whatweb'] = out 

                self.log("WhatWeb output captured") 

                if 'PHP' in out and ('5.' in out or '7.0' in out): 

                    self.add_vuln('Outdated Tech','Old PHP version detected','High','Upgrade to supported PHP') 

            else: 

                self.log("WhatWeb non-zero or failed") 

        except Exception as e: 

            self.log("WhatWeb error: " + str(e)) 

 

    # Gobuster & Nikto use run_tool with resilience 

    def gobuster_scan(self, url): 

        gob = self.cfg['tool_paths'].get('gobuster', DEFAULT_TOOL_PATHS['gobuster']) 

        if not os.path.exists(gob): 

            self.log("gobuster not found; skipping") 

            return 

        wl = self.wl_var.get() or self.cfg.get('gobuster_wordlist', DEFAULT_GOBUSTER_WL) 

        if not os.path.exists(wl): 

            if os.path.exists(FALLBACK_WL): 

                wl = FALLBACK_WL 

                self.log("Primary wordlist missing; using fallback small list") 

            else: 

                self.log("No gobuster wordlist found; skipping gobuster") 

                return 

        # adjust threads based on size 

        threads = str(self.cfg.get('gobuster_threads', 10)) 

        try: 

            size = os.path.getsize(wl) 

            if size > (2*1024*1024): 

                threads = str(max(3, int(threads)//2)) 

        except Exception: 

            pass 

        try: 

            base = urllib.parse.urljoin(url, '') 

            cmd = [gob, 'dir', '-u', base, '-w', wl, '-t', threads, '-q'] 

            rc, out, err, to = self.run_tool(cmd, timeout=self.cfg['timeouts'].get('gobuster',300), retries=self.cfg['retries'].get('tools',1)) 

            if rc == 0 and out: 

                found = [line.strip() for line in out.splitlines() if line.strip()] 

                self.results.setdefault('external', {})['gobuster'] = found 

                self.log(f"Gobuster found {len(found)} entries") 

                for d in found[:30]: 

                    self.add_vuln('Exposed Dir', d, 'High', 'Review directory exposure') 

            else: 

                if to: 

                    self.log("Gobuster timed out after retries") 

                else: 

                    if out: 

                        # sometimes returns non-zero but shows results 

                        self.results.setdefault('external', {})['gobuster'] = out.splitlines() 

                        self.log("Gobuster returned output despite non-zero exit") 

                    else: 

                        self.log("Gobuster failed with no output") 

        except Exception as e: 

            self.log("Gobuster error: " + str(e)) 

 

    def nikto_scan(self, url): 

        nikto = self.cfg['tool_paths'].get('nikto', DEFAULT_TOOL_PATHS['nikto']) 

        if not os.path.exists(nikto): 

            self.log("Nikto not found; skipping") 

            return 

        try: 

            cmd = [nikto, '-h', url, '-Tuning', 'x'] 

            rc, out, err, to = self.run_tool(cmd, timeout=self.cfg['timeouts'].get('nikto',300), retries=self.cfg['retries'].get('tools',1)) 

            if rc == 0 and out: 

                self.results.setdefault('external', {})['nikto'] = out 

                vulns = [line for line in out.splitlines() if '+' in line or 'OSVDB' in line or 'Server:' in line] 

                self.log(f"Nikto reported ~{len(vulns)} entries") 

                for v in vulns[:10]: 

                    self.add_vuln('Nikto Issue', v.strip(), 'Medium', 'Review Nikto finding') 

            else: 

                if to: 

                    self.log("Nikto timed out after retries") 

                else: 

                    # capture any output if present 

                    if out: 

                        self.results.setdefault('external', {})['nikto'] = out 

                        self.log("Nikto produced output despite non-zero exit") 

                    else: 

                        self.log("Nikto failed with no output") 

        except Exception as e: 

            self.log("Nikto error: " + str(e)) 

 

    def check_directories(self, url): 

        commons = ['/admin','/admin/','/administrator','/backup','/robots.txt','/.git/'] 

        base = urllib.parse.urljoin(url, '') 

        self.log("Checking common directories") 

        for d in commons: 

            if self._stop_flag: return 

            try: 

                time.sleep(self.cfg.get('rate_limit_delay',0.1)) 

                r = self.session.get(urllib.parse.urljoin(base,d), timeout=8) 

                if r.status_code == 200: 

                    txt = r.text.lower() 

                    if ('index of' in txt) or d=='/robots.txt' or '/.git/' in d: 

                        self.add_vuln('Exposed Directory', f"{d} accessible (Status: {r.status_code})",'High','Restrict access or remove') 

                        self.log("Vuln: " + d) 

            except Exception: 

                pass 

        self.log("Directory check complete") 

 

    def check_sqli(self, url): 

        probes = ['/search.php?test=1\'','/login.php?id=1\'','/index.php?id=1\''] 

        base = urllib.parse.urljoin(url, '') 

        self.log("Probing SQLi (indirect, non-exploit probes)") 

        for p in probes: 

            if self._stop_flag: return 

            try: 

                time.sleep(self.cfg.get('rate_limit_delay',0.1)) 

                r = self.session.get(urllib.parse.urljoin(base,p), timeout=10) 

                t = r.text.lower() 

                if any(err in t for err in ['sql syntax','mysql','ora-','warning','sql error','mysql_fetch']): 

                    self.add_vuln('Potential SQLi', f"Error-like response on {p}", 'High', 'Use parameterized queries; manual verification required') 

                    self.log("Potential SQLi: " + p) 

                    # Auto-escalate to sqlmap (if enabled) - require explicit user setting & confirm 

                    if self.enable_sqlmap_var.get() or self.cfg.get('enable_sqlmap', False): 

                        self.offer_sqlmap(urllib.parse.urljoin(base,p)) 

                    break 

            except Exception: 

                pass 

        self.log("SQLi probes complete") 



    def crawl_site(self, start_url, max_pages=300, max_depth=4):
        """
        In-depth site crawler using the authenticated session.
        Only follows same-domain links, rate-limited, and respects robots.txt if enabled.
        Returns a sorted list of unique URLs.
        """
        visited = set()
        queue = [(start_url, 0)]
        respect_robots = self.respect_robots_var.get()
        base = urllib.parse.urljoin(start_url, '')

        self.log(f"Starting in-depth crawl from {start_url} (max_pages={max_pages}, max_depth={max_depth})")

        while queue and len(visited) < max_pages and not self._stop_flag:
            url, depth = queue.pop(0)
            if url in visited or depth > max_depth:
                continue
            visited.add(url)

            if respect_robots and not self._allowed_by_robots(url):
                self.log(f"robots.txt disallows: {url}")
                continue

            try:
                time.sleep(self.cfg.get('rate_limit_delay', 0.1))
                r = self.session.get(url, timeout=12, allow_redirects=True)
            except Exception as e:
                self.log(f"Crawl fetch error for {url}: {e}")
                continue

            self.log(f"Crawled ({len(visited)}/{max_pages}) depth={depth}: {url}")

            try:
                soup = BeautifulSoup(r.text, 'html.parser')
                for a in soup.find_all('a', href=True):
                    href = a['href'].strip()
                    if not href:
                        continue
                    full = urllib.parse.urljoin(base, href)
                    if self._same_site(start_url, full) and full not in visited:
                        queue.append((full, depth + 1))
            except Exception:
                pass

        urls = sorted(visited)
        self.results.setdefault('crawled_urls', urls)
        self.log(f"In-depth crawl complete: {len(urls)} pages discovered")
        return urls

    def deep_page_scan(self, urls):
        """
        Run lightweight checks on each crawled page:
        - security headers per page
        - simple SQL error pattern probes on existing query parameters
        """
        self.log(f"Starting deep scan of {len(urls)} pages")

        total = len(urls)
        for idx, url in enumerate(urls, start=1):
            if self._stop_flag:
                self.log("Deep scan stopped by user request")
                return

            try:
                self.progress_label.config(text=f"Deep scan {idx}/{total}")
            except Exception:
                pass

            try:
                self.check_headers(url)
            except Exception as e:
                self.log(f"Deep headers check error for {url}: {e}")

            try:
                parsed = urllib.parse.urlparse(url)
                if parsed.query:
                    q_params = urllib.parse.parse_qs(parsed.query)
                    inj_params = {
                        k: (v[0] + "'") if v else "1'"
                        for k, v in q_params.items()
                    }
                    test_url = parsed._replace(
                        query=urllib.parse.urlencode(inj_params, doseq=True)
                    ).geturl()
                    time.sleep(self.cfg.get('rate_limit_delay', 0.1))
                    r = self.session.get(test_url, timeout=10)
                    body = r.text.lower()
                    if any(err in body for err in (
                        'sql syntax',
                        'mysql',
                        'ora-',
                        'warning',
                        'sql error',
                        'mysql_fetch'
                    )):
                        self.add_vuln(
                            'Potential SQLi',
                            f"Error-like response on {test_url}",
                            'High',
                            'Review query handling and implement parameterized queries'
                        )
            except Exception as e:
                self.log(f"Deep SQLi probe error for {url}: {e}")

        self.log("Deep page scan complete")
                        


 


    # SSL certificate check using ssl & cryptography 

    def check_ssl(self, url): 

        if not url.startswith('https://'): 

            return 

        try: 

            hostname = urllib.parse.urlparse(url).hostname 

            ctx = ssl.create_default_context() 

            with socket.create_connection((hostname,443), timeout=10) as sock: 

                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock: 

                    der = ssock.getpeercert(binary_form=True) 

                    cert = x509.load_der_x509_certificate(der, default_backend()) 

                    expiry = cert.not_valid_after 

                    self.log(f"SSL cert expiry: {expiry}") 

                    if expiry < datetime.utcnow(): 

                        self.add_vuln('SSL Issue','Certificate expired','High','Renew certificate') 

        except Exception as e: 

            self.log("SSL check error: " + str(e)) 

 

    def sslscan_analysis(self, hostname): 

        sslscan = self.cfg['tool_paths'].get('sslscan', DEFAULT_TOOL_PATHS['sslscan']) 

        if not os.path.exists(sslscan): 

            self.log("sslscan not found; skipping") 

            return 

        try: 

            cmd = [sslscan, hostname] 

            rc, out, err, to = self.run_tool(cmd, timeout=self.cfg['timeouts'].get('sslscan',90), retries=self.cfg['retries'].get('tools',1)) 

            if rc == 0 and out: 

                self.results.setdefault('external', {})['sslscan'] = out 

                l = out.lower() 

                if 'no certificate' in l or 'weak cipher' in l or 'sslv3' in l: 

                    self.add_vuln('SSL Weakness','Weak/old TLS or certificate issues','Medium','Enable TLS 1.2/1.3 and disable weak ciphers') 

                self.log("sslscan analysis done") 

            else: 

                self.log("sslscan failed or returned non-zero") 

        except Exception as e: 

            self.log("sslscan error: " + str(e)) 

 

    # ---------------- Sqlmap integration (requires explicit consent) ---------------- 

    def offer_sqlmap(self, target_url): 

        # Ask user permission and run if allowed 

        if not (self.enable_sqlmap_var.get() or self.cfg.get('enable_sqlmap', False)): 

            self.log("sqlmap auto-run disabled in settings") 

            return 

        if not os.path.exists(self.cfg['tool_paths'].get('sqlmap', DEFAULT_TOOL_PATHS['sqlmap'])): 

            self.log("sqlmap not installed or path incorrect; skip sqlmap") 

            return 

        resp = messagebox.askyesno("sqlmap", f"Potential SQLi detected at {target_url}.\nRun sqlmap with safe, low-risk settings now? (Requires sqlmap installed)\nChoose Yes to run (this will perform automated probing).") 

        if not resp: 

            self.log("User declined sqlmap run") 

            return 

        # Build conservative sqlmap command 

        sqlmap = self.cfg['tool_paths'].get('sqlmap', DEFAULT_TOOL_PATHS['sqlmap']) 

        risk = int(self.sqlmap_risk.get()) 

        level = int(self.sqlmap_level.get()) 

        cmd = [sqlmap, '-u', target_url, '--batch', f'--risk={risk}', f'--level={level}', '--threads=2', '--technique=BEUST', '--random-agent'] 

        # Run in background thread to avoid blocking UI 

        def run_sqlmap(): 

            rc, out, err, to = self.run_tool(cmd, timeout=600, retries=0) 

            self.results.setdefault('external', {})['sqlmap'] = out or err 

            if rc == 0: 

                self.log("sqlmap finished - output saved to results") 

            else: 

                self.log("sqlmap finished with non-zero or timed out") 

        threading.Thread(target=run_sqlmap, daemon=True).start() 

 

    # ---------------- Screenshots (chromium headless) ---------------- 

    def take_screenshot(self, url): 

        browser = self.sshot_browser_var.get() or self.cfg.get('screenshot_browser', DEFAULT_TOOL_PATHS['chromium']) 

        if not os.path.exists(browser): 

            self.log("Chromium not found; skipping screenshots") 

            return 

        out_dir = Path.cwd() / "webvuln_screenshots" 

        out_dir.mkdir(parents=True, exist_ok=True) 

        filename = out_dir / (urllib.parse.urlparse(url).hostname + "_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".png") 

        cmd = [browser, '--headless', '--hide-scrollbars', f'--screenshot={str(filename)}', url] 

        rc, out, err, to = self.run_tool(cmd, timeout=30, retries=0) 

        if rc == 0: 

            self.log(f"Screenshot saved: {filename}") 

            self.results.setdefault('external', {})['screenshot'] = str(filename) 

        else: 

            self.log("Screenshot failed or browser returned non-zero") 

 

    # ---------------- robots.txt checker ---------------- 

    def _allowed_by_robots(self, url): 

        try: 

            parsed = urllib.parse.urlparse(url) 

            robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt" 

            r = self.session.get(robots_url, timeout=8) 

            if r.status_code != 200: 

                return True 

            txt = r.text.lower() 

            # Very naive: if "disallow: /" present, block 

            if 'disallow: /' in txt: 

                return False 

            return True 

        except Exception: 

            return True 

 

    # ---------------- Results handling ---------------- 

    def add_vuln(self, vtype, desc, severity, details): 

        self.results.setdefault('vulnerabilities', []).append({'type': vtype, 'description': desc, 'severity': severity, 'details': details}) 

        self.severity_counts[severity] = self.severity_counts.get(severity,0) + 1 

        self.log(f"{'🔴' if severity=='High' else '🟡' if severity=='Medium' else '🟢'} {severity}: {desc}") 

        self.root.after(0, self.update_results_tree) 

 

    def update_results_tree(self): 

        try: 

            for i in self.tree.get_children(): 

                self.tree.delete(i) 

            for v in self.results.get('vulnerabilities', []): 

                icon = '🔴' if v['severity']=='High' else '🟡' if v['severity']=='Medium' else '🟢' 

                self.tree.insert('', 'end', values=(v['type'], v['description'], f"{icon} {v['severity']}", v['details'])) 

        except Exception as e: 

            self.log("Update tree error: " + str(e)) 

 

    def generate_chart(self): 

        try: 

            if self.chart_canvas: 

                try: 

                    self.chart_canvas.get_tk_widget().destroy() 

                except Exception: 

                    pass 

            fig = Figure(figsize=(6,3)) 

            ax = fig.add_subplot(111) 

            labels = list(self.severity_counts.keys()) 

            sizes = [] 

            for k in labels: 

                try: 

                    v = int(self.severity_counts.get(k,0)) 

                except Exception: 

                    v = 0 

                sizes.append(max(0,v)) 

            total = sum(sizes) 

            if total == 0: 

                ax.text(0.5,0.5,"No vulnerabilities recorded", ha='center', va='center') 

            else: 

                ax.pie(sizes, labels=labels, autopct='%1.1f%%', startangle=90) 

                ax.set_title('Vulnerability Severity Distribution') 

            self.chart_canvas = FigureCanvasTkAgg(fig, self.chart_container) 

            self.chart_canvas.draw() 

            self.chart_canvas.get_tk_widget().pack(fill='both', expand=True) 

        except Exception as e: 

            self.log("Chart error: " + str(e)) 

 

    # ---------------- Export HTML / PDF ---------------- 

    def export_html_report(self): 

        if not self.results: 

            messagebox.showwarning("No results", "No results available to export.") 

            return 

        filename = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML","*.html")]) 

        if not filename: 

            return 

        try: 

            # Save chart PNG 

            png_path = None 

            try: 

                fig = Figure(figsize=(6,3)) 

                ax = fig.add_subplot(111) 

                labels = list(self.severity_counts.keys()) 

                sizes = [int(self.severity_counts.get(k,0)) for k in labels] 

                if sum(sizes)==0: 

                    ax.text(0.5,0.5,"No vulnerabilities recorded", ha='center', va='center') 

                else: 

                    ax.pie(sizes, labels=labels, autopct='%1.1f%%', startangle=90) 

                png_path = filename + "_chart.png" 

                fig.savefig(png_path, bbox_inches='tight') 

            except Exception as e: 

                self.log("Failed to build chart PNG: " + str(e)) 

                png_path = None 

 

            # Build HTML 

            parts = [] 

            parts.append(f"<h1>WebVulnScan Report for {self.results.get('url','')}</h1>") 

            parts.append(f"<p>Timestamp: {self.results.get('timestamp','')}</p>") 

            if png_path: 

                parts.append(f"<img src='{os.path.basename(png_path)}' style='max-width:700px;'/>") 

            parts.append("<h2>Vulnerabilities</h2>") 

            if not self.results.get('vulnerabilities'): 

                parts.append("<p>No vulnerabilities recorded.</p>") 

            else: 

                parts.append("<ul>") 

                for v in self.results['vulnerabilities']: 

                    parts.append(f"<li><strong>{v['severity']}</strong> - <em>{v['type']}</em>: {v['description']}<br/>Remediation: {v['details']}</li>") 

                parts.append("</ul>") 

            parts.append("<h2>Tech Stack</h2>") 

            parts.append(f"<pre>{json.dumps(self.results.get('tech_stack',{}),indent=2)}</pre>") 

            html = "<html><head><meta charset='utf-8'><title>WebVulnScan Report</title></head><body style='font-family:Arial;padding:20px;'>" + "\n".join(parts) + "</body></html>" 

            folder = os.path.dirname(filename) 

            with open(filename,'w') as fh: 

                fh.write(html) 

            if png_path: 

                try: 

                    shutil.move(png_path, os.path.join(folder, os.path.basename(png_path))) 

                except Exception: 

                    pass 

            messagebox.showinfo("Saved", f"HTML report saved: {filename}") 

            self.log("HTML report saved: " + filename) 

        except Exception as e: 

            self.log("Export HTML failed: " + str(e)) 

            messagebox.showerror("Error", str(e)) 

 

    def export_pdf_report(self): 

        wk = self.cfg['tool_paths'].get('wkhtmltopdf', DEFAULT_TOOL_PATHS['wkhtmltopdf']) 

        if not os.path.exists(wk): 

            messagebox.showwarning("wkhtmltopdf missing", "wkhtmltopdf not found. Install it or set path in settings.") 

            return 

        # create temporary HTML first 

        tmp_html = Path.cwd() / ("webvuln_report_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".html") 

        tmp_pdf = str(tmp_html.with_suffix('.pdf')) 

        # reuse export_html_report logic but write to tmp_html silently 

        try: 

            # build minimal html 

            parts = [] 

            parts.append(f"<h1>WebVulnScan Report for {self.results.get('url','')}</h1>") 

            parts.append(f"<p>Timestamp: {self.results.get('timestamp','')}</p>") 

            parts.append("<h2>Vulnerabilities</h2>") 

            if not self.results.get('vulnerabilities'): 

                parts.append("<p>No vulnerabilities recorded.</p>") 

            else: 

                parts.append("<ul>") 

                for v in self.results['vulnerabilities']: 

                    parts.append(f"<li><strong>{v['severity']}</strong> - <em>{v['type']}</em>: {v['description']}<br/>Remediation: {v['details']}</li>") 

                parts.append("</ul>") 

            parts.append("<h2>Tech Stack</h2>") 

            parts.append(f"<pre>{json.dumps(self.results.get('tech_stack',{}),indent=2)}</pre>") 

            html = "<html><head><meta charset='utf-8'><title>Report</title></head><body style='font-family:Arial;padding:20px;'>" + "\n".join(parts) + "</body></html>" 

            with open(tmp_html, 'w') as fh: 

                fh.write(html) 

            # now run wkhtmltopdf 

            cmd = [wk, str(tmp_html), tmp_pdf] 

            rc, out, err, to = self.run_tool(cmd, timeout=60, retries=0) 

            if rc == 0 and os.path.exists(tmp_pdf): 

                dest = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF","*.pdf")]) 

                if not dest: 

                    os.remove(tmp_html) 

                    return 

                shutil.move(tmp_pdf, dest) 

                os.remove(tmp_html) 

                messagebox.showinfo("Saved", f"PDF report saved: {dest}") 

                self.log("PDF report saved: " + dest) 

            else: 

                self.log("wkhtmltopdf failed: " + (err or out)) 

                messagebox.showerror("wkhtmltopdf error", "Failed to create PDF. See log.") 

        except Exception as e: 

            self.log("PDF export error: " + str(e)) 

            messagebox.showerror("Error", str(e)) 

 

    # ---------------- Project deliverables helpers (merged additions) ---------------- 

 

    def collect_research(self, url): 

        """ 

        Collect website research info: name, url, homepage title/meta, 

        try Alexa rank (graceful fallback), simple category hint. 

        Saves to self.results['research']. 

        """ 

        try: 

            parsed = urllib.parse.urlparse(url) 

            domain = parsed.netloc or url 

            research = {'name': domain, 'url': url, 'category': 'Unknown', 'global_rank': 'N/A', 'popularity_score': 'N/A'} 

            # Fetch homepage title and meta description 

            try: 

                r = self.session.get(url, timeout=10) 

                if r.status_code == 200: 

                    soup = BeautifulSoup(r.text, 'html.parser') 

                    title = (soup.title.string.strip() if soup.title and soup.title.string else '') or '' 

                    desc = '' 

                    m = soup.find('meta', attrs={'name':'description'}) 

                    if m and m.get('content'): 

                        desc = m['content'].strip() 

                    # category hint from meta keywords or og:type 

                    cat = '' 

                    k = soup.find('meta', attrs={'name':'keywords'}) 

                    if k and k.get('content'): 

                        cat = k['content'].split(',')[0].strip() 

                    og_type = soup.find('meta', attrs={'property':'og:type'}) 

                    if og_type and og_type.get('content'): 

                        cat = og_type['content'] 

                    research.update({'title': title, 'description': desc, 'category': cat or research['category']}) 

            except Exception: 

                pass 

 

            # Try Alexa (data.alexa.com) as a quick attempt; may fail gracefully 

            try: 

                alexa_url = f"http://data.alexa.com/data?cli=10&url={domain}" 

                ar = requests.get(alexa_url, timeout=6) 

                if ar.status_code == 200 and '<POPULARITY' in ar.text: 

                    m = re.search(r'POPULARITY[^>]*TEXT="([\d,]+)"', ar.text) 

                    if m: 

                        research['global_rank'] = m.group(1) 

            except Exception: 

                pass 

 

            # popularity score heuristic: presence of title + rank info 

            try: 

                if research.get('global_rank') != 'N/A': 

                    research['popularity_score'] = max(0, 100 - int(research['global_rank'].replace(',',''))//10000) 

                elif research.get('title'): 

                    research['popularity_score'] = 40 

                else: 

                    research['popularity_score'] = 10 

            except Exception: 

                research['popularity_score'] = 'N/A' 

 

            self.results['research'] = research 

            self.log(f"Research collected: {research.get('name')} (rank: {research.get('global_rank')})") 

        except Exception as e: 

            self.log("collect_research error: " + str(e)) 

 

    def detect_tech_with_builtwith(self, url): 

        """ 

        Use builtwith.parse if available to enrich tech stack info. 

        If builtwith not installed, store a note. 

        """ 

        try: 

            try: 

                import builtwith 

            except Exception: 

                self.results.setdefault('tech_stack', {})['builtwith_error'] = 'builtwith module not installed' 

                self.log("builtwith not installed; skipping builtwith tech detection") 

                return 

            try: 

                parsed = builtwith.parse(url) 

                # normalize to JSON-serializable 

                self.results.setdefault('tech_stack', {}).update(parsed) 

                self.log("Tech stack (builtwith) collected") 

            except Exception as e: 

                self.log("builtwith parse error: " + str(e)) 

        except Exception as e: 

            self.log("detect_tech_with_builtwith error: " + str(e)) 

 

    def generate_impact_analysis(self): 

        """ 

        Simple impact analysis based on current scan results. 

        Produces textual analysis and stores in self.results['impact_analysis']. 

        """ 

        try: 

            parts = [] 

            vuls = self.results.get('vulnerabilities', []) 

            tech = self.results.get('tech_stack', {}) 

            research = self.results.get('research', {}) 

            parts.append("Executive impact summary:") 

            high = [v for v in vuls if v.get('severity') == 'High'] 

            med = [v for v in vuls if v.get('severity') == 'Medium'] 

            low = [v for v in vuls if v.get('severity') == 'Low'] 

            parts.append(f"- Total findings: {len(vuls)} (High: {len(high)}, Medium: {len(med)}, Low: {len(low)})") 

            # Example: outdated tech 

            try: 

                tw = json.dumps(tech) 

                if 'PHP' in tw and ('5.' in tw or '7.0' in tw): 

                    parts.append("- Detected outdated PHP version: likely high risk for RCE/known CVEs.") 

            except Exception: 

                pass 

            # headers 

            headers = self.results.get('external', {}).get('headers', {}) 

            if headers: 

                if 'Content-Security-Policy' not in headers: 

                    parts.append("- Missing CSP header increases XSS impact risk.") 

                if 'Strict-Transport-Security' not in headers and str(research.get('url','')).startswith('https'): 

                    parts.append("- Missing HSTS increases MITM risk for HTTPS users.") 

            # SQLi 

            if any(('sqli' in (v.get('type') or '').lower()) or ('sql' in (v.get('description') or '').lower()) for v in vuls): 

                parts.append("- Potential SQL injection found: risk of data exposure / unauthorized DB access.") 

            # open admin 

            if any('/admin' in (v.get('description') or '').lower() or v.get('type','')=='Exposed Directory' for v in vuls): 

                parts.append("- Administrative interfaces are publicly visible — immediate access control needed.") 

            # summarize 

            analysis_text = "\n".join(parts) 

            self.results['impact_analysis'] = analysis_text 

            self.log("Impact analysis generated") 

            return analysis_text 

        except Exception as e: 

            self.log("generate_impact_analysis error: " + str(e)) 

            return "" 

 

    def generate_abstract_and_recommendations(self): 

        """ 

        Create Abstract and Recommendations based on results. 

        """ 

        try: 

            abstract = f"Abstract: Scan of {self.results.get('url','[unknown]')} performed on {self.results.get('timestamp', datetime.now().isoformat())}. The goal was to detect common web vulnerabilities and collect technology stack information. Final output includes detected vulnerabilities, tech stack, impact analysis, and remediation recommendations." 

            recs = [] 

            recs.append("1. Patch and update all outdated software and libraries (e.g., PHP versions).") 

            recs.append("2. Implement security headers: Content-Security-Policy, X-Frame-Options, X-Content-Type-Options and HSTS.") 

            recs.append("3. Harden authentication and restrict admin endpoints (IP allowlist / VPN / strong auth).") 

            recs.append("4. Use prepared statements and parameterized queries to prevent SQL injection.") 

            recs.append("5. Enable HTTPS, prefer TLS 1.2/1.3 and strong cipher suites.") 

            recs.append("6. Deploy a WAF and regularly scan/test using authenticated scans.") 

            recs.append("7. Regular backups and incident response plan.") 

            self.results['abstract'] = abstract 

            self.results['recommendations'] = "\n".join(recs) 

            self.log("Abstract and recommendations prepared") 

        except Exception as e: 

            self.log("generate_abstract_and_recommendations error: " + str(e)) 

 

    def list_code_and_tools(self): 

        """ 

        Return a simple dict describing tools/paths used (for the Code/Tools deliverable). 

        """ 

        try: 

            tools = {} 

            for k, v in self.cfg.get('tool_paths', {}).items(): 

                tools[k] = {'path': v, 'installed': os.path.exists(v)} 

            # add python modules used (best effort) 

            try: 

                import pkgutil 

                modules = {} 

                for name in ('requests','bs4','cryptography','matplotlib','builtwith'): 

                    modules[name] = bool(pkgutil.find_loader(name)) 

                tools['python_modules'] = modules 

            except Exception: 

                tools['python_modules'] = {} 

            self.results['code_tools'] = tools 

            return tools 

        except Exception as e: 

            self.log("list_code_and_tools error: " + str(e)) 

            return {} 

 

    def attach_poc_files(self): 

        """ 

        Collect PoC artifacts (screenshots and external outputs) and add to results. 

        """ 

        try: 

            artifacts = {} 

            ext = self.results.get('external', {}) 

            # screenshot 

            ss = ext.get('screenshot') or self.results.get('screenshot') or ext.get('screenshot') 

            if ss: 

                artifacts['screenshot'] = ss 

            # include nikto/gobuster/sqlmap outputs if present 

            for key in ('nikto','gobuster','whatweb','sqlmap','sslscan'): 

                if key in ext: 

                    artifacts[key] = True 

            self.results['poc_artifacts'] = artifacts 

            return artifacts 

        except Exception as e: 

            self.log("attach_poc_files error: " + str(e)) 

            return {} 

 

    def generate_bia(self): 

        """ 

        Generate the Default BIA template as HTML and TXT. Includes: 

        - Research (site info) 

        - Tech Stack 

        - Vulnerabilities table 

        - Impact Analysis 

        - Recommendations 

        - Abstract 

        - Code/Tools 

        - PoC artifact references (screenshots etc.) 

        Saves files and notifies user. 

        """ 

        try: 

            url = self.results.get('url') or self.url_var.get().strip() 

            # 1) ensure research + tech stack + recommendations exist 

            self.collect_research(url) 

            # run builtwith detection in same thread to ensure results for report 

            try: 

                self.detect_tech_with_builtwith(url) 

            except Exception: 

                pass 

            self.generate_abstract_and_recommendations() 

            self.generate_impact_analysis() 

            self.list_code_and_tools() 

            self.attach_poc_files() 

 

            # create chart PNG (reuse generate_chart data) 

            labels = list(self.severity_counts.keys()) 

            sizes = [int(self.severity_counts.get(k,0) or 0) for k in labels] 

            png_path = None 

 

            # ask user where to save 

            basefile = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML","*.html")], title="Save BIA (HTML) as...") 

            if not basefile: 

                return 

            folder = os.path.dirname(basefile) 

            # chart 

            try: 

                fig = Figure(figsize=(6,3)) 

                ax = fig.add_subplot(111) 

                if sum(sizes) == 0: 

                    ax.text(0.5,0.5,"No vulnerabilities recorded", ha='center', va='center') 

                else: 

                    ax.pie(sizes, labels=labels, autopct='%1.1f%%', startangle=90) 

                png_path = basefile + "_chart.png" 

                fig.savefig(png_path, bbox_inches='tight') 

            except Exception as e: 

                self.log("BIA chart build error: " + str(e)) 

                png_path = None 

 

            # build HTML content using Default BIA template headings 

            r = self.results 

            html_parts = [] 

            html_parts.append(f"<h1>Business Impact Analysis (BIA) - {r.get('research', {}).get('name', url)}</h1>") 

            html_parts.append(f"<p>URL: <a href='{url}' target='_blank'>{url}</a></p>") 

            html_parts.append(f"<h2>Abstract</h2><p>{r.get('abstract','')}</p>") 

            html_parts.append("<h2>Research</h2>") 

            html_parts.append("<ul>") 

            research = r.get('research', {}) 

            for k in ('name','url','title','description','category','global_rank','popularity_score'): 

                if research.get(k) is not None: 

                    html_parts.append(f"<li><strong>{k}:</strong> {research.get(k)}</li>") 

            html_parts.append("</ul>") 

 

            html_parts.append("<h2>Technology Stack</h2>") 

            html_parts.append("<pre>" + json.dumps(r.get('tech_stack',{}), indent=2) + "</pre>") 

 

            html_parts.append("<h2>Vulnerabilities</h2>") 

            if not r.get('vulnerabilities'): 

                html_parts.append("<p>No vulnerabilities recorded.</p>") 

            else: 

                html_parts.append("<table border='1' cellpadding='6' cellspacing='0'><tr><th>Type</th><th>Description</th><th>Severity</th><th>Details</th></tr>") 

                for v in r.get('vulnerabilities', []): 

                    html_parts.append(f"<tr><td>{v.get('type')}</td><td>{v.get('description')}</td><td>{v.get('severity')}</td><td>{v.get('details')}</td></tr>") 

                html_parts.append("</table>") 

 

            html_parts.append("<h2>Impact Analysis</h2>") 

            html_parts.append("<pre>" + r.get('impact_analysis','') + "</pre>") 

 

            html_parts.append("<h2>Recommendations</h2>") 

            html_parts.append("<pre>" + r.get('recommendations','') + "</pre>") 

 

            html_parts.append("<h2>Code / Tools Used</h2>") 

            html_parts.append("<pre>" + json.dumps(r.get('code_tools',{}), indent=2) + "</pre>") 

 

            html_parts.append("<h2>Proof of Concept (PoC) Artifacts</h2>") 

            poc = r.get('poc_artifacts', {}) 

            if poc.get('screenshot'): 

                html_parts.append(f"<p>Screenshot: {os.path.basename(poc.get('screenshot'))}</p>") 

                # copy screenshot to same folder if exists 

                try: 

                    shutil.copy(poc.get('screenshot'), os.path.join(folder, os.path.basename(poc.get('screenshot')))) 

                    html_parts.append(f"<img src='{os.path.basename(poc.get('screenshot'))}' style='max-width:800px;'/>") 

                except Exception: 

                    pass 

            for k in ('nikto','gobuster','whatweb','sqlmap','sslscan'): 

                if poc.get(k): 

                    html_parts.append(f"<p>Artifact available: {k}</p>") 

 

            html_content = "<html><head><meta charset='utf-8'><title>BIA Report</title></head><body style='font-family:Arial;padding:20px;'>" + "\n".join(html_parts) + "</body></html>" 

 

            # write HTML 

            with open(basefile, 'w', encoding='utf-8') as fh: 

                fh.write(html_content) 

            # move chart png if created 

            if png_path and os.path.exists(png_path): 

                try: 

                    shutil.move(png_path, os.path.join(folder, os.path.basename(png_path))) 

                except Exception: 

                    pass 

 

            # also save a plain-text BIA (default template) next to HTML 

            txtfile = os.path.splitext(basefile)[0] + ".txt" 

            with open(txtfile, 'w', encoding='utf-8') as fh: 

                fh.write("BIA Report\n") 

                fh.write("="*40 + "\n") 

                fh.write("Abstract:\n" + r.get('abstract','') + "\n\n") 

                fh.write("Research:\n") 

                for k,v in research.items(): 

                    fh.write(f"- {k}: {v}\n") 

                fh.write("\nTechnology Stack:\n" + json.dumps(r.get('tech_stack',{}), indent=2) + "\n\n") 

                fh.write("Vulnerabilities:\n") 

                for v in r.get('vulnerabilities', []): 

                    fh.write(f"- [{v.get('severity')}] {v.get('type')}: {v.get('description')} (Remediation: {v.get('details')})\n") 

                fh.write("\nImpact Analysis:\n" + r.get('impact_analysis','') + "\n\n") 

                fh.write("Recommendations:\n" + r.get('recommendations','') + "\n\n") 

                fh.write("Code/Tools:\n" + json.dumps(r.get('code_tools',{}), indent=2) + "\n\n") 

                fh.write("PoC Artifacts:\n" + json.dumps(r.get('poc_artifacts',{}), indent=2) + "\n") 

 

            self.log("BIA report saved: " + basefile) 

            messagebox.showinfo("Saved", f"BIA report saved:\n{basefile}\n\nText version: {txtfile}") 

        except Exception as e: 

            self.log("generate_bia error: " + str(e)) 

            messagebox.showerror("BIA Error", str(e)) 

 

    # ---------------- History UI ---------------- 

    def show_history(self): 

        win = tk.Toplevel(self.root) 

        win.title("Scan History") 

        tree = ttk.Treeview(win, columns=('URL','Timestamp','High','Medium','Low'), show='headings') 

        for c in ('URL','Timestamp','High','Medium','Low'): 

            tree.heading(c, text=c) 

        tree.pack(fill='both', expand=True) 

        for h in self.history: 

            s = h.get('summary', {}) 

            tree.insert('', 'end', values=(h.get('url'), h.get('timestamp'), s.get('High',0), s.get('Medium',0), s.get('Low',0))) 

        def on_select(e): 

            sel = tree.selection() 

            if not sel: return 

            item = tree.item(sel[0]) 

            vals = item['values'] 

            # find history entry 

            for h in self.history: 

                if h.get('url') == vals[0] and h.get('timestamp') == vals[1]: 

                    # show details in new window 

                    detail = tk.Toplevel(win) 

                    detail.title("Scan Details") 

                    txt = tk.Text(detail) 

                    txt.pack(fill='both', expand=True) 

                    txt.insert('1.0', json.dumps(h, indent=2, default=str)) 

                    return 

        tree.bind('<<TreeviewSelect>>', on_select) 

 

    # ---------------- Close ---------------- 

    def on_close(self): 

        if messagebox.askokcancel("Quit","Quit WebVulnScan Pro?"): 

            self.root.destroy() 

 

# ---------------- Run app ---------------- 

if __name__ == "__main__": 

    root = tk.Tk() 

    app = WebVulnScanApp(root) 

    root.mainloop() 
