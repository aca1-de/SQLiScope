import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
from core.conf.settings import Config
import os


class SettingsPanel:
    def __init__(self, parent):
        self.frame = ttk.Frame(parent)
        self._build_ui()

    def _build_ui(self):
        canvas = tk.Canvas(self.frame)
        scrollbar = ttk.Scrollbar(self.frame, orient=tk.VERTICAL, command=canvas.yview)
        scroll_frame = ttk.Frame(canvas)
        scroll_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=scroll_frame, anchor=tk.NW)
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        scan_frame = ttk.LabelFrame(scroll_frame, text="扫描参数配置", padding=10)
        scan_frame.pack(fill=tk.X, padx=10, pady=10)
        scan_fields = [
            ("相似度阈值 (SIMILAR):", "score.SIMILAR", "0.93"),
            ("余弦评分 (COSINSCORE):", "score.COSINSCORE", "75"),
            ("请求超时 (秒):", "app.TIMEOUT", "60"),
            ("去重上限:", "app.DUPLICATE_LENGTH", "5000"),
        ]
        self.scan_entries = {}
        for i, (label, key, default) in enumerate(scan_fields):
            ttk.Label(scan_frame, text=label).grid(row=i, column=0, sticky=tk.W, padx=5, pady=5)
            var = tk.StringVar(value=Config.get_instance().get(key, default))
            entry = ttk.Entry(scan_frame, textvariable=var, width=45)
            entry.grid(row=i, column=1, sticky=tk.W, padx=5, pady=5)
            self.scan_entries[key] = var
        black_frame = ttk.LabelFrame(scroll_frame, text="黑名单配置", padding=10)
        black_frame.pack(fill=tk.X, padx=10, pady=10)
        ttk.Label(black_frame, text="黑名单Host (|分隔):").grid(row=0, column=0, sticky=tk.W, padx=5, pady=5)
        self.black_host_var = tk.StringVar(value=Config.get_instance().get("app.BLACK_HOSTS", ""))
        ttk.Entry(black_frame, textvariable=self.black_host_var, width=50).grid(row=0, column=1, sticky=tk.W, padx=5, pady=5)
        ttk.Label(black_frame, text="黑名单参数 (|分隔):").grid(row=1, column=0, sticky=tk.W, padx=5, pady=5)
        self.black_params_var = tk.StringVar(value=Config.get_instance().get("app.BLACK_PARAMS", "nonce|ts|signature"))
        ttk.Entry(black_frame, textvariable=self.black_params_var, width=50).grid(row=1, column=1, sticky=tk.W, padx=5, pady=5)
        btn_frame = ttk.Frame(scroll_frame)
        btn_frame.pack(fill=tk.X, padx=10, pady=10)
        ttk.Button(btn_frame, text="保存", command=self._save_config).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="重置", command=self._reset_config).pack(side=tk.LEFT, padx=5)

    def _save_config(self):
        try:
            # 通用数字验证
            for key, label in self.scan_entries.items():
                val = self.scan_entries[key].get()
                try:
                    float(val)
                except ValueError:
                    messagebox.showerror("验证错误", f"{label} 必须为有效数字: {val}")
                    return
            # 特定字段范围验证
            sim = float(self.scan_entries["score.SIMILAR"].get())
            if not (0 < sim < 1):
                messagebox.showerror("验证错误", "相似度阈值必须在 0~1 之间")
                return
            cos = int(self.scan_entries["score.COSINSCORE"].get())
            if not (0 <= cos <= 100):
                messagebox.showerror("验证错误", "余弦评分必须在 0~100 之间")
                return
            timeout = int(self.scan_entries["app.TIMEOUT"].get())
            if timeout < 1:
                messagebox.showerror("验证错误", "请求超时必须为正整数")
                return
            dup = int(self.scan_entries["app.DUPLICATE_LENGTH"].get())
            if dup < 100:
                messagebox.showerror("验证错误", "去重上限必须 >= 100")
                return
            cfg = Config.get_instance().config
            for key, var in self.scan_entries.items():
                section, option = key.split(".", 1)
                if not cfg.has_section(section):
                    cfg.add_section(section)
                cfg.set(section, option, var.get())
            if not cfg.has_section("app"):
                cfg.add_section("app")
            cfg.set("app", "BLACK_HOSTS", self.black_host_var.get())
            cfg.set("app", "BLACK_PARAMS", self.black_params_var.get())
            config_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "resources", "app.config")
            with open(config_path, "w", encoding="utf-8") as f:
                cfg.write(f)
            Config.get_instance().load_config()
            messagebox.showinfo("成功", "配置已保存并重新加载")
        except Exception as e:
            messagebox.showerror("错误", f"保存配置失败: {e}")

    def _reset_config(self):
        self.black_host_var.set("")
        self.black_params_var.set("nonce|ts|signature")