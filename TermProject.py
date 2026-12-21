"""CyberShield: an educational cybersecurity risk assessment application."""

import json
import re
import tkinter as tk
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from uuid import uuid4

PROJECT_DIR = Path(__file__).resolve().parent
DATA_FILE = PROJECT_DIR / "risks.json"
DEMO_FILE = PROJECT_DIR / "sample_risks.json"
CATEGORIES = ("Access control", "Network security", "Software", "Data protection",
              "Physical security", "Other")
STATUSES = ("Open", "In progress", "Mitigated", "Accepted")
SEVERITIES = ("Low", "Medium", "High", "Critical")
RECOMMENDATIONS = {
    "Access control": "Review permissions, enable MFA, and remove unused accounts.",
    "Network security": "Review firewall rules, segment networks, and monitor traffic.",
    "Software": "Inventory affected software, test updates, and apply patches.",
    "Data protection": "Review access, encrypt sensitive data, and test backups.",
    "Physical security": "Review access controls and secure restricted equipment.",
    "Other": "Assign an owner, investigate the risk, and document a treatment plan.",
}


# Standalone functions: business logic is separate from the graphical interface.
def calculate_risk_score(likelihood, impact):
    """Multiply two whole-number ratings between 1 and 5."""
    for rating in (likelihood, impact):
        if type(rating) is not int or not 1 <= rating <= 5:
            raise ValueError("Likelihood and impact must be whole numbers from 1 to 5.")
    return likelihood * impact


def classify_risk(score):
    """Group the score into four educational priority levels."""
    if type(score) is not int or not 1 <= score <= 25:
        raise ValueError("Risk score must be a whole number from 1 to 25.")
    if score >= 20:
        return "Critical"
    if score >= 10:
        return "High"
    if score >= 5:
        return "Medium"
    return "Low"


def recommend_mitigation(category):
    """Return a starting point for a mitigation plan."""
    return RECOMMENDATIONS.get(category, RECOMMENDATIONS["Other"])


@dataclass
class SecurityRisk:
    """One stored risk, with computed score and severity."""
    risk_id: str
    title: str
    asset: str
    category: str
    likelihood: int
    impact: int
    mitigation: str
    status: str = "Open"

    def __post_init__(self):
        for field in ("risk_id", "title", "asset", "mitigation"):
            value = getattr(self, field)
            if not isinstance(value, str):
                raise ValueError(f"{field} must be text.")
            setattr(self, field, value.strip())
        if not self.risk_id or not self.title or not self.asset:
            raise ValueError("Risk ID, title, and affected asset are required.")
        if self.category not in CATEGORIES:
            raise ValueError("Select a valid risk category.")
        if self.status not in STATUSES:
            raise ValueError("Select a valid risk status.")
        calculate_risk_score(self.likelihood, self.impact)

    @property
    def score(self):
        return calculate_risk_score(self.likelihood, self.impact)

    @property
    def severity(self):
        return classify_risk(self.score)


def load_risks(path):
    """Read stored JSON; missing files start an empty register."""
    path = Path(path)
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as file:
        records = json.load(file)
    if not isinstance(records, list):
        raise ValueError("The risk file must contain a list of records.")
    risks = []
    ids = set()
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Each risk must be a JSON object.")
        try:
            risk = SecurityRisk(**record)
        except (TypeError, ValueError) as error:
            raise ValueError(f"Invalid risk record: {error}") from error
        if risk.risk_id in ids:
            raise ValueError("The risk file contains duplicate IDs.")
        ids.add(risk.risk_id)
        risks.append(risk)
    return risks


def save_risks(risks, path):
    """Write JSON via a temporary sibling file to reduce partial-write risk."""
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8") as file:
            json.dump([asdict(risk) for risk in risks], file, indent=2)
            file.write("\n")
        temporary.replace(path)
    finally:
        if temporary.exists():
            temporary.unlink()


def filter_risks(risks, search="", severity="All"):
    """Search text and optionally filter severity; highest scores appear first."""
    query = search.strip().casefold()
    matching = []
    for risk in risks:
        searchable = " ".join((risk.title, risk.asset, risk.category,
                               risk.status, risk.mitigation)).casefold()
        if query in searchable and (severity == "All" or risk.severity == severity):
            matching.append(risk)
    return sorted(matching, key=lambda risk: (-risk.score, risk.title.casefold()))


def summarize_risks(risks):
    """Count all records and each priority level."""
    counts = {severity: 0 for severity in SEVERITIES}
    for risk in risks:
        counts[risk.severity] += 1
    return counts


def assess_password(password):
    """Educational checklist, not a guarantee of password security."""
    checks = [
        (len(password) >= 12, "At least 12 characters"),
        (bool(re.search(r"[a-z]", password)), "Lowercase letter"),
        (bool(re.search(r"[A-Z]", password)), "Uppercase letter"),
        (bool(re.search(r"[0-9]", password)), "Number"),
        (bool(re.search(r"[^a-zA-Z0-9\s]", password)), "Symbol"),
    ]
    passed = sum(result for result, _ in checks)
    if not password:
        label = "Enter a demonstration password"
    elif len(password) < 8 or passed <= 2:
        label = "Weak checklist result"
    elif passed == 5:
        label = "Strong checklist result"
    else:
        label = "Moderate checklist result"
    return label, checks


def generate_report(risks, path):
    """Export the full register in priority order, including mitigations."""
    counts = summarize_risks(risks)
    lines = [
        "CYBERSHIELD | SECURITY RISK ASSESSMENT",
        f"Generated: {datetime.now():%Y-%m-%d %H:%M:%S}",
        f"Total risks: {len(risks)}",
        " | ".join(f"{level}: {counts[level]}" for level in SEVERITIES),
        "Scoring: likelihood x impact (1-5 each); 1-4 Low, 5-9 Medium,",
        "10-19 High, 20-25 Critical. Ratings are user estimates.",
        "Counts include all statuses; scores are not residual-risk estimates.",
        "",
        "RISK REGISTER",
        "=" * 60,
    ]
    if not risks:
        lines.append("No risks have been recorded.")
    for risk in filter_risks(risks):
        lines.extend([
            f"{risk.title} [{risk.risk_id}]",
            f"Asset: {risk.asset} | Category: {risk.category}",
            f"Likelihood: {risk.likelihood} | Impact: {risk.impact}",
            f"Score: {risk.score}/25 | Severity: {risk.severity}",
            f"Status: {risk.status}",
            f"Mitigation: {risk.mitigation or 'Not yet documented'}",
            "-" * 60,
        ])
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


class CyberShieldApp:
    """Connect the risk data and helper functions to Tkinter widgets."""

    def __init__(self, root, risks, data_path=DATA_FILE, demo_path=DEMO_FILE):
        self.root = root
        self.risks = risks
        self.data_path = Path(data_path)
        self.demo_path = Path(demo_path)
        self.selected_id = None
        self.root.title("CyberShield | Cybersecurity Risk Assessment")
        width = min(1200, root.winfo_screenwidth() - 60)
        height = min(760, root.winfo_screenheight() - 100)
        self.root.geometry(f"{width}x{height}")
        self.root.minsize(980, 680)
        root.configure(background="#eef3f8")
        self.configure_styles()

        header = tk.Frame(root, bg="#14283f", padx=24, pady=15)
        header.pack(fill="x")
        tk.Label(header, text="CyberShield", bg="#14283f", fg="white",
                 font=("TkDefaultFont", 23, "bold")).pack(anchor="w")
        tk.Label(header, text="Security risk assessment & mitigation",
                 bg="#14283f", fg="#bfcee0", font=("TkDefaultFont", 11)).pack(anchor="w")
        self.footer = tk.StringVar(value="Ready. Risk changes are saved automatically.")
        ttk.Label(root, textvariable=self.footer, style="Status.TLabel",
                  padding=(18, 7)).pack(side="bottom", fill="x")

        notebook = ttk.Notebook(root)
        notebook.pack(fill="both", expand=True, padx=18, pady=(16, 8))
        register = ttk.Frame(notebook, padding=12)
        password = ttk.Frame(notebook, padding=20)
        notebook.add(register, text="Risk register")
        notebook.add(password, text="Password checker")
        self.build_register(register)
        self.build_password_tab(password)
        self.refresh_table()

    def configure_styles(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=("TkDefaultFont", 10), background="#eef3f8",
                        foreground="#192f44")
        style.configure("TFrame", background="#eef3f8")
        style.configure("TLabel", background="#eef3f8", foreground="#192f44")
        style.configure("TButton", padding=(9, 6), background="#dce7f1")
        style.map("TButton", background=[("active", "#c5d9eb")])
        style.configure("Accent.TButton", background="#176d79", foreground="white")
        style.map("Accent.TButton", background=[("active", "#0e5560")],
                  foreground=[("active", "white")])
        style.configure("Treeview", rowheight=28, fieldbackground="white",
                        background="white", foreground="#24364b")
        style.configure("Treeview.Heading", font=("TkDefaultFont", 10, "bold"),
                        background="#dce7f1", relief="flat")
        style.map("Treeview", background=[("selected", "#276b92")],
                  foreground=[("selected", "white")])
        style.configure("TNotebook.Tab", padding=(16, 8))
        style.configure("Status.TLabel", background="#dfe9f1")

    def build_register(self, parent):
        stats = ttk.Frame(parent)
        stats.pack(fill="x", pady=(0, 12))
        self.stat_labels = {}
        colors = {"Total": "#294354", "Critical": "#b52e37", "High": "#b65a17",
                  "Medium": "#876411", "Low": "#217653"}
        for column, key in enumerate(("Total", "Critical", "High", "Medium", "Low")):
            stats.columnconfigure(column, weight=1, uniform="cards")
            card = tk.Frame(stats, bg="white", padx=12, pady=8,
                            highlightbackground="#d5e0ea", highlightthickness=1)
            card.grid(row=0, column=column, sticky="ew", padx=(0, 6))
            tk.Label(card, text=key, bg="white", fg="#55677b").pack(anchor="w")
            value = tk.Label(card, text="0", bg="white", fg=colors[key],
                             font=("TkDefaultFont", 20, "bold"))
            value.pack(anchor="w")
            self.stat_labels[key] = value

        toolbar = ttk.Frame(parent)
        toolbar.pack(fill="x", pady=(0, 8))
        ttk.Label(toolbar, text="Search").pack(side="left")
        self.search_var = tk.StringVar()
        ttk.Entry(toolbar, textvariable=self.search_var, width=21).pack(
            side="left", padx=(5, 12), fill="x", expand=True)
        self.search_var.trace_add("write", lambda *_: self.refresh_table())
        ttk.Label(toolbar, text="Severity").pack(side="left")
        self.filter_var = tk.StringVar(value="All")
        filter_box = ttk.Combobox(toolbar, textvariable=self.filter_var,
                                  values=("All", *SEVERITIES), state="readonly", width=10)
        filter_box.pack(side="left", padx=(5, 12))
        filter_box.bind("<<ComboboxSelected>>", lambda _: self.refresh_table())
        ttk.Button(toolbar, text="Load demo data", command=self.load_demo).pack(side="left", padx=3)
        ttk.Button(toolbar, text="Export report", command=self.export_report).pack(side="left")

        body = ttk.Frame(parent)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=2)
        body.rowconfigure(0, weight=1)
        table_frame = ttk.Frame(body)
        table_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        columns = ("title", "asset", "score", "severity", "status")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings",
                                 selectmode="browse")
        headings = (("title", "Risk", 155), ("asset", "Asset", 112),
                    ("score", "Score", 55), ("severity", "Severity", 74),
                    ("status", "Status", 82))
        for key, label, width in headings:
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, minwidth=45,
                             anchor="center" if key == "score" else "w",
                             stretch=key in ("title", "asset"))
        self.tree.tag_configure("Critical", foreground="#b52e37")
        self.tree.tag_configure("High", foreground="#a84f0d")
        self.tree.tag_configure("Medium", foreground="#80600e")
        self.tree.tag_configure("Low", foreground="#217653")
        self.tree.grid(row=0, column=0, sticky="nsew")
        vertical = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        horizontal.grid(row=1, column=0, sticky="ew")
        self.tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.tree.bind("<<TreeviewSelect>>", self.select_risk)
        self.result_text = tk.StringVar()
        ttk.Label(table_frame, textvariable=self.result_text).grid(row=2, column=0, sticky="w", pady=(5, 0))

        form = ttk.LabelFrame(body, text="Risk details", padding=10)
        form.grid(row=0, column=1, sticky="nsew")
        form.columnconfigure(1, weight=1)
        self.title_var = tk.StringVar()
        self.asset_var = tk.StringVar()
        self.category_var = tk.StringVar(value=CATEGORIES[0])
        self.likelihood_var = tk.StringVar(value="3")
        self.impact_var = tk.StringVar(value="3")
        self.status_var = tk.StringVar(value=STATUSES[0])
        fields = (
            ("Risk title", self.title_var, None),
            ("Affected asset", self.asset_var, None),
            ("Category", self.category_var, CATEGORIES),
            ("Likelihood (1-5)", self.likelihood_var, ("1", "2", "3", "4", "5")),
            ("Impact (1-5)", self.impact_var, ("1", "2", "3", "4", "5")),
            ("Status", self.status_var, STATUSES),
        )
        for index, (label, variable, options) in enumerate(fields):
            ttk.Label(form, text=label).grid(row=index, column=0, sticky="w", pady=3)
            widget = (ttk.Entry(form, textvariable=variable) if options is None else
                      ttk.Combobox(form, textvariable=variable,
                                   values=options, state="readonly"))
            widget.grid(row=index, column=1, sticky="ew", padx=(8, 0), pady=3)
        self.score_label = ttk.Label(form, text="", font=("TkDefaultFont", 11, "bold"))
        self.score_label.grid(row=6, column=0, columnspan=2, sticky="w", pady=(7, 5))
        for variable in (self.likelihood_var, self.impact_var):
            variable.trace_add("write", lambda *_: self.update_score_preview())
        self.update_score_preview()
        ttk.Label(form, text="Mitigation plan").grid(row=7, column=0, sticky="w")
        ttk.Button(form, text="Suggest plan", command=self.suggest_plan).grid(
            row=7, column=1, sticky="e")
        self.mitigation = tk.Text(form, height=3, width=25, wrap="word",
                                  font=("TkDefaultFont", 10), highlightthickness=1,
                                  highlightbackground="#c5d2de", relief="flat")
        self.mitigation.grid(row=8, column=0, columnspan=2, sticky="nsew", pady=(4, 7))
        form.rowconfigure(8, weight=1)
        controls = ttk.Frame(form)
        controls.grid(row=9, column=0, columnspan=2, sticky="ew")
        self.save_button = ttk.Button(controls, text="Add risk", style="Accent.TButton",
                                      command=self.save_form)
        self.save_button.pack(side="left")
        ttk.Button(controls, text="New / clear", command=self.clear_form).pack(side="left", padx=4)
        self.delete_button = ttk.Button(controls, text="Delete", command=self.delete_risk,
                                        state="disabled")
        self.delete_button.pack(side="right")
        ttk.Label(form, text="1 = lowest, 5 = highest. Score = likelihood × impact.",
                  wraplength=320).grid(row=10, column=0, columnspan=2, sticky="w", pady=(6, 0))

    def build_password_tab(self, parent):
        ttk.Label(parent, text="Password strength checklist",
                  font=("TkDefaultFont", 18, "bold")).pack(anchor="w")
        ttk.Label(parent, text="Use made-up examples only. This local checklist does not save or send passwords.",
                  wraplength=700).pack(anchor="w", pady=(8, 15))
        self.password_var = tk.StringVar()
        self.show_password = tk.BooleanVar(value=False)
        entry = ttk.Entry(parent, textvariable=self.password_var, show="*", width=45)
        self.password_entry = entry
        entry.pack(anchor="w", fill="x", pady=(0, 6))
        ttk.Checkbutton(parent, text="Show demonstration password",
                        variable=self.show_password,
                        command=lambda: entry.configure(show="" if self.show_password.get() else "*")).pack(anchor="w")
        actions = ttk.Frame(parent)
        actions.pack(anchor="w", pady=12)
        ttk.Button(actions, text="Check password", style="Accent.TButton",
                   command=self.check_password).pack(side="left")
        ttk.Button(actions, text="Clear", command=self.clear_password).pack(side="left", padx=8)
        self.password_result = ttk.Label(parent, text="Enter a demonstration password",
                                         font=("TkDefaultFont", 13, "bold"))
        self.password_result.pack(anchor="w", pady=(8, 6))
        self.password_checks = ttk.Label(parent, text="", justify="left")
        self.password_checks.pack(anchor="w")
        ttk.Label(parent, text="This is a classroom heuristic, not a breach check or a guarantee of security. "
                  "It does not estimate real-world guessability or detect reused passwords.",
                  wraplength=670).pack(anchor="w", pady=16)
        entry.bind("<Return>", lambda _: self.check_password())
        self.password_var.trace_add("write", lambda *_: self.reset_password_result())

    def reset_password_result(self):
        self.password_result.configure(text="Ready to check" if self.password_var.get()
                                       else "Enter a demonstration password")
        self.password_checks.configure(text="")

    def check_password(self):
        label, checks = assess_password(self.password_var.get())
        self.password_result.configure(text=label)
        self.password_checks.configure(text="\n".join(
            f"{'PASS' if passed else 'MISS'}  -  {description}"
            for passed, description in checks))

    def clear_password(self):
        self.password_var.set("")
        self.show_password.set(False)
        self.password_entry.configure(show="*")
        self.reset_password_result()

    def update_score_preview(self):
        try:
            score = calculate_risk_score(int(self.likelihood_var.get()), int(self.impact_var.get()))
            self.score_label.configure(text=f"Score: {score}/25  |  {classify_risk(score)}")
        except ValueError:
            self.score_label.configure(text="Select valid ratings.")

    def suggest_plan(self):
        self.mitigation.delete("1.0", "end")
        self.mitigation.insert("1.0", recommend_mitigation(self.category_var.get()))

    def refresh_table(self):
        counts = summarize_risks(self.risks)
        self.stat_labels["Total"].configure(text=str(len(self.risks)))
        for severity, count in counts.items():
            self.stat_labels[severity].configure(text=str(count))
        rows = filter_risks(self.risks, self.search_var.get(), self.filter_var.get())
        for item in self.tree.get_children():
            self.tree.delete(item)
        for risk in rows:
            self.tree.insert("", "end", iid=risk.risk_id,
                             values=(risk.title, risk.asset, risk.score, risk.severity, risk.status),
                             tags=(risk.severity,))
        if self.selected_id and self.tree.exists(self.selected_id):
            self.tree.selection_set(self.selected_id)
        elif self.selected_id:
            self.clear_form()
        self.result_text.set(f"Showing {len(rows)} of {len(self.risks)} risks (highest score first)")

    def select_risk(self, _event=None):
        selection = self.tree.selection()
        if not selection:
            return
        if selection[0] == self.selected_id:
            return
        risk = next((risk for risk in self.risks if risk.risk_id == selection[0]), None)
        if risk is None:
            return
        self.selected_id = risk.risk_id
        self.title_var.set(risk.title)
        self.asset_var.set(risk.asset)
        self.category_var.set(risk.category)
        self.likelihood_var.set(str(risk.likelihood))
        self.impact_var.set(str(risk.impact))
        self.status_var.set(risk.status)
        self.mitigation.delete("1.0", "end")
        self.mitigation.insert("1.0", risk.mitigation)
        self.save_button.configure(text="Update risk")
        self.delete_button.configure(state="normal")

    def clear_form(self):
        self.selected_id = None
        selection = self.tree.selection()
        if selection:
            self.tree.selection_remove(*selection)
        self.title_var.set("")
        self.asset_var.set("")
        self.category_var.set(CATEGORIES[0])
        self.likelihood_var.set("3")
        self.impact_var.set("3")
        self.status_var.set(STATUSES[0])
        self.mitigation.delete("1.0", "end")
        self.save_button.configure(text="Add risk")
        self.delete_button.configure(state="disabled")

    def commit_changes(self, updated, message):
        """Save first; do not claim success or change in-memory data if saving fails."""
        try:
            save_risks(updated, self.data_path)
        except (OSError, ValueError) as error:
            messagebox.showerror("Unable to save", str(error), parent=self.root)
            return False
        self.risks = updated
        self.clear_form()
        self.refresh_table()
        self.footer.set(message)
        return True

    def save_form(self):
        try:
            risk = SecurityRisk(
                risk_id=self.selected_id or uuid4().hex,
                title=self.title_var.get(), asset=self.asset_var.get(),
                category=self.category_var.get(),
                likelihood=int(self.likelihood_var.get()),
                impact=int(self.impact_var.get()),
                mitigation=self.mitigation.get("1.0", "end").strip(),
                status=self.status_var.get(),
            )
        except ValueError as error:
            messagebox.showwarning("Check risk details", str(error), parent=self.root)
            return
        updated = [item for item in self.risks if item.risk_id != risk.risk_id]
        updated.append(risk)
        self.commit_changes(updated, f"Saved '{risk.title}' to the local risk register.")

    def delete_risk(self):
        if self.selected_id is None:
            return
        if messagebox.askyesno("Delete risk", "Permanently delete the selected risk?",
                               parent=self.root):
            updated = [risk for risk in self.risks if risk.risk_id != self.selected_id]
            self.commit_changes(updated, "Risk deleted and register saved.")

    def load_demo(self):
        try:
            if not self.demo_path.is_file():
                raise FileNotFoundError("sample_risks.json is missing from the project folder.")
            demo = load_risks(self.demo_path)
        except (OSError, ValueError) as error:
            messagebox.showerror("Unable to load sample data", str(error), parent=self.root)
            return
        existing = {risk.risk_id for risk in self.risks}
        additions = [risk for risk in demo if risk.risk_id not in existing]
        if not additions:
            self.footer.set("All demonstration records are already present.")
            return
        self.commit_changes(self.risks + additions,
                            f"Loaded and saved {len(additions)} fictional demonstration risks.")

    def export_report(self):
        path = filedialog.asksaveasfilename(parent=self.root, defaultextension=".txt",
                                            initialfile="security_report.txt",
                                            filetypes=[("Text report", "*.txt")])
        if not path:
            return
        try:
            destination = Path(path).resolve()
            if destination in (self.data_path.resolve(), self.demo_path.resolve(),
                               Path(__file__).resolve()):
                raise ValueError("Choose a report filename that does not overwrite project data or code.")
            generate_report(self.risks, destination)
        except (OSError, ValueError) as error:
            messagebox.showerror("Unable to export", str(error), parent=self.root)
            return
        self.footer.set(f"Exported full risk register to {Path(path).name}.")
        messagebox.showinfo("Report exported", f"Saved to:\n{path}", parent=self.root)


def main():
    """Application entry point: load local data, construct GUI and run event loop."""
    try:
        root = tk.Tk()
    except tk.TclError as error:
        print(f"Unable to open the desktop interface: {error}")
        return
    try:
        risks = load_risks(DATA_FILE)
    except (OSError, ValueError) as error:
        root.withdraw()
        messagebox.showerror("Unable to load saved risks",
                             f"{error}\n\nYour file was not overwritten. "
                             "Back up risks.json and correct or rename it before reopening.",
                             parent=root)
        root.destroy()
        return
    CyberShieldApp(root, risks)
    root.mainloop()


if __name__ == "__main__":
    main()
