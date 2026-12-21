# CyberShield – Cybersecurity Risk Assessment Tool

#### Video Demo: [INSERT PUBLIC OR UNLISTED VIDEO URL HERE]

#### Description

CyberShield is a desktop Python application that helps small organizations document cybersecurity risks and determine which issues deserve attention first. Problems such as missing multifactor authentication, unpatched software, and unreliable backups can be difficult to track without a central register. CyberShield connects cybersecurity concepts with Python skills covered in IT 215 by providing an educational risk management tool rather than a vulnerability scanner or automated security audit.

## Application features

The risk register is the main part of the application. Users enter a risk title, affected asset, category, likelihood, impact, treatment plan, and status. Likelihood represents the estimated chance that a risk will occur, while impact describes how serious the consequences could be. Both ratings use whole numbers from one to five, with five representing the highest level. CyberShield multiplies them to create a score from one to twenty-five and assigns a severity of Low (1–4), Medium (5–9), High (10–19), or Critical (20–25). These ranges form a simple classroom scoring model, not an official risk standard.

Unique identifiers allow records to be edited or deleted even when titles repeat. A dashboard displays counts by severity, and the register sorts risks from highest to lowest score. Search and severity filters help users find relevant records. Status options include Open, In progress, Mitigated, and Accepted. Changing the status does not automatically reduce the calculated score, because treatment status and a new assessment of likelihood or impact are separate decisions. Dashboard counts therefore include every status.

The Suggest plan button provides an editable recommendation based on the selected category. Changes automatically save to a local JSON file, which is loaded when the application starts. The Export report button creates a timestamped text summary of the entire risk register, even when a search or severity filter is active. The report includes the scoring method, severity totals, affected assets, status information, and mitigation details.

A separate password checker evaluates a fictional password against five rules: twelve or more characters, a lowercase letter, an uppercase letter, a number, and a symbol. It displays which criteria the example passes or misses and labels its checklist result. Passwords are not included in the saved risk register or exported reports. This feature demonstrates regular expressions and conditional logic; it is not a breach database check or a guarantee of password security. Only invented demonstration passwords should be entered.

## Project files

- `TermProject.py`: Contains the complete application, standalone helper functions, risk data class, graphical interface, and main entry point.
- `requirements.txt`: Documents the standard-library modules. The project requires no third-party pip packages; Python must include Tkinter and its Tk desktop toolkit.
- `sample_risks.json`: Contains five fictional security risks used to demonstrate severity indicators, search, mitigation, and reports. Click Load demo data to add them to the register without duplicating existing demo identifiers.
- `test_cybershield.py`: Contains automated unit tests covering scoring, input errors, persistence, filtering, report generation, password evaluation, and selected application callback behaviors.
- `README.md`: Explains the project, its design choices, files, and operating instructions.

When the application saves an assessment, it creates `risks.json` alongside the Python file. Exporting a report creates a text file at the chosen location, with `security_report.txt` as the suggested filename. Neither generated file is needed to start the application. Real organizational risk records should not be committed to a public repository.

## Design decisions and course concepts

Tkinter provides an approachable desktop interface without requiring users to type commands. Labels, editable fields, drop-down lists, and a priority-ordered register help users navigate the application. The read-only rating lists prevent many accidental invalid inputs, while the live score preview explains how the two ratings influence severity.

The `SecurityRisk` class uses object-oriented programming to represent individual records. It validates its attributes when created and calculates score and severity through properties instead of storing duplicate values that could become inconsistent. Standalone functions such as `calculate_risk_score`, `classify_risk`, `load_risks`, `save_risks`, and `generate_report` keep the business logic separate from the interface. Python lists, dictionaries, loops, conditionals, and string operations are used throughout. The `main()` function loads the register, creates the application, and starts Tkinter's event loop.

JSON was selected because it is readable, portable, and suitable for a small local register. The file is written through a temporary file before replacing the saved version. Exception handling presents understandable messages when validation, loading, or saving fails. If the saved data is malformed, the application stops without overwriting it so the user can preserve the original file. A future multi-user version could use a database, user permissions, audit history, and stronger access protections; this version should use fictional data.

## Running and testing

Install Python 3.10 or newer with Tkinter support. In Terminal on macOS, navigate to the project folder and run:

```bash
python3 -m tkinter
python3 TermProject.py
```

Close the small Tkinter test window before launching CyberShield. On Windows, `py TermProject.py` is an alternative. If Tkinter is unavailable, use a Python distribution that includes it. To run the optional automated tests:

```bash
python3 -m unittest -v test_cybershield.py
```

For a demonstration, load the fictional sample risks, add a new record, change its status, search or filter the register, export a report, and try the password checklist. Restart the application to verify that changes persist.
