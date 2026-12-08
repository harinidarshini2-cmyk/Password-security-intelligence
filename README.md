# Secure Password Analyzer

A privacy-first password security web app built with **Python, Flask, HTML, CSS, and JavaScript**. It analyzes password quality, explains weaknesses, generates passphrases, and optionally checks known breaches using the Have I Been Pwned (HIBP) k-anonymity API.

## Features

- **Password strength score:** a transparent heuristic score from 0–100.
- **Security checklist:** length, character variety, repeated characters, and common-password checks.
- **Intelligent recommendations:** context-aware tips based on detected weaknesses. This is a local rule-based assistant, not a cloud LLM.
- **Entropy estimate:** rough estimate based on password length and character pool; not a crack-time guarantee.
- **Secure passphrase generator:** uses Python's `secrets` module.
- **Optional breach lookup:** HIBP range API. Only the first five characters of the SHA-1 hash are sent; the full password and full hash are not sent.
- **Privacy-first:** the app does not save passwords, write them to a database, or intentionally log them.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML5, CSS3, JavaScript |
| Security utilities | `secrets`, `hashlib` |
| Optional breach data | Have I Been Pwned Pwned Passwords API |

## Run in VS Code

### 1. Requirements
Install Python 3.10+ and VS Code. Open this project folder in VS Code.

### 2. Create a virtual environment

**Windows PowerShell**
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use Command Prompt:
```bat
.venv\Scripts\activate.bat
```

**macOS/Linux**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies
```bash
python -m pip install -r requirements.txt
```

### 4. Start the app
```bash
python app.py
```

Open **http://127.0.0.1:5000** in your browser. Stop the server with `Ctrl+C`.

## Project structure

```text
secure_password_analyzer/
├── app.py
├── analyzer.py
├── requirements.txt
├── README.md
├── .gitignore
├── templates/
│   └── index.html
└── static/
    ├── app.js
    └── style.css
```

## How it works

1. The browser sends the entered password to the local Flask server for analysis.
2. `analyzer.py` evaluates length, character categories, common patterns, and a rough entropy estimate.
3. A score, checklist, and tailored recommendations are returned to the page.
4. The passphrase generator uses cryptographically secure random selection.
5. If the user chooses breach checking, the backend computes a SHA-1 hash locally and sends only its five-character prefix to HIBP. The service returns matching suffixes; the app compares the suffix locally.

## Important security notes

- This is an educational project, not a certified password auditing product.
- The strength score and entropy estimate are heuristics. They cannot guarantee resistance to guessing or cracking.
- The common-password list is intentionally small for demonstration; production systems should use a maintained password blocklist.
- The breach-check feature requires internet access. The analyzer and generator work offline.
- Avoid entering a real password you currently use. Use a test password while evaluating this student project.
- Do not deploy the Flask development server (`debug=True`) to the public internet. For production, disable debug mode, use a production WSGI server, HTTPS, secure deployment settings, rate limiting, and a reviewed threat model.
- Passwords are processed in memory for the request and are not saved by this application. Hosting providers, browser extensions, or machine-level monitoring are outside this app's control.

## GitHub upload

Create an empty repository on GitHub, then run these commands in the VS Code terminal from this folder:

```bash
git init
git add .
git commit -m "Build privacy-first secure password analyzer"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/secure-password-analyzer.git
git push -u origin main
```

Replace the remote URL with your own repository URL. Never commit real passwords, API keys, or `.env` files.

## Possible future improvements

- Use a maintained estimator such as zxcvbn for more realistic password feedback.
- Add unit tests and CI with GitHub Actions.
- Add rate limiting and a production WSGI deployment configuration.
- Add accessibility improvements and localization.
- Add optional explainable ML classification only after collecting a safe, non-sensitive training dataset. Never train on users' real passwords.

## License
MIT — add a `LICENSE` file if you intend to publish this project under the MIT license.
