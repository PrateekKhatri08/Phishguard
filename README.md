# PhishGuard: Intelligent Phishing URL Detection System

Detect the threat before you click. A Flask web app that scores a pasted URL from 0 to 100
using transparent rules, lists the warning signs it found, and gives safety advice.
The URL is analyzed as text only and is never visited.

Team: Prateek Khatri, Himanshu Gupta, Shourya Negi | Bennett University | BCA

## Run it

    pip install -r requirements.txt
    python app.py            # open http://127.0.0.1:5000

## Run the tests

    python -m unittest discover -s tests -v

## Extra features

- **URL breakdown**: every result shows the URL colour-coded into scheme, text before @, subdomain, real domain and path.
- **Typosquatting check**: edit distance (Levenshtein) against the brand list catches near-miss spellings. Brand names of 6 or more letters are checked, within 1 edit (2 for names over 8 letters).
- **Bulk scan**: paste up to 50 URLs (`POST /api/bulk`), see results sorted by score, and download them as CSV.

## How it maps to the presentation

| Slide topic             | Where it lives                                   |
|-------------------------|--------------------------------------------------|
| Web interface           | templates/index.html, static/style.css, static/app.js |
| Flask backend           | app.py (`/api/scan`, `/api/history`)             |
| URL validation          | `normalize_url()` in detector.py                 |
| Feature extraction      | helper functions in detector.py                  |
| Rule-based scoring      | `analyze_url()` in detector.py                   |
| SQLite scan history     | database.py (optional; `create_app(history_enabled=False)` turns it off) |
| Test plan T01-T05       | tests/test_detector.py                           |

## Rules and weights (preliminary, need calibration)

| Rule               | Points   |
|--------------------|----------|
| IP address as host | +25      |
| @ symbol in URL    | +20      |
| More than 3 subdomains | +15  |
| URL longer than 75 characters | +10 |
| Known URL shortener | +10     |
| Risky keywords     | +5 (one) or +10 (two or more) |
| Misleading domain  | +5 to +20 (hyphens, digit tricks, brand look-alikes, brand misspellings such as gooogle, decoy text before @, punycode) |

Each rule fires once. Total is capped at 100.
0-29 Low, 30-59 Medium, 60-100 High.

## Limitations

- Can miss sophisticated phishing and can raise false alarms.
- Scores are indicators, not proof. Low is not a safety guarantee.
- HTTPS alone does not prove a site is trustworthy.
- The brand list and shortener list are small and hand-written.
- The example score on the presentation's title slide (82) is illustrative; run the app to see real scores.

## Future work (not implemented)

ML on a labeled dataset, threat-intelligence APIs, domain age checks, a browser extension,
multilingual and email phishing support.
