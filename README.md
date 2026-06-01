# ZeroPhish

ZeroPhish is a portfolio-ready phishing URL detection platform with four integrated phases:

- Machine learning phishing detector
- FastAPI prediction backend
- Chrome Extension Manifest V3 browser scanner
- React analytics dashboard

The project is intentionally beginner-friendly, but the structure is close to how an internship or production prototype would be organized.

## Architecture

```text
ZeroPhish
├── data/
│   └── sample_urls.csv
├── ml/
│   ├── feature_extractor.py
│   ├── train_model.py
│   └── predict.py
├── backend/
│   ├── app.py
│   ├── model_loader.py
│   └── schemas.py
├── extension/
│   ├── manifest.json
│   ├── popup.html
│   ├── popup.js
│   ├── styles.css
│   ├── background.js
│   └── content.js
└── dashboard/
    ├── package.json
    └── src/
```

## Phase 1: Machine Learning Detector

The ML detector uses Python, pandas, numpy, scikit-learn, regular expressions, urllib parsing, and joblib. It extracts URL features and trains a Random Forest classifier.

Features:

- URL length
- Number of dots
- HTTPS presence
- Presence of IP address
- Presence of `@` symbol
- Presence of hyphen
- Number of subdomains
- Suspicious keyword count: `login`, `verify`, `secure`, `bank`, `update`

Dataset format:

```csv
url,label
https://www.google.com,legitimate
http://secure-login-update.com,phishing
```

Install Python dependencies:

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Train the model:

```bash
python ml/train_model.py --dataset data/sample_urls.csv --model ml/models/zerophish_model.joblib
```

Run a CLI prediction:

```bash
python ml/predict.py "http://paypal-account-verify.xyz"
```

Training prints accuracy, precision, recall, F1 score, and confusion matrix.

## Phase 2: FastAPI Backend

Start the API:

```bash
uvicorn backend.app:app --reload --host 127.0.0.1 --port 8000
```

Open Swagger docs:

```text
http://127.0.0.1:8000/docs
```

Prediction example:

```bash
curl -X POST "http://127.0.0.1:8000/predict" ^
  -H "Content-Type: application/json" ^
  -d "{\"url\":\"https://example.com\"}"
```

Example response:

```json
{
  "prediction": "phishing",
  "confidence": 0.93,
  "risk_level": "malicious",
  "reasons": ["Contains suspicious keywords such as login, verify, secure, bank, or update"]
}
```

Other endpoints:

- `GET /health`
- `GET /analytics/summary`
- `GET /analytics/recent`

The backend includes CORS, validation, structured schemas, logging, exception handling, and a simple in-memory rate limiter.

Docker:

```bash
docker build -t zerophish .
docker run -p 8000:8000 zerophish
```

## Phase 3: Chrome Extension

The extension scans the current tab URL, sends it to the FastAPI backend, and renders a risk result:

- Safe
- Suspicious
- Malicious

It includes:

- Manifest V3 architecture
- Popup UI
- Background service worker
- Content script warning overlay
- Browser notifications
- Loading and error states
- Confidence score and detection reasons

Load it in Chrome:

1. Start the backend on `http://127.0.0.1:8000`.
2. Open `chrome://extensions`.
3. Enable Developer Mode.
4. Select **Load unpacked**.
5. Choose the `extension/` folder.

## Phase 4: Analytics Dashboard

The dashboard uses React, Tailwind CSS, Chart.js, and mock scan data that mirrors the backend API shape.

Run it:

```bash
cd dashboard
npm install
npm run dev
```

Open:

```text
http://127.0.0.1:5173
```

Dashboard features:

- Total URLs scanned
- Phishing detections
- Safe URLs
- Suspicious URLs
- Threat trends
- Risk distribution chart
- Recent scans table
- Search, filtering, and pagination
- Responsive cybersecurity-themed UI

## API Integration Notes

The dashboard currently uses `dashboard/src/data/mockScans.js`. To connect it to the backend, replace the mock data with calls to:

- `GET http://127.0.0.1:8000/analytics/summary`
- `GET http://127.0.0.1:8000/analytics/recent`

The Chrome extension already calls:

- `POST http://127.0.0.1:8000/predict`

## Security Notes

This is a strong educational and portfolio prototype, not a full commercial anti-phishing engine yet. URL lexical features are useful, but production systems should combine them with reputation intelligence, sandboxing, domain metadata, and adversarial evaluation.

## Future Improvements

- VirusTotal integration
- WHOIS lookup
- Domain age analysis
- AI threat explanations
- QR phishing detection
- Email phishing scanner
- Cloud deployment
- Authentication system
- Persistent analytics database
- Model retraining pipeline
- Browser blocklist sync
