# 🛡️ PhishGuard AI – Intelligent Phishing URL Scanner

PhishGuard AI is a web-based security application developed using Django and Machine Learning to analyse URLs and identify potential phishing websites.

The application combines machine learning predictions with URL structure analysis, threat intelligence, and domain security checks to help users understand the potential risks associated with a website.

## 🚀 Features

- **Machine Learning Detection:** Uses a trained Random Forest classifier to analyse URLs.
- **URL Structure Analysis:** Checks URLs for suspicious characteristics.
- **Threat Intelligence:** Checks URLs against the OpenPhish threat feed.
- **DNS Analysis:** Retrieves DNS records and IP address information.
- **SSL Verification:** Checks SSL certificate verification.
- **Domain Age Analysis:** Retrieves domain registration information using RDAP.
- **Risk Assessment:** Provides an overall risk score.
- **Prediction Confidence:** Displays phishing probability and legitimate probability.
- **Uncertain Classification:** Identifies predictions where the model is not sufficiently confident.
- **Scan History:** Saves previous scans in a MySQL database.

## 📸 Project Screenshots

### Homepage
![PhishGuard AI Homepage](screenshots/homepage.png)

### Scan Results and Risk Analysis
![PhishGuard AI Scan Results](screenshots/scan-results.png)

### Scan History Dashboard
![PhishGuard AI Scan History](screenshots/scan-history.png)

## 🛠️ Technologies Used

**Frontend**
- HTML
- CSS
- JavaScript

**Backend**
- Python
- Django

**Machine Learning**
- Scikit-learn
- Random Forest Classifier
- Pandas
- NumPy

**Database**
- MySQL

**Security and Networking**
- OpenPhish
- DNSPython
- Python-Whois
- Requests
- RDAP

## 🧠 Machine Learning Model

PhishGuard AI uses a Random Forest classification model trained on a combined phishing and legitimate URL dataset.

The combined dataset contains approximately 347,386 unique URL records.

The model uses URL-based features to identify potentially malicious websites.

### Model Evaluation

The reported test-set accuracy during development was approximately **86.14%**.

The evaluation also showed:
- Phishing precision: 75%
- Phishing recall: 86%
- Legitimate URL precision: 93%
- Legitimate URL recall: 86%

The model uses three prediction outcomes:
- **Phishing:** High predicted phishing probability.
- **Legitimate:** Low predicted phishing probability.
- **Uncertain:** Prediction probability falls between the defined classification thresholds.

These results are experimental and do not guarantee detection of every phishing website.

## 📂 Project Structure

```text
PhishGuardAI/
│
├── config/
│   ├── settings.py
│   ├── urls.py
│   ├── asgi.py
│   └── wsgi.py
│
├── scanner/
│   ├── migrations/
│   ├── ml_models/
│   │   ├── phishing_model_combined_candidate.pkl
│   │   └── train_combined_model.py
│   ├── static/
│   │   └── scanner/
│   │       └── style.css
│   ├── templates/
│   │   └── scanner/
│   │       ├── home.html
│   │       └── history.html
│   ├── domain_analysis.py
│   ├── feature_extractor.py
│   ├── ml_predictor.py
│   ├── models.py
│   ├── rdap_analysis.py
│   ├── threat_intel.py
│   ├── url_analysis.py
│   └── views.py
│
├── manage.py
├── requirements.txt
├── .gitignore
├── .gitattributes
└── README.md
```

## ⚙️ Installation and Setup

### 1. Clone the repository

Git LFS is required to download the trained machine learning model.

```bash
git lfs install
git clone YOUR_GITHUB_REPOSITORY_URL
cd PhishGuardAI
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure MySQL

Create a MySQL database:

```sql
CREATE DATABASE phishguard_db;
```

### 5. Configure environment variables

Set the Django secret key and database credentials.

On Windows PowerShell:

```powershell
$env:DJANGO_SECRET_KEY = "YOUR_SECRET_KEY"
$env:DB_USER = "root"
$env:DB_PASSWORD = "YOUR_MYSQL_PASSWORD"
```

For local development, enable debug mode:

```powershell
$env:DJANGO_DEBUG = "True"
```

Never upload actual passwords or secret keys to GitHub.

### 6. Apply database migrations

```bash
python manage.py migrate
```

### 7. Start the development server

```bash
python manage.py runserver
```

Open the application:

```text
http://127.0.0.1:8000/
```

## ⚠️ Limitations

- Machine learning predictions are not guaranteed to be completely accurate.
- New phishing websites may not be present in the threat intelligence feed.
- Domain registration and DNS information may not always be available.
- SSL verification failures do not automatically mean that a website is malicious.
- A low risk score does not guarantee that a website is safe.

Users should avoid entering sensitive information on websites they do not trust.

## 🔮 Future Improvements

- Improve model generalisation using additional independent datasets.
- Integrate more threat intelligence sources.
- Improve detection of newly created phishing websites.
- Add user authentication.
- Deploy the application to a cloud platform.

## 👩‍💻 Project

**PhishGuard AI – Intelligent Security Scanner**

Developed as a cybersecurity and machine learning project.