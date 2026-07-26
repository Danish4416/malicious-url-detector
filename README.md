# 🔍 Malicious URL Detector

An end-to-end deployed Machine Learning system that classifies URLs as **Benign, Phishing, Malware, or Defacement** using **TF-IDF feature engineering**, **Logistic Regression**, and **55 handcrafted lexical/structural features**.

The application provides an interactive web dashboard with confidence scores and plain-English explanations for every prediction.

---

## 🚀 Features

- Detects malicious URLs in real time
- Classifies URLs into:
  - ✅ Benign
  - 🎣 Phishing
  - 💀 Malware
  - ⚠️ Defacement
- Character-level TF-IDF feature extraction
- 55 handcrafted URL features
- Explainable AI output
- Confidence scores for all classes
- FastAPI REST API
- Interactive web interface

---

## 🏗️ Tech Stack

**Machine Learning**
- Python
- Scikit-learn
- Logistic Regression
- TF-IDF Vectorizer
- Pandas
- NumPy

**Backend**
- FastAPI
- Uvicorn
- Pydantic

**Frontend**
- HTML
- CSS
- JavaScript

---

## 📊 Model Performance

| Metric | Score |
|---------|-------|
| Accuracy | **96.33%** |
| Macro ROC-AUC | **0.9951** |
| Model | Logistic Regression |

The final model was selected after comparing:

- Logistic Regression
- Linear SVM
- Naive Bayes
- Random Forest
- XGBoost

---

## 📁 Project Structure

```text
.
├── main.py
├── feature_extraction.py
├── explain.py
├── trusted_domains.py
├── domain_age.py
├── best_model.pkl
├── tfidf.pkl
├── index.html
├── style.css
├── script.js
├── requirements.txt
└── README.md
```

---

## ⚙️ Installation

Clone the repository

```bash
git clone https://github.com/Danish4416/malicious-url-detector.git
```

Install dependencies

```bash
pip install -r requirements.txt
```

Run FastAPI

```bash
uvicorn main:app --reload
```

Open

```
http://127.0.0.1:8000/docs
```

---

## 📸 Demo

(Add screenshots after deployment.)

---

## 🌐 Live Demo

(Add Render deployment link here.)

---

## 📄 License

MIT License