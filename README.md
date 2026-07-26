# 🛡️ Malicious URL Detector

An end-to-end Machine Learning application that detects malicious URLs and classifies them into **Benign**, **Phishing**, **Malware**, or **Defacement** using Natural Language Processing (TF-IDF) and handcrafted URL features.

The project includes a trained Machine Learning model, a FastAPI backend, and a responsive HTML/CSS/JavaScript frontend deployed on Render.

---

## 🚀 Live Demo

**Frontend:** https://malicious-url-detector-1-ws0w.onrender.com

**Backend API:** https://malicious-url-detector-tql9.onrender.com

---

## ✨ Features

- Detects malicious URLs in real time
- Classifies URLs into four categories:
  - Benign
  - Phishing
  - Malware
  - Defacement
- Uses TF-IDF text features
- Uses handcrafted lexical URL features
- Displays prediction confidence
- Explains why the URL was classified
- FastAPI REST API
- Responsive frontend
- Fully deployed on Render

---

## 🛠 Tech Stack

### Machine Learning

- Python
- Scikit-learn
- Pandas
- NumPy

### NLP

- TF-IDF Vectorizer

### Backend

- FastAPI
- Uvicorn

### Frontend

- HTML5
- CSS3
- JavaScript

### Deployment

- Render
- GitHub

---

## 📂 Project Structure

```text
malicious-url-detector/
│
├── main.py
├── feature_extraction.py
├── explain.py
├── trusted_domains.py
├── domain_age.py
├── best_model.pkl
├── tfidf.pkl
├── requirements.txt
│
├── index.html
├── style.css
├── script.js
│
└── README.md
```

---

## ⚙️ Installation

Clone the repository

```bash
git clone https://github.com/Danish4416/malicious-url-detector.git
cd malicious-url-detector
```

Install dependencies

```bash
pip install -r requirements.txt
```

Run the backend

```bash
uvicorn main:app --reload
```

Open `index.html` in your browser.

---

## 🧠 Machine Learning Pipeline

- Data preprocessing
- URL cleaning
- TF-IDF feature extraction
- Handcrafted lexical feature extraction
- Feature combination
- Logistic Regression model
- Prediction probability
- Human-readable explanation generation

---

## 📊 Model Output

For every URL, the application returns:

- Predicted class
- Confidence score
- Probability distribution
- Explanation of detected risk indicators

---

## 🔮 Future Improvements

- WHOIS and DNS lookup
- SSL certificate analysis
- URL reputation integration
- Deep Learning models
- Browser extension
- Batch URL scanning

---

## 👨‍💻 Author

**Danish Ansari**

GitHub: https://github.com/Danish4416
