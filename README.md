
# SentinelX – SOC Monitoring & Threat Detection Platform

A Python-based cybersecurity project designed to analyze security logs, detect suspicious activities, generate alerts, and support Security Operations Center (SOC) workflows.

## 🚀 Features

- Upload and analyze `.log` and `.txt` files
- Detect repeated authentication failures
- Identify password spraying activities
- Detect successful logins after multiple failures
- Identify suspicious port scanning patterns
- Detect sudo command events
- Local Indicator of Compromise (IOC) matching
- MITRE ATT&CK technique mapping
- Store security alerts using SQLite
- Export alerts in CSV and JSON formats
- Unit testing for detection logic

## 🛠️ Technologies Used

- Python
- Streamlit
- SQLite
- JSON
- CSV
- MITRE ATT&CK

## 📁 Project Structure

```text
SentinelX/
│
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── data/
│   └── sample_auth.log
│
├── sentinelx/
│   ├── __init__.py
│   ├── engine.py
│   ├── reporting.py
│   ├── rules.py
│   └── storage.py
│
└── tests/
    └── test_engine.py
```

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/manishyadav885019-cyber/SentinelX-SOC-monitoring.git
```

### 2. Open the project folder

```bash
cd SentinelX/SentinelX
```

### 3. Create a virtual environment

```bash
python -m venv .venv
```

### 4. Activate the environment (Windows)

```bash
.venv\Scripts\activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

## ▶️ Run the Project

```bash
streamlit run app.py
```

## 🎯 Project Objective

The objective of SentinelX is to demonstrate practical cybersecurity skills in security log analysis, threat detection, alert generation, and basic SOC monitoring workflows.

## 👨‍💻 Author

**Manish Yadav**

Cybersecurity Enthusiast | TY BSc Computer Science Student

- GitHub: https://github.com/manishyadav885019-cyber

---

⭐ If you find this project useful, consider giving it a star!
