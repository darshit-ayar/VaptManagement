
# 🛡️ VAPT Management Console

<div align="center">

![Build Status](https://img.shields.io/badge/build-passing-brightgreen?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.10+-blue?style=for-the-badge&logo=python&logoColor=white)
![React](https://img.shields.io/badge/React-18+-61DAFB?style=for-the-badge&logo=react&logoColor=black)
![Django](https://img.shields.io/badge/Django-5.0+-092E20?style=for-the-badge&logo=django&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Enabled-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![License](https://img.shields.io/badge/license-Proprietary-red?style=for-the-badge)

<br />

**The Ultimate Command Center for Vulnerability Assessment and Penetration Testing.**

Allows security professionals to manage, schedule, and visualize security scans across their entire infrastructure from a single, beautiful dashboard.

[Features](#-features) • [Tech Stack](#-tech-stack) • [Getting Started](#-getting-started)

</div>

---

## 🚀 Overview

VAPT Management Console is a comprehensive security tool designed to orchestrate various security scanners. It unifies network, API, web application, and SSL scanning into a streamlined workflow. Built with a robust **Django** backend and a responsive **React** frontend, it ensures you stay one step ahead of vulnerabilities.

## ✨ Features

| Feature | Description |
| :--- | :--- |
| **🌐 Network Scanner** | Deep dive into network protocols with integrated Nmap scanning. Identify open ports, services, and OS fingerprints. |
| **🔌 API Scanner** | Automated vulnerability assessment for REST APIs. Import Swagger/OpenAPI definitions for precise testing. |
| **💻 Web App Scanner** | Full-scale web application security testing powered by OWASP ZAP integration. |
| **🔒 SSL Scanner** | Analyze SSL/TLS configurations to ensure secure encrypted communications. |
| **🤖 AI Chatbot** | Integrated AI assistant to help interpret scan results and suggest remediation steps. |
| **📅 Scheduler** | Automate your security posture. Schedule scans to run daily, weekly, or on-demand. |
| **📊 Reporting** | Generate detailed PDF reports with actionable insights and executive summaries. |

## 🛠 Tech Stack

### Backend
-   **Core**: Python, Django, Django REST Framework
-   **Task Queue**: Celery, Redis
-   **Scanners**: Nmap, OWASP ZAP, SSLyze
-   **Database**: SQLite (Dev) / PostgreSQL (Prod ready)

### Frontend
-   **Framework**: React.js
-   **Styling**: Tailwind CSS for a modern, sleek UI
-   **State Management**: React Context API
-   **Charts**: Recharts for data visualization

### DevOps
-   **Containerization**: Docker & Docker Compose
-   **Server**: Gunicorn, Nginx (Configuration ready)

## 🏁 Getting Started

### Prerequisites
-   [Docker](https://www.docker.com/) & Docker Compose
-   Or: Python 3.10+ & Node.js 18+

### ⚡ Quick Start (Docker)

1.  **Clone the repository**
    ```bash
    git clone <repository_url>
    cd vapt-management
    ```

2.  **Start the services**
    ```bash
    docker-compose up --build
    ```

3.  **Access the Dashboard**
    Open [http://localhost:3000](http://localhost:3000) in your browser.
    
    Backend API available at [http://localhost:8000](http://localhost:8000).

### 🔧 Manual Setup

<details>
<summary>Click to expand manual installation instructions</summary>

#### Backend
1.  Navigate to `backend/`:
    ```bash
    cd backend
    python -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    ```
2.  Run migrations and start server:
    ```bash
    python manage.py migrate
    python manage.py runserver
    ```
3.  Start Celery (in a new terminal):
    ```bash
    celery -A vaptmanagement worker -l info
    ```

#### Frontend
1.  Navigate to `frontend/`:
    ```bash
    cd frontend
    npm install
    ```
2.  Start development server:
    ```bash
    npm start
    ```

</details>

## 📸 Screenshots

<div align="center">
  <!-- Replace these with actual screenshots of your application -->
  <img src="https://via.placeholder.com/800x450?text=Dashboard+Overview" alt="Dashboard" style="border-radius: 10px; margin-bottom: 20px;">
  <img src="https://via.placeholder.com/800x450?text=Scan+Results+Analysis" alt="Scan Results" style="border-radius: 10px;">
</div>

## 📄 License

Copyright © 2024. All Rights Reserved.
This software is proprietary and confidential. Unauthorized copying, distribution, or use is strictly prohibited.
