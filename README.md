🛡️ VAPT Management Platform

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Docker](https://img.shields.io/badge/docker-ready-blue.svg)
![React](https://img.shields.io/badge/frontend-React-61DAFB.svg)
![Django](https://img.shields.io/badge/backend-Django-092E20.svg)
![Security](https://img.shields.io/badge/security-OWASP%20ZAP%20%7C%20Nmap-red.svg)

**A comprehensive, automated Vulnerability Assessment and Penetration Testing (VAPT) orchestration platform.** 

This system provides a unified dashboard to manage, schedule, and execute security scans across various vectors including networks, web applications, APIs, and domain infrastructure. Designed for security professionals and system administrators to maintain continuous visibility into their security posture.

---

## 🚀 Key Features

### 🔍 Multi-Vector Scanning Engines
- **Network Scanner**: Leveraging **Nmap** for high-speed port discovery, service enumeration, and OS fingerprinting.
- **Web Application Scanner**: Integrated **OWASP ZAP** automation to detect SQL Injection, XSS, and other OWASP Top 10 vulnerabilities.
- **API Security Scanner**: Specialized testing for REST API endpoints to identify security gaps.
- **SSL/TLS Scanner**: Validates certificate chains, encryption strength, and configuration best practices.
- **Domain Intelligence**: DNS enumeration, WHOIS lookups, and sub-domain discovery.

### 📊 Visualization & Reporting
- **Interactive Dashboard**: Real-time insights with dynamic charts illustrating scan trends and vulnerability distributions.
- **PDF Reporting**: One-click generation of professional executive summaries and detailed technical reports.
- **Session Analysis**: Track active scanning sessions and historical performance metrics.

### ⚡ Automation & Scheduling
- **Task Scheduling**: Built-in scheduler (Celery + Redis) to automate recurring scans (Daily, Weekly, Monthly).
- **Background Processing**: Asynchronous task execution ensures the UI remains responsive even during deep scans.

### 🔒 Security & Management
- **Role-Based Access**: Secure JWT authentication and session management.
- **Password Vault**: Encrypted storage for managing sensitive credentials used during authenticated scans.

---

## 🛠️ Technology Stack

| Component | Technologies |
|-----------|--------------|
| **Frontend** | React 18, TypeScript, Tailwind CSS, Shadcn UI, Recharts |
| **Backend** | Python 3, Django 5, Django REST Framework (DRF) |
| **Core Engines** | OWASP ZAP, Nmap, Google Gemini AI (Integration) |
| **Async Tasks** | Celery, Redis |
| **Infrastructure** | Docker, Docker Compose, Nginx, Gunicorn |
| **Database** | SQLite (Dev) / PostgreSQL (Prod ready) |

---

## 🏗️ Architecture

```mermaid
graph TD
    Client[React Frontend] -->|REST API| LB[Nginx Reverse Proxy]
    LB -->|Gunicorn| Backend[Django API Server]
    
    Backend -->|Async Tasks| Redis[Redis Broker]
    Redis -->|Consume| Worker[Celery Worker]
    Redis -->|Schedule| Beat[Celery Beat]
    
    Worker -->|Execute| Nmap[Nmap Engine]
    Worker -->|Execute| Zap[OWASP ZAP Container]
    
    Backend --> DB[(Database)]
    Worker --> DB
```

---

## 💻 Installation & Setup

The platform is fully containerized using Docker, ensuring a consistent environment across development and production.

### Prerequisites
- [Docker Engine](https://docs.docker.com/engine/install/)
- [Docker Compose](https://docs.docker.com/compose/install/)

### Quick Start

1. **Clone the repository**
   ```bash
   git clone https://github.com/DarshitA167/VaptManagement.git
   cd VaptManagement
   ```

2. **Configure Environment**
   Create a `.env` file in the root directory (or use the provided example):
   ```env
   SECRET_KEY=your_production_secret_key
   DEBUG=False
   # Add other API keys as needed (e.g., Google AI)
   ```

3. **Build and Run**
   Launch the entire stack with Docker Compose:
   ```bash
   docker-compose up --build -d
   ```

4. **Access the Platform**
   - **Frontend Dashboard**: [http://localhost:3000](http://localhost:3000)
   - **Backend API**: [http://localhost:8000](http://localhost:8000)
   - **OWASP ZAP Interface**: [http://localhost:8095](http://localhost:8095)

---

## 📖 Usage Guide

1. **Dashboard**: Upon login, view the high-level summary of your security posture.
2. **Execute Scans**: Navigate to specific scanner modules (e.g., Network Scanner), enter your target IP/Domain, and click "Start Scan".
3. **Schedule Scans**: Use the "Schedule" tab to set up recurring tests for continuous monitoring.
4. **View Reports**: Go to the History section to view past results and download detailed PDF reports.

---

## 🤝 Contribution

Contributions are welcome! Please follow these steps:
1. Fork the project.
2. Create your feature branch (`git checkout -b feature/AmazingFeature`).
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`).
4. Push to the branch (`git push origin feature/AmazingFeature`).
5. Open a Pull Request.

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
