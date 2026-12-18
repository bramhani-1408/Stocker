# Stocker — AWS Cloud Stock Trading Web Application

**Stocker** is a beginner-friendly, full-stack virtual stock trading web application built with **Python (Flask)**, **Boto3**, **Amazon EC2**, **Amazon DynamoDB**, **Amazon SNS**, and **AWS IAM**, served over **HTTPS** via Nginx + Gunicorn.

## Key Features

- **Trader Accounts & Secure Authentication:** Registration, login, logout, password change, Werkzeug password hashing, session cookies (`HttpOnly`, `SameSite=Lax`, configurable `Secure`), and per-session CSRF protection.
- **Portfolio Dashboard:** Real-time calculation of available virtual cash, stock holdings market value, average buy cost, and unrealized Profit & Loss (P&L).
- **Atomic Buy & Sell Orders:** Uses Amazon DynamoDB `TransactWriteItems` to update `StockerUsers`, `StockerHoldings`, and `StockerTransactions` atomically with optimistic concurrency checks—preventing negative cash balances or overselling shares.
- **Paginated Audit Trail & Market Search:** Filterable stock catalog and `LastEvaluatedKey`-paginated transaction history.
- **Amazon SNS Email Notifications:** Publishes non-sensitive account-creation, deposit, and trade-execution events to an Amazon SNS topic with per-user `user_id` filter policies.
- **Administrator Console:** Role-based access control (`role='admin'`, created securely via `flask create-admin`) to manage stock listings, update prices, and inspect DynamoDB/SNS health.
- **Least-Privilege IAM Role:** Authenticates from EC2 via an attached IAM Instance Profile—no hardcoded AWS access keys or secrets.

---

## Repository Structure

```text
Stocker/
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── register.html
│   ├── login.html
│   ├── dashboard.html
│   ├── market.html
│   ├── stock_detail.html
│   ├── transactions.html
│   ├── account.html
│   └── admin.html
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
└── .env.example
```

---

## AWS Services & Resource Summary

| Service | Resource Name (Default) | Key Schema / Purpose |
|---|---|---|
| **Amazon EC2** | `stocker-web-server` | Ubuntu 24.04 LTS (`t2.micro` or `t3.micro`) running Gunicorn + Nginx HTTPS |
| **AWS IAM** | `StockerEC2Role` | Instance profile with least-privilege DynamoDB + SNS permissions |
| **Amazon DynamoDB** | `StockerUsers` | Partition Key: `email` (`String`) |
| **Amazon DynamoDB** | `StockerStocks` | Partition Key: `symbol` (`String`) |
| **Amazon DynamoDB** | `StockerHoldings` | Partition Key: `user_email` (`String`), Sort Key: `symbol` (`String`) |
| **Amazon DynamoDB** | `StockerTransactions` | Partition Key: `user_email` (`String`), Sort Key: `tx_key` (`String`) |
| **Amazon SNS** | `stocker-alerts` | Standard topic for account, deposit, and trade notifications |

All resources should be created in **`us-east-1`** (default) and tagged with `Project=Stocker`.

---

## Configuration (`.env`)

Flask and Gunicorn do **not** read `.env.example` automatically. Copy `.env.example` to `.env` and fill in your real values:

```bash
cp .env.example .env
chmod 600 .env
```

Generate a strong `FLASK_SECRET_KEY`:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Update `.env`:

- `FLASK_SECRET_KEY` — 64-character random hex string
- `AWS_REGION` — `us-east-1` (must match your DynamoDB tables and SNS topic)
- `SNS_TOPIC_ARN` — ARN of your `stocker-alerts` SNS topic
- `SESSION_COOKIE_SECURE` — set to `false` during initial HTTP testing, and change to `true` once Nginx HTTPS (port `443`) is enabled

`app.py` calls `load_dotenv()` for local CLI commands (`flask seed-stocks`, `flask create-admin`), while `systemd` loads `.env` directly using `EnvironmentFile=/home/ubuntu/Stocker/.env`.

---

## Quick Setup & Deployment on Ubuntu 24.04 EC2

1. **Install system packages & clone your GitHub repo:**

   ```bash
   sudo apt update && sudo apt upgrade -y
   sudo apt install -y git python3-pip python3-venv nginx openssl
   git clone https://github.com/<YOUR_USERNAME>/Stocker.git
   cd Stocker
   ```

2. **Create virtual environment & install dependencies:**

   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install --upgrade pip
   pip install -r requirements.txt
   ```

3. **Configure `.env`, seed sample stocks, and create an admin user:**

   ```bash
   cp .env.example .env
   nano .env
   chmod 600 .env

   export FLASK_APP=app.py
   flask seed-stocks
   flask create-admin
   ```

4. **Test locally on EC2 before configuring Nginx:**

   ```bash
   gunicorn --bind 127.0.0.1:5000 --workers 2 app:app
   ```

   Press `Ctrl+C` once verified, then configure the `systemd` service (`/etc/systemd/system/stocker.service`) and Nginx HTTPS reverse proxy (`/etc/nginx/sites-available/stocker`) as detailed in `Stocker_Project_Guide.pdf`.

5. **Update deployment after pushing new code to GitHub:**

   ```bash
   cd ~/Stocker
   git pull origin main
   source venv/bin/activate
   pip install -r requirements.txt
   sudo systemctl restart stocker
   sudo systemctl status stocker
   ```

---

## Verification & Troubleshooting

- **Check service status & logs:**

  ```bash
  sudo systemctl status stocker
  sudo journalctl -u stocker -n 50 --no-pager
  ```

- **Verify health endpoint:**

  ```bash
  curl -k https://127.0.0.1/health
  ```

- **Common issues:**
  - `NoCredentialsError`: Confirm `StockerEC2Role` is attached to your EC2 instance under *Actions -> Security -> Modify IAM role*.
  - `AccessDeniedException`: Confirm your IAM policy includes `dynamodb:GetItem`, `PutItem`, `UpdateItem`, `DeleteItem`, `Query`, `Scan`, `DescribeTable`, and `ConditionCheckItem` on all four table ARNs, plus `sns:Publish`, `sns:Subscribe`, and `sns:GetTopicAttributes` on `SNS_TOPIC_ARN`.
  - **SNS emails not arriving:** Amazon SNS sends a confirmation email first; the recipient must click **Confirm subscription** before trade alerts are delivered. Also verify `SNS_TOPIC_ARN` in `.env` matches your topic ARN and Region.
  - **CSRF 403 error over HTTP vs HTTPS:** Ensure `SESSION_COOKIE_SECURE=false` if testing over plain `http://`, or `true` when accessing over `https://`.
