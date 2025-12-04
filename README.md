## BookLocal – Flask Appointment Booking App

BookLocal is a simple appointment booking web application built with Flask and SQLite.
It supports **user registration/login**, **owner dashboard for managing services and appointments**, and **customer pages to view services and book appointments**.

### Features

- **User roles**: first registered user is the **Owner**, others are **Customers**
- **Authentication**: registration, login, logout with hashed passwords
- **Owner dashboard**:
  - Add, edit, delete services
  - View and update status of all appointments
- **Customer pages**:
  - View available services
  - Book appointments
  - View and cancel own appointments
- **SQLite** database is created automatically on first run

### Local Setup

```bash
cd APP2
python -m venv venv
venv\Scripts\activate  # on Windows
pip install -r requirements.txt
python app.py
```

Then open `http://127.0.0.1:5000` in your browser.

The **first account you register** becomes the Owner.

### Deploying on Render

1. Push this project to a Git repository (GitHub, GitLab, etc.).
2. Log in to Render and create a **New Web Service** from your repo.
3. Render will detect `render.yaml` and use:
   - Build command: `pip install -r requirements.txt`
   - Start command: `gunicorn app:app`
4. After deploy completes, Render will give you a URL such as `https://booklocal.onrender.com`.

Use that URL to test the app in the browser (registration, login, owner dashboard, customer booking, etc.).


