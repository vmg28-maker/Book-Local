import os
from datetime import datetime, time, timedelta
from urllib.parse import quote_plus

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
)
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text, or_
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename


app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-secret-key"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///booklocal.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = "static/uploads"
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB max file size
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

# Create uploads directory if it doesn't exist
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

db = SQLAlchemy(app)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="customer")  # 'owner' or 'customer'

    appointments = db.relationship("Appointment", backref="customer", lazy=True)


class Business(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), unique=True, nullable=False)
    name = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text)
    address = db.Column(db.String(255))
    zip_code = db.Column(db.String(20))
    phone = db.Column(db.String(20))
    open_time = db.Column(db.String(5))  # 'HH:MM' format
    close_time = db.Column(db.String(5))  # 'HH:MM' format
    logo_url = db.Column(db.String(255))  # Business logo URL


class Service(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    price = db.Column(db.Float, nullable=False)
    duration = db.Column(db.Integer, nullable=False)  # minutes
    image_url = db.Column(db.String(255))  # optional URL to a service-specific photo
    image_file = db.Column(db.String(255))  # optional local file path
    address = db.Column(db.String(255))
    description = db.Column(db.Text)
    category = db.Column(db.String(120))
    opening_time = db.Column(db.String(5))  # 'HH:MM'
    closing_time = db.Column(db.String(5))  # 'HH:MM'
    slot_interval = db.Column(db.Integer)   # minutes

    appointments = db.relationship("Appointment", backref="service", lazy=True)


class Appointment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    service_id = db.Column(db.Integer, db.ForeignKey("service.id"), nullable=False)
    customer_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    date_time = db.Column(db.DateTime, nullable=False)
    time_slot = db.Column(db.String(10), nullable=False, default="00:00")
    notes = db.Column(db.Text)
    status = db.Column(db.String(20), nullable=False, default="Pending")


def create_tables():
    """Automatically create the SQLite database on first run."""
    db.create_all()

    # Lightweight in-app migration for new columns when using SQLite.
    # Safe to run repeatedly; each ALTER is wrapped so we ignore "duplicate column" errors.
    with db.engine.begin() as conn:
        migration_statements = [
            "ALTER TABLE service ADD COLUMN image_url VARCHAR(255)",
            "ALTER TABLE service ADD COLUMN address VARCHAR(255)",
            "ALTER TABLE service ADD COLUMN description TEXT",
            "ALTER TABLE service ADD COLUMN category VARCHAR(120)",
            "ALTER TABLE service ADD COLUMN opening_time VARCHAR(5)",
            "ALTER TABLE service ADD COLUMN closing_time VARCHAR(5)",
            "ALTER TABLE service ADD COLUMN slot_interval INTEGER",
            "ALTER TABLE service ADD COLUMN image_file VARCHAR(255)",
            "ALTER TABLE appointment ADD COLUMN time_slot VARCHAR(10) DEFAULT '00:00' NOT NULL",
            "ALTER TABLE appointment ADD COLUMN notes TEXT",
            "ALTER TABLE business ADD COLUMN logo_url VARCHAR(255)",
            "ALTER TABLE business ADD COLUMN phone VARCHAR(20)",
            "ALTER TABLE business ADD COLUMN zip_code VARCHAR(20)",
            "ALTER TABLE business ADD COLUMN open_time VARCHAR(5)",
            "ALTER TABLE business ADD COLUMN close_time VARCHAR(5)",
        ]
        for stmt in migration_statements:
            try:
                conn.execute(text(stmt))
            except Exception:
                # Column probably already exists; ignore.
                pass
        
        # Migrate existing image_url to logo_url if logo_url is empty
        try:
            result = conn.execute(text("SELECT id, image_url FROM business WHERE logo_url IS NULL AND image_url IS NOT NULL"))
            for row in result:
                conn.execute(text("UPDATE business SET logo_url = :logo_url WHERE id = :id"), 
                           {"logo_url": row[1], "id": row[0]})
        except Exception:
            # Table or columns might not exist yet, ignore
            pass


with app.app_context():
    # Ensure database and tables exist when the app starts (Flask 3 compatible)
    create_tables()


def login_required(view_func):
    from functools import wraps

    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapped_view


def owner_required(view_func):
    from functools import wraps

    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login"))
        user = User.query.get(session["user_id"])
        if not user or user.role != "owner":
            flash("You are not authorized to access that page.", "danger")
            return redirect(url_for("dashboard"))
        return view_func(*args, **kwargs)

    return wrapped_view


@app.context_processor
def inject_user():
    user = None
    if "user_id" in session:
        user = User.query.get(session["user_id"])
    return {"current_user": user}


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not name or not email or not password:
            flash("All fields are required.", "danger")
            return redirect(url_for("register"))
        if password != confirm:
            flash("Passwords do not match.", "danger")
            return redirect(url_for("register"))

        existing = User.query.filter_by(email=email).first()
        if existing:
            flash("Email is already registered. Please log in.", "warning")
            return redirect(url_for("login"))

        # First user becomes the owner
        role = "owner" if User.query.count() == 0 else "customer"

        password_hash = generate_password_hash(password)
        user = User(name=name, email=email, password_hash=password_hash, role=role)
        db.session.add(user)
        db.session.commit()

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password_hash, password):
            session["user_id"] = user.id
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = User.query.get(session["user_id"])
    if user.role == "owner":
        total_services = Service.query.count()
        total_appointments = Appointment.query.count()
        upcoming = (
            Appointment.query.order_by(Appointment.date_time.asc())
            .limit(5)
            .all()
        )
        return render_template(
            "dashboard.html",
            role="owner",
            total_services=total_services,
            total_appointments=total_appointments,
            upcoming=upcoming,
        )
    else:
        my_appointments = (
            Appointment.query.filter_by(customer_id=user.id)
            .order_by(Appointment.date_time.asc())
            .limit(5)
            .all()
        )
        return render_template(
            "dashboard.html",
            role="customer",
            my_appointments=my_appointments,
        )


# Owner: manage services
@app.route("/owner/services")
@owner_required
def owner_services():
    services = Service.query.order_by(Service.name.asc()).all()
    return render_template("services.html", services=services, owner_view=True)


@app.route("/owner/business", methods=["GET", "POST"])
@owner_required
def owner_business():
    user = User.query.get(session["user_id"])
    business = Business.query.filter_by(owner_id=user.id).first()
    
    if request.method == "POST":
        name = request.form.get("business_name", "").strip()
        description = request.form.get("business_description", "").strip()
        address = request.form.get("business_address", "").strip()
        zip_code = request.form.get("zip_code", "").strip()
        phone = request.form.get("phone", "").strip()
        open_time = request.form.get("open_time", "").strip()
        close_time = request.form.get("close_time", "").strip()
        logo_url = request.form.get("logo_url", "").strip()

        if not name:
            flash("Business name is required.", "danger")
            return redirect(url_for("owner_business"))

        if not business:
            business = Business(owner_id=user.id, name=name)
            db.session.add(business)

        business.name = name
        business.description = description or None
        business.address = address or None
        business.zip_code = zip_code or None
        business.phone = phone or None
        business.open_time = open_time or None
        business.close_time = close_time or None
        business.logo_url = logo_url or None
        db.session.commit()
        flash("Business profile updated.", "success")
        return redirect(url_for("owner_business"))
    
    return render_template("owner_business.html", business=business)


@app.route("/owner/services/new", methods=["GET", "POST"])
@owner_required
def owner_services_new():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        price = request.form.get("price", "").strip()
        duration = request.form.get("duration", "").strip()
        category = request.form.get("category", "").strip()
        opening_time = request.form.get("opening_time", "").strip()
        closing_time = request.form.get("closing_time", "").strip()
        slot_interval = request.form.get("slot_interval", "").strip()
        image_url = request.form.get("image_url", "").strip()
        address = request.form.get("address", "").strip()
        description = request.form.get("description", "").strip()

        if not name or not price or not duration:
            flash("Name, price and duration are required.", "danger")
            return redirect(url_for("owner_services_new"))
        try:
            price_val = float(price)
            duration_val = int(duration)
        except ValueError:
            flash("Price must be a number and duration must be an integer.", "danger")
            return redirect(url_for("owner_services_new"))

        interval_val = None
        if slot_interval:
            try:
                interval_val = int(slot_interval)
            except ValueError:
                flash("Slot interval must be an integer (minutes).", "danger")
                return redirect(url_for("owner_services_new"))

        # Handle file upload
        image_file_path = None
        if "image_file" in request.files:
            file = request.files["image_file"]
            if file and file.filename and allowed_file(file.filename):
                filename = secure_filename(file.filename)
                # Add timestamp to avoid conflicts
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_")
                filename = timestamp + filename
                file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
                file.save(file_path)
                image_file_path = f"uploads/{filename}"

        service = Service(
            name=name,
            price=price_val,
            duration=duration_val,
            category=category or None,
            opening_time=opening_time or None,
            closing_time=closing_time or None,
            slot_interval=interval_val,
            image_url=image_url or None if not image_file_path else None,  # Prefer uploaded file
            image_file=image_file_path,
            address=address or None,
            description=description or None,
        )
        db.session.add(service)
        db.session.commit()
        flash("Service created successfully.", "success")
        return redirect(url_for("owner_services"))

    return render_template("services.html", create_mode=True, owner_view=True, services=Service.query.all())


@app.route("/owner/services/<int:service_id>/edit", methods=["GET", "POST"])
@owner_required
def owner_services_edit(service_id):
    service = Service.query.get_or_404(service_id)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        price = request.form.get("price", "").strip()
        duration = request.form.get("duration", "").strip()
        category = request.form.get("category", "").strip()
        opening_time = request.form.get("opening_time", "").strip()
        closing_time = request.form.get("closing_time", "").strip()
        slot_interval = request.form.get("slot_interval", "").strip()
        image_url = request.form.get("image_url", "").strip()
        address = request.form.get("address", "").strip()
        description = request.form.get("description", "").strip()

        if not name or not price or not duration:
            flash("All fields are required.", "danger")
            return redirect(url_for("owner_services_edit", service_id=service_id))
        try:
            service.price = float(price)
            service.duration = int(duration)
        except ValueError:
            flash("Price must be a number and duration must be an integer.", "danger")
            return redirect(url_for("owner_services_edit", service_id=service_id))

        # Handle file upload
        if "image_file" in request.files:
            file = request.files["image_file"]
            if file and file.filename and allowed_file(file.filename):
                # Delete old file if exists
                if service.image_file:
                    old_file_path = os.path.join(app.config["UPLOAD_FOLDER"], os.path.basename(service.image_file))
                    if os.path.exists(old_file_path):
                        try:
                            os.remove(old_file_path)
                        except Exception:
                            pass
                
                filename = secure_filename(file.filename)
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_")
                filename = timestamp + filename
                file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
                file.save(file_path)
                service.image_file = f"uploads/{filename}"
                service.image_url = None  # Clear URL if file uploaded
            elif not file.filename and image_url:
                # Only update URL if no new file uploaded
                service.image_url = image_url or None
        elif image_url and not service.image_file:
            # Update URL only if no file exists
            service.image_url = image_url or None

        service.name = name
        service.category = category or None
        service.opening_time = opening_time or None
        service.closing_time = closing_time or None
        service.slot_interval = int(slot_interval) if slot_interval else None
        service.address = address or None
        service.description = description or None
        db.session.commit()
        flash("Service updated successfully.", "success")
        return redirect(url_for("owner_services"))

    return render_template(
        "services.html",
        edit_mode=True,
        owner_view=True,
        service=service,
        services=Service.query.all(),
    )


@app.route("/owner/services/<int:service_id>/delete", methods=["POST"])
@owner_required
def owner_services_delete(service_id):
    service = Service.query.get_or_404(service_id)
    # Check if service has appointments
    appointment_count = Appointment.query.filter_by(service_id=service_id).count()
    if appointment_count > 0:
        flash(f"Cannot delete service: it has {appointment_count} appointment(s). Please cancel or delete appointments first.", "danger")
        return redirect(url_for("owner_services"))
    
    # Delete image file if it exists
    if service.image_file:
        file_path = os.path.join(app.config["UPLOAD_FOLDER"], os.path.basename(service.image_file))
        if os.path.exists(file_path):
            try:
                os.remove(file_path)
            except Exception:
                pass  # Ignore file deletion errors
    
    db.session.delete(service)
    db.session.commit()
    flash("Service deleted.", "info")
    return redirect(url_for("owner_services"))


# Owner: view all appointments
@app.route("/owner/appointments")
@owner_required
def owner_appointments():
    appointments = (
        Appointment.query.order_by(Appointment.date_time.desc())
        .all()
    )
    return render_template("appointments.html", appointments=appointments, owner_view=True)


@app.route("/owner/appointments/<int:appointment_id>/status", methods=["POST"])
@owner_required
def owner_appointments_update_status(appointment_id):
    appointment = Appointment.query.get_or_404(appointment_id)
    status = request.form.get("status", "Pending")
    appointment.status = status
    db.session.commit()
    flash("Appointment status updated.", "success")
    return redirect(url_for("owner_appointments"))


# Customer: businesses list with search
@app.route("/businesses", methods=["GET", "POST"])
@login_required
def businesses_list():
    """List all businesses with search functionality"""
    search_query = ""
    businesses = Business.query.all()
    
    if request.method == "POST":
        search_query = request.form.get("search", "").strip()
        if search_query:
            businesses = Business.query.filter(
                or_(
                    Business.name.contains(search_query),
                    Business.zip_code.contains(search_query)
                )
            ).all()
    
    return render_template("businesses.html", businesses=businesses, search_query=search_query)


# Customer: single business view
@app.route("/business")
@app.route("/businesses/<int:business_id>")
@login_required
def business_profile(business_id=None):
    """Main customer page: business profile with services"""
    if business_id:
        business = Business.query.get_or_404(business_id)
    else:
        # Fallback to first business if no ID provided (backward compatibility)
        business = Business.query.first()
        if not business:
            flash("Business profile not set up yet. Please contact the owner.", "warning")
            return redirect(url_for("dashboard"))
    
    services = Service.query.order_by(Service.name.asc()).all()
    return render_template("business.html", business=business, services=services)


# Customer: view services and book appointments
@app.route("/services")
@login_required
def customer_services():
    services = Service.query.order_by(Service.name.asc()).all()
    return render_template("services.html", services=services, owner_view=False)


@app.route("/appointments")
@login_required
def customer_appointments():
    user = User.query.get(session["user_id"])
    appointments = (
        Appointment.query.filter_by(customer_id=user.id)
        .order_by(Appointment.date_time.desc())
        .all()
    )
    return render_template("appointments.html", appointments=appointments, owner_view=False)


@app.route("/appointments/new", methods=["GET", "POST"])
@login_required
def appointments_new():
    services = Service.query.order_by(Service.name.asc()).all()
    if not services:
        flash("No services available to book yet.", "warning")
        return redirect(url_for("customer_services"))

    def parse_hhmm(value, default):
        try:
            return datetime.strptime(value, "%H:%M").time()
        except Exception:
            return default

    def generate_time_slots_for_service(service: Service):
        # Defaults if service has no specific schedule
        default_open = time(hour=9, minute=0)
        default_close = time(hour=19, minute=0)
        interval = service.slot_interval or 15
        opening = parse_hhmm(service.opening_time, default_open) if service.opening_time else default_open
        closing = parse_hhmm(service.closing_time, default_close) if service.closing_time else default_close

        slots = []
        dt_current = datetime.combine(datetime.today().date(), opening)
        dt_end = datetime.combine(datetime.today().date(), closing)
        while dt_current < dt_end:
            next_dt = dt_current + timedelta(minutes=interval)
            if next_dt > dt_end:
                break
            # Represent slot as start-end range, e.g., "14:30-14:45"
            slots.append(f"{dt_current.strftime('%H:%M')}-{next_dt.strftime('%H:%M')}")
            dt_current = next_dt
        return slots

    if request.method == "POST":
        service_id = request.form.get("service_id")
        date_str = request.form.get("date")
        time_slot = request.form.get("time_slot")
        notes = request.form.get("notes", "").strip()

        if not service_id or not date_str or not time_slot:
            flash("Please select a service, date, and time.", "danger")
            return redirect(url_for("appointments_new"))

        try:
            # time_slot will be in "HH:MM-HH:MM" format; use start time as appointment time
            start_time = time_slot.split("-")[0]
            date_time = datetime.fromisoformat(f"{date_str}T{start_time}")
        except ValueError:
            flash("Invalid date or time format.", "danger")
            return redirect(url_for("appointments_new"))

        user_id = session["user_id"]
        appointment = Appointment(
            service_id=service_id,
            customer_id=user_id,
            date_time=date_time,
            time_slot=time_slot,
            notes=notes or None,
            status="Pending",
        )
        db.session.add(appointment)
        db.session.commit()
        flash("Appointment booked successfully.", "success")
        return redirect(url_for("customer_appointments"))

    preselected_service_id = request.args.get("service_id")
    selected_service = None
    if preselected_service_id:
        try:
            selected_service = Service.query.get(int(preselected_service_id))
        except (TypeError, ValueError):
            selected_service = None
    if not selected_service:
        selected_service = services[0]

    time_slots = generate_time_slots_for_service(selected_service)

    # Business profile – single business
    business = Business.query.first()

    return render_template(
        "appointments.html",
        create_mode=True,
        services=services,
        preselected_service_id=preselected_service_id,
        selected_service=selected_service,
        time_slots=time_slots,
        business=business,
        owner_view=False,
    )


@app.route("/appointments/<int:appointment_id>/cancel", methods=["POST"])
@login_required
def appointments_cancel(appointment_id):
    user_id = session["user_id"]
    appointment = Appointment.query.get_or_404(appointment_id)
    if appointment.customer_id != user_id:
        flash("You are not allowed to cancel this appointment.", "danger")
        return redirect(url_for("customer_appointments"))
    appointment.status = "Cancelled"
    db.session.commit()
    flash("Appointment cancelled.", "info")
    return redirect(url_for("customer_appointments"))


if __name__ == "__main__":
    app.run(debug=True)


