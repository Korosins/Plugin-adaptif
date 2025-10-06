# Import yang diperlukan
from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
import os
import secrets 

# ------------------------------------
# --- 1. KONFIGURASI DAN INISIALISASI ---
# ------------------------------------
app = Flask(__name__) 
# Menggunakan os.urandom untuk secret key yang lebih aman
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(16)) 
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///security.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy() 
db.init_app(app)

# ------------------------------------
# --- 2. DEFINISI MODEL ---
# ------------------------------------

class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False) 
    password_hash = db.Column(db.String(256), nullable=False) 
    last_ip = db.Column(db.String(120))
    otp = db.Column(db.String(6))
    is_frozen = db.Column(db.Boolean, default=False)
    freeze_until = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        # FIX: Memperbaiki penggunaan password_hash
        return check_password_hash(self.password_hash, password)

class LoginAttempt(db.Model):
    __tablename__ = 'login_attempts'
    id = db.Column(db.Integer, primary_key=True)
    # FIX: Mengganti nama kolom untuk konsistensi
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False) 
    ip = db.Column(db.String(120), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id = db.Column(db.Integer, primary_key=True)
    # FIX: Mengganti nama kolom untuk konsistensi
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False) 
    action = db.Column(db.String(120))
    detail = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

# --- 3. FUNGSI KEAMANAN DAN UTILITAS ---

def check_brute_force(user):
    window = datetime.utcnow() - timedelta(minutes=10)
    attempts = LoginAttempt.query.filter_by(user_id=user.id).filter(LoginAttempt.timestamp > window).count()
    return attempts >= 5

def send_otp(user):
    user.otp = '123456' 
    db.session.commit()
    log_audit(user.id, 'OTP_SENT', 'OTP generated for anomaly detection.')

def verify_otp(user, otp):
    return user.otp == otp

def freeze_account(user):
    user.is_frozen = True
    user.freeze_until = datetime.utcnow() + timedelta(hours=24)
    db.session.commit()
    log_audit(user.id, 'ACCOUNT_FROZEN', 'Account manually frozen by user or due to brute force.')

def detect_anomaly(user, ip):
    current_hour = datetime.utcnow().hour
    # Deteksi Anomali: Perubahan IP OR di luar jam kerja (8 pagi - 8 malam UTC)
    is_anomaly = (ip != user.last_ip and user.last_ip is not None) or current_hour not in range(8, 20)
    if is_anomaly:
        log_audit(user.id, 'ANOMALY_DETECTED', f'IP change ({user.last_ip} -> {ip}) or unusual time.')
    return is_anomaly

def log_audit(user_id, action, detail):
    try:
        audit = AuditLog(user_id=user_id, action=action, detail=detail)
        db.session.add(audit)
        db.session.commit()
    except Exception as e:
        print(f"ERROR: Gagal mencatat log audit untuk user {user_id}. {e}")
        db.session.rollback() 

def is_logged_in():
    return 'user_id' in session and g.user is not None

# --- 4. MIDDLEWARE / CHECK LOGIN ---
@app.before_request
def check_session():
    g.user = None
    if 'user_id' in session:
        user = User.query.get(session['user_id'])
        if user and user.is_frozen and user.freeze_until > datetime.utcnow():
            session.pop('user_id', None) 
            # Menggunakan flash daripada redirect error untuk pesan sebelum login
            flash("Akun Anda telah dibekukan.") 
            return redirect(url_for('login'))
        elif user:
            g.user = user

# ------------------------------------
# --- 5. ROUTES APLIKASI ---
# ------------------------------------

@app.route('/', methods=['GET', 'POST']) 
@app.route('/login', methods=['GET', 'POST']) 
def login():
    error = None
    # Ambil pesan dari flash atau argumen query
    success = request.args.get('success') or flash
    
    if is_logged_in():
        return redirect(url_for('dashboard'))
        
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        ip = request.remote_addr

        user = User.query.filter_by(username=username).first()
        
        if not user:
            error = "Username atau Password salah."
            return render_template('login.html', error=error)

        # Cek Akun Dibekukan
        if user.is_frozen and user.freeze_until > datetime.utcnow():
            freeze_time = user.freeze_until.strftime('%H:%M:%S %d-%m-%Y')
            error = f"Akun dikunci karena aktivitas mencurigakan atau pembekuan darurat sampai {freeze_time}"
            return render_template('login.html', error=error)
        elif user.is_frozen and user.freeze_until <= datetime.utcnow():
            user.is_frozen = False
            db.session.commit()

        # Cek Brute Force
        if check_brute_force(user): 
            error = "Terlalu banyak percobaan Login yang gagal. Akun dikunci 24 jam."
            freeze_account(user) 
            return render_template('login.html', error=error)
        
        # Verifikasi Password
        if user.check_password(password):
            # Deteksi Anomali
            if detect_anomaly(user, ip):
                send_otp(user)
                session['temp_user_id'] = user.id
                return redirect(url_for('verify'))
            
            # Login Berhasil
            user.last_ip = ip
            user.otp = None 
            db.session.commit()
            session['user_id'] = user.id
            return redirect(url_for('dashboard'))
            
        else:
            # Login Gagal
            attempt = LoginAttempt(user_id=user.id, ip=ip)
            db.session.add(attempt)
            db.session.commit()
            error = "Username atau Password salah."
            return render_template('login.html', error=error)
            
    return render_template('login.html', error=error, success=success)

@app.route('/register', methods=['GET', 'POST'])
def register():
    error = None
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        if not username or not password:
            error = "Username dan Password harus diisi."
            return render_template('register.html', error=error)
            
        if User.query.filter_by(username=username).first():
            error = "Username sudah digunakan. Silakan coba nama lain."
            return render_template('register.html', error=error)
        
        new_user = User(username=username)
        new_user.set_password(password)
        
        try:
            db.session.add(new_user)
            db.session.commit()
            return redirect(url_for('login', success="Akun berhasil dibuat. Silakan Login."))
        except Exception as e:
            print(f"DATABASE ERROR on registration: {e}")
            error = "Gagal mendaftar: Kesalahan database internal."
            db.session.rollback()
            return render_template('register.html', error=error)
            
    # FIX: Inilah yang menyebabkan "Cannot GET /register" jika template tidak ditemukan.
    # Memastikan file register.html ada di folder templates.
    return render_template('register.html', error=error)

@app.route('/verify', methods=['GET', 'POST'])
def verify():
    error = None
    if 'temp_user_id' not in session:
        return redirect(url_for('login', error="Sesi verifikasi habis. Silakan login ulang."))
        
    user = User.query.get(session['temp_user_id'])

    if request.method == 'POST':
        otp = request.form.get('otp')
        ip = request.remote_addr
        
        if verify_otp(user, otp):
            user.last_ip = ip
            user.otp = None 
            db.session.commit()
            session['user_id'] = user.id
            session.pop('temp_user_id', None) 
            return redirect(url_for('dashboard'))
        else:
            error = "Kode OTP salah. Silakan coba lagi."
            
    return render_template('verify.html', error=error)

@app.route('/dashboard')
def dashboard():
    if not is_logged_in():
        return redirect(url_for('login', error="Anda perlu login untuk mengakses Dashboard."))
        
    return render_template('dashboard.html', user=g.user.username if g.user else 'Guest')

# FIX: Mengganti nama fungsi agar konsisten dengan url_for('freeze_route') di HTML
@app.route('/freeze')
def freeze_route():
    if not is_logged_in():
        return redirect(url_for('login'))
        
    freeze_account(g.user)
    session.pop('user_id', None) 
    return redirect(url_for('login', error="Akun darurat berhasil diaktifkan. Akun Anda dikunci selama 24 jam."))

@app.route('/logout')
def logout():
    session.pop('user_id', None)
    return redirect(url_for('login', success="Anda berhasil Keluar."))

if __name__ == '__main__':
    with app.app_context():
        # Membuat folder instance jika belum ada
        instance_path = os.path.join(app.root_path, 'instance')
        if not os.path.exists(instance_path):
            os.makedirs(instance_path)

        db.create_all()
        
        # Tambahkan user admin default jika database kosong
        if User.query.filter_by(username='admin').first() is None:
            admin_user = User(username='admin', is_frozen=False)
            admin_user.set_password('admin123')
            db.session.add(admin_user)
            db.session.commit()
            print(">>> INFO: User 'admin' default ditambahkan.")
            
    app.run(debug=True)
