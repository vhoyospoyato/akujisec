import os
import re
import sqlite3
from datetime import datetime, timezone
from flask import Flask, render_template, request, jsonify
from flask_talisman import Talisman
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, TextAreaField
from wtforms.validators import DataRequired, Email, Length, Regexp
from dotenv import load_dotenv
from markupsafe import escape
from functools import lru_cache

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-key-change-in-production')
app.config['WTF_CSRF_ENABLED'] = True

# Database configuration
DATABASE = 'akuji.db'


def get_db():
    """Get a database connection."""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize the SQLite database with submissions table."""
    conn = get_db()
    try:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                company TEXT NOT NULL,
                message TEXT,
                ip TEXT,
                user_agent TEXT
            )
        ''')
        conn.execute('''
            CREATE INDEX IF NOT EXISTS idx_submissions_timestamp 
            ON submissions(timestamp)
        ''')
        conn.commit()
    finally:
        conn.close()

@lru_cache(maxsize=10)
def load_translations(lang):
    """Load translations from JSON file, falling back to English for missing files or keys."""
    import json
    path = os.path.join('translations', f'{lang}.json')
    fallback_path = os.path.join('translations', 'en.json')
    translations = {}
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                translations = json.load(f)
        except (json.JSONDecodeError, IOError):
            translations = {}
    if not translations and os.path.exists(fallback_path):
        try:
            with open(fallback_path, 'r', encoding='utf-8') as f:
                translations = json.load(f)
        except (json.JSONDecodeError, IOError):
            translations = {}
    return translations


# Security headers via Talisman
csp = {
    'default-src': "'self'",
    'script-src': [
        "'self'",
        'https://unpkg.com',
        'https://cdn.tailwindcss.com',
        "'unsafe-inline'",
    ],
    'style-src': [
        "'self'",
        'https://cdn.tailwindcss.com',
        'https://fonts.googleapis.com',
        "'unsafe-inline'",
    ],
    'img-src': ["'self'", 'data:', 'https:'],
    'font-src': ["'self'", 'https:', 'data:'],
    'connect-src': ["'self'"],
    'frame-ancestors': ["'none'"],
    'base-uri': ["'self'"],
    'form-action': ["'self'"],
}

Talisman(
    app,
    content_security_policy=csp,
    content_security_policy_nonce_in=['script-src'],
    force_https=False,
    strict_transport_security=True,
    strict_transport_security_max_age=31536000,
    x_content_type_options=True,
    frame_options='DENY',
    referrer_policy='strict-origin-when-cross-origin',
)

# Rate limiting
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
)

# CSRF protection
csrf = CSRFProtect(app)


class ContactForm(FlaskForm):
    name = StringField('Name', validators=[
        DataRequired(message="Name is required."),
        Length(min=2, max=100, message="Name must be between 2 and 100 characters."),
        Regexp(r'^[\w\s\-\.]+$', message="Name contains invalid characters.")
    ])
    email = StringField('Email', validators=[
        DataRequired(message="Email is required."),
        Email(message="Please enter a valid email address."),
        Length(max=254, message="Email is too long.")
    ])
    company = StringField('Company', validators=[
        DataRequired(message="Company is required."),
        Length(min=2, max=200, message="Company must be between 2 and 200 characters."),
        Regexp(r'^[\w\s\-\.&,]+$', message="Company name contains invalid characters.")
    ])
    message = TextAreaField('Message', validators=[
        Length(max=2000, message="Message must be less than 2000 characters.")
    ])


def sanitize_input(text):
    """Strip HTML tags and excessive whitespace."""
    if not text:
        return ""
    text = re.sub(r'<[^>]+>', '', str(text))
    text = ' '.join(text.split())
    return text


def save_submission(data):
    """Save form submission to SQLite database."""
    conn = get_db()
    try:
        # Cap to last 1000 entries by deleting older ones if needed
        count = conn.execute('SELECT COUNT(*) FROM submissions').fetchone()[0]
        if count >= 1000:
            to_delete = count - 999
            conn.execute(
                'DELETE FROM submissions WHERE id IN (SELECT id FROM submissions ORDER BY timestamp ASC LIMIT ?)',
                (to_delete,)
            )

        conn.execute('''
            INSERT INTO submissions (timestamp, name, email, company, message, ip, user_agent)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            datetime.now(timezone.utc).isoformat(),
            data['name'],
            data['email'],
            data['company'],
            data.get('message', ''),
            get_remote_address(),
            request.headers.get('User-Agent', '')[:200] # Truncate to 200 chars to prevent DB bloat
        ))
        conn.commit()
    finally:
        conn.close()


@app.route('/')
def index():
    lang = 'en'
    t = load_translations(lang)
    form = ContactForm()
    return render_template('index.html', form=form, now=datetime.now(timezone.utc), lang=lang, t=t)


@app.route('/es')
def index_es():
    lang = 'es'
    t = load_translations(lang)
    form = ContactForm()
    return render_template('index.html', form=form, now=datetime.now(timezone.utc), lang=lang, t=t)


@app.route('/contact', methods=['POST'])
@limiter.limit("5 per minute")
def contact():
    lang = request.args.get('lang', 'en')
    t = load_translations(lang)
    form = ContactForm()

    if not form.validate_on_submit():
        errors = [error for errors_list in form.errors.values() for error in errors_list]
        return render_template('partials/contact_form.html', form=form, errors=errors, lang=lang, t=t), 400

    data = {
        'name': sanitize_input(form.name.data),
        'email': sanitize_input(form.email.data).lower(),
        'company': sanitize_input(form.company.data),
        'message': sanitize_input(form.message.data) if form.message.data else ''
    }

    try:
        save_submission(data)
        return render_template('partials/contact_success.html', name=data['name'], lang=lang, t=t)
    except Exception as e:
        app.logger.error(f"Failed to save submission: {e}")
        return render_template(
            'partials/contact_form.html',
            form=form,
            errors=[t.get('error_generic', 'An error occurred. Please try again later.')],
            lang=lang, t=t
        ), 500


@app.errorhandler(404)
def not_found(e):
    lang = request.args.get('lang', 'en')
    t = load_translations(lang)
    if request.headers.get('HX-Request'):
        return render_template('partials/error_404.html', lang=lang, t=t), 404
    return render_template('error.html', now=datetime.now(timezone.utc), lang=lang, t=t, error_404=True), 404


@app.errorhandler(500)
def server_error(e):
    app.logger.error(f"Server error: {e}")
    lang = request.args.get('lang', 'en')
    t = load_translations(lang)
    if request.headers.get('HX-Request'):
        return render_template('partials/error_500.html', lang=lang, t=t), 500
    return render_template('error.html', now=datetime.now(timezone.utc), lang=lang, t=t, error_500=True), 500


@app.errorhandler(429)
def ratelimit_handler(e):
    lang = request.args.get('lang', 'en')
    t = load_translations(lang)
    message = t.get('error_rate_limit', 'Too many requests. Please try again later.')
    if request.headers.get('HX-Request'):
        return f'<div class="text-red-400 text-sm mt-2">{escape(message)}</div>', 429
    return jsonify({"error": message}), 429


if __name__ == '__main__':
    init_db()
    # For production, use a WSGI server like gunicorn:
    # gunicorn -w 4 -b 0.0.0.0:5000 app:app
    app.run(host='0.0.0.0', port=5000)
