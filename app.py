from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
from datetime import datetime
from functools import wraps
import os

app = Flask(__name__)
app.secret_key = 'Unaclavesecreta'

DB_NAME = 'blog.db'

# --------- Crear BD y tablas si no existen ----------
def init_db():
    if not os.path.exists(DB_NAME):
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute('''
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        ''')
        c.execute('''
            CREATE TABLE posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        ''')
        conn.commit()
        conn.close()
        print("✅ Base de datos y tablas creadas automáticamente.")

# --------- Conexión a BD ----------
def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

# --------- Decorador login requerido ----------
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash("Debes iniciar sesión primero.")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# --------- Rutas ----------

@app.route('/')
def index():
    conn = get_db_connection()
    posts = conn.execute('''
        SELECT posts.*, users.username AS author
        FROM posts JOIN users ON posts.user_id = users.id
        ORDER BY posts.created_at DESC
    ''').fetchall()
    conn.close()
    return render_template('index.html', posts=posts)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()
        if not username or not password:
            flash("Todos los campos son obligatorios.")
            return redirect(url_for('register'))
        conn = get_db_connection()
        try:
            conn.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)", 
                         (username, generate_password_hash(password), datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            conn.commit()
            flash("Usuario registrado correctamente. Inicia sesión.")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash("El nombre de usuario ya existe.")
        finally:
            conn.close()
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()
        conn = get_db_connection()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            return redirect(url_for('dashboard'))
        flash("Usuario o contraseña incorrectos.")
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash("Sesión cerrada correctamente.")
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db_connection()
    posts = conn.execute("SELECT * FROM posts WHERE user_id = ? ORDER BY created_at DESC", 
                         (session['user_id'],)).fetchall()
    conn.close()
    return render_template('dashboard.html', posts=posts)

@app.route('/create', methods=['GET', 'POST'])
@login_required
def create_post():
    if request.method == 'POST':
        title = request.form['title'].strip()
        content = request.form['content'].strip()
        if not title or not content:
            flash("Todos los campos son obligatorios.")
            return redirect(url_for('create_post'))
        conn = get_db_connection()
        conn.execute("INSERT INTO posts (title, content, user_id, created_at) VALUES (?, ?, ?, ?)",
                     (title, content, session['user_id'], datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
        conn.close()
        flash("Publicación creada correctamente.")
        return redirect(url_for('dashboard'))
    return render_template('create_post.html')

@app.route('/edit/<int:post_id>', methods=['GET', 'POST'])
@login_required
def edit_post(post_id):
    conn = get_db_connection()
    post = conn.execute("SELECT * FROM posts WHERE id = ? AND user_id = ?", 
                        (post_id, session['user_id'])).fetchone()
    if not post:
        conn.close()
        flash("No tienes permiso para editar este post.")
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        title = request.form['title']
        content = request.form['content']
        conn.execute("UPDATE posts SET title = ?, content = ? WHERE id = ?", 
                     (title, content, post_id))
        conn.commit()
        conn.close()
        flash("Publicación actualizada correctamente.")
        return redirect(url_for('dashboard'))
    conn.close()
    return render_template('edit_post.html', post=post)

@app.route('/delete/<int:post_id>')
@login_required
def delete_post(post_id):
    conn = get_db_connection()
    conn.execute("DELETE FROM posts WHERE id = ? AND user_id = ?", 
                 (post_id, session['user_id']))
    conn.commit()
    conn.close()
    flash("Publicación eliminada correctamente.")
    return redirect(url_for('dashboard'))

# --------- Ejecutar la app ----------
if __name__ == '__main__':
    init_db()  # ← Crea la base de datos si no existe
    app.run(debug=True)
