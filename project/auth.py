from flask import Blueprint, render_template, redirect, url_for, request, flash
from werkzeug.security import generate_password_hash, check_password_hash

from flask_security import login_required
from flask_security.utils import login_user, logout_user

from .models import User
from . import db, user_datastore

#Configuracion de logs
from flask import current_app

auth = Blueprint('auth', __name__, url_prefix='/security')

@auth.route('/login')
def login():
    return render_template('/security/login.html')

@auth.route('/login', methods=['POST'])
def login_post():
    email = request.form.get('email')
    password = request.form.get('password')
    remember = True if request.form.get('remember') else False

    # Consultamos si existe un usuario con ese email
    user = User.query.filter_by(email = email).first()

    #Verificamos si existe el usuario
    if not user or not check_password_hash(user.password, password):
        #Configurar logs
        current_app.logger.warning(f'Intento de login fallido: {email}')
        flash("El usuario y/o la contraseña son incorrectos")

        return redirect(url_for('auth.login'))
    
    #Creamos una sesion y logueamos el usuario
    login_user(user, remember = remember)

    #Configurar logs
    current_app.logger.info(f'Login exitoso: {user.email}')

    return redirect(url_for('main.profile'))

@auth.route('/register')
def register():
    return render_template('security/register.html')

@auth.route('/register', methods = ['POST'])
def register_post():
    email = request.form.get('email')
    name = request.form.get('name')
    password = request.form.get('password')

    #Consultamos si existe usuario con ese email.
    user = User.query.filter_by(email=email).first()

    if user:
        flash('Ya existe un usuario con ese email')
        return redirect(url_for('auth.register'))
    
    #Creamos un nuevo usuario
    user_datastore.create_user(name=name, email=email, password=generate_password_hash(password, method='pbkdf2:sha256'))

    #Configurar logs
    current_app.logger.info(f'Nuevo usuario registrado: {email}')

    db.session.commit()

    return redirect(url_for('auth.login'))

@auth.route('/logout')
def logout():
    #Cerramos sesion
    logout_user()

    #Configurar logs
    current_app.logger.info('Cierre de sesión')
    return redirect(url_for('main.index'))