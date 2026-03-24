from flask import Blueprint, render_template
from flask_security import login_required, current_user
from flask_security.decorators import roles_required



main = Blueprint('main', __name__)

#Definimos la ruta principal

@main.route('/')
def index():
    return render_template('index.html')

#Definimos la ruta de la pagina de perfil
@main.route('/profile')
def profile():
    return render_template('profile.html', name=current_user.name)

    
