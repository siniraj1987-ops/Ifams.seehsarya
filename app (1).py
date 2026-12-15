"""SAS IFAMS: Render deployable pilot. Not a production-authorized enterprise ERP."""
import os
import json
import re
from decimal import Decimal, InvalidOperation
from datetime import datetime, timezone
from functools import wraps
from flask import Flask, render_template, redirect, url_for, request, flash, session, abort, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash

MODULES = [
    'Asset Master & Lifecycle','Procurement, CAPEX & ROI','Fleet Allocation & Deployment',
    'Hire & Subcontractor','Vehicle & Equipment Inspection','Maintenance & Workshop',
    'Statutory & Compliance','Fuel & Tyre','Utilization & Resources',
    'Back Charge & Recovery','Finance & Savings','Asset Disposal',
    'Management Analytics','Pool Car Booking','Fuel Card Management'
]
ROLES = ['Administrator','Management','Department Head','COO','CEO','P&E','Finance','Procurement','HSE','Operations','Vendor']
ROLE_MODULES = {
    'Administrator':set(range(15)), 'Management':set(range(15)),
    'CEO':set(range(15)), 'COO':set(range(15)), 'Department Head':set(range(15)),
    'P&E':set(range(15)), 'Finance':{0,1,9,10,11,12},
    'Procurement':{0,1,2,3,5,9}, 'HSE':{0,4,6},
    'Operations':{0,2,8,13}, 'Vendor':{3}
}
WRITE_ROLES = {'Administrator','Management','Department Head','P&E','Finance','Procurement','HSE','Operations','Vendor'}
APP_ENV = os.environ.get('IFAMS_ENV','development')
secret = os.environ.get('SECRET_KEY','')
if APP_ENV=='production' and len(secret)<32:
    raise RuntimeError('SECRET_KEY must be set (>=32 characters) for production')
app=Flask(__name__)
app.config.update(
    SECRET_KEY=secret or os.urandom(32).hex(),
    SQLALCHEMY_DATABASE_URI=os.getenv('DATABASE_URL','sqlite:///ifams_dev.sqlite3').replace('postgres://','postgresql+psycopg://',1).replace('postgresql://','postgresql+psycopg://',1),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SQLALCHEMY_ENGINE_OPTIONS={"pool_pre_ping": True, "pool_recycle": 120},
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=APP_ENV=='production',
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=3600*8,
    MAX_CONTENT_LENGTH=16*1024,
)
db=SQLAlchemy(app)
csrf=CSRFProtect(app)
limiter=Limiter(get_remote_address,app=app,default_limits=['200 per hour'],storage_uri='memory://')

class User(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    email=db.Column(db.String(254),unique=True,nullable=False)
    password_hash=db.Column(db.String(300),nullable=False)
    role=db.Column(db.String(32),nullable=False)
    cluster=db.Column(db.String(100),nullable=True) # null: global visibility; site-specific otherwise
    active=db.Column(db.Boolean,default=True,nullable=False)
class Rule(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    module=db.Column(db.Integer,nullable=False)
    minimum=db.Column(db.Numeric(15,3),nullable=False)
    route=db.Column(db.Text,nullable=False)  # JSON list of sequential roles
    __table_args__=(db.UniqueConstraint('module','minimum',name='uq_rule_module_min'),)
class Record(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    module=db.Column(db.Integer,nullable=False)
    asset=db.Column(db.String(100),nullable=False)
    cluster=db.Column(db.String(100),nullable=False)
    title=db.Column(db.String(255),nullable=False)
    amount=db.Column(db.Numeric(15,3),nullable=False)
    status=db.Column(db.String(32),nullable=False)
    route=db.Column(db.Text,nullable=False)
    stage=db.Column(db.Integer,default=0,nullable=False)
    creator=db.Column(db.Integer,db.ForeignKey('user.id'),nullable=False)
    created=db.Column(db.DateTime,default=lambda:datetime.now(timezone.utc),nullable=False)
class Decision(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    record_id=db.Column(db.Integer,db.ForeignKey('record.id'),nullable=False)
    user_id=db.Column(db.Integer,db.ForeignKey('user.id'),nullable=False)
    role=db.Column(db.String(32),nullable=False)
    decision=db.Column(db.String(16),nullable=False)
    created=db.Column(db.DateTime,default=lambda:datetime.now(timezone.utc),nullable=False)
class Audit(db.Model):
    id=db.Column(db.Integer,primary_key=True)
    uid=db.Column(db.Integer,nullable=False)
    action=db.Column(db.String(300),nullable=False)
    created=db.Column(db.DateTime,default=lambda:datetime.now(timezone.utc),nullable=False)

with app.app_context():
    db.create_all()
    admin_count=db.session.query(User).filter_by(role='Administrator').count()
    if admin_count==0:
        email=os.getenv('IFAMS_ADMIN_EMAIL','').strip().lower()
        password=os.getenv('IFAMS_ADMIN_PASSWORD','')
        if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email) or len(password)<16:
            raise RuntimeError('First startup requires IFAMS_ADMIN_EMAIL and a unique IFAMS_ADMIN_PASSWORD of at least 16 characters')
        db.session.add(User(email=email,password_hash=generate_password_hash(password),role='Administrator'))
        db.session.commit()

    # Release startup connections before serving requests or forking workers.
    db.session.remove()
    db.engine.dispose()

def current_user():
    uid=session.get('uid')
    if not uid:return None
    user=db.session.get(User,uid)
    return user if user and user.active else None

def login_required(fn):
    @wraps(fn)
    def inner(*args,**kwargs):
        if not current_user():return redirect(url_for('login'))
        return fn(*args,**kwargs)
    return inner

def admin_required(fn):
    @wraps(fn)
    def inner(*args,**kwargs):
        user=current_user()
        if not user:return redirect(url_for('login'))
        if user.role!='Administrator':abort(403)
        return fn(*args,**kwargs)
    return inner

def can_see_record(user,record):
    if record.module not in ROLE_MODULES[user.role]:return False
    if user.cluster and record.cluster != user.cluster:return False
    if user.role=='Vendor' and record.creator!=user.id:return False
    return True

def allowed_records(user,module=None):
    query=Record.query.filter(Record.module.in_(ROLE_MODULES[user.role]))
    if module is not None:
        if module not in ROLE_MODULES[user.role]:abort(403)
        query=query.filter_by(module=module)
    if user.cluster:query=query.filter_by(cluster=user.cluster)
    if user.role=='Vendor':query=query.filter_by(creator=user.id)
    return query.order_by(Record.id.desc())

@app.context_processor
def inject():
    u=current_user()
    return dict(current=u, modules=MODULES, accessible=ROLE_MODULES[u.role] if u else set(),year=datetime.now().year)

@app.after_request
def security_headers(response):
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Referrer-Policy']='strict-origin-when-cross-origin'
    response.headers['Content-Security-Policy']="default-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'"
    response.headers['Cache-Control']='no-store'
    if request.is_secure:response.headers['Strict-Transport-Security']='max-age=31536000; includeSubDomains'
    return response

@app.get('/health')
def health():
    return jsonify(status='ok')

@app.route('/login',methods=['GET','POST'])
@limiter.limit('5 per minute; 30 per hour')
def login():
    if request.method=='POST':
        email=request.form.get('email','').strip().lower()
        user=User.query.filter_by(email=email,active=True).first()
        if user and check_password_hash(user.password_hash,request.form.get('password','')):
            session.clear();session['uid']=user.id;session.permanent=True
            db.session.add(Audit(uid=user.id,action='Login'));db.session.commit()
            return redirect(url_for('dashboard'))
        flash('Invalid credentials','error')
    return render_template('login.html')

@app.post('/logout')
@login_required
def logout():
    u=current_user();db.session.add(Audit(uid=u.id,action='Logout'));db.session.commit()
    session.clear();return redirect(url_for('login'))

@app.get('/')
@login_required
def dashboard():
    user=current_user();records=allowed_records(user).all()
    count=len(records);pending=sum(x.status=='Pending' for x in records)
    approved=sum(x.status=='Approved' for x in records)
    amount=sum((x.amount for x in records),Decimal('0'))
    return render_template('dashboard.html',total=count,pending=pending,approved=approved,amount=amount,counts={i:sum(r.module==i for r in records) for i in range(15)},latest=records[:12])

@app.route('/module/<int:module>',methods=['GET','POST'])
@login_required
def module(module):
    u=current_user()
    if module not in ROLE_MODULES[u.role]:abort(403)
    if request.method=='POST':
        if u.role not in WRITE_ROLES:abort(403)
        asset=request.form.get('asset','').strip()[:100]
        cluster=request.form.get('cluster','').strip()[:100]
        title=request.form.get('title','').strip()[:255]
        try:amount=Decimal(request.form.get('amount',''))
        except InvalidOperation:abort(400)
        if not asset or not cluster or not title or not amount.is_finite() or amount<0 or amount>=Decimal('1000000000000'):abort(400)
        if u.cluster and cluster!=u.cluster:abort(403)
        rule=Rule.query.filter(Rule.module==module,Rule.minimum<=amount).order_by(Rule.minimum.desc()).first()
        route=json.loads(rule.route) if rule else []
        row=Record(module=module,asset=asset,cluster=cluster,title=title,amount=amount,status='Pending' if route else 'Unrouted',route=json.dumps(route),creator=u.id)
        db.session.add(row);db.session.flush();db.session.add(Audit(uid=u.id,action=f'Created record {row.id}'))
        db.session.commit();flash('Transaction saved','success')
        return redirect(url_for('module',module=module))
    return render_template('module.html',number=module,rows=allowed_records(u,module).limit(100).all(),writable=u.role in WRITE_ROLES)

@app.post('/decision/<int:record_id>')
@login_required
def decision(record_id):
    u=current_user();choice=request.form.get('decision')
    if choice not in ('approve','reject'):abort(400)
    row=Record.query.filter_by(id=record_id).with_for_update().first_or_404()
    if not can_see_record(u,row):abort(403)
    route=json.loads(row.route)
    if row.status!='Pending' or row.stage>=len(route) or route[row.stage]!=u.role or row.creator==u.id:abort(403)
    # Prevent an approver handling multiple stages of one request.
    if Decision.query.filter_by(record_id=row.id,user_id=u.id).first():abort(403)
    row.stage+=1
    row.status='Rejected' if choice=='reject' else 'Approved' if row.stage==len(route) else 'Pending'
    db.session.add(Decision(record_id=row.id,user_id=u.id,role=u.role,decision=choice))
    db.session.add(Audit(uid=u.id,action=f'{choice} record {row.id}'))
    db.session.commit();flash(f'Record {choice}d','success')
    return redirect(url_for('module',module=row.module))

@app.route('/admin',methods=['GET'])
@admin_required
def admin():
    return render_template('admin.html',users=User.query.order_by(User.id).all(),rules=Rule.query.order_by(Rule.module,Rule.minimum).all(),audits=Audit.query.order_by(Audit.id.desc()).limit(30).all(),roles=ROLES)

@app.post('/admin/users')
@admin_required
def create_user():
    email=request.form.get('email','').strip().lower()
    pw=request.form.get('password','')
    role=request.form.get('role','')
    cluster=request.form.get('cluster','').strip()[:100] or None
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email) or len(pw)<16 or role not in ROLES:abort(400)
    if User.query.filter_by(email=email).first():flash('Account already exists','error');return redirect(url_for('admin'))
    u=User(email=email,password_hash=generate_password_hash(pw),role=role,cluster=cluster)
    db.session.add(u);db.session.add(Audit(uid=current_user().id,action=f'Created account {email} role={role}'))
    db.session.commit();flash('Account created','success');return redirect(url_for('admin'))

@app.post('/admin/toggle/<int:uid>')
@admin_required
def toggle_user(uid):
    actor=current_user()
    if uid==actor.id:abort(403)
    user=db.session.get(User,uid)
    if not user:abort(404)
    if user.role=='Administrator' and user.active and User.query.filter_by(role='Administrator',active=True).count()<=1:abort(403)
    user.active=not user.active
    db.session.add(Audit(uid=actor.id,action=f'Changed access for {user.email} to {user.active}'))
    db.session.commit();return redirect(url_for('admin'))

@app.post('/admin/rules')
@admin_required
def save_rule():
    try:module=int(request.form.get('module',''));min_amount=Decimal(request.form.get('minimum',''))
    except (InvalidOperation,ValueError):abort(400)
    roles=[x.strip() for x in request.form.get('route','').split(',') if x.strip()]
    if module not in range(15) or not min_amount.is_finite() or min_amount<0 or min_amount>=Decimal('1000000000000') or not roles or any(x not in ROLES or x in ('Administrator','Vendor') for x in roles):abort(400)
    for role in roles:
        if not User.query.filter_by(role=role,active=True).first():
            flash(f'Create an active {role} user before routing approvals','error')
            return redirect(url_for('admin'))
    r=Rule.query.filter_by(module=module,minimum=min_amount).first()
    if r:r.route=json.dumps(roles)
    else:db.session.add(Rule(module=module,minimum=min_amount,route=json.dumps(roles)))
    db.session.add(Audit(uid=current_user().id,action=f'Updated rules for {MODULES[module]} from OMR {min_amount}'))
    db.session.commit();flash('Approval rule saved','success');return redirect(url_for('admin'))

@app.errorhandler(403)
def forbidden(_):return render_template('error.html',message='Access denied'),403
@app.errorhandler(404)
def notfound(_):return render_template('error.html',message='Page not found'),404

if __name__=='__main__':
    app.run(host='127.0.0.1',port=int(os.environ.get('PORT','8080')),debug=False)
@app.template_filter('from_json')
def from_json(value):
    try:return json.loads(value)
    except (ValueError,TypeError):return []
