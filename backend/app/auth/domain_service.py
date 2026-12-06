"""Authentication realms, independent of discovery settings."""
import re
from sqlalchemy import text
from app.services.settings_service import get_settings_data, save_settings_data
from app.auth.ldap_service import _get_auth_ad_settings, _domain_to_base_dn, _parse_ldap_target
from app.repositories.auth_repository import ensure_local_auth_schema, hash_password, ROLE_PRIORITY
from app.database.connection import get_db_session


def domains():
    settings = get_settings_data()
    configured = settings.get('auth_realms')
    if isinstance(configured, list):
        return configured
    ad = _get_auth_ad_settings()
    if not ad['dc_host'] or not ad['domain_name']:
        return []
    return [{**ad, 'domain_name': ad['domain_name'].lower(), 'enabled': True,
             'legacy_groups': True, 'allow_plain_ldap': not ad['use_ssl']}]


def save_domains(rows):
    if not isinstance(rows, list) or len(rows) > 100:
        raise ValueError('Lista de domínios inválida.')
    result = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('Domínio inválido.')
        name = str(row.get('domain_name', '')).strip().lower()
        host = str(row.get('dc_host', '')).strip()
        if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,252}', name) or name == 'local' or name in seen or not host:
            raise ValueError('Nome ou servidor de domínio inválido/duplicado.')
        use_ssl = row.get('use_ssl', True) is True
        try:
            port = int(row.get('ldap_port') or (636 if use_ssl else 389))
            _, port, actual_ssl = _parse_ldap_target(host, use_ssl, port)
            if not 1 <= port <= 65535 or actual_ssl != use_ssl:
                raise ValueError()
        except (ValueError, RuntimeError):
            raise ValueError('Porta ou protocolo LDAP inválido.')
        seen.add(name)
        result.append(dict(domain_name=name, dc_host=host, ldap_port=port, use_ssl=use_ssl,
            base_dn=str(row.get('base_dn') or _domain_to_base_dn(name)), enabled=row.get('enabled') is True,
            allow_plain_ldap=row.get('allow_plain_ldap') is True, legacy_groups=False))
    # Unqualified legacy group rules must never apply across multiple realms.
    previous = domains()
    legacy = next((d['domain_name'] for d in previous if d.get('legacy_groups')), None)
    for row in result:
        row['legacy_groups'] = row['domain_name'] == legacy
    save_settings_data({'auth_realms': result})
    return result


def public_options():
    theme = get_settings_data().get('theme', {})
    accent = str(theme.get('accent_color', '#c6ff57'))
    return {'domains': ['local'] + [d['domain_name'] for d in domains() if d['enabled']],
            'accent': accent if re.fullmatch(r'#[0-9a-fA-F]{6}', accent) else '#c6ff57'}


def local_users():
    ensure_local_auth_schema()
    with get_db_session() as db:
        return [dict(r) for r in db.execute(text('SELECT username, role, enabled, must_change_password FROM auth_local_users ORDER BY username')).mappings()]


def save_local_user(payload):
    username = str(payload.get('username', '')).strip().lower()
    role = payload.get('role', 'viewer')
    enabled = payload.get('enabled', True) is True
    password = str(payload.get('password') or '')
    if not re.fullmatch(r'[a-z0-9_.-]{1,100}', username) or role not in ROLE_PRIORITY:
        raise ValueError('Usuário ou role inválidos.')
    if username == 'admin' and (not enabled or role != 'admin' or password):
        raise ValueError('A conta admin de emergência é protegida; altere sua senha pelo fluxo próprio.')
    if password and len(password) < 12:
        raise ValueError('Senha temporária: mínimo de 12 caracteres.')
    ensure_local_auth_schema()
    with get_db_session() as db:
        db.execute(text('LOCK TABLE auth_local_users IN SHARE ROW EXCLUSIVE MODE'))
        existing = db.execute(text('SELECT id FROM auth_local_users WHERE lower(username)=:u'), {'u':username}).scalar()
        if existing is None:
            if not password:
                raise ValueError('Informe uma senha temporária.')
            db.execute(text('INSERT INTO auth_local_users(username,password_hash,role,enabled,must_change_password) VALUES(:u,:p,:r,:e,true)'), {'u':username,'p':hash_password(password),'r':role,'e':enabled})
        else:
            db.execute(text('UPDATE auth_local_users SET role=:r, enabled=:e, updated_at=CURRENT_TIMESTAMP WHERE id=:id'), {'r':role,'e':enabled,'id':existing})
            if password:
                db.execute(text('UPDATE auth_local_users SET password_hash=:p,must_change_password=true WHERE id=:id'), {'p':hash_password(password),'id':existing})
