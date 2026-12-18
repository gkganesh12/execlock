import os

DEBUG = False
ALLOWED_HOSTS = ["api.acme.example"]

SECRET_KEY = "{{secret:generic-secret}}"
SESSION_TOKEN_SALT = "{{secret:generic-secret-alnum}}"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "acme",
        "USER": "acme",
        "PASSWORD": os.environ["DATABASE_PASSWORD"],
        "HOST": "db.internal",
    }
}

# Defaults for local development only.
DEV_PASSWORD = "changeme"
API_KEY = "your-api-key-here"
TOKEN_URL = "https://auth.acme.example/oauth/token"
PASSWORD_RESET_TIMEOUT = 259200
