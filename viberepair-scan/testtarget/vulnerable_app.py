"""Deliberately-vulnerable local target for testing VibeRepair-Scan's passive
checks END TO END. Runs on loopback only. DO NOT deploy this anywhere.

The "secrets" below are fake, well-known test/sentinel values — not real keys.

Run:  python -m uvicorn testtarget.vulnerable_app:app --port 8099
(from the viberepair-scan/ directory)
"""
from __future__ import annotations

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

app = FastAPI()

# Fake sentinel values (NOT real credentials). The Stripe/-shaped prefixes are
# assembled at runtime so the literal secret pattern is never stored in source
# (keeps this file out of secret-scanning/push-protection false positives while
# the SERVED content still contains the full sentinel for the scanner to find).
_SK_LIVE = "sk_" + "live_"
_PK_LIVE = "pk_" + "live_"
_PK_TEST = "pk_" + "test_"

FAKE_STRIPE_SECRET = _SK_LIVE + "51AbCdEfGhIjKlMnOpQrStUvFAKEonly1234"
FAKE_STRIPE_PUBLISHABLE = _PK_LIVE + "51AbCdEfGhIjKlMnOpQrStUvWxFAKEpub123"
FAKE_STRIPE_SECRET_BUNDLED = _SK_LIVE + "bundledFAKEsecretKEY1234567890abcd"
FAKE_STRIPE_PUB_BUNDLED = _PK_TEST + "harmlessPUBLISHABLEkey123456789"
FAKE_GOOGLE_KEY = "AIza" + "SyD1Fak3keyFORtestingONLYnotRE4Lxyz"  # AIza + 35 chars
FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"  # AWS documented example key

INDEX = f"""<!DOCTYPE html><html><head><title>Vuln Test Shop</title>
<script src="/static/app.js"></script>
</head><body>
<h1>Totally Normal Shop</h1>
<script>
  // Oops: secret keys shipped to the browser
  const STRIPE_SECRET = "{FAKE_STRIPE_SECRET}";
  const STRIPE_PUB = "{FAKE_STRIPE_PUBLISHABLE}";   // publishable: fine
  const GOOGLE_MAPS_KEY = "{FAKE_GOOGLE_KEY}";
</script>
</body></html>"""

APP_JS = f"""
// bundled app config
const config = {{
  api_key: "{FAKE_STRIPE_SECRET_BUNDLED}",
  aws_access: "{FAKE_AWS_KEY}",
  publicToken: "{FAKE_STRIPE_PUB_BUNDLED}"
}};
"""


@app.get("/", response_class=HTMLResponse)
def index():
    # Missing: CSP, X-Frame-Options, HSTS, X-Content-Type-Options, Referrer-Policy.
    # Dangerous CORS combo on purpose.
    return HTMLResponse(INDEX, headers={
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
        "Server": "VulnServer/1.2.3",
        "X-Powered-By": "Express",
    })


@app.get("/static/app.js")
def appjs():
    return Response(APP_JS, media_type="application/javascript")


@app.get("/.env", response_class=PlainTextResponse)
def dotenv():
    return PlainTextResponse(
        "DATABASE_URL=postgres://admin:s3cr3tFAKEpw@db/app\n"
        f"STRIPE_SECRET_KEY={_SK_LIVE}envFAKEsecret1234567890abcdef\n"
        "SECRET_KEY=django-insecure-FAKEabcdef1234567890\n"
    )


@app.get("/.git/config", response_class=PlainTextResponse)
def gitconfig():
    return PlainTextResponse(
        "[core]\n\trepositoryformatversion = 0\n"
        "[remote \"origin\"]\n\turl = https://github.com/example/private.git\n"
    )


@app.get("/admin", response_class=HTMLResponse)
def admin():
    # Exposed admin panel: no auth, real admin content.
    return HTMLResponse("<h1>Admin Control Panel</h1>"
                        "<ul><li>Users</li><li>Orders</li><li>Settings</li></ul>"
                        "<button>Delete all users</button>")


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    # Gated: returns a login form -> scanner should DOWNGRADE to info.
    return HTMLResponse("<h1>Sign in</h1><form>"
                        "<input name='username'><input name='password' type='password'>"
                        "<button>Log in</button></form>")


@app.get("/api/docs", response_class=HTMLResponse)
def apidocs():
    return HTMLResponse("<title>Swagger UI</title><div id='swagger'>API docs</div>")


@app.get("/{path:path}")
def catchall(path: str):
    # Verbose error page leaking a (fake) stack trace.
    body = (
        "Traceback (most recent call last):\n"
        '  File "/usr/local/lib/python3.11/app.py", line 42, in handler\n'
        "    raise ValueError('boom')\n"
        "werkzeug.exceptions.InternalServerError\n"
    )
    return PlainTextResponse(body, status_code=500)
