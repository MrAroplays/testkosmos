<div align="center">

# AroPyHost

**Personal Python hosting dashboard · داشبورد میزبانی پایتون شخصی**

Upload Python projects, manage files and environment variables, install requirements and run scripts from a browser.
پروژه‌های پایتون را آپلود کنید، فایل‌ها و متغیرهای محیطی را مدیریت کنید، وابستگی‌ها را نصب کنید و اسکریپت‌ها را از مرورگر اجرا کنید.

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.1-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![Railway](https://img.shields.io/badge/Deploy-Railway-0B0D0E?logo=railway&logoColor=white)](https://railway.app)
[![License](https://img.shields.io/badge/License-MIT-e11d48)](LICENSE)

[English](#english) · [فارسی](#فارسی)

</div>

---

## English

### What it is

AroPyHost is a single-user control panel for running Python workloads (bots, scripts, small services) on a server. It gives you a browser UI for the whole lifecycle: upload code, edit files, set secrets, install dependencies in an isolated virtual environment, start and stop the process, and watch the console in real time.

### Features

| | |
|---|---|
| **Live console** | Server-Sent Events stream output the instant it is written, no polling. |
| **One-click restart** | Stop and relaunch the process without touching the terminal. |
| **Auto-start** | Projects marked auto-start relaunch automatically after a service restart. |
| **Isolated environments** | Each project gets its own `venv`; installs never leak between projects. |
| **Cross-platform** | Works on Windows (`Scripts\`) and Linux/macOS (`bin/`) out of the box. |
| **Bilingual UI** | Full English and Persian (RTL) interface, switchable at any time. |
| **System resources** | Live CPU, memory and disk meters on the dashboard. |
| **File manager** | Browse, create, edit and delete files; upload single files or ZIP archives. |
| **Safe ZIP extraction** | Path-traversal protection on every extracted entry. |
| **Export** | Download the whole project as a ZIP, excluding `venv` and logs. |
| **Health endpoint** | `/health` for reliable platform health checks. |
| **Web terminal** | Run allowlisted commands in the project directory. No shell, no arbitrary executables. |
| **GitHub clone / pull** | Import a repository or pull updates, with existing files protected. |
| **Deploy history** | Every start, stop, crash, install and clone recorded with time, status and error. |
| **Environment editor** | Add, edit, delete and mask project env vars on top of `.env`. |
| **Advanced logs** | Search, filter by level, download and clear the console log. |
| **Templates** | Ready-made Bot, Flask, FastAPI and plain-Python starting points. |
| **Backup & restore** | Create, download, restore and delete project backups, with a rollback copy. |
| **Per-project limits** | CPU time, memory, process count and disk quota per project, enforced by the OS. |
| **Docker isolation** | Optional per-project container: own filesystem view, no capabilities, no network by default. |

### Quick start (local)

The fastest way — one command, it creates the virtualenv and installs everything:

**Windows (PowerShell)**
```powershell
git clone <your-repo-url>
cd AroPyHost
.\run-server.ps1
```

**macOS / Linux**
```bash
git clone <your-repo-url>
cd AroPyHost
chmod +x run-server.sh
./run-server.sh
```

Or do it by hand:

```bash
python -m venv .venv
```

**Windows (PowerShell)**
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:DATA_DIR="./data"; .\.venv\Scripts\python.exe app.py
```

**macOS / Linux**
```bash
. .venv/bin/activate
pip install -r requirements.txt
DATA_DIR=./data python app.py
```

Open **http://localhost:8080**. The first login uses the default password
`123456`, and the panel immediately asks you to set a new one.

### Deploy on Railway

1. Push this repository to GitHub.
2. Create a Railway project and deploy from the repo. `railway.json` points
   Railway at the included `Dockerfile`, so no build settings are needed.
3. Add a **Volume** mounted at `/data`. This is the only thing you must set up.
4. Set the variables:

| Variable | Required | Description |
|---|---|---|
| `DATA_DIR` | **yes** | `/data` — must match the volume mount. |
| `PANEL_PASSWORD` | no | Defaults to `123456`, and the panel forces a change on first login. |
| `SECRET_KEY` | no | Session signing key. If unset, a random key is generated and saved in `DATA_DIR/.secret_key`. |
| `PORT` | no | Defaults to `8080`. Railway injects this automatically. |

5. Generate a public domain and open it.

Nothing else needs configuring: the health check (`/health`), the start command
and the Docker build are all already in `railway.json` and `Dockerfile`.

### How to use it (for beginners)

1. **Create a project** — type a name like `my-bot` and press *New project*.
2. **Add your code** — upload your `.py` file or a ZIP, or create the file in the editor.
3. **Add secrets** — open the *Settings* tab and paste your `.env` values (`BOT_TOKEN=...`).
4. **Install dependencies** — if you uploaded `requirements.txt` it installs automatically; otherwise type a package name.
5. **Run** — press *Run* and watch the console. Use *Restart* after changing code.
6. **Keep it alive** — enable *Auto-start* so the script relaunches after a restart.

### Project layout

```
AroPyHost/
├── app.py                 # Flask app: routes, i18n, process control, SSE
├── serve.py               # Windows entry point (Waitress)
├── wsgi.py                # POSIX entry point (Gunicorn)
├── runtime_launcher.py    # Applies OS resource limits, then execs the target
│
├── security.py            # Path containment, CSRF, sessions, password hashing
├── supervisor.py          # Process lifecycle, stdin/stdout, durable state
├── console_io.py          # Console buffer, input masking, exit codes
├── applog.py              # Size-bounded rotating logs
│
├── db.py                  # SQLite schema and migrations
├── scheduler.py           # One-time / interval / cron schedules
├── restartpolicy.py       # Never / always / on-failure restart policy
├── alerts.py              # Crash and threshold alerts, deduplicated
├── monitor.py             # CPU / RAM / disk / uptime sampling
├── history.py             # Ring buffer behind the dashboard charts
├── runtime_ticker.py      # The single background ticker thread
│
├── projectlimits.py       # Per-project limits and quota store
├── dockeriso.py           # Optional Docker isolation (fixed argv, no socket)
├── terminal.py            # Allowlisted in-panel terminal
├── gitops.py              # Clone / pull with URL validation
├── deploylog.py           # Append-only deployment history
├── envstore.py            # .env as the single source of truth
├── backup.py              # Backup / restore through safe extraction
├── templates_lib.py       # Project templates (bot, Flask, FastAPI, plain)
├── logview.py             # Log search, filter, download
│
├── requirements.txt       # Python dependencies
├── Dockerfile             # Container build
├── railway.json           # Railway deploy config
├── run-server.ps1         # One-command local run (Windows)
├── run-server.sh          # One-command local run (macOS / Linux)
├── .env.example           # All environment variables, documented
├── .gitignore             # Keeps data/ and secrets out of git
├── .dockerignore
├── LICENSE
├── static/
│   └── style.css          # Panel styling (dark + light themes)
├── templates/             # Jinja templates, one per page
└── tests/                 # pytest suite (428 tests)
```

### Security notes

- Built for a **single trusted user**. It is not a multi-tenant sandbox.
- Uploaded code runs as the same OS user as the panel and can read the deployment filesystem.
- Set `PANEL_PASSWORD` in production. Without it the panel is open to anyone with the URL.
- CSRF protection is on for every state-changing route; the session cookie is
  HttpOnly and SameSite=Lax, and `Secure` is set automatically over HTTPS.
- Keep secrets out of console output; `.env` files are stored on the persistent volume.
- Project processes do **not** inherit the panel's own secrets: `PANEL_PASSWORD`,
  `SECRET_KEY`, `DATA_DIR` and anything matching `*TOKEN*` / `*SECRET*` /
  `*PASSWORD*` is stripped from the environment before a project starts.

### Resource limits and isolation (phase 3)

Limits are set per project on `/p/<name>/limits` and stored in
`DATA_DIR/.limits/<project>.json`. `0` means no limit.

| Limit | Enforced by | Notes |
|---|---|---|
| Memory | rlimit `RLIMIT_AS`/`RLIMIT_DATA` (POSIX), Job Object (Windows) | kernel enforced |
| CPU time | rlimit `RLIMIT_CPU` (POSIX), Job Object (Windows) | caps total CPU time, not a percentage |
| Process count | rlimit `RLIMIT_NPROC` (POSIX), Job Object (Windows) | stops fork bombs |
| Open files | rlimit `RLIMIT_NOFILE` (POSIX only) | refused on Windows, which has no equivalent |
| Disk quota | the panel, at upload / extraction / write boundaries | a quota, not a filesystem quota |
| CPU share (%) | Docker cgroups only | reported as unsupported outside Docker |

Honest limitations:

- **CPU share is not enforced outside Docker.** rlimits cap total CPU time, not
  a percentage. The UI says so instead of showing a control that does nothing.
- **The disk quota is not a filesystem quota.** It is checked when the panel
  writes (upload, ZIP extraction, editor save, template apply) and reported
  after a git clone. Code the project runs can write past it until the next
  check.
- **Docker isolation is optional and off by default.** When Docker is not
  reachable the panel says so plainly and runs the project as a plain host
  process; it never pretends the project is isolated. Containers mount only the
  project's own directory, run with `--cap-drop ALL`, `no-new-privileges`, a
  non-root uid, and `--network none` unless you enable the network.
- The panel never exposes the Docker socket and never accepts a user-supplied
  docker command; images come from a fixed allowlist.

---

## فارسی

### این چیست؟

AroPyHost یک پنل کنترل تک‌کاربره برای اجرای برنامه‌های پایتون (ربات‌ها، اسکریپت‌ها و سرویس‌های کوچک) روی سرور است. تمام چرخهٔ کار از داخل مرورگر انجام می‌شود: آپلود کد، ویرایش فایل، تنظیم متغیرهای محیطی، نصب وابستگی‌ها در محیط مجازی جداگانه، اجرا و توقف فرآیند و تماشای زندهٔ کنسول.

### امکانات

| | |
|---|---|
| **کنسول زنده** | خروجی با Server-Sent Events همان لحظه‌ای که نوشته می‌شود نمایش داده می‌شود؛ بدون تأخیر و بدون polling. |
| **ری‌استارت یک‌کلیکی** | توقف و اجرای مجدد فرآیند بدون دست زدن به ترمینال. |
| **اجرای خودکار** | پروژه‌هایی که اجرای خودکار دارند بعد از ری‌استارت سرویس خودشان بالا می‌آیند. |
| **محیط مجازی جدا** | هر پروژه `venv` مستقل خودش را دارد؛ نصب‌ها بین پروژه‌ها قاطی نمی‌شوند. |
| **کراس‌پلتفرم** | روی ویندوز (`Scripts\`) و لینوکس/مک (`bin/`) بدون تغییر کار می‌کند. |
| **رابط دوزبانه** | فارسی (راست‌به‌چپ) و انگلیسی، قابل تغییر در هر لحظه. |
| **منابع سیستم** | نمایش زندهٔ مصرف پردازنده، حافظه و دیسک در داشبورد. |
| **مدیریت فایل** | مرور، ساخت، ویرایش و حذف فایل؛ آپلود فایل تنها یا آرشیو ZIP. |
| **باز کردن امن ZIP** | محافظت در برابر path traversal برای هر ورودی آرشیو. |
| **خروجی گرفتن** | دانلود کل پروژه به‌صورت ZIP، بدون `venv` و لاگ‌ها. |
| **مسیر سلامت** | `/health` برای health check مطمئن پلتفرم. |

### اجرای سریع (محلی)

سریع‌ترین راه — یک دستور، خودش محیط مجازی می‌سازد و همه‌چیز را نصب می‌کند:

**ویندوز (PowerShell)**
```powershell
git clone <your-repo-url>
cd AroPyHost
.\run-server.ps1
```

**مک / لینوکس**
```bash
git clone <your-repo-url>
cd AroPyHost
chmod +x run-server.sh
./run-server.sh
```

یا دستی:

```bash
python -m venv .venv
```

**ویندوز (PowerShell)**
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:DATA_DIR="./data"; .\.venv\Scripts\python.exe app.py
```

**مک / لینوکس**
```bash
. .venv/bin/activate
pip install -r requirements.txt
DATA_DIR=./data python app.py
```

سپس **http://localhost:8080** را باز کنید. ورود اول با رمز پیش‌فرض `123456`
انجام می‌شود و پنل بلافاصله می‌خواهد رمز جدید بگذارید.

### استقرار روی Railway

1. مخزن را روی GitHub قرار دهید.
2. در Railway یک پروژه بسازید و از مخزن دیپلوی کنید. فایل `railway.json`
   خودش Railway را به `Dockerfile` موجود وصل می‌کند، پس تنظیم بیلد لازم نیست.
3. یک **Volume** با مسیر `/data` اضافه کنید. تنها کاری که باید انجام دهید همین است.
4. متغیرها را تنظیم کنید:

| متغیر | الزامی | توضیح |
|---|---|---|
| `DATA_DIR` | **بله** | `/data` — باید با مسیر Volume یکی باشد. |
| `PANEL_PASSWORD` | خیر | پیش‌فرض `123456` است و پنل در اولین ورود تغییر رمز را اجباری می‌کند. |
| `SECRET_KEY` | خیر | کلید امضای نشست. اگر تنظیم نشود کلید تصادفی ساخته و در `DATA_DIR/.secret_key` ذخیره می‌شود. |
| `PORT` | خیر | پیش‌فرض `8080`. Railway خودش این را تزریق می‌کند. |

5. یک دامنهٔ عمومی بسازید و باز کنید.

هیچ تنظیم دیگری لازم نیست: health check مسیر `/health`، دستور اجرا و بیلد
داکر همه از قبل در `railway.json` و `Dockerfile` آماده هستند.

### راهنمای استفاده (برای تازه‌کارها)

1. **پروژه بسازید** — نامی مثل `my-bot` بنویسید و *پروژه جدید* را بزنید.
2. **کد را اضافه کنید** — فایل `.py` یا ZIP را آپلود کنید، یا فایل را در ویرایشگر بسازید.
3. **متغیرها را وارد کنید** — تب *تنظیمات* را باز کنید و مقادیر `.env` را بچسبانید (`BOT_TOKEN=...`).
4. **وابستگی‌ها را نصب کنید** — اگر `requirements.txt` آپلود کرده باشید خودکار نصب می‌شود؛ وگرنه نام پکیج را وارد کنید.
5. **اجرا کنید** — *اجرا* را بزنید و کنسول را ببینید. بعد از تغییر کد از *ری‌استارت* استفاده کنید.
6. **زنده نگه دارید** — *اجرای خودکار* را روشن کنید تا بعد از ری‌استارت سرویس دوباره بالا بیاید.

### ساختار پروژه

```
AroPyHost/
├── app.py                 # اپلیکیشن Flask: مسیرها، i18n، کنترل فرآیند، SSE
├── serve.py               # نقطهٔ ورود ویندوز (Waitress)
├── wsgi.py                # نقطهٔ ورود لینوکس (Gunicorn)
├── runtime_launcher.py    # اعمال محدودیت منابع سیستم، سپس اجرای هدف
│
├── security.py            # مهار مسیر، CSRF، نشست، هش رمز
├── supervisor.py          # چرخهٔ عمر فرآیند، stdin/stdout، وضعیت پایدار
├── console_io.py          # بافر کنسول، پوشاندن ورودی، کد خروج
├── applog.py              # لاگ چرخشی با سقف حجم
│
├── db.py                  # اسکیمای SQLite و مهاجرت‌ها
├── scheduler.py           # زمان‌بندی یک‌باره / تکراری / کرون
├── restartpolicy.py       # سیاست ری‌استارت هرگز / همیشه / در خطا
├── alerts.py              # هشدار کرش و آستانه، بدون تکرار
├── monitor.py             # نمونه‌گیری CPU / RAM / دیسک / آپتایم
├── history.py             # بافر حلقه‌ای پشت چارت‌های داشبورد
├── runtime_ticker.py      # تنها ترد تیکر پس‌زمینه
│
├── projectlimits.py       # محدودیت و سهمیهٔ هر پروژه
├── dockeriso.py           # ایزولیشن اختیاری داکر (argv ثابت، بدون سوکت)
├── terminal.py            # ترمینال پنل با لیست مجاز
├── gitops.py              # کلون / پول با اعتبارسنجی URL
├── deploylog.py           # تاریخچهٔ استقرار فقط-افزودنی
├── envstore.py            # .env به‌عنوان تنها منبع حقیقت
├── backup.py              # پشتیبان / بازیابی با استخراج ایمن
├── templates_lib.py       # تمپلیت‌های پروژه (ربات، Flask، FastAPI، ساده)
├── logview.py             # جستجو، فیلتر و دانلود لاگ
│
├── requirements.txt       # وابستگی‌های پایتون
├── Dockerfile             # ساخت کانتینر
├── railway.json           # تنظیمات دیپلوی Railway
├── run-server.ps1         # اجرای محلی با یک دستور (ویندوز)
├── run-server.sh          # اجرای محلی با یک دستور (مک / لینوکس)
├── .env.example           # همهٔ متغیرهای محیطی با توضیح
├── .gitignore             # جلوگیری از رفتن data/ و رمزها به گیت
├── .dockerignore
├── LICENSE
├── static/
│   └── style.css          # استایل پنل (تم تاریک و روشن)
├── templates/
│   ├── base.html       # پوسته، نوار کناری، نوار بالا
│   ├── index.html      # داشبورد
│   ├── project.html    # فضای کاری پروژه (تب‌ها + کنسول زنده)
│   ├── edit.html       # ویرایشگر فایل
│   └── login.html      # صفحهٔ ورود
└── data/projects/      # داده‌های اجرا (خودکار ساخته می‌شود)
```

### نکات امنیتی

- برای **یک کاربر مورد اعتماد** طراحی شده است؛ سندباکس چند‌کاربره نیست.
- کد آپلودشده با همان کاربر سیستم‌عامل پنل اجرا می‌شود و به فایل‌سیستم دسترسی دارد.
- در محیط عملیاتی حتماً `PANEL_PASSWORD` را تنظیم کنید؛ بدون آن پنل برای هر کسی با لینک باز است.
- محافظت CSRF برای همهٔ مسیرهای تغییردهنده فعال است؛ کوکی نشست HttpOnly و SameSite=Lax دارد و `Secure` روی HTTPS خودکار تنظیم می‌شود.
- پروسهٔ پروژه‌ها رازهای خود پنل را به ارث نمی‌برند: `PANEL_PASSWORD`، `SECRET_KEY`، `DATA_DIR` و هر متغیری که شامل `TOKEN`/`SECRET`/`PASSWORD` باشد از محیط حذف می‌شود.
- رازها را در خروجی کنسول چاپ نکنید؛ فایل `.env` روی Volume پایدار ذخیره می‌شود.

### محدودیت منابع و ایزولیشن (فاز ۳)

محدودیت‌ها برای هر پروژه در مسیر `/p/<name>/limits` تنظیم و در
`DATA_DIR/.limits/<project>.json` ذخیره می‌شوند. مقدار `0` یعنی بدون محدودیت.

| محدودیت | با چه چیزی اعمال می‌شود | توضیح |
|---|---|---|
| حافظه | rlimit `RLIMIT_AS`/`RLIMIT_DATA` (لینوکس/مک)، Job Object (ویندوز) | واقعاً توسط کرنل |
| زمان CPU | rlimit `RLIMIT_CPU` (لینوکس/مک)، Job Object (ویندوز) | سقف زمان کل CPU، نه درصد |
| تعداد پروسه | rlimit `RLIMIT_NPROC` (لینوکس/مک)، Job Object (ویندوز) | جلوی fork bomb را می‌گیرد |
| فایل‌های باز | rlimit `RLIMIT_NOFILE` (فقط لینوکس/مک) | در ویندوز معادلی ندارد و ذخیره نمی‌شود |
| سهمیهٔ دیسک | خود پنل، در مرزهای آپلود و استخراج و نوشتن | سهمیه است، نه quota فایل‌سیستم |
| سهم CPU (درصد) | فقط cgroups در Docker | بیرون Docker پشتیبانی نمی‌شود و صادقانه اعلام می‌شود |

محدودیت‌های صادقانه:

- **سهم CPU بیرون Docker اعمال نمی‌شود.** rlimit سقف زمان کل CPU را می‌بندد، نه درصد را. رابط کاربری همین را می‌گوید و کنترل بی‌اثر نشان نمی‌دهد.
- **سهمیهٔ دیسک، quota فایل‌سیستم نیست.** در نقطه‌های نوشتن پنل (آپلود، استخراج ZIP، ذخیرهٔ ویرایشگر، اعمال قالب) بررسی می‌شود و بعد از clone گیت گزارش می‌شود. کدی که پروژه خودش اجرا می‌کند می‌تواند تا بررسی بعدی از آن رد شود.
- **ایزولیشن Docker اختیاری و پیش‌فرض خاموش است.** اگر Docker در دسترس نباشد پنل صریح اعلام می‌کند و پروژه را به‌صورت پروسهٔ معمولی اجرا می‌کند؛ هرگز ادعا نمی‌کند پروژه ایزوله است. هر کانتینر فقط پوشهٔ همان پروژه را می‌بیند، با `--cap-drop ALL`، `no-new-privileges`، کاربر غیر روت و `--network none` مگر اینکه شبکه را فعال کنید.
- پنل هیچ‌وقت Docker socket را در اختیار نمی‌گذارد و دستور docker از کاربر نمی‌پذیرد؛ ایمیج‌ها از یک لیست ثابت انتخاب می‌شوند.

---

<div align="center">

Made with ♥ by **Me Aroplays** · ساخته‌شده با ♥ توسط **Me Aroplays**

</div>
