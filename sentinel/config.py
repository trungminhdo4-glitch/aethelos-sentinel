"""Was Sentinel ueberwacht. Pfade sind relativ zum Root ('/' im echten System, Temp-Ordner in Tests)."""

# (Verzeichnis, Muster). Muster gilt fuer den Dateinamen; '*' = alles. Rekursiv.
TARGETS = [
    ("usr/bin", "*"),
    ("usr/sbin", "*"),
    ("usr/local/bin", "*"),
    ("usr/local/sbin", "*"),
    ("usr/lib", "*.so*"),       # Bibliotheken
    ("usr/lib", "*.ko*"),       # Kernel-Module
    ("usr/lib", "*.py"),        # Python-Code (Stdlib): root fuehrt ihn aus, Sentinel selbst laeuft darauf
    ("usr/lib", "*.pyc"),       # Bytecode wird statt der Quelle geladen, wenn der Header passt
    ("usr/lib/systemd", "*"),   # PID 1, journald, logind, Generatoren, Vendor-Units (AUDIT A-01)
    ("usr/libexec", "*"),       # sshd-session/sshd-auth (jeder SSH-Login), sftp-server, Helfer
    ("lib64", "*"),             # ELF-Interpreter-Links: umgebogen = jedes Programm laedt fremden Code
    ("etc", "*"),
    ("boot", "*"),
    # Sentinel selbst: die Release-Kopie /usr/lib/sentinel faellt unter usr/lib *.py/*.pyc (A-02).
    # Das Dev-Repo in ~agent fuehrt root nicht mehr aus, es wird deshalb nicht ueberwacht.
]

# Dateien, die sich im Normalbetrieb legitim aendern
EXCLUDE = {
    "etc/ld.so.cache",
    "etc/adjtime",
}

# Aenderung hier = kritisch (sonst ist eine /etc-Aenderung nur eine Warnung)
CRITICAL_ETC = {"etc/passwd", "etc/shadow", "etc/group", "etc/gshadow", "etc/sudoers"}
CRITICAL_ETC_PREFIXES = ("etc/sudoers.d/", "etc/ssh/", "etc/systemd/system/")

# Bei der SUID-Suche ueber das ganze Root ausgelassen (Pseudo-Dateisysteme)
SUID_SKIP = {"proc", "sys", "dev", "run"}

DEFAULT_DB = "/var/lib/sentinel/sentinel.db"

# `sentinel accept <satz>`: legitime, automatische Aenderungen gezielt in die Baseline uebernehmen (A-07).
# Bewusst eine feste Liste: nichts ausserhalb davon laesst sich so absegnen. Der Host-Pin folgt manuell.
ACCEPT_SETS = {
    "ca": ("etc/pki", "etc/ssl"),   # make-ca / update-pki.timer (woechentlich, laedt certdata.txt von Mozilla)
}

# --- M2: Live-Checks ---
# Pflicht-Dienste (nicht aktiv = Warnung)
REQUIRED_UNITS = ("sshd.service", "systemd-networkd.service", "systemd-resolved.service", "systemd-journald.service")
DNS_NAME = "linuxfromscratch.org"
HTTPS_URL = None              # Owner-Entscheidung offen: z.B. "https://www.linuxfromscratch.org/" (braucht Internet)
DISK_PATHS = ("/",)
DISK_WARN_PCT = 90
MEM_MIN_AVAIL_PCT = 10
LOAD_PER_CPU = 2.0
BOOT_MAX_S = 60
