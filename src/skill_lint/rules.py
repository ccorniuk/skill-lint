"""Deterministic lint rules for AI skills and agent harness instructions."""

from __future__ import annotations

import difflib
import math
import os
import re
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterable

from skill_lint.config import LintConfig
from skill_lint.discovery import DiscoveryResult
from skill_lint.models import (
    SEVERITY_ORDER,
    AuditReport,
    DriftGroup,
    Finding,
    InstructionDoc,
    McpConfigDoc,
    MisnamedSkillDir,
    OverlapPair,
    RuleMeta,
    SkillDoc,
)
from skill_lint.parser import strip_fenced_code_blocks_preserve_lines

RULE_CATALOG: dict[str, RuleMeta] = {
    "SL001": RuleMeta("SL001", "error", "schema", "Missing or unclosed YAML frontmatter", "Make it a check"),
    "SL002": RuleMeta("SL002", "error", "schema", "Missing or invalid skill name", "Make it a check"),
    "SL003": RuleMeta("SL003", "warning", "schema", "Directory name mismatches frontmatter name", "One home"),
    "SL004": RuleMeta("SL004", "error", "schema", "Missing or empty skill description", "Make it a check"),
    "SL005": RuleMeta("SL005", "warning", "schema", "Description too short or exceeds length budget", "Load later"),
    "SL006": RuleMeta("SL006", "warning", "schema", "Empty or stub skill body", "Retire / Probation"),
    "SL007": RuleMeta("SL007", "error", "schema", "Misnamed or missing SKILL.md in skill folder", "One home"),
    "SL101": RuleMeta("SL101", "warning", "budget", "Oversized SKILL.md body (split references)", "Load later"),
    "SL102": RuleMeta("SL102", "warning", "budget", "Oversized always-loaded instruction file", "Load later"),
    "SL103": RuleMeta("SL103", "warning", "budget", "Total always-loaded harness budget exceeded", "Retire / Load later"),
    "SL201": RuleMeta("SL201", "error", "drift", "Duplicate skill across hosts with drifted content", "One home"),
    "SL202": RuleMeta("SL202", "warning", "drift", "Exact duplicate skill copied across multiple hosts", "One home"),
    "SL301": RuleMeta("SL301", "warning", "overlap", "Competing trigger descriptions between skills", "One home / Probation"),
    "SL302": RuleMeta("SL302", "info", "overlap", "Repeated instruction rule across multiple files", "One home"),
    "SL401": RuleMeta("SL401", "error", "portability", "Broken relative file reference inside SKILL.md", "Make it a check"),
    "SL402": RuleMeta("SL402", "warning", "portability", "Hardcoded local machine or user filesystem path", "One home"),
    "SL403": RuleMeta("SL403", "info", "portability", "Host-specific tool or hook referenced in skill", "Keep (host-specific)"),
    "SL404": RuleMeta("SL404", "error", "safety", "Potential hardcoded secret or API token literal", "Retire"),
    "SL501": RuleMeta("SL501", "error", "mcp", "Malformed MCP config or hardcoded credential in MCP env/headers", "Retire"),
    "SL502": RuleMeta("SL502", "warning", "mcp", "High MCP server count adding heavy always-loaded tool schema overhead", "Load later"),
}

_VALID_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

# Markdown links `[label](target)` — excludes images `![alt](src)` only? Images should also resolve if local!
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")
# Inline backticked relative asset paths inside SKILL.md
_BACKTICK_REL_PATH_RE = re.compile(
    r"`((?:\./)?(?:references|scripts|assets|templates|examples)/[A-Za-z0-9_./-]+)`"
)
# Cross-skill possessive prefix immediately before a backticked reference, e.g. `content-review's ` or `resource-capture skill's `
_SIBLING_OWNER_RE = re.compile(r"([a-z0-9][a-z0-9-]{1,63})(?:\s+skill)?['\u2019]s\s+$", re.IGNORECASE)
_DUP_FRONTMATTER_RE = re.compile(r"^\s*---[ \t]*\n(?:[^\n]*\n){1,30}?---[ \t]*(?:\n|$)")

# Hardcoded local filesystem path patterns
_WIN_USER_PATH_RE = re.compile(r"\b[A-Za-z]:[/\\]Users[/\\]([^/\\\s\"'`<>|]+)", re.IGNORECASE)
_MAC_USER_PATH_RE = re.compile(r"(?<![A-Za-z0-9_:])/Users/([^/\s\"'`<>|]+)")
_LINUX_USER_PATH_RE = re.compile(r"(?<![A-Za-z0-9_:])/home/([^/\s\"'`<>|]+)")
_WIN_ALT_DRIVE_RE = re.compile(r"\b([D-Z]):\\([A-Za-z0-9_.-][^\\\s\"'`<>|]*)", re.IGNORECASE)
_ESCAPE_SEQ_RE = re.compile(r"^[nrtdswb](?:[+*?]|$)", re.IGNORECASE)

# Inline code span masker preserving character offsets for sibling-owner regex checks
_INLINE_CODE_SPAN_RE = re.compile(r"(`+)(?:(?!\1).)+?\1")
# RFC 3986 URI scheme (e.g. https:, mailto:, ftp:, obsidian:, vscode:)
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
# Cross-plugin relative path pointing into another plugin/skill directory
_PLUGIN_REL_REF_RE = re.compile(r"^(?:\.\./)+([^/]+)(?:/skills/([^/]+))?/(.+)$")
# Placeholder/example path fragments exempted from SL401
_EXAMPLE_PATH_SUBSTRINGS = ("path/to/", "your-", "your_", "/example/", "example.md", "foo/", "bar/", "baz/")
_EXAMPLE_LINE_HINT_RE = re.compile(r"\b(?:e\.g\.|for example|such as|example:)(?!\w)", re.IGNORECASE)

# Locale / translation directory & filename detection for SL201 partitioning
_LOCALE_CONTAINER_DIRS: set[str] = {"locales", "i18n", "translations", "lang", "l10n", "locale"}
_LOCALE_LANG_NAMES: dict[str, str] = {
    "chinese": "zh",
    "mandarin": "zh",
    "cantonese": "zh",
    "japanese": "ja",
    "korean": "ko",
    "spanish": "es",
    "french": "fr",
    "german": "de",
    "portuguese": "pt",
    "russian": "ru",
    "italian": "it",
    "dutch": "nl",
    "polish": "pl",
    "vietnamese": "vi",
    "thai": "th",
    "arabic": "ar",
    "hindi": "hi",
    "turkish": "tr",
    "ukrainian": "uk",
    "indonesian": "id",
    "hebrew": "he",
    "english": "en",
}
_LOCALE_CODE_ALIASES: dict[str, str] = {
    "cn": "zh",
    "jp": "ja",
    "kr": "ko",
    **_LOCALE_LANG_NAMES,
}
_LANG_NAMES_ALT = "|".join(sorted(_LOCALE_LANG_NAMES, key=len, reverse=True))
_LOCALE_TAG_RE = re.compile(
    r"^(?:"
    r"zh(?:[-_](?:cn|tw|hans|hant|hk|sg|chs|cht))?"
    r"|cn|jp|kr"
    r"|en(?:[-_](?:us|gb|uk|au|ca))?"
    r"|ja(?:[-_][a-z]{2})?"
    r"|ko(?:[-_][a-z]{2})?"
    r"|es(?:[-_][a-z0-9]{2,3})?"
    r"|fr(?:[-_][a-z]{2})?"
    r"|de(?:[-_][a-z]{2})?"
    r"|pt(?:[-_](?:br|pt))?"
    r"|ru|it|nl|pl|vi|th|ar|hi|tr|uk|id|sv|da|fi|no|nb|nn|cs|he|ro|hu"
    rf"|{_LANG_NAMES_ALT}"
    r")$",
    re.IGNORECASE,
)
# Standalone ancestor locale tags (step 3): excludes full language names,
# English-abbreviation-colliding 2-letter codes (id, no, it, hi, ro, in, ar),
# and arbitrary 2-letter suffixes like `ko-fi` by restricting region subtags.
_LOCALE_STANDALONE_TAG_RE = re.compile(
    r"^(?:"
    r"zh(?:[-_](?:cn|tw|hans|hant|hk|sg|chs|cht))?"
    r"|cn|jp|kr"
    r"|en(?:[-_](?:us|gb|uk|au|ca))?"
    r"|ja(?:[-_]jp)?"
    r"|ko(?:[-_]kr)?"
    r"|es(?:[-_](?:es|mx|la|ar|419|us|co|cl|pe))?"
    r"|fr(?:[-_](?:fr|ca|be|ch))?"
    r"|de(?:[-_](?:de|at|ch))?"
    r"|pt(?:[-_](?:br|pt))?"
    r"|ru(?:[-_]ru)?"
    r"|nl(?:[-_](?:nl|be))?"
    r"|pl(?:[-_]pl)?"
    r"|uk(?:[-_]ua)?"
    r"|sv(?:[-_]se)?"
    r"|vi|th|tr|da|fi|nb|nn|cs|he|hu"
    r")$",
    re.IGNORECASE,
)
# Localized filename pattern: SKILL.zh.md, SKILL_ja.md, SKILL-zh-CN.md, SKILL.chinese.md
_LOCALIZED_SKILL_FILE_RE = re.compile(r"^skill[._-]([a-z0-9]+(?:[-_][a-z0-9]{2,4})?)\.md$", re.IGNORECASE)
# Prefixed/suffixed directory names using ONLY unambiguous locale tokens
# (never match English-word codes like `id`, `it`, `no`, `in`, `ar`, `hi`, or prefixes like `de-`, `es-`)
_COMPOUND_LOCALE_ALT = (
    r"zh[-_](?:cn|tw|hans|hant|hk|sg|chs|cht)"
    r"|en[-_](?:us|gb|uk|au|ca)"
    r"|pt[-_](?:br|pt)"
    r"|es[-_](?:es|mx|la|ar|419)"
    r"|fr[-_](?:fr|ca|be|ch)"
    r"|de[-_](?:de|at|ch)"
)
_LOCALE_SUFFIX_RE = re.compile(
    rf"[-_.]({_COMPOUND_LOCALE_ALT}|zh|ja|ko|cn|jp|kr|fr|de|es|pt|ru|{_LANG_NAMES_ALT})$",
    re.IGNORECASE,
)
_LOCALE_PREFIX_RE = re.compile(
    rf"^({_COMPOUND_LOCALE_ALT}|zh|ja|ko|cn|jp|kr|{_LANG_NAMES_ALT})[-_.]",
    re.IGNORECASE,
)

# Non-Latin script detectors for content-level language detection (ordered specifically)
_HIRAGANA_KATAKANA_RE = re.compile(r"[\u3041-\u3096\u309d-\u309f\u30a1-\u30fa\u30fc-\u30ff]")
_HANGUL_RE = re.compile(r"[\uac00-\ud7af\u1100-\u11ff]")
_CJK_IDEOGRAPH_RE = re.compile(r"[\u4e00-\u9fff]")
_CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")
_UKRAINIAN_CHAR_RE = re.compile(r"[іїєґІЇЄҐ]")
_ARABIC_RE = re.compile(r"[\u0600-\u06ff]")
_HEBREW_RE = re.compile(r"[\u0590-\u05ff]")
_DEVANAGARI_RE = re.compile(r"[\u0900-\u097f]")
_THAI_RE = re.compile(r"[\u0e00-\u0e7f]")
_NON_LATIN_LANGS: frozenset[str] = frozenset({"ja", "ko", "zh", "ru", "uk", "ar", "he", "hi", "th"})

_LATIN_WORD_RE = re.compile(r"[a-zA-Z\u00C0-\u024F\u1E00-\u1EFF]+")
_EN_FUNCTION_WORDS: frozenset[str] = frozenset({
    "the", "and", "for", "with", "this", "that", "from", "when", "use", "using", "used",
    "your", "you", "will", "should", "must", "can", "are", "was", "were", "have", "has",
    "not", "but", "into", "about", "after", "before", "only", "also", "then", "than",
    "them", "their", "there", "these", "those", "which", "where", "what", "how", "who",
    "all", "any", "each", "more", "most", "some", "such", "here", "both", "very", "just",
    "make", "need", "needs", "want", "file", "files", "run", "check", "create", "write",
    "read", "skill", "user", "users", "does", "dont", "without", "through", "between",
})
# Distinctive Latin-script function words per language (avoiding English words like `in`, `is`, `it`, `no`, `a`, `or`, `on`, `die`, `to`, `do`)
_LATIN_LANG_WORDS: dict[str, frozenset[str]] = {
    "es": frozenset({
        "el", "los", "las", "una", "unos", "unas", "con", "sin", "pero", "porque",
        "cuando", "donde", "está", "están", "puede", "pueden", "debe", "deben", "siempre",
        "nunca", "también", "más", "este", "esta", "estos", "estas", "ese", "esa", "para",
        "por", "como", "usar", "usando", "utiliza", "utilizar", "herramienta", "archivo",
        "archivos", "usuario", "usuarios", "instrucciones", "habilidad", "ejecutar",
        "verificar", "crear", "antes", "después", "sobre", "entre", "hasta", "desde",
        "todos", "todas", "cada", "cualquier", "hacer", "buscar", "mostrar", "aquí",
        "muy", "sólo", "cómo", "qué", "cuándo", "dónde", "código", "ejemplo", "pasos",
        "proyecto", "informe", "informes", "guardar", "escribir", "leer", "y",
    }),
    "fr": frozenset({
        "les", "des", "une", "dans", "pour", "avec", "sans", "mais", "parce", "quand",
        "où", "est", "sont", "peut", "peuvent", "doit", "doivent", "toujours", "jamais",
        "aussi", "plus", "cette", "ces", "cet", "aux", "sur", "sous", "entre", "avant",
        "après", "depuis", "jusqu", "tous", "toutes", "chaque", "faire", "utiliser",
        "utilisez", "utilisant", "compétence", "outil", "outils", "fichier", "fichiers",
        "utilisateur", "utilisateurs", "exécuter", "vérifier", "créer", "écrire", "lire",
        "chercher", "afficher", "très", "être", "avoir", "vous", "votre", "nous", "notre",
        "leur", "leurs", "comment", "pourquoi", "exemple", "étapes", "projet", "rapports",
        "cest", "dun", "dune", "et", "du", "le", "la", "ce", "qui", "que",
    }),
    "de": frozenset({
        "der", "das", "und", "ist", "nicht", "ein", "eine", "einem", "einen", "einer",
        "für", "mit", "auf", "von", "zu", "zum", "zur", "sind", "wird", "werden", "kann",
        "können", "oder", "aber", "wenn", "dass", "diese", "dieser", "dieses", "diesen",
        "über", "auch", "nach", "bei", "aus", "wie", "noch", "nur", "muss", "müssen",
        "soll", "sollte", "durch", "ohne", "vor", "unter", "zwischen", "dem",
        "des", "sie", "ihre", "ihren", "erstellen", "verwenden", "nutzen", "prüfen",
        "datei", "dateien", "benutzer", "anweisung", "anweisungen", "ausführen", "bitte",
        "fähigkeit", "beispiel", "schritte", "projekt", "bericht", "berichte", "speichern",
        "lesen", "schreiben", "suchen", "zeigen", "immer", "niemals", "alle", "jeder",
    }),
    "pt": frozenset({
        "não", "são", "você", "vocês", "uma", "umas", "uns", "dos", "das", "nos", "nas",
        "pelo", "pela", "pelos", "pelas", "com", "sem", "mas", "quando", "onde", "está",
        "estão", "pode", "podem", "deve", "devem", "sempre", "nunca", "também", "mais",
        "esse", "essa", "esses", "essas", "isso", "isto", "aquilo", "muito", "apenas",
        "ferramenta", "ferramentas", "arquivo", "arquivos", "usuário", "usuários",
        "instruções", "habilidade", "executar", "verificar", "criar", "depois", "até",
        "qualquer", "fazer", "adicionar", "alterar", "buscar", "mostrar", "aqui", "nada",
        "tudo", "algo", "como", "código", "exemplo", "passos", "projeto", "relatório",
        "relatórios", "salvar", "escrever", "ler", "use", "utilize", "este", "esta",
        "estes", "estas", "entre", "sobre", "desde", "antes", "todos", "todas", "cada",
    }),
    "it": frozenset({
        "gli", "delle", "degli", "della", "dello", "nella", "nello", "negli", "nelle",
        "sulla", "sullo", "sugli", "sulle", "che", "chi", "con", "senza", "perché",
        "quando", "dove", "sono", "può", "possono", "deve", "devono", "sempre", "mai",
        "anche", "più", "questo", "questa", "questi", "queste", "quello", "quella",
        "cosa", "quale", "tutti", "tutte", "ogni", "fare", "usare",
        "utilizza", "utilizzare", "strumento", "strumenti", "utente", "utenti",
        "istruzioni", "abilità", "eseguire", "verificare", "creare", "prima", "dopo",
        "sopra", "sotto", "tra", "fra", "fino", "molto", "qui", "esempio",
        "passi", "progetto", "salvare", "scrivere", "leggere", "cercare", "mostrare",
        "una", "uno", "dai", "dal", "dalla", "alla", "alle",
    }),
    "nl": frozenset({
        "het", "een", "van", "dat", "met", "voor", "niet", "zijn", "wordt", "worden",
        "aan", "onder", "tussen", "zonder", "maar", "omdat", "wanneer",
        "waar", "hoe", "wat", "wie", "deze", "dit", "ook", "nog", "wel",
        "altijd", "nooit", "alle", "elke", "ieder", "moet", "moeten", "kan", "kunnen",
        "gebruik", "gebruiken", "gebruikt", "gebruiker", "gebruikers", "bestand",
        "bestanden", "maken", "controleren", "uitvoeren", "schrijven", "lezen", "zoeken",
        "tonen", "opslaan", "voorbeeld", "stappen", "instructies", "vaardigheid", "bij",
        "uit", "naar", "tot", "vanaf", "echter", "tijdens", "volgens", "zowel", "zeer",
    }),
    "pl": frozenset({
        "jest", "są", "nie", "się", "oraz", "lub", "ale", "czy", "gdy", "kiedy", "gdzie",
        "jak", "jaki", "jaka", "jakie", "ta", "te", "tego", "tej", "tym", "tych",
        "dla", "bez", "przez", "przed", "przy", "pod", "nad", "między", "zawsze", "nigdy",
        "może", "można", "musi", "należy", "trzeba", "tylko", "bardzo", "wszystkie",
        "każdy", "użyj", "używaj", "użytkownik", "użytkownika", "plik", "pliku", "pliki",
        "utwórz", "sprawdź", "uruchom", "zapisz", "instrukcje", "przykład", "kroki",
        "projekt", "projektu", "raport", "narzędzie", "narzędzia", "który", "która",
        "które", "których", "ponieważ", "aby", "żeby", "jestem", "będzie", "będą",
    }),
    "tr": frozenset({
        "ve", "ile", "için", "bir", "bu", "şu", "olan", "olarak", "daha", "çok",
        "gibi", "kadar", "sonra", "önce", "veya", "ya", "ama", "fakat", "ancak", "çünkü",
        "eğer", "nasıl", "neden", "nerede", "zaman", "tüm", "bazı", "hiç",
        "kullan", "kullanarak", "kullanıcı", "kullanıcılar", "dosya", "dosyalar", "dosyası",
        "oluştur", "kontrol", "çalıştır", "kaydet", "yaz", "oku", "ara", "göster",
        "gerekir", "olmalı", "asla", "örnek", "adımlar", "talimatlar",
        "proje", "rapor", "araç", "araçlar", "yap", "yapın", "değil", "yok",
        "üzerinde", "altında", "arasında", "kısaca", "lütfen", "işlem", "işlemi",
    }),
    "vi": frozenset({
        "và", "của", "cho", "với", "trong", "này", "đó", "các", "những", "một", "được",
        "không", "là", "có", "khi", "nếu", "để", "từ", "đến", "trên", "dưới", "giữa",
        "trước", "sau", "nhưng", "hoặc", "vì", "nên", "như", "rất", "luôn", "chỉ",
        "cũng", "phải", "cần", "dùng", "sử", "dụng", "tạo", "kiểm", "tra", "chạy",
        "lưu", "viết", "đọc", "tìm", "hiển", "thị", "tệp", "người", "hướng",
        "dẫn", "ví", "dụ", "bước", "dự", "án", "báo", "cáo", "công", "cụ", "kỹ", "năng",
        "theo", "qua", "bằng", "mỗi", "mọi", "tất", "cả", "đã", "đang", "sẽ", "về",
    }),
    "id": frozenset({
        "dan", "yang", "untuk", "dengan", "dari", "pada", "dalam", "ini", "itu", "atau",
        "tetapi", "namun", "karena", "jika", "bila", "ketika", "saat", "sebelum",
        "sesudah", "setelah", "antara", "tanpa", "melalui", "tentang", "sebagai",
        "seperti", "juga", "hanya", "sangat", "semua", "setiap", "selalu", "tidak",
        "bukan", "dapat", "bisa", "harus", "perlu", "akan", "telah", "sudah", "gunakan",
        "menggunakan", "pengguna", "berkas", "dokumen", "buat", "membuat", "periksa",
        "memeriksa", "jalankan", "menjalankan", "simpan", "menyimpan", "tulis", "baca",
        "cari", "tampilkan", "contoh", "langkah", "instruksi", "proyek", "laporan",
        "alat", "keterampilan", "secara", "lebih", "kurang", "oleh", "terhadap", "bagi",
    }),
}

# Negative-scope exclusion clauses stripped before competing-trigger extraction (SL301)
_NEG_SCOPE_RE = re.compile(
    r"\b(?:do\s+not|don['\u2019]?t)\s+(?:trigger|use|activate|apply|invoke|run)(?:\s+this(?:\s+skill)?)?(?:\s+(?:for|when|if|on))?\b[^.;\n]*|\bnot\s+for\b[^.;\n]*",
    re.IGNORECASE,
)

_PLACEHOLDER_USERS: set[str] = {
    "user",
    "username",
    "your-user",
    "your_user",
    "yourname",
    "your-name",
    "alice",
    "bob",
    "example",
    "me",
    "name",
    "you",
    "...",
    "<user>",
    "<username>",
}

# Host-locked primitives/tool names (word-boundary matches)
_HOST_SPECIFIC_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("claude-code", "SessionStart hook", re.compile(r"\bSessionStart\b")),
    ("claude-code", "PreToolUse/PostToolUse hook", re.compile(r"\b(?:PreToolUse|PostToolUse)\b")),
    ("claude-code", "TodoWrite/MultiEdit tool", re.compile(r"\b(?:TodoWrite|MultiEdit)\b")),
    ("claude-code", "Claude MCP tool prefix (mcp__*)", re.compile(r"\bmcp__[a-zA-Z0-9_]+")),
    ("antigravity", "Antigravity internal tool", re.compile(r"\b(?:invoke_subagent|update_focus|update_steps|call_mcp_tool|define_subagent|manage_subagents)\b")),
    ("antigravity", "Antigravity artifact metadata", re.compile(r"\bArtifactMetadata\b")),
]

# High-precision secret / token patterns
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI / Anthropic API key", re.compile(r"\bsk-(?:proj-|ant-[A-Za-z0-9_-]*|live-|test-)?[A-Za-z0-9_-]{24,}\b")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("Notion integration token", re.compile(r"\bntn_[A-Za-z0-9]{30,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

_SECRET_PLACEHOLDER_HINTS = ("xxxx", "example", "placeholder", "your_", "redacted", "dummy", "test_key", "fake")
_SENSITIVE_MCP_KEY_RE = re.compile(r"(?:TOKEN|SECRET|API_?KEY|PASSWORD|PASSWD|AUTH|BEARER|CREDENTIAL)", re.IGNORECASE)
_PLACEHOLDER_INTERP_RE = re.compile(r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\}|<[^>\s]+>")
_NON_SECRET_KEY_SUFFIXES = ("_URL", "_URI", "_DIR", "_PATH", "_FILE", "_MODE", "_METHOD", "_TYPE", "_PROVIDER", "_HOST")

# Generic boilerplate stopwords excluded from competing-trigger similarity
_STOPWORDS: set[str] = {
    "a", "an", "and", "any", "are", "as", "ask", "asks", "at", "be", "before", "build", "by",
    "can", "check", "create", "do", "does", "dont", "don", "each", "for", "from", "get", "give",
    "have", "help", "how", "if", "in", "into", "is", "it", "its", "like", "make", "may", "more",
    "must", "need", "needs", "new", "not", "of", "on", "one", "only", "or", "other", "out", "over",
    "run", "set", "should", "skill", "skills", "so", "some", "such", "task", "tasks", "that",
    "the", "their", "them", "then", "this", "through", "to", "tool", "tools", "trigger", "use",
    "used", "user", "users", "using", "want", "wants", "when", "whenever", "where", "which",
    "who", "will", "with", "without", "work", "workflow", "working", "you", "your",
    "agent", "agents", "assistant", "claude", "codex", "chatgpt", "gemini", "antigravity",
    "file", "files", "folder", "project", "projects", "system", "guide", "based", "also",
    "about", "after", "all", "always", "automatically", "best", "clean", "clear", "complete",
    "content", "current", "data", "default", "different", "direct", "directly", "end", "every",
    "existing", "fast", "first", "full", "good", "high", "include", "includes", "including",
    "information", "input", "instructions", "keep", "list", "local", "manage", "mode", "multiple",
    "name", "output", "page", "pages", "part", "path", "plan", "process", "provide", "provides",
    "read", "ready", "real", "related", "report", "request", "requests", "results", "review",
    "rules", "same", "save", "search", "section", "send", "show", "simple", "single", "specific",
    "standard", "start", "step", "steps", "structured", "style", "support", "template", "text",
    "time", "turn", "type", "update", "via", "way", "well", "write", "writing",
}

_TOKEN_RE = re.compile(r"[a-z][a-z0-9-]{2,}")


def _emit(
    findings: list[Finding],
    config: LintConfig,
    finding: Finding,
) -> None:
    if not config.is_ignored_rule(finding.rule_id):
        findings.append(finding)


def _check_frontmatter_and_structure(
    skill: SkillDoc,
    config: LintConfig,
    findings: list[Finding],
) -> None:
    # SL007: case mismatch on SKILL.md filename itself (e.g. lowercase `skill.md` on Windows/macOS)
    if skill.actual_filename != "SKILL.md":
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL007",
                severity="error",
                message=f"Skill file is named '{skill.actual_filename}' instead of exact-case 'SKILL.md' (fails on case-sensitive Linux hosts).",
                path=skill.path,
                line=1,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion=f"Rename '{skill.actual_filename}' to 'SKILL.md'.",
                decision_hint="One home",
            ),
        )

    # SL001: frontmatter presence & closure
    if not skill.has_frontmatter:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL001",
                severity="error",
                message="Missing YAML frontmatter block (`--- ... ---`) at line 1.",
                path=skill.path,
                line=1,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Add YAML frontmatter with required `name` and `description` fields at the top of SKILL.md.",
                decision_hint="Make it a check",
            ),
        )
        return

    if not skill.frontmatter_closed:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL001",
                severity="error",
                message="YAML frontmatter starts with `---` but is never closed with a matching `---`.",
                path=skill.path,
                line=1,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Add a closing `---` line after your frontmatter fields.",
                decision_hint="Make it a check",
            ),
        )
        return

    # SL001: strict YAML syntax errors inside frontmatter (crashes Go yaml.v3 / PyYAML / js-yaml)
    for fm_offset, err_msg in skill.yaml_errors:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL001",
                severity="error",
                message=f"Strict YAML frontmatter error: {err_msg}",
                path=skill.path,
                line=1 + fm_offset,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Quote the YAML scalar value (e.g. `'...'`) or switch to a folded block scalar (`>-`).",
                decision_hint="Make it a check",
            ),
        )

    # SL001: duplicate frontmatter block immediately after the first block
    dup_fm = _DUP_FRONTMATTER_RE.match(skill.body)
    if dup_fm and re.search(r"^(?:name|description)\s*:", dup_fm.group(0), re.MULTILINE):
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL001",
                severity="error",
                message="Duplicate YAML frontmatter block detected at top of body. Hosts only parse the first block and ignore the second.",
                path=skill.path,
                line=skill.body_start_line,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Remove the stale duplicate frontmatter block so only one canonical YAML header exists.",
                decision_hint="Make it a check",
            ),
        )

    # SL002: name field validation
    if not skill.name:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL002",
                severity="error",
                message="Missing required `name` field in YAML frontmatter.",
                path=skill.path,
                line=2,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion=f"Add `name: {skill.skill_dir.name.lower()}` to frontmatter.",
                decision_hint="Make it a check",
            ),
        )
    elif len(skill.name) > 64 or not _VALID_SLUG_RE.match(skill.name):
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL002",
                severity="error",
                message=f"Invalid skill `name: {skill.name}` (must be 1-64 chars, lowercase letters/digits/hyphens only).",
                path=skill.path,
                line=2,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Use a lowercase kebab-case slug like `my-skill-name`.",
                decision_hint="Make it a check",
            ),
        )
    else:
        # SL003: folder name matches frontmatter name
        if skill.skill_dir.name != skill.name:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL003",
                    severity="warning",
                    message=f"Directory name '{skill.skill_dir.name}' does not match frontmatter `name: {skill.name}`.",
                    path=skill.path,
                    line=2,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion=f"Rename directory to '{skill.name}' or update frontmatter `name` to match.",
                    decision_hint="One home",
                ),
            )

    # SL004 / SL005: description presence and quality
    if not skill.description:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL004",
                severity="error",
                message="Missing or empty `description` field in YAML frontmatter.",
                path=skill.path,
                line=2,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Add a concise `description` explaining what the skill does and when to trigger it.",
                decision_hint="Make it a check",
            ),
        )
    else:
        desc_len = len(skill.description)
        if desc_len < config.min_description_chars:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL005",
                    severity="warning",
                    message=f"Description is too short ({desc_len} chars; min {config.min_description_chars}). Agents may fail to trigger this skill reliably.",
                    path=skill.path,
                    line=2,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion="State both the specific job and explicit trigger phrases ('Use when...').",
                    decision_hint="Make it a check",
                ),
            )
        elif desc_len > config.max_description_chars:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL005",
                    severity="warning",
                    message=f"Description exceeds spec limit ({desc_len} chars; max {config.max_description_chars}). Descriptions are loaded on every turn.",
                    path=skill.path,
                    line=2,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion="Trim description to <= 500 chars and move detail into the SKILL.md body.",
                    decision_hint="Load later",
                ),
            )
        elif desc_len > config.advisory_description_chars:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL005",
                    severity="info",
                    message=f"Long description ({desc_len} chars, ~{skill.frontmatter_est_tokens} tokens loaded on every turn).",
                    path=skill.path,
                    line=2,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion=f"Consider tightening description under {config.advisory_description_chars} chars to reduce always-loaded metadata overhead.",
                    decision_hint="Load later",
                ),
            )

    # SL006: empty or stub body
    if skill.word_count < config.min_body_words:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL006",
                severity="warning",
                message=f"Skill body is very short ({skill.word_count} words; min {config.min_body_words}).",
                path=skill.path,
                line=skill.body_start_line,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Add concrete steps and proof-of-done criteria, or retire if obsolete.",
                decision_hint="Retire / Probation",
            ),
        )


def _check_budgets(
    skills: list[SkillDoc],
    instructions: list[InstructionDoc],
    config: LintConfig,
    findings: list[Finding],
) -> tuple[int, int, int]:
    # SL101: individual SKILL.md body size
    for skill in skills:
        if skill.line_count > config.max_skill_lines or skill.est_tokens > config.max_skill_tokens:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL101",
                    severity="warning",
                    message=(
                        f"Oversized SKILL.md ({skill.line_count} lines, ~{skill.est_tokens:,} est. tokens; "
                        f"thresholds: {config.max_skill_lines} lines / {config.max_skill_tokens:,} tokens)."
                    ),
                    path=skill.path,
                    line=skill.body_start_line,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion="Move static reference tables, schemas, and long examples into `references/` and link them on demand.",
                    decision_hint="Load later",
                ),
            )

    # SL102: always-loaded instruction file size
    for inst in instructions:
        if inst.est_tokens > config.error_instruction_tokens:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL102",
                    severity="error",
                    message=(
                        f"Always-loaded {inst.path.name} is heavily bloated "
                        f"({inst.line_count} lines, ~{inst.est_tokens:,} est. tokens; error threshold {config.error_instruction_tokens:,})."
                    ),
                    path=inst.path,
                    line=1,
                    host=inst.host,
                    suggestion="Keep always-loaded files lean; move task-specific workflows into on-demand SKILL.md files.",
                    decision_hint="Load later",
                ),
            )
        elif inst.est_tokens > config.warn_instruction_tokens:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL102",
                    severity="warning",
                    message=(
                        f"Always-loaded {inst.path.name} is large "
                        f"({inst.line_count} lines, ~{inst.est_tokens:,} est. tokens; warn threshold {config.warn_instruction_tokens:,})."
                    ),
                    path=inst.path,
                    line=1,
                    host=inst.host,
                    suggestion="Move niche rules out of always-loaded context into skills or on-demand reference docs.",
                    decision_hint="Load later",
                ),
            )

    # SL103: always-loaded harness budget evaluated per effective host (so multi-host setups
    # are judged on what each agent actually injects per turn, not summed across unrelated hosts).
    skill_meta_tokens = sum(s.frontmatter_est_tokens for s in skills)
    inst_tokens = sum(i.est_tokens for i in instructions)
    total_always_loaded = skill_meta_tokens + inst_tokens

    def _effective_host(host_label: str) -> str:
        if host_label == "claude-synced":
            return "claude"
        return host_label

    shared_agents_skills = [s for s in skills if s.host == "agents"]
    shared_agents_tokens = sum(s.frontmatter_est_tokens for s in shared_agents_skills)

    primary_hosts = sorted(
        {
            _effective_host(h)
            for h in ([s.host for s in skills] + [i.host for i in instructions])
            if h != "agents"
        }
    )

    if not primary_hosts and shared_agents_skills:
        primary_hosts = ["agents"]

    if primary_hosts:
        for phost in primary_hosts:
            h_skills = [s for s in skills if _effective_host(s.host) == phost]
            h_insts = [i for i in instructions if _effective_host(i.host) == phost]
            h_skill_tok = sum(s.frontmatter_est_tokens for s in h_skills)
            h_inst_tok = sum(i.est_tokens for i in h_insts)
            # Shared `.agents/skills` are also loaded by concrete hosts (antigravity/claude/codex)
            include_shared = phost in ("antigravity", "claude", "codex")
            effective_skill_count = len(h_skills) + (len(shared_agents_skills) if include_shared else 0)
            effective_skill_tok = h_skill_tok + (shared_agents_tokens if include_shared else 0)
            effective_total = effective_skill_tok + h_inst_tok

            if effective_total > config.warn_always_loaded_tokens:
                _emit(
                    findings,
                    config,
                    Finding(
                        rule_id="SL103",
                        severity="warning",
                        message=(
                            f"Host '{phost}' always-loaded overhead is ~{effective_total:,} est. tokens per turn "
                            f"({effective_skill_count} skill descriptions = ~{effective_skill_tok:,} tok + "
                            f"{len(h_insts)} instruction file(s) = ~{h_inst_tok:,} tok; budget {config.warn_always_loaded_tokens:,})."
                        ),
                        host=phost,
                        suggestion="Retire unused skills, consolidate duplicates, and tighten verbose descriptions on this host.",
                        decision_hint="Retire / Load later",
                    ),
                )

    return total_always_loaded, skill_meta_tokens, inst_tokens


def _check_misnamed_dirs(
    misnamed_dirs: list[MisnamedSkillDir],
    config: LintConfig,
    findings: list[Finding],
) -> None:
    for item in misnamed_dirs:
        cand_str = ", ".join(item.candidates) if item.candidates else "(none)"
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL007",
                severity="error",
                message=f"Skill directory '{item.skill_dir.name}' has no `SKILL.md` (found: {cand_str}). Hosts will silently skip this skill.",
                path=item.skill_dir,
                skill_name=item.skill_dir.name,
                host=item.host,
                suggestion=f"Rename the primary skill file in '{item.skill_dir.name}' to exact-case `SKILL.md`, or remove the orphaned folder.",
                decision_hint="One home",
            ),
        )


def _normalize_locale_code(raw: str) -> str:
    """Normalize locale tags and language names to a canonical primary code."""
    norm = raw.strip().lower().replace("_", "-")
    if not norm:
        return ""
    if norm in _LOCALE_CODE_ALIASES:
        return _LOCALE_CODE_ALIASES[norm]
    primary = norm.split("-", 1)[0]
    return _LOCALE_CODE_ALIASES.get(primary, primary)


def _normalize_path_preserving_trailing_symlinks(path: Path) -> Path:
    parts = path.parts
    if ".." not in parts:
        return Path(os.path.abspath(path))
    last_dotdot = len(parts) - 1 - parts[::-1].index("..")
    prefix = Path(*parts[: last_dotdot + 1])
    rest = parts[last_dotdot + 1 :]
    try:
        resolved_prefix = prefix.resolve()
    except (OSError, RuntimeError):
        return Path(os.path.abspath(path))
    return resolved_prefix.joinpath(*rest) if rest else resolved_prefix


def _relative_skill_path(path: Path, scan_root: Path | None) -> Path:
    """Return path relative to scan_root when available so outer dirs never contaminate."""
    if scan_root is None:
        return path
    abs_root = _normalize_path_preserving_trailing_symlinks(scan_root)
    abs_path = _normalize_path_preserving_trailing_symlinks(path)
    root_name_low = abs_root.name.lower()
    if root_name_low and (
        _LOCALE_TAG_RE.fullmatch(root_name_low) or root_name_low in _LOCALE_CONTAINER_DIRS
    ):
        base = abs_root.parent
        if base.name.lower() in _LOCALE_CONTAINER_DIRS:
            base = base.parent
    else:
        base = abs_root
    prefix = abs_root.relative_to(base)
    try:
        return prefix / abs_path.relative_to(abs_root)
    except ValueError:
        try:
            return prefix / path.resolve().relative_to(scan_root.resolve())
        except (ValueError, OSError, RuntimeError):
            return path


def _normalize_english_locale(locale_tag: str) -> str:
    """Collapse empty, 'en', and 'en-*' / 'en_*' locale tags to canonical 'en'."""
    t = locale_tag.strip().lower().replace("_", "-")
    if not t or t == "en" or t.startswith("en-"):
        return "en"
    return t


def _detect_locale_tag(path: Path, skill_name: str = "", *, scan_root: Path | None = None) -> str:
    """Return normalized locale tag if the skill lives under a translation/locale path or filename."""
    rel_path = _relative_skill_path(path, scan_root)

    # 1. Localized filename (e.g. SKILL.zh.md, SKILL_ja.md, SKILL-zh-CN.md, SKILL.french.md)
    fname_match = _LOCALIZED_SKILL_FILE_RE.match(rel_path.name)
    if fname_match:
        tag = fname_match.group(1)
        if _LOCALE_TAG_RE.match(tag):
            return _normalize_locale_code(tag)

    parts = [p.lower() for p in rel_path.parts[:-1]]  # exclude filename (SKILL.md)
    name_low = skill_name.lower()

    # 2. Locale container directories (locales/, i18n/, translations/, lang/, l10n/, locale/)
    # Save outer container as fallback instead of returning immediately so nested explicit tags win.
    fallback = ""
    for idx, part in enumerate(parts):
        if part in _LOCALE_CONTAINER_DIRS:
            if idx + 1 < len(parts) and parts[idx + 1] != name_low and _LOCALE_TAG_RE.match(parts[idx + 1]):
                return _normalize_locale_code(parts[idx + 1])
            fallback = fallback or part

    # 3. Standalone unambiguous locale directory segment (skip skill_name; no full names or colliding codes)
    for part in reversed(parts):
        if part == name_low:
            continue
        if _LOCALE_STANDALONE_TAG_RE.match(part):
            return _normalize_locale_code(part)

    # 4. Prefixed/suffixed unambiguous locale directory names on ancestor folders only
    # (skip skill's immediate parent folder parts[-1] and skip part == skill_name).
    for part in reversed(parts[:-1]):
        if part == name_low:
            continue
        suf_m = _LOCALE_SUFFIX_RE.search(part)
        if suf_m:
            return _normalize_locale_code(suf_m.group(1))
        pre_m = _LOCALE_PREFIX_RE.search(part)
        if pre_m:
            return _normalize_locale_code(pre_m.group(1))

    return fallback


def _analyze_content_language(skill: SkillDoc) -> tuple[str, int, bool, frozenset[str]]:
    """Return (lang, hit_count, is_non_latin, token_set) after stripping fenced code blocks."""
    clean_body = strip_fenced_code_blocks_preserve_lines(skill.body)
    text = f"{skill.description}\n{clean_body[:3000]}"
    if not text.strip():
        return "en", 0, False, frozenset()

    # Fast-path non-Latin scripts only when non-ASCII characters exist
    if not text.isascii():
        kana_hits = _HIRAGANA_KATAKANA_RE.findall(text)
        if len(kana_hits) >= 5 and any(ch != "\u30fc" for ch in kana_hits):
            return "ja", 5, True, frozenset()
        if len(_HANGUL_RE.findall(text)) >= 5:
            return "ko", 5, True, frozenset()
        if len(_CJK_IDEOGRAPH_RE.findall(text)) >= 8:
            return "zh", 8, True, frozenset()
        if len(_CYRILLIC_RE.findall(text)) >= 10:
            if _UKRAINIAN_CHAR_RE.search(text):
                return "uk", 10, True, frozenset()
            return "ru", 10, True, frozenset()
        if sum(1 for ch in _ARABIC_RE.findall(text) if unicodedata.category(ch) == "Lo") >= 10:
            return "ar", 10, True, frozenset()
        if len(_HEBREW_RE.findall(text)) >= 10:
            return "he", 10, True, frozenset()
        if len(_DEVANAGARI_RE.findall(text)) >= 10:
            return "hi", 10, True, frozenset()
        if len(_THAI_RE.findall(text)) >= 10:
            return "th", 10, True, frozenset()

    # Latin-script function-word scoring vs English
    tokens = _LATIN_WORD_RE.findall(text.lower())
    if not tokens:
        return "en", 0, False, frozenset()

    token_set = frozenset(tokens)
    en_hits = 0
    for tok in tokens:
        if tok in _EN_FUNCTION_WORDS:
            en_hits += 1

    best_lang = ""
    best_hits = 0
    second_hits = 0
    for lang, word_set in _LATIN_LANG_WORDS.items():
        hits = 0
        for tok in tokens:
            if tok in word_set:
                hits += 1
        if hits > best_hits:
            second_hits = best_hits
            best_hits = hits
            best_lang = lang
        elif hits > second_hits:
            second_hits = hits

    if best_hits >= max(5, 2 * en_hits) and best_hits >= 2 * second_hits:
        return best_lang, best_hits, False, token_set
    return "en", en_hits, False, token_set


def _detect_content_language(skill: SkillDoc) -> str:
    """Detect non-English language from skill description + leading body text."""
    lang, _, _, _ = _analyze_content_language(skill)
    return lang


def _token_jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a and not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    return inter / len(a | b)


def _check_drift_and_duplicates(
    skills: list[SkillDoc],
    config: LintConfig,
    findings: list[Finding],
) -> list[DriftGroup]:
    by_name: dict[tuple[str, str], list[SkillDoc]] = defaultdict(list)
    untagged_by_name: dict[str, list[SkillDoc]] = defaultdict(list)
    for skill in skills:
        disp = skill.display_name
        dlow = disp.lower()
        path_tag = _detect_locale_tag(skill.path, disp, scan_root=skill.scan_root)
        if path_tag:
            key = (dlow, _normalize_english_locale(path_tag))
            by_name[key].append(skill)
        else:
            untagged_by_name[dlow].append(skill)

    # For path-untagged groups, only split a copy out of "en" when it is a genuine translation:
    # non-Latin script OR (Latin-script foreign lang with hits >= 5 AND Jaccard < 0.15 vs every "en" copy).
    for dlow, bucket in untagged_by_name.items():
        analyzed = [(skill, *_analyze_content_language(skill)) for skill in bucket]
        en_token_sets = [
            _analyze_content_language(s)[3] for s in by_name.get((dlow, "en"), [])
        ] + [toks for _, lang, _, _, toks in analyzed if lang == "en"]
        for skill, lang, hits, is_non_latin, toks in analyzed:
            if lang != "en":
                if is_non_latin or lang in _NON_LATIN_LANGS:
                    by_name[(dlow, lang)].append(skill)
                    continue
                if hits >= 5 and all(
                    _token_jaccard(toks, en_toks) < 0.15
                    for en_toks in en_token_sets
                ):
                    by_name[(dlow, lang)].append(skill)
                    continue
            by_name[(dlow, "en")].append(skill)

    groups: list[DriftGroup] = []
    for key in sorted(by_name):
        entries = by_name[key]
        if len(entries) < 2:
            continue

        unique_hashes = {e.content_hash for e in entries}
        drifted = len(unique_hashes) > 1

        disp_name = entries[0].display_name
        diff_preview = ""
        if drifted:
            first = entries[0]
            second = next((e for e in entries[1:] if e.content_hash != first.content_hash), entries[1])
            diff_lines = list(
                difflib.unified_diff(
                    first.raw_text.split("\n"),
                    second.raw_text.split("\n"),
                    fromfile=f"{first.host}:{first.path}",
                    tofile=f"{second.host}:{second.path}",
                    lineterm="",
                    n=2,
                )
            )
            added = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
            removed = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))
            if config.diff_drift:
                max_preview = 45
                preview_slice = diff_lines[:max_preview]
                if len(diff_lines) > max_preview:
                    preview_slice.append(f"... ({len(diff_lines) - max_preview} more diff lines)")
                diff_preview = "\n".join(preview_slice)

            locs = ", ".join(f"{e.host} ({e.path})" for e in entries)
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL201",
                    severity="error",
                    message=(
                        f"Skill '{disp_name}' exists in {len(entries)} places and HAS DRIFTED "
                        f"(+{added}/-{removed} lines between differing copies): {locs}"
                    ),
                    path=entries[0].path,
                    skill_name=disp_name,
                    host=",".join(sorted({e.host for e in entries})),
                    suggestion="Pick one canonical home (e.g. `.agents/skills/<name>`), reconcile differences, and remove or symlink stale copies.",
                    decision_hint="One home",
                    details={"added_lines": added, "removed_lines": removed, "locations": [str(e.path) for e in entries]},
                ),
            )
        else:
            locs = ", ".join(f"{e.host} ({e.path})" for e in entries)
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL202",
                    severity="warning",
                    message=f"Skill '{disp_name}' is duplicated identically in {len(entries)} locations: {locs}",
                    path=entries[0].path,
                    skill_name=disp_name,
                    host=",".join(sorted({e.host for e in entries})),
                    suggestion="Consolidate to one authoritative copy (or symlink) so edits do not drift across hosts.",
                    decision_hint="One home",
                    details={"locations": [str(e.path) for e in entries]},
                ),
            )

        groups.append(
            DriftGroup(
                skill_name=disp_name,
                entries=entries,
                drifted=drifted,
                diff_preview=diff_preview,
            )
        )

    return groups


def _extract_meaningful_terms(text: str) -> list[str]:
    """Extract normalized domain keywords + bigrams from a skill description."""
    cleaned = _NEG_SCOPE_RE.sub(" ", text)
    raw_tokens = [t for t in _TOKEN_RE.findall(cleaned.lower()) if t not in _STOPWORDS]
    # Simple plural normalization for stronger matching (e.g. videos -> video, posts -> post)
    norm_tokens: list[str] = []
    for tok in raw_tokens:
        if len(tok) > 4 and tok.endswith("ies"):
            norm_tokens.append(tok[:-3] + "y")
        elif len(tok) > 4 and tok.endswith("s") and not tok.endswith(("ss", "us", "is")):
            norm_tokens.append(tok[:-1])
        else:
            norm_tokens.append(tok)

    bigrams = [f"{norm_tokens[i]} {norm_tokens[i + 1]}" for i in range(len(norm_tokens) - 1)]
    return norm_tokens + bigrams


def _check_competing_triggers(
    skills: list[SkillDoc],
    config: LintConfig,
    findings: list[Finding],
) -> list[OverlapPair]:
    # Deduplicate identical copies before IDF calculation to prevent duplicate IDF skew
    seen_sigs: set[tuple[str, str]] = set()
    eligible: list[SkillDoc] = []
    display_names: list[str] = []
    name_lows: list[str] = []
    for s in skills:
        if len(s.description) < config.min_description_chars:
            continue
        disp = s.display_name
        dlow = disp.lower()
        sig = (dlow, s.content_hash)
        if sig in seen_sigs:
            continue
        seen_sigs.add(sig)
        eligible.append(s)
        display_names.append(disp)
        name_lows.append(dlow)
    if len(eligible) < 2:
        return []

    term_lists: list[list[str]] = [_extract_meaningful_terms(s.description) for s in eligible]
    doc_freq: Counter[str] = Counter()
    for terms in term_lists:
        doc_freq.update(set(terms))

    if not doc_freq:
        return []

    # Map every term to compact integer IDs sorted by ascending df (rarest first)
    sorted_terms = sorted(doc_freq.items(), key=lambda kv: (kv[1], kv[0]))
    term_to_id: dict[str, int] = {t: tid for tid, (t, _) in enumerate(sorted_terms)}
    id_to_term: list[str] = [t for t, _ in sorted_terms]
    is_unigram: list[bool] = [" " not in t for t in id_to_term]
    vocab_size = len(sorted_terms)
    n_docs = len(eligible)

    # Precompute smooth IDF (and 1.15 bigram boost) per integer term ID
    idf_by_id: list[float] = [
        (math.log((n_docs + 1.0) / (df + 1.0)) + 1.0) * (1.0 if is_unigram[tid] else 1.15)
        for tid, (_, df) in enumerate(sorted_terms)
    ]

    max_term_weight: list[float] = [0.0] * vocab_size
    doc_sorted: list[list[tuple[int, float]]] = []
    vec_dicts: list[dict[int, float]] = []
    unigram_ids: list[tuple[int, ...]] = []
    sqrt = math.sqrt
    log = math.log

    for terms in term_lists:
        if not terms:
            doc_sorted.append([])
            vec_dicts.append({})
            unigram_ids.append(())
            continue
        tf_ids: dict[int, int] = {}
        for t in terms:
            tid = term_to_id[t]
            tf_ids[tid] = tf_ids.get(tid, 0) + 1
        raw_items: list[tuple[int, float]] = []
        sq_sum = 0.0
        for tid, count in tf_ids.items():
            w = (1.0 + log(count)) * idf_by_id[tid]
            raw_items.append((tid, w))
            sq_sum += w * w
        inv_norm = 1.0 / (sqrt(sq_sum) or 1.0)
        items: list[tuple[int, float]] = []
        uni: list[int] = []
        for tid, raw_w in raw_items:
            w = raw_w * inv_norm
            if w > max_term_weight[tid]:
                max_term_weight[tid] = w
            items.append((tid, w))
            if is_unigram[tid]:
                uni.append(tid)
        items.sort()  # ascending tid -> rarest terms first
        doc_sorted.append(items)
        vec_dicts.append(dict(items))
        unigram_ids.append(tuple(uni))

    # Exact All-Pairs Prefix-Index Pruning (Bayardo et al.) with integer term IDs.
    # Each doc j indexes its rarest prefix `items[:suffix_start]` such that the
    # remaining high-df suffix `items[suffix_start:]` has an exact upper bound
    # min(sum(w * max_term_weight[tid]), ||suffix||_2) < threshold.
    # Probing ALL terms of doc i against the rare-prefix postings guarantees 0 missed pairs.
    threshold = config.overlap_threshold
    eps = 1e-12
    postings: list[list[tuple[int, float]]] = [[] for _ in range(vocab_size)]
    suffix_vecs: list[tuple[tuple[int, float], ...]] = []
    suffix_ubs: list[float] = []
    best_by_name_pair: dict[tuple[str, str], OverlapPair] = {}

    for i in range(n_docs):
        items_i = doc_sorted[i]
        if not items_i:
            suffix_vecs.append(())
            suffix_ubs.append(0.0)
            continue

        # Probe all terms of doc i against already-indexed rare prefixes (j < i)
        acc: dict[int, float] = {}
        for tid, wi in items_i:
            plist = postings[tid]
            if not plist:
                continue
            for j, wj in plist:
                prev_acc = acc.get(j)
                if prev_acc is None:
                    acc[j] = wi * wj
                else:
                    acc[j] = prev_acc + wi * wj

        if acc:
            va = vec_dicts[i]
            name_a = name_lows[i]
            uni_i = unigram_ids[i]
            len_uni_i = len(uni_i)
            for j, acc_val in acc.items():
                if acc_val + suffix_ubs[j] < threshold - eps:
                    continue
                name_b = name_lows[j]
                if name_a == name_b:
                    continue
                score = acc_val
                for stid, sw in suffix_vecs[j]:
                    iw = va.get(stid)
                    if iw is not None:
                        score += iw * sw
                if score < threshold - eps:
                    continue
                pair_key = (name_a, name_b) if name_a < name_b else (name_b, name_a)
                prev = best_by_name_pair.get(pair_key)
                if prev is not None and score <= prev.score:
                    continue
                uni_j = unigram_ids[j]
                vb = vec_dicts[j]
                if len_uni_i <= len(uni_j):
                    shared_uni = [tid for tid in uni_i if tid in vb]
                else:
                    shared_uni = [tid for tid in uni_j if tid in va]
                if len(shared_uni) < 3:
                    continue
                shared_uni.sort(key=lambda tid: (-(va[tid] + vb[tid]), id_to_term[tid]))
                top_terms = [id_to_term[tid] for tid in shared_uni[:8]]
                sa = eligible[i]
                sb = eligible[j]
                best_by_name_pair[pair_key] = OverlapPair(
                    skill_a=display_names[j],
                    host_a=sb.host,
                    path_a=sb.path,
                    skill_b=display_names[i],
                    host_b=sa.host,
                    path_b=sa.path,
                    score=score,
                    shared_terms=top_terms,
                )

        # Compute minimal rare prefix of doc i whose unindexed high-df suffix bound < threshold
        rem_max = 0.0
        rem_sq = 0.0
        rem_ub = 0.0
        suffix_start = len(items_i)
        for k in range(len(items_i) - 1, -1, -1):
            tid, w = items_i[k]
            cand_max = rem_max + w * max_term_weight[tid]
            cand_sq = rem_sq + w * w
            cand_l2 = sqrt(cand_sq)
            cand_ub = cand_max if cand_max <= cand_l2 else cand_l2
            if cand_ub < threshold - eps:
                rem_max = cand_max
                rem_sq = cand_sq
                rem_ub = cand_ub
                suffix_start = k
            else:
                break

        for k in range(suffix_start):
            tid, w = items_i[k]
            postings[tid].append((i, w))
        suffix_vecs.append(tuple(items_i[suffix_start:]))
        suffix_ubs.append(rem_ub)

    overlaps = sorted(best_by_name_pair.values(), key=lambda o: (-o.score, o.skill_a, o.skill_b))

    for ov in overlaps:
        terms_str = ", ".join(ov.shared_terms)
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL301",
                severity="warning",
                message=(
                    f"Competing triggers ({ov.score:.0%} similarity): "
                    f"'{ov.skill_a}' [{ov.host_a}] vs '{ov.skill_b}' [{ov.host_b}] "
                    f"(shared terms: {terms_str})."
                ),
                path=ov.path_a,
                skill_name=ov.skill_a,
                host=ov.host_a,
                suggestion="Clarify non-overlapping 'Use when / Don't use for' boundaries, or merge into one skill.",
                decision_hint="One home / Probation",
                details={
                    "other_skill": ov.skill_b,
                    "other_host": ov.host_b,
                    "other_path": str(ov.path_b),
                    "score": round(ov.score, 3),
                    "shared_terms": ov.shared_terms,
                },
            ),
        )

    return overlaps


def _check_repeated_rules(
    skills: list[SkillDoc],
    instructions: list[InstructionDoc],
    config: LintConfig,
    findings: list[Finding],
) -> None:
    """Detect verbatim repeated instruction bullets/paragraphs across distinct files."""
    # Map normalized rule text -> list of (path, label, original_line_snippet)
    occurrences: dict[str, list[tuple[Path, str, str]]] = defaultdict(list)

    def _collect(text: str, path: Path, label: str) -> None:
        cleaned = strip_fenced_code_blocks_preserve_lines(text)
        seen_in_file: set[str] = set()
        for raw_line in cleaned.split("\n"):
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("|") or line.startswith(">"):
                continue
            # Strip leading markdown list bullets/numbers
            line_body = re.sub(r"^(?:[-*+]|\d+\.)\s+", "", line)
            norm = re.sub(r"[^a-z0-9\s]", "", line_body.lower())
            norm = re.sub(r"\s+", " ", norm).strip()
            words = norm.split()
            if len(words) < config.min_duplicate_rule_words:
                continue
            if norm in seen_in_file:
                continue
            seen_in_file.add(norm)
            occurrences[norm].append((path, label, line_body[:110]))

    # Avoid double-counting exact duplicate skills (SL202 already flags them)
    seen_skill_hashes: set[tuple[str, str]] = set()
    for skill in skills:
        sig = (skill.display_name.lower(), skill.content_hash)
        if sig in seen_skill_hashes:
            continue
        seen_skill_hashes.add(sig)
        _collect(skill.body, skill.path, f"skill:{skill.display_name}")

    for inst in instructions:
        try:
            rel = inst.path.resolve().relative_to(Path.home().resolve())
            inst_display = f"~/{rel.as_posix()}"
        except (ValueError, RuntimeError):
            parent_name = inst.path.parent.name
            inst_display = f"{parent_name}/{inst.path.name}" if parent_name else inst.path.name
        _collect(inst.raw_text, inst.path, f"inst:{inst.scope}:{inst_display}")

    emitted = 0
    for norm_text, locs in sorted(occurrences.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        # Only flag if repeated across at least 2 distinct skill/instruction names
        distinct_labels = {lbl for _, lbl, _ in locs}
        if len(distinct_labels) < 2:
            continue
        files_str = ", ".join(sorted(distinct_labels)[:4])
        if len(distinct_labels) > 4:
            files_str += f" (+{len(distinct_labels) - 4} more)"
        snippet = locs[0][2]
        if len(snippet) == 110:
            snippet += "..."
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL302",
                severity="info",
                message=f"Rule repeated verbatim across {len(distinct_labels)} files ({files_str}): \"{snippet}\"",
                path=locs[0][0],
                suggestion="Keep one authoritative home for shared rules and reference it instead of copy-pasting.",
                decision_hint="One home",
            ),
        )
        emitted += 1
        if emitted >= 15:
            break


def _mask_inline_code_preserve_offsets(line: str) -> str:
    """Replace inline code spans with spaces of equal length to preserve match offsets."""
    return _INLINE_CODE_SPAN_RE.sub(lambda m: " " * len(m.group(0)), line)


def _is_external_or_template_target(target: str, line: str = "") -> bool:
    t = target.strip()
    if not t:
        return True
    if t.startswith("#"):
        return True
    # Any RFC 3986 URI scheme (http:, https:, ftp:, mailto:, vscode:, obsidian:, etc.)
    if _URI_SCHEME_RE.match(t):
        return True
    if "..." in t:
        return True
    if any(ch in t for ch in ("<", ">", "{", "}", "[", "]", "*", "$", "%")):
        return True
    low = t.lower()
    if any(ph in low for ph in _EXAMPLE_PATH_SUBSTRINGS):
        return True
    if "my-skill/" in low and _EXAMPLE_LINE_HINT_RE.search(line):
        return True
    # Windows drive path or absolute unix path (handled by SL402, not relative ref SL401)
    if re.match(r"^[A-Za-z]:[/\\]", t) or t.startswith("/"):
        return True
    return False


def _build_skills_dir_index(skills: list[SkillDoc]) -> dict[str, list[Path]]:
    """Index all discovered skill directories (apparent and resolved) by name and folder name."""
    index: dict[str, list[Path]] = defaultdict(list)
    for s in skills:
        resolved_dir = s.resolved_path.parent if s.resolved_path is not None else s.path.resolve().parent
        keys = {s.display_name.lower(), s.skill_dir.name.lower(), s.path.parent.name.lower()}
        candidate_dirs: list[Path] = []
        for d in (s.skill_dir, s.path.parent, resolved_dir):
            if d not in candidate_dirs:
                candidate_dirs.append(d)
        for key in keys:
            if not key:
                continue
            bucket = index[key]
            for d in candidate_dirs:
                if d not in bucket:
                    bucket.append(d)
    return index


def _target_exists_for_skill(skill: SkillDoc, clean_rel: str) -> bool:
    """Check whether clean_rel exists relative to apparent or resolved skill directory."""
    resolved_dir = skill.resolved_path.parent if skill.resolved_path is not None else skill.path.resolve().parent
    for base in (skill.skill_dir, skill.path.parent, resolved_dir):
        if (base / clean_rel).exists():
            return True
    return False


def _target_exists_in_indexed_skills(
    sibling_name: str,
    rel_path: str,
    skills_by_name: dict[str, list[Path]],
) -> bool:
    for base_dir in skills_by_name.get(sibling_name.lower(), ()):
        if (base_dir / rel_path).exists():
            return True
    return False


def _check_portability_and_safety(
    skills: list[SkillDoc],
    instructions: list[InstructionDoc],
    config: LintConfig,
    findings: list[Finding],
) -> None:
    skills_by_name = _build_skills_dir_index(skills)

    # SL401: Broken relative references inside SKILL.md (outside fenced code blocks)
    for skill in skills:
        cleaned_body = strip_fenced_code_blocks_preserve_lines(skill.body)
        lines = cleaned_body.split("\n")
        reported_targets: set[str] = set()

        for offset, line in enumerate(lines):
            line_no = skill.body_start_line + offset
            masked_line = _mask_inline_code_preserve_offsets(line)
            candidates: list[tuple[str, int]] = []
            for m in _MD_LINK_RE.finditer(masked_line):
                candidates.append((m.group(1), m.start()))
            for m in _BACKTICK_REL_PATH_RE.finditer(line):
                candidates.append((m.group(1), m.start()))

            for raw_target, match_start in candidates:
                if _is_external_or_template_target(raw_target, line):
                    continue
                # Strip anchor `#...` or query `?...`
                clean_rel = raw_target.split("#", 1)[0].split("?", 1)[0].strip()
                if not clean_rel or clean_rel in reported_targets:
                    continue
                if _target_exists_for_skill(skill, clean_rel):
                    continue
                # Check sibling-skill possessive reference (e.g. "content-review's `references/ai-patterns.md`")
                prefix_text = line[:match_start]
                owner_match = _SIBLING_OWNER_RE.search(prefix_text)
                if owner_match:
                    sibling_name = owner_match.group(1)
                    resolved_parent_dir = (
                        skill.resolved_path.parent.parent
                        if skill.resolved_path is not None
                        else skill.path.resolve().parent.parent
                    )
                    if (
                        (skill.skill_dir.parent / sibling_name / clean_rel).exists()
                        or (skill.path.parent.parent / sibling_name / clean_rel).exists()
                        or (resolved_parent_dir / sibling_name / clean_rel).exists()
                        or _target_exists_in_indexed_skills(sibling_name, clean_rel, skills_by_name)
                    ):
                        continue
                # Check `<sibling_name>/<rest>` or `../<plugin>/skills/<name>/<rest>` via index
                if "/" in clean_rel and not clean_rel.startswith((".", "/")):
                    first_seg, rest = clean_rel.split("/", 1)
                    if _target_exists_in_indexed_skills(first_seg, rest, skills_by_name):
                        continue
                plugin_m = _PLUGIN_REL_REF_RE.match(clean_rel)
                if plugin_m:
                    plugin_or_skill = plugin_m.group(2) or plugin_m.group(1)
                    rest = plugin_m.group(3)
                    if _target_exists_in_indexed_skills(plugin_or_skill, rest, skills_by_name):
                        continue
                    if _target_exists_in_indexed_skills(plugin_m.group(1), rest, skills_by_name):
                        continue
                reported_targets.add(clean_rel)
                _emit(
                    findings,
                    config,
                    Finding(
                        rule_id="SL401",
                        severity="error",
                        message=f"Broken relative reference `{clean_rel}` does not exist under '{skill.skill_dir.name}/'.",
                        path=skill.path,
                        line=line_no,
                        skill_name=skill.display_name,
                        host=skill.host,
                        suggestion="Create the referenced file, fix the relative path, or remove the dead reference.",
                        decision_hint="Make it a check",
                    ),
                )

    # SL402: Hardcoded machine/user paths (skills + workspace instructions)
    for skill in skills:
        _scan_hardcoded_paths(skill.raw_text, skill.path, skill.display_name, skill.host, config, findings)
    for inst in instructions:
        if inst.scope == "workspace":
            _scan_hardcoded_paths(inst.raw_text, inst.path, None, inst.host, config, findings)

    # SL403: Host-specific tools or hooks inside SKILL.md
    for skill in skills:
        cleaned_body = strip_fenced_code_blocks_preserve_lines(skill.body)
        hits: list[str] = []
        first_line: int | None = None
        for offset, line in enumerate(cleaned_body.split("\n")):
            for vendor, label, pat in _HOST_SPECIFIC_PATTERNS:
                if pat.search(line):
                    tag = f"{label} ({vendor})"
                    if tag not in hits:
                        hits.append(tag)
                        if first_line is None:
                            first_line = skill.body_start_line + offset
        if hits:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL403",
                    severity="info",
                    message=f"References host-specific primitive(s): {', '.join(hits[:4])}. May not execute cleanly on other hosts.",
                    path=skill.path,
                    line=first_line,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion="Use tool-agnostic wording or document host compatibility explicitly if sharing cross-host.",
                    decision_hint="Keep (host-specific)",
                ),
            )

    # SL404: Potential hardcoded secrets (scan all skills and instructions, including code blocks)
    all_targets: list[tuple[str, Path, str | None, str]] = [
        (s.raw_text, s.path, s.display_name, s.host) for s in skills
    ] + [
        (i.raw_text, i.path, None, i.host) for i in instructions
    ]
    for raw_text, fpath, sname, host in all_targets:
        for line_no, line in enumerate(raw_text.split("\n"), start=1):
            for label, pat in _SECRET_PATTERNS:
                for match in pat.finditer(line):
                    token_val = match.group(0)
                    if any(h in token_val.lower() for h in _SECRET_PLACEHOLDER_HINTS):
                        continue
                    masked = token_val[:8] + "..." + token_val[-4:] if len(token_val) > 16 else "***"
                    _emit(
                        findings,
                        config,
                        Finding(
                            rule_id="SL404",
                            severity="error",
                            message=f"Possible hardcoded {label} detected (`{masked}`).",
                            path=fpath,
                            line=line_no,
                            skill_name=sname,
                            host=host,
                            suggestion="Remove the credential immediately, rotate it if exposed, and read secrets from environment variables.",
                            decision_hint="Retire",
                        ),
                    )


def _scan_hardcoded_paths(
    raw_text: str,
    path: Path,
    skill_name: str | None,
    host: str,
    config: LintConfig,
    findings: list[Finding],
) -> None:
    found_examples: list[str] = []
    first_line: int | None = None

    for line_no, line in enumerate(raw_text.split("\n"), start=1):
        for pat in (_WIN_USER_PATH_RE, _MAC_USER_PATH_RE, _LINUX_USER_PATH_RE):
            for m in pat.finditer(line):
                raw_seg = m.group(1).strip()
                if raw_seg != "..." and not raw_seg.endswith("..."):
                    raw_seg = raw_seg.rstrip(".,;:!?)")
                user_seg = raw_seg.lower()
                if (
                    user_seg in _PLACEHOLDER_USERS
                    or user_seg.startswith(("<", "{", "$", "%", "."))
                    or "..." in user_seg
                ):
                    continue
                snippet = m.group(0)
                if snippet not in found_examples:
                    found_examples.append(snippet)
                    if first_line is None:
                        first_line = line_no
        for m in _WIN_ALT_DRIVE_RE.finditer(line):
            rest = m.group(2)
            if _ESCAPE_SEQ_RE.match(rest):
                continue
            snippet = m.group(0)
            if any(ph in snippet.lower() for ph in ("<", "{", "example", "your-")):
                continue
            if snippet not in found_examples:
                found_examples.append(snippet)
                if first_line is None:
                    first_line = line_no

    if found_examples:
        preview = ", ".join(f"`{p}`" for p in found_examples[:3])
        extra = f" (+{len(found_examples) - 3} more)" if len(found_examples) > 3 else ""
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL402",
                severity="warning",
                message=f"Hardcoded local filesystem path(s) found: {preview}{extra}.",
                path=path,
                line=first_line,
                skill_name=skill_name,
                host=host,
                suggestion="Replace personal/drive paths with `~`, environment variables, relative paths, or a config file if sharing publicly.",
                decision_hint="One home",
            ),
        )


def _check_mcp_configs(
    mcp_configs: list[McpConfigDoc],
    config: LintConfig,
    findings: list[Finding],
) -> int:
    """Audit discovered MCP configs for parse errors, hardcoded env secrets (SL501), and server bloat (SL502)."""
    servers_by_host: dict[str, set[str]] = defaultdict(set)

    for doc in mcp_configs:
        if doc.parse_error:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL501",
                    severity="error",
                    message=f"Failed to parse MCP config '{doc.path.name}': {doc.parse_error}",
                    path=doc.path,
                    line=1,
                    host=doc.host,
                    suggestion="Fix the JSON syntax so your host can load MCP servers cleanly.",
                    decision_hint="Make it a check",
                ),
            )
            continue

        for srv_name, srv_cfg in doc.servers.items():
            servers_by_host[doc.host].add(srv_name)
            if not isinstance(srv_cfg, dict):
                continue

            # Check env and headers dicts for hardcoded credentials
            for section_key in ("env", "headers"):
                mapping = srv_cfg.get(section_key)
                if not isinstance(mapping, dict):
                    continue
                for k, v in mapping.items():
                    if not isinstance(v, str):
                        continue
                    val = v.strip()
                    if not val:
                        continue
                    # Ignore env/input interpolation placeholders (`${VAR}`, `Bearer ${input:tok}`, `$VAR`, `%VAR%`, `{{...}}`, `<...>`)
                    if (
                        val.startswith(("$", "${", "<", "{", "%"))
                        or _PLACEHOLDER_INTERP_RE.search(val)
                        or any(h in val.lower() for h in _SECRET_PLACEHOLDER_HINTS)
                    ):
                        continue
                    key_upper = str(k).upper()
                    is_known_token = any(pat.search(val) for _, pat in _SECRET_PATTERNS)
                    is_non_secret_key = key_upper.endswith(_NON_SECRET_KEY_SUFFIXES)
                    is_sensitive_literal = bool(
                        not is_non_secret_key and _SENSITIVE_MCP_KEY_RE.search(key_upper) and len(val) >= 12
                    )
                    if is_known_token or is_sensitive_literal:
                        _emit(
                            findings,
                            config,
                            Finding(
                                rule_id="SL501",
                                severity="error",
                                message=f"Hardcoded credential in MCP server '{srv_name}' ({section_key}.{k}).",
                                path=doc.path,
                                host=doc.host,
                                suggestion="Replace literal secret with an environment variable reference (e.g. `${" + str(k).upper() + "}`) or OS keychain.",
                                decision_hint="Retire",
                            ),
                        )

    # SL502: Too many always-loaded MCP servers on one host
    for host, names in sorted(servers_by_host.items()):
        if len(names) > config.max_mcp_servers_per_host:
            est_tok = len(names) * config.est_tokens_per_mcp_server
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL502",
                    severity="warning",
                    message=(
                        f"Host '{host}' has {len(names)} configured MCP servers (~{est_tok:,} est. tool-schema tokens; "
                        f"threshold {config.max_mcp_servers_per_host})."
                    ),
                    host=host,
                    suggestion="Disable unused MCP servers or move project-specific servers to local `.mcp.json` configs.",
                    decision_hint="Load later",
                ),
            )

    return sum(len(s) for s in servers_by_host.values())


def compute_health_score(findings: list[Finding]) -> int:
    """Compute a 0-100 deterministic harness health score."""
    err_c = sum(1 for f in findings if f.severity == "error")
    warn_c = sum(1 for f in findings if f.severity == "warning")
    info_c = sum(1 for f in findings if f.severity == "info")
    return max(0, min(100, 100 - (err_c * 15) - (warn_c * 4) - info_c))


def run_lint(discovery: DiscoveryResult, config: LintConfig) -> AuditReport:
    """Execute all lint rules against discovered skills, instructions, and MCP configs."""
    findings: list[Finding] = []

    _check_misnamed_dirs(discovery.misnamed_dirs, config, findings)
    for skill in discovery.skills:
        _check_frontmatter_and_structure(skill, config, findings)

    total_always, skill_meta_tok, inst_tok = _check_budgets(
        discovery.skills,
        discovery.instructions,
        config,
        findings,
    )
    drift_groups = _check_drift_and_duplicates(discovery.skills, config, findings)
    overlaps = _check_competing_triggers(discovery.skills, config, findings)
    _check_repeated_rules(discovery.skills, discovery.instructions, config, findings)
    _check_portability_and_safety(discovery.skills, discovery.instructions, config, findings)
    mcp_server_count = _check_mcp_configs(discovery.mcp_configs, config, findings)

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 9),
            f.rule_id,
            str(f.path or "").lower(),
            f.line or 0,
        )
    )

    health_score = compute_health_score(findings)

    return AuditReport(
        scanned_roots=discovery.scanned_roots,
        skills=discovery.skills,
        instructions=discovery.instructions,
        misnamed_dirs=discovery.misnamed_dirs,
        findings=findings,
        overlaps=overlaps,
        drift_groups=drift_groups,
        always_loaded_tokens=total_always,
        skill_metadata_tokens=skill_meta_tok,
        instruction_tokens=inst_tok,
        mcp_configs=discovery.mcp_configs,
        mcp_server_count=mcp_server_count,
        health_score=health_score,
    )


def format_rule_catalog() -> Iterable[RuleMeta]:
    """Return sorted rule metadata entries."""
    return [RULE_CATALOG[k] for k in sorted(RULE_CATALOG)]
